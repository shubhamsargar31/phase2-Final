"""
QTICK - Backend Service Layer (matches Architecture Diagram)

    1. Auth Service     -> handled in app.py via Flask session
    2. Wallet Service   -> add_money, deduct_fare, balance_check
    3. Fare Service     -> calculate_fare (from station to station)
    4. Travel Service   -> do_entry, do_exit (orchestrates the full flow)
    5. Device Service   -> handle ESP32 verify/enroll/ping
    6. Notification Svc -> in-memory
"""
import math
import json_db as db
from datetime import datetime

MINIMUM_BALANCE = 50.0
EXIT_GRACE_WINDOW_SECS = 20
ENTRY_GRACE_WINDOW_SECS = 20
# Demo-mode travel-time anomaly detection (seconds) for easy testing.
SECONDS_PER_HOP = 15
TRAVEL_TIME_BUFFER_SECONDS = 10
MIN_VALID_SECONDS_PER_HOP = 20
MAX_VALID_SECONDS_PER_HOP = 40
STATION_LINE_ORDER = [1, 2, 3, 4, 5, 6, 7, 8]
STATION_ID_ALIASES = {10: 1}


# ---------------- WALLET SERVICE ----------------
def wallet_credit(user_id, amount, description='Wallet Recharge'):
    w = db.get_wallet(user_id)
    if not w:
        return {'success': False, 'message': 'Please create a wallet first'}
    new_bal = w['balance'] + amount
    db.update_wallet_balance(user_id, new_bal)
    db.add_transaction(user_id, amount, 'CREDIT', description)
    return {'success': True, 'new_balance': new_bal}


def wallet_debit(user_id, amount, description='Fare Deduction'):
    w = db.get_wallet(user_id)
    if not w:
        return {'success': False, 'message': 'Please create a wallet first'}
    if w['balance'] < amount:
        return {'success': False, 'message': 'Insufficient balance'}
    new_bal = w['balance'] - amount
    db.update_wallet_balance(user_id, new_bal)
    db.add_transaction(user_id, amount, 'DEBIT', description)
    return {'success': True, 'new_balance': new_bal}


def wallet_has_min_balance(user_id):
    w = db.get_wallet(user_id)
    if not w:
        return False, 0.0
    return w['balance'] >= MINIMUM_BALANCE, w['balance']


# ---------------- FARE SERVICE ----------------
def calculate_fare(from_station_id, to_station_id):
    return db.get_fare(from_station_id, to_station_id)


def calculate_fare_with_concession(user_id, from_station_id, to_station_id):
    """Calculate fare and apply approved concession (if any) once per journey."""
    original = float(calculate_fare(from_station_id, to_station_id) or 0)
    result = {
        'original_fare': original,
        'discount_percent': 0,
        'discount_amount': 0.0,
        'final_fare': original,
        'concession_applied': False,
        'concession_category': None,
        'concession_id': None,
        'concession_name': None,
    }
    try:
        concession = db.get_active_concession_for_user(user_id)
    except Exception:
        concession = None
    if not concession:
        return result
    percent = float(concession.get('discount_percent') or 0)
    if percent <= 0:
        return result
    discount_amount = round((original * percent) / 100.0, 2)
    final_fare = round(original - discount_amount, 2)
    if final_fare < 0:
        final_fare = 0.0
    result.update({
        'discount_percent': percent,
        'discount_amount': discount_amount,
        'final_fare': final_fare,
        'concession_applied': True,
        'concession_category': concession.get('category'),
        'concession_id': concession.get('id'),
        'concession_name': concession.get('full_name'),
    })
    return result


# ---------------- TRAVEL TIME ANOMALY SERVICE ----------------
def _station_line_index(station_id):
    try:
        sid = int(station_id)
    except (TypeError, ValueError):
        return None
    sid = STATION_ID_ALIASES.get(sid, sid)
    try:
        return STATION_LINE_ORDER.index(sid)
    except ValueError:
        return None


def estimate_travel_seconds(from_station_id, to_station_id):
    """Demo rule: 15 sec base per station hop, +10 sec buffer; clamped to 20-40 sec per hop."""
    from_idx = _station_line_index(from_station_id)
    to_idx = _station_line_index(to_station_id)
    hops = abs(to_idx - from_idx) if from_idx is not None and to_idx is not None else 1
    hops = max(hops, 1)
    base_seconds = hops * SECONDS_PER_HOP
    min_seconds = hops * MIN_VALID_SECONDS_PER_HOP
    max_seconds = hops * MAX_VALID_SECONDS_PER_HOP
    allowed_seconds = base_seconds + TRAVEL_TIME_BUFFER_SECONDS
    allowed_seconds = max(min_seconds, min(max_seconds, allowed_seconds))
    return base_seconds, allowed_seconds, hops


def get_travel_elapsed_seconds(entry_time_value, now=None):
    if not entry_time_value:
        return None
    try:
        entry_dt = datetime.strptime(entry_time_value, '%Y-%m-%d %H:%M:%S')
    except (ValueError, TypeError):
        return None
    current = now or datetime.now()
    elapsed = (current - entry_dt).total_seconds()
    return max(0.0, elapsed)


def evaluate_travel_time(active_travel, to_station_id, now=None):
    from_station_id = active_travel.get('from_station_id')
    base_seconds, allowed_seconds, hops = estimate_travel_seconds(from_station_id, to_station_id)
    elapsed_seconds = get_travel_elapsed_seconds(active_travel.get('entry_time'), now=now)
    exceeded = elapsed_seconds is not None and elapsed_seconds > allowed_seconds
    return {
        'hops': hops,
        'base_seconds': base_seconds,
        'allowed_seconds': allowed_seconds,
        'elapsed_seconds': elapsed_seconds,
        'exceeded': exceeded
    }


# ---------------- TRAVEL SERVICE ----------------
def do_entry(user_id, station_name=None, station_id=None):
    """
    Full entry flow (ENTRY ONLY - NO EXIT):
    - Check wallet exists
    - Check wallet minimum balance (>= 50)
    - If balance < 50: Deny with error
    - If balance >= 50: Create travel record (IN_PROGRESS)
    - Return success response
    """
    user = db.get_user_by_id(user_id)
    if not user:
        return {'status': 'denied', 'reason': 'User not found'}

    # Check if wallet exists
    w = db.get_wallet(user_id)
    if not w:
        return {
            'status': 'denied',
            'reason': 'No Wallet',
            'user_name': user['name'],
            'balance': 0,
            'gate_open': False,
            'led': 'red',
            'beep': 'error'
        }

    ok, balance = wallet_has_min_balance(user_id)
    if not ok:
        # Add log for low balance denial
        db.add_log('WARN', f"ENTRY LOW BALANCE: {user['name']} bal={balance} min={MINIMUM_BALANCE}")
        # Persist a notice so the passenger dashboard can show the warning
        # popup for this user (matching on log text was unreliable).
        db.record_denial(
            user_id,
            'Low Balance',
            f'Low Balance - Please recharge your wallet (balance Rs.{balance:.2f}, minimum Rs.{MINIMUM_BALANCE:.2f})'
        )
        return {
            'status': 'denied',
            'reason': 'Low Balance',
            'user_name': user['name'],
            'balance': balance,
            'gate_open': False,
            'led': 'red',
            'beep': 'error',
            'show_popup': True,
            'popup_message': 'Low Balance - Please recharge your wallet'
        }

    active = db.get_active_travel(user_id)
    if active:
        # The journey may have just started but the gate did not actually open.
        # A repeat scan inside the entry grace window simply re-opens the gate
        # WITHOUT creating a second journey.
        try:
            entry_dt = datetime.strptime(active.get('entry_time'), '%Y-%m-%d %H:%M:%S')
        except (ValueError, TypeError):
            entry_dt = None
        if entry_dt and (datetime.now() - entry_dt).total_seconds() <= ENTRY_GRACE_WINDOW_SECS:
            db.add_log('INFO', f"ENTRY GRACE: {user['name']} re-scanned within "
                               f"{ENTRY_GRACE_WINDOW_SECS}s after entry at "
                               f"{active.get('from_station')} - gate reopened, no second journey")
            return {
                'status': 'success',
                'user_id': user_id,
                'user_name': user['name'],
                'balance': balance,
                'station': active.get('from_station'),
                'station_id': active.get('from_station_id'),
                'gate_open': True,
                'led': 'green',
                'beep': 'success',
                'grace_reopen': True
            }
        # Passenger already has an unfinished journey. Block a second entry
        # instead of cancelling the first one, so a rescan cannot silently
        # overwrite an active journey.
        db.add_log('WARN', f"ENTRY BLOCKED: {user['name']} already has an active journey "
                           f"from {active.get('from_station')}")
        # Raise/refresh the dashboard popup on every blocked attempt, so the
        # passenger monitoring the app sees repeat entry attempts.
        db.record_denial(
            user_id,
            'Entry Blocked',
            f'Entry blocked - you already have a journey in progress from '
            f'{active.get("from_station")}. Exit at the gate before starting a new journey.'
        )
        # Mirror the blocked attempt into the transaction history so the user
        # can monitor every rejected entry from the app.
        db.add_transaction(
            user_id, 0, 'BLOCKED',
            f'Entry blocked - journey already in progress from {active.get("from_station")}'
        )
        return {
            'status': 'denied',
            'reason': 'Journey Already In Progress',
            'user_name': user['name'],
            'balance': balance,
            'station': active.get('from_station'),
            'gate_open': False,
            'led': 'red',
            'beep': 'error',
            'show_popup': True,
            'popup_message': 'Entry blocked - you already have a journey in progress'
        }

    sim = db.get_simulation_config()
    if station_id is None:
        station_id = sim['entry_station_id'] if sim else 1
        db.add_log('INFO', f"ENTRY: Using simulation config station_id={station_id}")
    else:
        db.add_log('INFO', f"ENTRY: Using hardware provided station_id={station_id}")
    
    if station_name is None:
        st = db.get_station_by_id(station_id)
        station_name = st['name'] if st else 'Unknown'

    db.start_travel(user_id, station_name, station_id)
    db.add_log('INFO', f"ENTRY: {user['name']} @ {station_name} (ID: {station_id})")

    return {
        'status': 'success',
        'user_id': user_id,
        'user_name': user['name'],
        'balance': balance,
        'station': station_name,
        'station_id': station_id,
        'gate_open': True,
        'led': 'green',
        'beep': 'success'
    }


def do_exit(user_id, station_name=None, station_id=None):
    """
    Full exit flow:
    - Check active travel exists
    - Get exit station (from simulation config if not provided)
    - Calculate fare
    - Check wallet balance >= fare
    - Deduct from wallet
    - Complete travel record
    """
    user = db.get_user_by_id(user_id)
    if not user:
        return {'status': 'denied', 'reason': 'User not found'}

    active = db.get_active_travel(user_id)
    if not active:
        # The journey may have just been completed but the gate did not actually
        # open (e.g. it closed before the passenger got through). A repeat scan
        # inside the grace window is approved WITHOUT charging the fare again.
        grace = get_exit_grace_travel(user_id)
        w = db.get_wallet(user_id)
        bal = w['balance'] if w else 0
        if grace:
            db.add_log('INFO', f"EXIT GRACE: {user['name']} re-scanned within {EXIT_GRACE_WINDOW_SECS}s "
                               f"after exit at {grace.get('to_station')} - no additional fare")
            return {
                'status': 'success',
                'type': 'EXIT',
                'user_id': user_id,
                'user_name': user['name'],
                'balance': bal,
                'from': grace.get('from_station'),
                'to': grace.get('to_station'),
                'fare': 0,
                'fare_already_charged': True,
                'gate_open': True,
                'led': 'green',
                'beep': 'success'
            }
        # No entry on record - block the exit and flag it as an illegal attempt.
        report_illegal_exit(user, station_name, station_id)
        return {
            'status': 'denied',
            'reason': 'Illegal Exit Attempt',
            'user_name': user['name'],
            'balance': bal,
            'gate_open': False,
            'led': 'red',
            'beep': 'error',
            'malfunction': True,
            'show_popup': True,
            'popup_message': 'Exit blocked - no active journey. This attempt was reported to the operator.'
        }

    sim = db.get_simulation_config()
    if station_id is None:
        station_id = sim['exit_station_id'] if sim else 3
        db.add_log('INFO', f"EXIT: Using simulation config station_id={station_id}")
    else:
        db.add_log('INFO', f"EXIT: Using hardware provided station_id={station_id}")
    
    if station_name is None:
        st = db.get_station_by_id(station_id)
        station_name = st['name'] if st else 'Unknown'

    from_id = active['from_station_id']
    from_name = active['from_station']
    fare_info = calculate_fare_with_concession(user_id, from_id, station_id)
    fare = fare_info['final_fare']
    original_fare = fare_info['original_fare']
    discount_amount = fare_info['discount_amount']
    discount_percent = fare_info['discount_percent']
    concession_applied = fare_info['concession_applied']
    concession_category = fare_info.get('concession_category')
    concession_id = fare_info.get('concession_id')
    time_check = evaluate_travel_time(active, station_id)

    w = db.get_wallet(user_id)
    if not w:
        return {
            'status': 'denied',
            'reason': 'No Wallet',
            'user_name': user['name'],
            'balance': 0,
            'gate_open': False,
            'led': 'red',
            'beep': 'error'
        }

    bal = w['balance']

    if time_check['exceeded']:
        elapsed = time_check['elapsed_seconds']
        allowed = time_check['allowed_seconds']
        base = time_check['base_seconds']
        elapsed_txt = f'{elapsed:.1f}' if elapsed is not None else 'unknown'
        msg = (f'Suspicious travel time: {from_name} -> {station_name} took {elapsed_txt} sec '
               f'(allowed {allowed} sec = {base} sec + {TRAVEL_TIME_BUFFER_SECONDS} sec buffer, demo cap {MIN_VALID_SECONDS_PER_HOP}-{MAX_VALID_SECONDS_PER_HOP} sec/hop). Exit rejected.')
        db.add_log('ALERT', f"TRAVEL TIME ANOMALY: {user['name']} {from_name}->{station_name} "
                            f"elapsed={elapsed_txt}s allowed={allowed}s")
        db.record_denial(user_id, 'Travel Time Anomaly',
                         f'Exit rejected: unreliable travel time ({elapsed_txt}s taken, max allowed {allowed}s for {from_name} -> {station_name}). Reported to operator.')
        db.add_transaction(user_id, 0, 'BLOCKED',
                           f'Exit blocked - suspicious travel time {elapsed_txt}/{allowed}s for {from_name} -> {station_name}')
        db.record_fraud_report(
            user_id, user['name'], 'TRAVEL_TIME_ANOMALY', 'Unreliable Travel Time',
            msg,
            station_name=station_name, station_id=station_id
        )
        return {
            'status': 'denied',
            'reason': 'Travel Time Anomaly',
            'user_name': user['name'],
            'balance': bal,
            'fare': fare,
            'from': from_name,
            'to': station_name,
            'gate_open': False,
            'led': 'red',
            'beep': 'error',
            'malfunction': True,
            'show_popup': True,
            'popup_message': 'Exit blocked - suspicious travel time. Reported to operator.',
            'travel_time': {
                'base_seconds': base,
                'allowed_seconds': allowed,
                'elapsed_seconds': round(elapsed, 2) if elapsed is not None else None
            }
        }

    if bal < fare:
        db.add_log('WARN', f"FARE FAIL: {user['name']} fare={fare} bal={bal}")
        db.record_denial(
            user_id,
            'Low Balance for Fare',
            f'Low Balance - Please recharge your wallet (balance Rs.{bal:.2f}, fare Rs.{fare:.2f})'
        )
        return {
            'status': 'denied',
            'reason': 'Low Balance for Fare',
            'user_name': user['name'],
            'balance': bal,
            'fare': fare,
            'from': from_name,
            'to': station_name,
            'gate_open': False,
            'led': 'red',
            'beep': 'error'
        }

    fare_desc = f'Ticket {from_name} -> {station_name}'
    if concession_applied:
        fare_desc += f' (Concession {concession_category} {int(discount_percent)}%: Rs.{original_fare:.0f} - Rs.{discount_amount:.0f} = Rs.{fare:.0f})'
    debit_res = wallet_debit(user_id, fare, fare_desc)
    if not debit_res['success']:
        return {
            'status': 'denied',
            'reason': debit_res['message'],
            'user_name': user['name'],
            'balance': bal,
            'gate_open': False,
            'led': 'red',
            'beep': 'error'
        }

    db.complete_travel(active['id'], station_name, station_id, fare)
    db.add_log('INFO', f"EXIT: {user['name']} {from_name}->{station_name} Fare Rs.{int(fare)}" + (f" (concession {concession_category} {int(discount_percent)}%)" if concession_applied else ""))

    new_bal = debit_res['new_balance']
    return {
        'status': 'success',
        'type': 'EXIT',
        'user_id': user_id,
        'user_name': user['name'],
        'balance': new_bal,
        'from': from_name,
        'to': station_name,
        'fare': fare,
        'original_fare': original_fare,
        'discount_amount': discount_amount,
        'discount_percent': discount_percent,
        'concession_applied': concession_applied,
        'concession_category': concession_category,
        'concession_id': concession_id,
        'gate_open': True,
        'led': 'green',
        'beep': 'success'
    }


def get_exit_grace_travel(user_id):
    """
    Return the just-completed travel if the passenger is still inside the exit
    grace window, else None.

    Covers the case where the exit request was processed (journey COMPLETED and
    fare deducted) but the gate never actually opened for the passenger. A
    repeat scan within EXIT_GRACE_WINDOW_SECS is allowed to pass with the gate
    opening, WITHOUT deducting the fare a second time.
    """
    travel = db.get_last_completed_travel(user_id)
    if not travel:
        return None
    try:
        exit_dt = datetime.strptime(travel['exit_time'], '%Y-%m-%d %H:%M:%S')
    except (ValueError, TypeError):
        return None
    if (datetime.now() - exit_dt).total_seconds() <= EXIT_GRACE_WINDOW_SECS:
        return travel
    return None


def report_illegal_exit(user, station_name=None, station_id=None, device_id=None):
    """
    Handle a passenger trying to exit without an active journey.

    The exit is blocked (never allowed through), recorded as a malfunction /
    illegal-exit event for the operator dashboard, surfaced as a timestamped
    popup on the passenger app, and written to their transaction history so
    they can monitor what happened and when.
    """
    user_id = user['id']
    where = station_name or 'Unknown'

    db.add_log('ALERT', f"ILLEGAL EXIT: {user['name']} tried to exit at {where} "
                         f"with no active journey")

    db.record_denial(
        user_id,
        'Illegal Exit Attempt',
        f'Exit blocked at {where} - no active journey found. '
        f'This attempt has been reported to the operator.'
    )

    db.add_transaction(
        user_id, 0, 'BLOCKED',
        f'Exit blocked - no active journey at {where} (reported to operator)'
    )

    db.record_fraud_report(
        user_id, user['name'], 'ILLEGAL_EXIT', 'Exit Without Entry',
        f"{user['name']} tried to exit at {where} without an active journey",
        station_name=station_name, station_id=station_id
    )


# ---------------- DEVICE SERVICE ----------------
def device_handle_verify(fingerprint_id, action='AUTO', station_name=None, station_id=None):
    """Verify an enrolled fingerprint. Unknown IDs are denied, never auto-registered."""
    # Handle -1 case (unregistered fingerprint from sensor)
    if fingerprint_id == -1:
        db.add_log('WARN', 'Unregistered fingerprint detected from sensor')
        return {
            'status': 'denied',
            'gate_open': False,
            'led': 'red',
            'beep': 'error'
        }
    
    # Validate fingerprint_id
    if fingerprint_id is None or fingerprint_id <= 0:
        db.add_log('WARN', f'Invalid fingerprint_id received: {fingerprint_id}')
        return {
            'status': 'denied',
            'gate_open': False,
            'led': 'red',
            'beep': 'error'
        }
    
    # Convert to int if string
    try:
        fingerprint_id = int(fingerprint_id)
    except (ValueError, TypeError):
        db.add_log('WARN', f'Fingerprint ID conversion failed: {fingerprint_id}')
        return {
            'status': 'denied',
            'oled_line1': 'Access Denied',
            'oled_line2': 'Invalid Fingerprint',
            'oled_line3': 'Format Error',
            'gate_open': False,
            'led': 'red',
            'beep': 'error'
        }
    
    # Log verification attempt
    db.add_log('INFO', f'Fingerprint verification attempt - ID: {fingerprint_id}, Action: {action}')
    
    # Get user by fingerprint
    try:
        user = db.get_user_by_fingerprint(fingerprint_id)
    except Exception as e:
        db.add_log('ERROR', f'Database error during fingerprint lookup: {str(e)}')
        return {
            'status': 'denied',
            'oled_line1': 'Access Denied',
            'oled_line2': 'System Error',
            'oled_line3': 'Database Error',
            'gate_open': False,
            'led': 'red',
            'beep': 'error'
        }
    
    if not user:
        # Fingerprint not found in database - check if this is a sync issue
        db.add_log('WARN', f'Fingerprint ID {fingerprint_id} not found in database - Possible sync issue')
        
        # Check if this might be a synchronization issue
        # If action is EXIT and fingerprint exists in entry gate but not synced to exit
        if action == 'EXIT':
            db.add_log('WARN', f'Exit gate sync issue - Fingerprint {fingerprint_id} not found in database')
            return {
                'status': 'denied',
                'oled_line1': 'Sync Error',
                'oled_line2': f'FP ID: {fingerprint_id}',
                'oled_line3': 'Contact Admin',
                'gate_open': False,
                'led': 'red',
                'beep': 'error',
                'sync_error': True
            }
        
        return {
            'status': 'denied',
            'oled_line1': 'Access Denied',
            'oled_line2': f'FP ID: {fingerprint_id}',
            'oled_line3': 'Not Registered',
            'gate_open': False,
            'led': 'red',
            'beep': 'error'
        }
    
    # User found - proceed with entry/exit logic
    db.add_log('INFO', f'Fingerprint matched - User: {user["name"]} (ID: {user["id"]})')
    
    if action == 'ENTRY':
        return do_entry(user['id'], station_name, station_id)
    elif action == 'EXIT':
        return do_exit(user['id'], station_name, station_id)
    else:
        # AUTO - decide based on active travel
        try:
            active = db.get_active_travel(user['id'])
            if active:
                return do_exit(user['id'], station_name, station_id)
            else:
                return do_entry(user['id'], station_name, station_id)
        except Exception as e:
            db.add_log('ERROR', f'Error checking active travel: {str(e)}')
            return {
                'status': 'denied',
                'oled_line1': 'Access Denied',
                'oled_line2': 'System Error',
                'oled_line3': 'Travel Check Error',
                'gate_open': False,
                'led': 'red',
                'beep': 'error'
            }
