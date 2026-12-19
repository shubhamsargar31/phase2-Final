"""
================================================================================
ABRFDS - JSON DATABASE MODULE
================================================================================
Purpose: Handle all database operations using JSON files for the 
         Automatic Biometric Railway Fare Detection System

Author: ABRFDS Development Team
Version: 1.0
================================================================================
"""

import json
import os
import base64
import threading
import secrets
import hashlib
import time
import re
from datetime import datetime, timedelta
from werkzeug.security import generate_password_hash, check_password_hash
try:
    from cryptography.fernet import Fernet, InvalidToken
except Exception:
    Fernet = None
    InvalidToken = Exception

# ============================================================================
# CONFIGURATION - FILE PATHS
# ============================================================================
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_DIR = os.path.join(BASE_DIR, 'database')

# Guards the read-check-write sequences of the user creation functions
# (add_user / create_placeholder_user) so two concurrent or repeated requests
# cannot both pass the "email already exists" check and insert duplicate rows
# for the same email.
DB_LOCK = threading.Lock()


class BiometricConflictError(ValueError):
    """A fingerprint or face is already owned by a different user."""


# Database file paths
USERS_DB_PATH = os.path.join(DB_DIR, 'users.json')
WALLETS_DB_PATH = os.path.join(DB_DIR, 'wallets.json')
TRANSACTIONS_DB_PATH = os.path.join(DB_DIR, 'transactions.json')
FINGERPRINTS_DB_PATH = os.path.join(DB_DIR, 'fingerprints.json')
FACES_DB_PATH = os.path.join(DB_DIR, 'faces.json')
TRAVELS_DB_PATH = os.path.join(DB_DIR, 'travels.json')
STATIONS_DB_PATH = os.path.join(DB_DIR, 'stations.json')
FARES_DB_PATH = os.path.join(DB_DIR, 'fares.json')
OPERATORS_DB_PATH = os.path.join(DB_DIR, 'operators.json')
LOGS_DB_PATH = os.path.join(DB_DIR, 'logs.json')
DEVICES_DB_PATH = os.path.join(DB_DIR, 'devices.json')
SIM_CONFIG_DB_PATH = os.path.join(DB_DIR, 'simulation_config.json')
DENIALS_DB_PATH = os.path.join(DB_DIR, 'denials.json')
FRAUD_REPORTS_DB_PATH = os.path.join(DB_DIR, 'fraud_reports.json')
OFFLINE_GATE_EVENTS_DB_PATH = os.path.join(DB_DIR, 'offline_gate_events.json')
BIOMETRIC_KEY_PATH = os.path.join(DB_DIR, '.biometric_key')

CONCESSIONS_DB_PATH = os.path.join(DB_DIR, 'concessions.json')
CONCESSION_DOCS_DIR = os.path.join(DB_DIR, 'concession_docs')

# Concession policy
STUDENT_MIN_AGE = 5
STUDENT_MAX_AGE = 25
STUDENT_DISCOUNT_PERCENT = 50
SENIOR_MALE_MIN_AGE = 60
SENIOR_FEMALE_MIN_AGE = 58
SENIOR_DISCOUNT_PERCENT = 40
CONCESSION_VALIDITY_DAYS_STUDENT = 365
CONCESSION_VALIDITY_DAYS_SENIOR = 365
PAYMENT_ORDERS_DB_PATH = os.path.join(DB_DIR, 'payment_orders.json')


def _load_biometric_key():
    """Load or create a local encryption key for biometric templates.

    Key is stored outside source control (database/ is gitignored). Set
    BIOMETRIC_TEMPLATE_KEY env var to override (base64 urlsafe Fernet key).
    """
    env_key = os.environ.get('BIOMETRIC_TEMPLATE_KEY')
    if env_key:
        return env_key.encode('utf-8')
    if os.path.exists(BIOMETRIC_KEY_PATH):
        with open(BIOMETRIC_KEY_PATH, 'rb') as f:
            return f.read().strip()
    if Fernet is None:
        return None
    key = Fernet.generate_key()
    os.makedirs(os.path.dirname(BIOMETRIC_KEY_PATH), exist_ok=True)
    with open(BIOMETRIC_KEY_PATH, 'wb') as f:
        f.write(key)
    try:
        os.chmod(BIOMETRIC_KEY_PATH, 0o600)
    except Exception:
        pass
    return key


def _biometric_fernet():
    key = _load_biometric_key()
    if not key or Fernet is None:
        return None
    try:
        return Fernet(key)
    except Exception:
        return None


def _is_probably_image_payload(raw_bytes):
    if not raw_bytes:
        return False
    b = bytes(raw_bytes)
    sigs = [b'\xff\xd8\xff', b'\x89PNG\r\n\x1a\n', b'GIF87a', b'GIF89a', b'RIFF']
    if any(b.startswith(s) for s in sigs):
        return True
    # Heuristic: very large payloads are unlikely to be sensor templates.
    return len(b) > 4096


def encrypt_fingerprint_template(template_data):
    """Encrypt fingerprint template bytes for storage. Never stores images."""
    raw = decode_fingerprint_template(template_data)
    if not raw:
        return None
    if _is_probably_image_payload(raw):
        raise ValueError('Fingerprint image data is not allowed; only templates are accepted')
    f = _biometric_fernet()
    if not f:
        raise RuntimeError('Biometric encryption unavailable (install cryptography and configure BIOMETRIC_TEMPLATE_KEY)')
    token = f.encrypt(raw).decode('ascii')
    return {'enc': True, 'v': 1, 'alg': 'fernet', 'data': token}


def decrypt_fingerprint_template(stored_value):
    """Decrypt stored fingerprint template payload into raw bytes."""
    if stored_value is None:
        return None
    if isinstance(stored_value, dict):
        data = stored_value.get('data')
        if not data:
            return None
        if stored_value.get('enc'):
            f = _biometric_fernet()
            if not f:
                return None
            try:
                raw = f.decrypt(data.encode('ascii') if isinstance(data, str) else data)
            except Exception:
                return None
            return bytes(raw) if raw and len(raw) >= FINGERPRINT_MIN_TEMPLATE_BYTES else None
        # legacy/unencypted structured payload
        return decode_fingerprint_template(data)
    # Legacy plaintext base64 string/bytes
    return decode_fingerprint_template(stored_value)


def get_or_create_bio_subject_id(user_id):
    """Return pseudonymous biometric subject ID for a user."""
    users = _read_json_file(USERS_DB_PATH)
    for i, u in enumerate(users):
        if str(u.get('id')) == str(user_id):
            bio_id = u.get('bio_subject_id')
            if bio_id:
                return bio_id
            bio_id = 'BIO-' + secrets.token_hex(16)
            users[i]['bio_subject_id'] = bio_id
            _write_json_file(USERS_DB_PATH, users)
            return bio_id
    return None


def get_user_by_bio_subject_id(subject_id):
    if not subject_id:
        return None
    for u in _read_json_file(USERS_DB_PATH):
        if u.get('bio_subject_id') == subject_id:
            return u
    return None


def _resolve_fp_user_id(fp):
    """Resolve fingerprint record owner (supports legacy user_id and pseudonymous subject_id)."""
    uid = fp.get('user_id')
    if uid:
        return uid
    sid = fp.get('subject_id') or fp.get('pseudonymous_id')
    if sid:
        u = get_user_by_bio_subject_id(sid)
        if u:
            return u.get('id')
    return None

# ============================================================================
# UTILITY FUNCTIONS - FILE OPERATIONS
# ============================================================================

def _read_json_file(path):
    """
    Read JSON file and return data
    
    Args:
        path (str): Path to JSON file
        
    Returns:
        dict/list: File contents or empty structure if file doesn't exist
    """
    if not os.path.exists(path):
        return {} if path.endswith('.json') and 'config' in path else []
    try:
        with open(path, 'r', encoding='utf-8') as f:
            return json.load(f)
    except (json.JSONDecodeError, FileNotFoundError):
        return {} if path.endswith('.json') and 'config' in path else []


def _write_json_file(path, data):
    """
    Write data to JSON file
    
    Args:
        path (str): Path to JSON file
        data (dict/list): Data to write
    """
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=2, ensure_ascii=False)

# ============================================================================
# DATABASE INITIALIZATION
# ============================================================================


def _init_concessions_db():
    """Initialize concessions database"""
    if not os.path.exists(CONCESSIONS_DB_PATH):
        _write_json_file(CONCESSIONS_DB_PATH, [])
    else:
        if not isinstance(_read_json_file(CONCESSIONS_DB_PATH), list):
            _write_json_file(CONCESSIONS_DB_PATH, [])
    os.makedirs(CONCESSION_DOCS_DIR, exist_ok=True)


def _init_offline_gate_events_db():
    """Initialize offline gate event queue/sync log"""
    if not os.path.exists(OFFLINE_GATE_EVENTS_DB_PATH):
        _write_json_file(OFFLINE_GATE_EVENTS_DB_PATH, [])
    else:
        if not isinstance(_read_json_file(OFFLINE_GATE_EVENTS_DB_PATH), list):
            _write_json_file(OFFLINE_GATE_EVENTS_DB_PATH, [])
def init_db():
    """
    Initialize all JSON database files with default data
    
    Creates all necessary JSON files with default stations, fares,
    and operator accounts if they don't exist.
    """
    os.makedirs(DB_DIR, exist_ok=True)
    
    # Initialize user-related databases
    _init_users_db()
    _init_wallets_db()
    _init_fingerprints_db()
    _init_faces_db()
    
    # Initialize travel-related databases
    _init_travels_db()
    _init_transactions_db()
    _init_stations_db()
    _init_fares_db()
    
    # Initialize system databases
    _init_operators_db()
    _init_devices_db()
    _init_logs_db()
    _init_simulation_config_db()
    _init_denials_db()
    _init_fraud_reports_db()
    _init_payment_orders_db()
    
    print("Database initialized successfully")


def _init_payment_orders_db():
    """Initialize locally stored Razorpay orders for verification and reconciliation."""
    if not os.path.exists(PAYMENT_ORDERS_DB_PATH):
        _write_json_file(PAYMENT_ORDERS_DB_PATH, [])
    elif not isinstance(_read_json_file(PAYMENT_ORDERS_DB_PATH), list):
        _write_json_file(PAYMENT_ORDERS_DB_PATH, [])


def _init_fraud_reports_db():
    """Initialize the illegal-exit / malfunction report database (operator view)"""
    if not os.path.exists(FRAUD_REPORTS_DB_PATH):
        _write_json_file(FRAUD_REPORTS_DB_PATH, [])
    else:
        if not isinstance(_read_json_file(FRAUD_REPORTS_DB_PATH), list):
            _write_json_file(FRAUD_REPORTS_DB_PATH, [])


def _init_denials_db():
    """Initialize access-denial notices database (drives dashboard popups)"""
    if not os.path.exists(DENIALS_DB_PATH):
        _write_json_file(DENIALS_DB_PATH, [])
    else:
        # Repair a truncated/empty file left by an interrupted write.
        if not isinstance(_read_json_file(DENIALS_DB_PATH), list):
            _write_json_file(DENIALS_DB_PATH, [])


def _init_users_db():
    """Initialize users database"""
    if not os.path.exists(USERS_DB_PATH):
        _write_json_file(USERS_DB_PATH, [])


def _init_wallets_db():
    """Initialize wallets database"""
    if not os.path.exists(WALLETS_DB_PATH):
        _write_json_file(WALLETS_DB_PATH, [])


def _init_fingerprints_db():
    """Initialize fingerprints database"""
    if not os.path.exists(FINGERPRINTS_DB_PATH):
        _write_json_file(FINGERPRINTS_DB_PATH, [])


def _init_faces_db():
    """Initialize faces database"""
    if not os.path.exists(FACES_DB_PATH):
        _write_json_file(FACES_DB_PATH, [])
    else:
        if not isinstance(_read_json_file(FACES_DB_PATH), list):
            _write_json_file(FACES_DB_PATH, [])


def _init_travels_db():
    """Initialize travels database"""
    if not os.path.exists(TRAVELS_DB_PATH):
        _write_json_file(TRAVELS_DB_PATH, [])


def _init_transactions_db():
    """Initialize transactions database"""
    if not os.path.exists(TRANSACTIONS_DB_PATH):
        _write_json_file(TRANSACTIONS_DB_PATH, [])


def _init_stations_db():
    """Initialize stations database with default railway stations"""
    if not os.path.exists(STATIONS_DB_PATH):
        stations = [
            {'id': 1, 'name': 'Kalyan', 'code': 'KAL'},
            {'id': 2, 'name': 'Dombivli', 'code': 'DOM'},
            {'id': 3, 'name': 'Thane', 'code': 'THA'},
            {'id': 4, 'name': 'Mulund', 'code': 'MUL'},
            {'id': 5, 'name': 'Ghatkopar', 'code': 'GHA'},
            {'id': 6, 'name': 'Kurla', 'code': 'KUR'},
            {'id': 7, 'name': 'Sion', 'code': 'SIO'},
            {'id': 8, 'name': 'Dadar', 'code': 'DAD'},
            {'id': 9, 'name': 'CSTM', 'code': 'CSTM'}
        ]
        _write_json_file(STATIONS_DB_PATH, stations)

def _init_fares_db():
    """Initialize fare matrix database with default railway fares"""
    if not os.path.exists(FARES_DB_PATH):
        fares = [
            {'from_station_id': 1, 'to_station_id': 2, 'fare': 10},
            {'from_station_id': 1, 'to_station_id': 3, 'fare': 20},
            {'from_station_id': 1, 'to_station_id': 4, 'fare': 25},
            {'from_station_id': 1, 'to_station_id': 5, 'fare': 30},
            {'from_station_id': 1, 'to_station_id': 6, 'fare': 35},
            {'from_station_id': 1, 'to_station_id': 7, 'fare': 45},
            {'from_station_id': 1, 'to_station_id': 8, 'fare': 50},
            {'from_station_id': 1, 'to_station_id': 9, 'fare': 55},
            {'from_station_id': 2, 'to_station_id': 1, 'fare': 10},
            {'from_station_id': 2, 'to_station_id': 3, 'fare': 15},
            {'from_station_id': 2, 'to_station_id': 4, 'fare': 20},
            {'from_station_id': 2, 'to_station_id': 5, 'fare': 25},
            {'from_station_id': 2, 'to_station_id': 6, 'fare': 30},
            {'from_station_id': 2, 'to_station_id': 7, 'fare': 40},
            {'from_station_id': 2, 'to_station_id': 8, 'fare': 45},
            {'from_station_id': 2, 'to_station_id': 9, 'fare': 50},
            {'from_station_id': 3, 'to_station_id': 1, 'fare': 20},
            {'from_station_id': 3, 'to_station_id': 2, 'fare': 15},
            {'from_station_id': 3, 'to_station_id': 4, 'fare': 10},
            {'from_station_id': 3, 'to_station_id': 5, 'fare': 15},
            {'from_station_id': 3, 'to_station_id': 6, 'fare': 20},
            {'from_station_id': 3, 'to_station_id': 7, 'fare': 25},
            {'from_station_id': 3, 'to_station_id': 8, 'fare': 30},
            {'from_station_id': 3, 'to_station_id': 9, 'fare': 40},
            {'from_station_id': 4, 'to_station_id': 1, 'fare': 25},
            {'from_station_id': 4, 'to_station_id': 2, 'fare': 20},
            {'from_station_id': 4, 'to_station_id': 3, 'fare': 10},
            {'from_station_id': 4, 'to_station_id': 5, 'fare': 10},
            {'from_station_id': 4, 'to_station_id': 6, 'fare': 15},
            {'from_station_id': 4, 'to_station_id': 7, 'fare': 20},
            {'from_station_id': 4, 'to_station_id': 8, 'fare': 25},
            {'from_station_id': 4, 'to_station_id': 9, 'fare': 35},
            {'from_station_id': 5, 'to_station_id': 1, 'fare': 30},
            {'from_station_id': 5, 'to_station_id': 2, 'fare': 25},
            {'from_station_id': 5, 'to_station_id': 3, 'fare': 15},
            {'from_station_id': 5, 'to_station_id': 4, 'fare': 10},
            {'from_station_id': 5, 'to_station_id': 6, 'fare': 10},
            {'from_station_id': 5, 'to_station_id': 7, 'fare': 15},
            {'from_station_id': 5, 'to_station_id': 8, 'fare': 20},
            {'from_station_id': 5, 'to_station_id': 9, 'fare': 30},
            {'from_station_id': 6, 'to_station_id': 1, 'fare': 35},
            {'from_station_id': 6, 'to_station_id': 2, 'fare': 30},
            {'from_station_id': 6, 'to_station_id': 3, 'fare': 20},
            {'from_station_id': 6, 'to_station_id': 4, 'fare': 15},
            {'from_station_id': 6, 'to_station_id': 5, 'fare': 10},
            {'from_station_id': 6, 'to_station_id': 7, 'fare': 10},
            {'from_station_id': 6, 'to_station_id': 8, 'fare': 15},
            {'from_station_id': 6, 'to_station_id': 9, 'fare': 25},
            {'from_station_id': 7, 'to_station_id': 1, 'fare': 45},
            {'from_station_id': 7, 'to_station_id': 2, 'fare': 40},
            {'from_station_id': 7, 'to_station_id': 3, 'fare': 25},
            {'from_station_id': 7, 'to_station_id': 4, 'fare': 20},
            {'from_station_id': 7, 'to_station_id': 5, 'fare': 15},
            {'from_station_id': 7, 'to_station_id': 6, 'fare': 10},
            {'from_station_id': 7, 'to_station_id': 8, 'fare': 10},
            {'from_station_id': 7, 'to_station_id': 9, 'fare': 20},
            {'from_station_id': 8, 'to_station_id': 1, 'fare': 50},
            {'from_station_id': 8, 'to_station_id': 2, 'fare': 45},
            {'from_station_id': 8, 'to_station_id': 3, 'fare': 30},
            {'from_station_id': 8, 'to_station_id': 4, 'fare': 25},
            {'from_station_id': 8, 'to_station_id': 5, 'fare': 20},
            {'from_station_id': 8, 'to_station_id': 6, 'fare': 15},
            {'from_station_id': 8, 'to_station_id': 7, 'fare': 10},
            {'from_station_id': 8, 'to_station_id': 9, 'fare': 15},
            {'from_station_id': 9, 'to_station_id': 1, 'fare': 55},
            {'from_station_id': 9, 'to_station_id': 2, 'fare': 50},
            {'from_station_id': 9, 'to_station_id': 3, 'fare': 40},
            {'from_station_id': 9, 'to_station_id': 4, 'fare': 35},
            {'from_station_id': 9, 'to_station_id': 5, 'fare': 30},
            {'from_station_id': 9, 'to_station_id': 6, 'fare': 25},
            {'from_station_id': 9, 'to_station_id': 7, 'fare': 20},
            {'from_station_id': 9, 'to_station_id': 8, 'fare': 15}
        ]
        _write_json_file(FARES_DB_PATH, fares)


def _init_operators_db():
    """Initialize operators database with default operator account"""
    if not os.path.exists(OPERATORS_DB_PATH):
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        operators = [
            {
                'id': 1,
                'username': 'operator',
                'password': generate_password_hash('operator123'),
                'name': 'Default Operator',
                'created_at': now
            }
        ]
        _write_json_file(OPERATORS_DB_PATH, operators)


def _init_devices_db():
    """Initialize devices database"""
    if not os.path.exists(DEVICES_DB_PATH):
        _write_json_file(DEVICES_DB_PATH, [])


def _init_logs_db():
    """Initialize logs database"""
    if not os.path.exists(LOGS_DB_PATH):
        _write_json_file(LOGS_DB_PATH, [])


def _init_simulation_config_db():
    """Initialize simulation configuration database"""
    if not os.path.exists(SIM_CONFIG_DB_PATH):
        config = {
            'entry_station_id': 1,  # Kalyan
            'exit_station_id': 3,   # Thane
            'simulation_mode': 1
        }
        _write_json_file(SIM_CONFIG_DB_PATH, config)
    
    # Initialize operators.json
    if not os.path.exists(OPERATORS_DB_PATH):
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        operators = [
            {
                'id': 1,
                'username': 'operator',
                'password': generate_password_hash('operator123'),
                'name': 'Default Operator',
                'created_at': now
            }
        ]
        _write_json_file(OPERATORS_DB_PATH, operators)
    
    # Initialize logs.json
    if not os.path.exists(LOGS_DB_PATH):
        _write_json_file(LOGS_DB_PATH, [])
    
    # Initialize devices.json
    if not os.path.exists(DEVICES_DB_PATH):
        _write_json_file(DEVICES_DB_PATH, [])
    
    # Initialize simulation_config.json
    if not os.path.exists(SIM_CONFIG_DB_PATH):
        sim_config = {
            'id': 1,
            'entry_station_id': 1,
            'exit_station_id': 3,
            'simulation_mode': 1
        }
        _write_json_file(SIM_CONFIG_DB_PATH, sim_config)

# ============================================================================
# USER MANAGEMENT FUNCTIONS
# ============================================================================

def _normalize_email(email):
    """
    Canonical form for every comparison and write path involving an email,
    so registration, enrollment and OTP flows all agree on identity no
    matter how the user types it (case and surrounding whitespace).
    """
    return (email or '').strip().lower()


def _is_placeholder_password(user):
    """
    True if this row's password is the one create_placeholder_user() wrote:
    a hash of '__placeholder__' + email. Fresh registrations store a real,
    randomly generated password, so this hash is a definitive marker of an
    enroll-created, half-finished signup.
    """
    if not user:
        return False
    try:
        return check_password_hash(
            user.get('password') or '',
            '__placeholder__' + _normalize_email(user.get('email'))
        )
    except (TypeError, ValueError):
        return False


def add_user(name, email, mobile, password, fingerprint_id=None, role='passenger'):
    """
    Add a new user to the database
    
    Args:
        name (str): User's full name
        email (str): User's email address (must be unique)
        mobile (str): User's mobile number
        password (str): User's password (will be hashed)
        fingerprint_id (str): User's fingerprint ID (optional)
        role (str): User role (default: 'passenger')
        
    Returns:
        str: User ID if successful, None if email already exists
    """
    email = _normalize_email(email)

    with DB_LOCK:
        users = _read_json_file(USERS_DB_PATH)

        # Check if email already exists
        for user in users:
            if _normalize_email(user.get('email')) == email:
                return None

        # A fingerprint can identify exactly one user. Never create a second
        # account around an ID that already belongs to someone else.
        if fingerprint_id not in (None, ''):
            fp_id = str(fingerprint_id)
            for fp in _read_json_file(FINGERPRINTS_DB_PATH):
                if fp.get('user_id') and str(fp.get('fingerprint_id')) == fp_id:
                    return None
            for existing in users:
                if str(existing.get('fingerprint_id')) == fp_id:
                    return None

        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        hashed_password = generate_password_hash(password)

        # Generate new user ID with B prefix (B1001, B1002, etc.)
        if users:
            # Get the last user ID and increment
            last_user_id = users[-1].get('id', 0)
            if isinstance(last_user_id, str) and last_user_id.startswith('B'):
                # Extract number part and increment
                try:
                    last_num = int(last_user_id[1:])
                    new_num = last_num + 1
                    user_id = f'B{new_num:04d}'  # Format as B1001, B1002, etc.
                except (ValueError, IndexError):
                    # Fallback if format is wrong
                    user_id = f'B{len(users) + 1:04d}'
            else:
                # If existing IDs are not in B format, start from B1001
                user_id = f'B{len(users) + 1:04d}'
        else:
            # First user
            user_id = 'B1001'

        new_user = {
            'id': user_id,
            'name': name,
            'email': email,
            'mobile': mobile,
            'password': hashed_password,
            'fingerprint_id': fingerprint_id,
            'role': role,
            'created_at': now,
            'otp': None,
            'otp_expiry': None,
            'is_placeholder': False
        }

        users.append(new_user)
        _write_json_file(USERS_DB_PATH, users)

    # Don't create wallet automatically - user must create it manually
    return user_id


def get_user_by_email(email):
    """
    Get user by email address
    
    Args:
        email (str): User's email address
        
    Returns:
        dict: User data if found, None otherwise
    """
    users = _read_json_file(USERS_DB_PATH)
    email = _normalize_email(email)
    for user in users:
        if _normalize_email(user.get('email')) == email:
            return user
    return None


def get_user_by_id(user_id):
    """
    Get user by ID
    
    Args:
        user_id (str): User's ID (e.g., 'B1001')
        
    Returns:
        dict: User data if found, None otherwise
    """
    users = _read_json_file(USERS_DB_PATH)
    for user in users:
        if user.get('id') == user_id:
            return user
    return None


def get_all_users():
    """
    Get all users from database
    
    Returns:
        list: List of all user dictionaries
    """
    return _read_json_file(USERS_DB_PATH)


def get_all_users_count():
    """
    Get total number of users
    
    Returns:
        int: Total user count
    """
    return len(_read_json_file(USERS_DB_PATH))


def update_user_mobile(user_id, mobile):
    """
    Update user's mobile number
    
    Args:
        user_id (str): User's ID (e.g., 'B1001')
        mobile (str): New mobile number
        
    Returns:
        bool: True if successful, False if user not found
    """
    users = _read_json_file(USERS_DB_PATH)
    for user in users:
        if user.get('id') == user_id:
            user['mobile'] = mobile
            _write_json_file(USERS_DB_PATH, users)
            return True
    return False


def update_user_profile(user_id, name=None, mobile=None):
    """
    Update a user's display name and/or mobile number.

    The fingerprint enrollment flow creates a placeholder user first (name
    derived from the email address), so without this the real name typed on
    the registration form was silently discarded.

    Args:
        user_id (str): User's ID (e.g., 'B1001')
        name (str): New display name, left unchanged if None
        mobile (str): New mobile number, left unchanged if None

    Returns:
        bool: True if successful, False if user not found
    """
    users = _read_json_file(USERS_DB_PATH)
    for user in users:
        if user.get('id') == user_id:
            if name:
                user['name'] = name
            if mobile:
                user['mobile'] = mobile
            # A real profile now fills this row, so it is no longer a
            # half-finished signup and must stop being treated as one.
            user['is_placeholder'] = False
            _write_json_file(USERS_DB_PATH, users)
            return True
    return False


def update_user_fingerprint(user_id, fingerprint_id):
    """
    Update user's fingerprint ID
    
    Args:
        user_id (str): User's ID (e.g., 'B1001')
        fingerprint_id (str): Fingerprint ID from sensor
        
    Returns:
        bool: True if successful, False if user not found
    """
    users = _read_json_file(USERS_DB_PATH)
    for user in users:
        if user.get('id') == user_id:
            user['fingerprint_id'] = str(fingerprint_id)
            _write_json_file(USERS_DB_PATH, users)
            print(f"DEBUG: Updated user {user_id} with fingerprint_id {fingerprint_id}")
            return True
    print(f"DEBUG: User {user_id} not found for fingerprint update")
    return False


def set_user_otp(email, otp_code, otp_expiry_str=None):
    """
    Set OTP for a user
    
    Args:
        email (str): User's email address
        otp_code (str): OTP code
        otp_expiry_str (str): OTP expiry time string
        
    Returns:
        bool: True if successful, False if user not found
    """
    users = _read_json_file(USERS_DB_PATH)
    email = _normalize_email(email)
    for i, user in enumerate(users):
        if _normalize_email(user.get('email')) == email:
            users[i]['otp'] = otp_code
            users[i]['otp_expiry'] = otp_expiry_str
            _write_json_file(USERS_DB_PATH, users)
            return True
    return False


def get_user_otp_by_email(email):
    """
    Get OTP and expiry for a user by email
    
    Args:
        email (str): User's email address
        
    Returns:
        dict: OTP data if found, None otherwise
    """
    user = get_user_by_email(email)
    if user:
        return {
            'otp': user.get('otp'),
            'otp_expiry': user.get('otp_expiry')
        }
    return None


def is_placeholder_user(user):
    """
    True if this row is a signup placeholder rather than a real account.

    create_placeholder_user() runs during the thumb-enrollment step, which
    happens BEFORE the signup form is submitted, so a half-finished signup
    already owns an email address. Such a row must not be treated as an
    existing registration, otherwise "Send OTP" rejects the very person who
    is in the middle of registering.

    Markers: the explicit is_placeholder flag, or - for rows written before
    that flag existed - the placeholder-derived password that
    create_placeholder_user() always hashes ('__placeholder__' + email),
    corroborated by the sentinel mobile number. The sentinel mobile alone is
    never treated as proof of an incomplete signup, and a saved
    fingerprint_id does not cause a half-finished signup to be reclassified
    as a real account (which used to block its own registration).

    Args:
        user (dict or None): User record

    Returns:
        bool
    """
    if not user:
        return False
    if 'is_placeholder' in user:
        return bool(user.get('is_placeholder'))
    # Legacy rows written before the is_placeholder flag existed.
    #
    # A completed registration always stores a real mobile number (the signup
    # form rejects anything that is not a 10-digit 6-9 number) and a real,
    # randomly generated password. The only writer of the '0000000000'
    # sentinel is create_placeholder_user(), which hashes '__placeholder__'
    # + email. So for legacy data neither marker alone should be treated as
    # definitive: a sentinel mobile is only conclusive as an unfinished
    # signup when the placeholder-derived password corroborates it.
    mobile = user.get('mobile')
    if mobile and mobile != '0000000000':
        return False
    if _is_placeholder_password(user):
        return True
    # Fallback for rows with no usable password (ancient/malformed data) that
    # still carry the enroll-only sentinel mobile: in this codebase the
    # sentinel is written exclusively by create_placeholder_user(), so such a
    # row is an unfinished signup rather than a real account. Defaulting to
    # "placeholder" is deliberately bug-safe - it lets the owner complete
    # registration instead of being falsely rejected.
    return bool(mobile) and mobile == '0000000000'


def create_placeholder_user(email):
    """
    Create a placeholder user for OTP-based signup
    
    Args:
        email (str): User's email address
        
    Returns:
        str: User ID if successful, None if email exists
    """
    email = _normalize_email(email)

    with DB_LOCK:
        users = _read_json_file(USERS_DB_PATH)

        # Check if email already exists
        for user in users:
            if _normalize_email(user.get('email')) == email:
                return None

        # Generate placeholder name from email
        placeholder_name = email.split('@')[0].replace('.', ' ').title()

        # Check if name already exists
        for user in users:
            if user.get('name', '').lower() == placeholder_name.lower():
                # Add number to make name unique
                counter = 1
                while True:
                    new_name = f"{placeholder_name} {counter}"
                    name_exists = any(u.get('name', '').lower() == new_name.lower() for u in users)
                    if not name_exists:
                        placeholder_name = new_name
                        break
                    counter += 1

        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        hashed_password = generate_password_hash('__placeholder__' + email)

        # Generate B format user ID
        if users:
            last_user_id = users[-1].get('id', 0)
            if isinstance(last_user_id, str) and last_user_id.startswith('B'):
                try:
                    last_num = int(last_user_id[1:])
                    new_num = last_num + 1
                    user_id = f'B{new_num:04d}'
                except (ValueError, IndexError):
                    user_id = f'B{len(users) + 1:04d}'
            else:
                user_id = f'B{len(users) + 1:04d}'
        else:
            user_id = 'B1001'

        new_user = {
            'id': user_id,
            'name': placeholder_name,
            'email': email,
            'mobile': '0000000000',
            'password': hashed_password,
            'fingerprint_id': None,
            'role': 'passenger',
            'created_at': now,
            'otp': None,
            'otp_expiry': None,
            'is_placeholder': True
        }

        users.append(new_user)
        _write_json_file(USERS_DB_PATH, users)

    # Don't create wallet automatically - user must create it manually
    return user_id


# ============================================================================
# WALLET MANAGEMENT FUNCTIONS
# ============================================================================

def create_payment_order_record(order):
    with DB_LOCK:
        orders = _read_json_file(PAYMENT_ORDERS_DB_PATH)
        if not isinstance(orders, list):
            orders = []
        orders.append(order)
        _write_json_file(PAYMENT_ORDERS_DB_PATH, orders)
        return order


def get_payment_order(razorpay_order_id):
    with DB_LOCK:
        orders = _read_json_file(PAYMENT_ORDERS_DB_PATH)
        if not isinstance(orders, list):
            return None
        for order in orders:
            if order.get('razorpay_order_id') == razorpay_order_id:
                return dict(order)
        return None


def complete_payment_recharge(order_id, payment_id, signature):
    """Atomically reject duplicate payments and credit a successful Razorpay recharge."""
    with DB_LOCK:
        orders = _read_json_file(PAYMENT_ORDERS_DB_PATH)
        wallets = _read_json_file(WALLETS_DB_PATH)
        transactions = _read_json_file(TRANSACTIONS_DB_PATH)

        if not isinstance(orders, list):
            orders = []
        if not isinstance(wallets, list):
            wallets = []
        if not isinstance(transactions, list):
            transactions = []

        order = next((item for item in orders if item.get('razorpay_order_id') == order_id), None)
        if order is None:
            return {'success': False, 'message': 'Payment order not found', 'code': 'order_not_found'}

        if order.get('status') == 'CREDITED' and order.get('payment_id') == payment_id:
            return {
                'success': True,
                'duplicate': True,
                'new_balance': get_wallet(order['user_id']).get('balance', 0.0),
                'order': dict(order),
            }

        for tx in transactions:
            if tx.get('razorpay_payment_id') == payment_id:
                return {
                    'success': True,
                    'duplicate': True,
                    'new_balance': get_wallet(order['user_id']).get('balance', 0.0),
                    'order': dict(order),
                }

        wallet = next((item for item in wallets if item.get('user_id') == order['user_id']), None)
        if wallet is None:
            return {'success': False, 'message': 'Please create a wallet first', 'code': 'wallet_missing'}

        amount = float(order['amount_paise']) / 100.0
        new_balance = float(wallet.get('balance', 0.0)) + amount
        for index, item in enumerate(wallets):
            if item.get('user_id') == order['user_id']:
                wallets[index]['balance'] = new_balance
                wallets[index]['updated_at'] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                break

        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        internal_id = max((tx.get('id', 0) for tx in transactions), default=0) + 1
        transactions.append({
            'id': internal_id,
            'user_id': order['user_id'],
            'amount': amount,
            'type': 'CREDIT',
            'description': f"Wallet Recharge - â‚¹{int(amount)} (Razorpay: {payment_id})",
            'time': now,
            'gateway': 'razorpay',
            'currency': 'INR',
            'razorpay_order_id': order_id,
            'razorpay_payment_id': payment_id,
            'payment_status': 'captured',
        })

        for index, item in enumerate(orders):
            if item.get('razorpay_order_id') == order_id:
                orders[index]['status'] = 'CREDITED'
                orders[index]['payment_id'] = payment_id
                orders[index]['signature'] = signature
                orders[index]['credited_at'] = now
                break

        _write_json_file(WALLETS_DB_PATH, wallets)
        _write_json_file(TRANSACTIONS_DB_PATH, transactions)
        _write_json_file(PAYMENT_ORDERS_DB_PATH, orders)

        return {
            'success': True,
            'duplicate': False,
            'new_balance': new_balance,
            'order': dict(order),
        }

def get_wallet(user_id):
    """
    Get wallet for a user
    
    Args:
        user_id (str): User's ID
        
    Returns:
        dict: Wallet data if found, None otherwise
    """
    wallets = _read_json_file(WALLETS_DB_PATH)
    for wallet in wallets:
        if wallet.get('user_id') == user_id:
            return wallet
    return None


def create_virtual_wallet(user_id, full_name, mobile, upi_id, bank_name, account_number):
    """
    Create a virtual wallet with complete details
    
    Args:
        user_id (str): User's ID
        full_name (str): User's full name
        mobile (str): Mobile number
        upi_id (str): UPI ID
        bank_name (str): Bank name
        account_number (str): Bank account number
        
    Returns:
        int: Wallet ID if successful, None if wallet exists
    """
    wallets = _read_json_file(WALLETS_DB_PATH)
    
    # Check if wallet already exists
    for wallet in wallets:
        if wallet.get('user_id') == user_id:
            return None
    
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    wallet = {
        'id': len(wallets) + 1 if wallets else 1,
        'user_id': user_id,
        'full_name': full_name,
        'mobile': mobile,
        'upi_id': upi_id,
        'bank_name': bank_name,
        'account_number': account_number,
        'balance': 0.0,
        'is_active': True,
        'created_at': now,
        'updated_at': now
    }
    
    wallets.append(wallet)
    _write_json_file(WALLETS_DB_PATH, wallets)
    return wallet['id']


def update_wallet_balance(user_id, new_balance):
    """
    Update wallet balance
    
    Args:
        user_id (str): User's ID
        new_balance (float): New balance amount
        
    Returns:
        bool: True if successful, False if wallet not found
    """
    wallets = _read_json_file(WALLETS_DB_PATH)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    for i, wallet in enumerate(wallets):
        if wallet.get('user_id') == user_id:
            wallets[i]['balance'] = new_balance
            wallets[i]['updated_at'] = now
            _write_json_file(WALLETS_DB_PATH, wallets)
            return True
    return False


def add_transaction(user_id, amount, trans_type, description, meta=None, when=None, txn_uid=None):
    """
    Add a transaction record.
    Optional meta/when/txn_uid support offline-synced events.
    """
    transactions = _read_json_file(TRANSACTIONS_DB_PATH)
    if txn_uid:
        for t in transactions:
            if t.get('txn_uid') == txn_uid:
                return t.get('id')
    now = when or datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    transaction = {
        'id': len(transactions) + 1 if transactions else 1,
        'user_id': user_id,
        'amount': amount,
        'type': trans_type,
        'description': description,
        'time': now
    }
    if meta:
        transaction['meta'] = meta
    if txn_uid:
        transaction['txn_uid'] = txn_uid

    transactions.append(transaction)
    _write_json_file(TRANSACTIONS_DB_PATH, transactions)
    return transaction['id']


def get_transactions(user_id=None, limit=50):
    """
    Get transactions, optionally filtered by user_id
    
    Args:
        user_id (str): User's ID (optional)
        limit (int): Maximum number of transactions to return
        
    Returns:
        list: List of transaction dictionaries
    """
    transactions = _read_json_file(TRANSACTIONS_DB_PATH)
    
    if user_id:
        filtered = [t for t in transactions if t.get('user_id') == user_id]
        # Sort by time descending
        filtered.sort(key=lambda x: x.get('time', ''), reverse=True)
        return filtered[:limit]
    
    # Sort by time descending
    transactions.sort(key=lambda x: x.get('time', ''), reverse=True)
    return transactions[:limit]


# ============================================================================
# FINGERPRINT MANAGEMENT FUNCTIONS
# ============================================================================

def enroll_fingerprint(user_id, fingerprint_id, template_data=None):
    """Link a fingerprint ID to exactly one user.

    A fingerprint ID is an identity, not a reusable slot. If it already belongs
    to another user this raises BiometricConflictError, so onboarding can never
    silently hand one passenger's fingerprint to a different account.
    """
    if not user_id or fingerprint_id in (None, ''):
        return False
    fp_id = str(fingerprint_id)

    with DB_LOCK:
        fingerprints = _read_json_file(FINGERPRINTS_DB_PATH)
        users = _read_json_file(USERS_DB_PATH)
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        target_user = next((u for u in users if str(u.get('id')) == str(user_id)), None)
        if not target_user:
            return False

        # Reject cross-user reuse from both stores (fingerprints.json is the
        # authoritative source; users.json can carry older direct links).
        for fp in fingerprints:
            owner = _resolve_fp_user_id(fp)
            if owner and str(fp.get('fingerprint_id')) == fp_id and str(owner) != str(user_id):
                raise BiometricConflictError('Fingerprint already registered to another user')
        for u in users:
            if str(u.get('id')) != str(user_id) and str(u.get('fingerprint_id')) == fp_id:
                raise BiometricConflictError('Fingerprint already registered to another user')

        # Keep users.json in step with fingerprints.json.
        target_user['fingerprint_id'] = fp_id
        _write_json_file(USERS_DB_PATH, users)

        subject_id = get_or_create_bio_subject_id(user_id)
        # One active record per user. Keep the first, remove stale duplicates.
        own_records = [fp for fp in fingerprints if str(_resolve_fp_user_id(fp)) == str(user_id)]
        if own_records:
            primary = own_records[0]
            primary['subject_id'] = subject_id
            primary['fingerprint_id'] = fp_id
            primary['enrolled_at'] = now
            if template_data:
                primary['template_data'] = encrypt_fingerprint_template(template_data)
                primary['template_format'] = 'encrypted_template_v1'
                primary['template_updated_at'] = now
            primary.pop('user_id', None)
            fingerprints = [fp for fp in fingerprints
                            if str(_resolve_fp_user_id(fp)) != str(user_id) or fp is primary]
        else:
            new_fp = {
                'id': (max([f.get('id', 0) for f in fingerprints]) + 1) if fingerprints else 1,
                'subject_id': subject_id,
                'fingerprint_id': fp_id,
                'enrolled_at': now
            }
            if template_data:
                new_fp['template_data'] = encrypt_fingerprint_template(template_data)
                new_fp['template_format'] = 'encrypted_template_v1'
                new_fp['template_updated_at'] = now
            fingerprints.append(new_fp)

        _write_json_file(FINGERPRINTS_DB_PATH, fingerprints)
    return True


# ============================================================================
# FINGERPRINT TEMPLATE MATCHING (server-side 1-to-N)
# ============================================================================
# The R307/AS608 sensors on the entry and exit gates are physically different
# units. The same finger enrolled at the entry gate does NOT produce a
# byte-identical template on the exit gate, and the sensor's own matching
# engine cannot be taught across two devices. That is the whole reason the
# exit gate used to need a separate physical enrolment for every single
# passenger.
#
# Instead the exit gate now keeps no private copy of anyone: it uploads the
# template of whatever finger it just scanned and the server works out who it
# belongs to. A new thumb user enrols ONCE at the entry gate and then boards
# and exits normally, forever, with no exit-side enrolment step.
#
# These feature vectors are min/max byte pairs, so a byte-wise closeness score
# behaves sensibly across sensors: the same finger lands comfortably above the
# threshold, two different fingers stay below it. The numbers below are
# deliberately conservative, the winner must also beat the runner-up, and every
# accepted fuzzy match is logged.
FINGERPRINT_TEMPLATE_TOLERANCE = 15     # max per-byte difference still counted as "same feature"
FINGERPRINT_MATCH_THRESHOLD = 0.72      # minimum score to accept a cross-sensor match
FINGERPRINT_MATCH_MARGIN = 0.08         # winner must beat the runner-up by this much
FINGERPRINT_MIN_TEMPLATE_BYTES = 64     # anything shorter is not a real template


def decode_fingerprint_template(template_data):
    """
    Turn an uploaded/stored base64 template into raw bytes.

    Returns None when the payload is absent, not valid base64, or too short to
    be a genuine template - so a truncated upload is rejected rather than
    silently matching nothing later on.
    """
    if not template_data:
        return None

    if isinstance(template_data, (bytes, bytearray)):
        raw = bytes(template_data)
    else:
        try:
            raw = base64.b64decode(str(template_data), validate=False)
        except Exception:
            return None

    raw = bytes(raw or b'')
    return raw if len(raw) >= FINGERPRINT_MIN_TEMPLATE_BYTES else None


def template_similarity(a, b, tolerance=FINGERPRINT_TEMPLATE_TOLERANCE):
    """
    Score how alike two fingerprint templates are, as a 0.0-1.0 fraction of
    matching feature bytes.

    Only the overlapping prefix is compared so that a 384-byte template still
    scores against a 512-byte one (sensor clones differ on template length)
    instead of failing the match outright.
    """
    if not a or not b:
        return 0.0

    n = min(len(a), len(b))
    if n == 0:
        return 0.0

    same = 0
    for i in range(n):
        d = a[i] - b[i]
        if d < 0:
            d = -d
        if d <= tolerance:
            same += 1

    return same / n


def save_fingerprint_template(user_id, fingerprint_id, template_data):
    """
    Persist the template captured by the gate at enrolment time. This is what
    the exit gate is later matched against.

    Security: stores ONLY fingerprint templates (never images), encrypted at rest,
    and linked to a pseudonymous subject ID (not raw user identity in this record).
    """
    if not user_id or not fingerprint_id or not template_data:
        return False

    fingerprints = _read_json_file(FINGERPRINTS_DB_PATH)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    fp_id = str(fingerprint_id)
    subject_id = get_or_create_bio_subject_id(user_id)
    encrypted = encrypt_fingerprint_template(template_data)
    if not encrypted:
        return False

    for fp in fingerprints:
        owner = _resolve_fp_user_id(fp)
        if owner and str(fp.get('fingerprint_id')) == fp_id and str(owner) != str(user_id):
            raise BiometricConflictError('Fingerprint template already belongs to another user')

    for i, fp in enumerate(fingerprints):
        owner = _resolve_fp_user_id(fp)
        if str(owner) == str(user_id):
            fingerprints[i]['subject_id'] = subject_id
            fingerprints[i]['fingerprint_id'] = fp_id
            fingerprints[i]['template_data'] = encrypted
            fingerprints[i]['template_format'] = 'encrypted_template_v1'
            fingerprints[i]['template_updated_at'] = now
            fingerprints[i].setdefault('enrolled_at', now)
            # remove raw identity linkage from template record
            fingerprints[i].pop('user_id', None)
            _write_json_file(FINGERPRINTS_DB_PATH, fingerprints)
            return True

    fingerprints.append({
        'id': (max([f.get('id', 0) for f in fingerprints]) + 1) if fingerprints else 1,
        'subject_id': subject_id,
        'fingerprint_id': fp_id,
        'enrolled_at': now,
        'template_data': encrypted,
        'template_format': 'encrypted_template_v1',
        'template_updated_at': now
    })
    _write_json_file(FINGERPRINTS_DB_PATH, fingerprints)
    return True


def get_stored_fingerprint_templates():
    """
    Every user the server can recognise by fingerprint, together with the
    template captured for them. Entries with no stored template are skipped -
    they can still be matched locally by a gate that has them enrolled, but
    there is nothing here to compare against.
    """
    fingerprints = _read_json_file(FINGERPRINTS_DB_PATH)

    stored = []
    for fp in fingerprints:
        template = decrypt_fingerprint_template(fp.get('template_data'))
        if not template:
            continue
        user_id = _resolve_fp_user_id(fp)
        if not user_id:
            continue
        stored.append({
            'user_id': user_id,
            'fingerprint_id': fp.get('fingerprint_id'),
            'subject_id': fp.get('subject_id') or fp.get('pseudonymous_id'),
            'template': template,
            'template_length': len(template),
            'enrolled_at': fp.get('enrolled_at')
        })
    return stored


def match_fingerprint_template(scanned_template, threshold=FINGERPRINT_MATCH_THRESHOLD,
                               margin=FINGERPRINT_MATCH_MARGIN):
    """
    Identify whose finger a scanned template belongs to.

    Returns (best, runner_up) where each element is a dict:
        {'user_id', 'fingerprint_id', 'score'}   score is 0.0-1.0
    `best` is None when nothing is confidently the same finger, in which case
    the caller must deny access.

    A winner has to clear `threshold` AND, once there are enough candidates for
    the comparison to mean anything, beat the runner-up by `margin`. That
    second condition is what stops a scan that is merely a bit more like one
    user than another from being handed a clean exit.
    """
    scanned = scanned_template if isinstance(scanned_template, (bytes, bytearray)) \
        else decode_fingerprint_template(scanned_template)
    if not scanned:
        return None, None

    by_user = {}
    for entry in get_stored_fingerprint_templates():
        score = round(template_similarity(scanned, entry['template']), 4)
        uid = str(entry['user_id'])
        # A user can have stale duplicate rows; keep only their strongest score.
        if uid not in by_user or score > by_user[uid]['score']:
            by_user[uid] = {
                'user_id': entry['user_id'],
                'fingerprint_id': entry['fingerprint_id'],
                'score': score
            }

    scored = sorted(by_user.values(), key=lambda s: s['score'], reverse=True)
    if not scored:
        return None, None

    best = scored[0]
    runner_up = next((s for s in scored[1:] if str(s['user_id']) != str(best['user_id'])), None)

    if best['score'] < threshold:
        return None, runner_up

    # Require a clear winner even with only two users enrolled. A scan that is
    # merely "closest" must never be treated as positive identification.
    if runner_up and (best['score'] - runner_up['score']) < margin:
        return None, runner_up

    return best, runner_up


def get_fingerprint(user_id):
    """Get fingerprint for a user"""
    fingerprints = _read_json_file(FINGERPRINTS_DB_PATH)
    for fp in fingerprints:
        owner = _resolve_fp_user_id(fp)
        if str(owner) == str(user_id):
            out = dict(fp)
            out['user_id'] = owner
            # never expose encrypted/raw template blobs to callers
            out.pop('template_data', None)
            return out
    return None


def get_user_by_fingerprint(fingerprint_id):
    """
    Get user by fingerprint ID
    
    Args:
        fingerprint_id (str): Fingerprint ID from hardware
        
    Returns:
        dict: User data if found, None otherwise
    """
    fp_id = str(fingerprint_id)
    owners = set()
    for fp in _read_json_file(FINGERPRINTS_DB_PATH):
        owner = _resolve_fp_user_id(fp)
        if str(fp.get('fingerprint_id')) == fp_id and owner:
            owners.add(str(owner))
    for user in _read_json_file(USERS_DB_PATH):
        if str(user.get('fingerprint_id')) == fp_id and user.get('id'):
            owners.add(str(user.get('id')))
    if len(owners) != 1:
        return None
    return get_user_by_id(next(iter(owners)))


def fingerprint_exists(fingerprint_id):
    """
    Check if fingerprint ID already exists in database
    
    Args:
        fingerprint_id (str): Fingerprint ID to check
        
    Returns:
        bool: True if fingerprint exists, False otherwise
    """
    fingerprints = _read_json_file(FINGERPRINTS_DB_PATH)
    for fp in fingerprints:
        if fp.get('fingerprint_id') == str(fingerprint_id):
            return True
    return False


def get_all_fingerprints():
    """
    Get all fingerprints from database
    
    Returns:
        list: List of fingerprint dictionaries (template blobs never exposed)
    """
    out = []
    for fp in _read_json_file(FINGERPRINTS_DB_PATH):
        item = dict(fp)
        item['user_id'] = _resolve_fp_user_id(fp)
        item.pop('template_data', None)
        out.append(item)
    return out


def get_fingerprint_by_user(user_id):
    """
    Get fingerprint record by user ID
    
    Args:
        user_id (str): User ID
        
    Returns:
        dict: Fingerprint data if found, None otherwise
    """
    fingerprints = _read_json_file(FINGERPRINTS_DB_PATH)
    for fp in fingerprints:
        owner = _resolve_fp_user_id(fp)
        if str(owner) == str(user_id):
            out = dict(fp)
            out['user_id'] = owner
            out.pop('template_data', None)
            return out
    return None


# ============================================================================
# FACE MANAGEMENT FUNCTIONS
# ============================================================================

# Cosine-distance threshold for normalized embeddings.
# OpenCV-SFace (128-d, normalized): same person usually < 0.35, different > 0.60.
# Fallback histogram embedding is weaker, so we keep it stricter via provider-specific
# thresholds in face_service and use a conservative default here.
FACE_MATCH_THRESHOLD = float(os.environ.get('FACE_MATCH_THRESHOLD', '0.38'))
FACE_MATCH_MARGIN = float(os.environ.get('FACE_MATCH_MARGIN', '0.06'))
FACE_DUPLICATE_THRESHOLD = float(os.environ.get('FACE_DUPLICATE_THRESHOLD', '0.18'))
FACE_MIN_ENCODING_LEN = 64


def _face_to_vector(value):
    if not value or not isinstance(value, (list, tuple)):
        return None
    try:
        vec = [float(v) for v in value]
    except (TypeError, ValueError):
        return None
    if len(vec) < FACE_MIN_ENCODING_LEN:
        return None
    return vec


def face_distance(a, b):
    """Cosine distance between two face encodings (lower = more similar).

    Encodings are expected to be L2-normalized. We compare by common prefix length
    only as a safety guard; normal operation uses same-provider fixed-length vectors.
    """
    va = _face_to_vector(a)
    vb = _face_to_vector(b)
    if not va or not vb:
        return None
    n = min(len(va), len(vb))
    if n == 0:
        return None
    dot = 0.0
    na = 0.0
    nb = 0.0
    for i in range(n):
        av = va[i]
        bv = vb[i]
        dot += av * bv
        na += av * av
        nb += bv * bv
    if na <= 0.0 or nb <= 0.0:
        return None
    # Clamp for float safety.
    sim = max(-1.0, min(1.0, dot / ((na ** 0.5) * (nb ** 0.5))))
    return 1.0 - sim


def match_face_encoding(scanned_encoding, threshold=FACE_MATCH_THRESHOLD, margin=FACE_MATCH_MARGIN, provider=None):
    """Identify whose face a scanned encoding belongs to.

    Returns (best, runner_up) dicts: {'user_id','score','distance'} or (None, runner_up).
    Lower distance is better.
    """
    scanned = _face_to_vector(scanned_encoding)
    if not scanned:
        return None, None

    by_user = {}
    for face in _read_json_file(FACES_DB_PATH):
        enc = _face_to_vector(face.get('encoding'))
        if not enc:
            continue
        # Never compare encodings produced by different models.
        face_provider = (face.get('encoding_format') or '').lower().strip()
        req_provider = (provider or '').lower().strip()
        if req_provider and face_provider and face_provider != req_provider:
            continue
        if req_provider and not face_provider:
            # Unknown legacy encoding format; skip to avoid false positives.
            continue
        dist = face_distance(scanned, enc)
        if dist is None:
            continue
        uid = str(face.get('user_id'))
        candidate = {
            'user_id': face.get('user_id'),
            'distance': round(dist, 6),
            'score': round(max(0.0, 1.0 - dist), 4),
            'provider': face_provider or req_provider or 'unknown'
        }
        # One user = one identity. Keep only their best distance.
        if uid not in by_user or candidate['distance'] < by_user[uid]['distance']:
            by_user[uid] = candidate

    if not by_user:
        return None, None
    scored = sorted(by_user.values(), key=lambda s: s['distance'])

    best = scored[0]
    runner_up = scored[1] if len(scored) > 1 else None

    if best['distance'] > threshold:
        return None, runner_up
    # Require clear separation from the next candidate to prevent "any face matches".
    if runner_up and (runner_up['distance'] - best['distance']) < margin:
        return None, runner_up
    # Also reject weak ambiguous matches even if under threshold.
    if runner_up and runner_up['distance'] <= (threshold + 0.05):
        # Two different enrolled users are both close -> ambiguous.
        if (runner_up['distance'] - best['distance']) < (margin * 1.5):
            return None, runner_up
    return best, runner_up


def enroll_face(user_id, encoding, samples=1, device_id=None, encoding_format='face_recognition_128'):
    """Enroll or update one face encoding per user, with cross-user protection."""
    vec = _face_to_vector(encoding)
    if not user_id or not vec:
        return False

    with DB_LOCK:
        faces = _read_json_file(FACES_DB_PATH)
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        fmt = (encoding_format or 'unknown').lower().strip()
        threshold = FACE_DUPLICATE_THRESHOLD
        if fmt in ('opencv_legacy', 'test'):
            threshold = min(threshold, 0.08)

        # A face can identify exactly one account. Refuse to save an encoding
        # that is already registered under a different user ID.
        for face in faces:
            if str(face.get('user_id')) == str(user_id):
                continue
            existing_fmt = (face.get('encoding_format') or '').lower().strip()
            if existing_fmt and existing_fmt != fmt:
                continue
            dist = face_distance(vec, face.get('encoding'))
            if dist is not None and dist <= threshold:
                raise BiometricConflictError('Face already registered to another user')

        own_records = [f for f in faces if str(f.get('user_id')) == str(user_id)]
        if own_records:
            primary = own_records[0]
            primary.update({
                'encoding': vec,
                'samples': int(samples or 1),
                'device_id': device_id,
                'encoding_format': encoding_format,
                'updated_at': now
            })
            primary.setdefault('enrolled_at', now)
            faces = [f for f in faces
                     if str(f.get('user_id')) != str(user_id) or f is primary]
        else:
            faces.append({
                'id': (max([f.get('id', 0) for f in faces]) + 1) if faces else 1,
                'user_id': user_id,
                'encoding': vec,
                'samples': int(samples or 1),
                'device_id': device_id,
                'encoding_format': encoding_format,
                'enrolled_at': now,
                'updated_at': now
            })
        _write_json_file(FACES_DB_PATH, faces)
    return True


def get_face_by_user(user_id):
    faces = _read_json_file(FACES_DB_PATH)
    for face in faces:
        if str(face.get('user_id')) == str(user_id):
            return face
    return None


def delete_face(user_id):
    faces = _read_json_file(FACES_DB_PATH)
    new_faces = [f for f in faces if str(f.get('user_id')) != str(user_id)]
    if len(new_faces) == len(faces):
        return False
    _write_json_file(FACES_DB_PATH, new_faces)
    return True


def get_all_faces():
    return _read_json_file(FACES_DB_PATH)


# ============================================================================
# STATION MANAGEMENT FUNCTIONS
# ============================================================================

def get_all_stations():
    """
    Get all railway stations
    
    Returns:
        list: List of all station dictionaries
    """
    return _read_json_file(STATIONS_DB_PATH)


def get_station_by_id(station_id):
    """
    Get station by ID
    
    Args:
        station_id (int): Station ID
        
    Returns:
        dict: Station data if found, None otherwise
    """
    stations = _read_json_file(STATIONS_DB_PATH)
    for station in stations:
        if station.get('id') == station_id:
            return station
    return None


# ============================================================================
# FARE CALCULATION FUNCTIONS
# ============================================================================

def get_fare(from_id, to_id):
    """
    Get fare between two stations
    
    Args:
        from_id (int): Source station ID
        to_id (int): Destination station ID
        
    Returns:
        float: Fare amount (default 30.0 if not found)
    """
    if from_id == to_id:
        return 5.0
    
    fares = _read_json_file(FARES_DB_PATH)
    for fare in fares:
        if fare.get('from_station_id') == from_id and fare.get('to_station_id') == to_id:
            return fare.get('fare', 30.0)
    
    return 30.0


# ============================================================================
# TRAVEL MANAGEMENT FUNCTIONS
# ============================================================================

def start_travel(user_id, station_name, station_id):
    """
    Start a new travel record
    
    Args:
        user_id (str): User's ID
        station_name (str): Entry station name
        station_id (int): Entry station ID
        
    Returns:
        int: Travel ID
    """
    travels = _read_json_file(TRAVELS_DB_PATH)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    travel = {
        'id': len(travels) + 1 if travels else 1,
        'user_id': user_id,
        'from_station': station_name,
        'to_station': None,
        'from_station_id': station_id,
        'to_station_id': None,
        'entry_time': now,
        'exit_time': None,
        'fare': None,
        'status': 'IN_PROGRESS'
    }
    
    travels.append(travel)
    _write_json_file(TRAVELS_DB_PATH, travels)
    return travel['id']


def get_active_travel(user_id):
    """
    Get active travel for a user
    
    Args:
        user_id (str): User's ID
        
    Returns:
        dict: Active travel data if found, None otherwise
    """
    travels = _read_json_file(TRAVELS_DB_PATH)
    for travel in reversed(travels):  # Check most recent first
        if travel.get('user_id') == user_id and travel.get('status') == 'IN_PROGRESS':
            return travel
    return None


def get_all_active_travels():
    """
    Get all active travels (status = IN_PROGRESS)
    
    Returns:
        list: List of active travel records
    """
    travels = _read_json_file(TRAVELS_DB_PATH)
    active_travels = [travel for travel in travels if travel.get('status') == 'IN_PROGRESS']
    # Sort by entry time (oldest first)
    active_travels.sort(key=lambda x: x.get('entry_time', ''))
    return active_travels


def complete_travel(travel_id, to_station_name, to_station_id, fare):
    """
    Complete a travel record
    
    Args:
        travel_id (int): Travel ID
        to_station_name (str): Exit station name
        to_station_id (int): Exit station ID
        fare (float): Fare amount
        
    Returns:
        bool: True if successful, False if travel not found
    """
    travels = _read_json_file(TRAVELS_DB_PATH)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    for i, travel in enumerate(travels):
        if travel.get('id') == travel_id:
            travels[i]['to_station'] = to_station_name
            travels[i]['to_station_id'] = to_station_id
            travels[i]['exit_time'] = now
            travels[i]['fare'] = fare
            travels[i]['status'] = 'COMPLETED'
            _write_json_file(TRAVELS_DB_PATH, travels)
            return True
    return False


def get_travel_history(user_id=None, limit=30):
    """
    Get travel history, optionally filtered by user_id
    
    Args:
        user_id (str): User's ID (optional)
        limit (int): Maximum number of records to return
        
    Returns:
        list: List of travel dictionaries
    """
    travels = _read_json_file(TRAVELS_DB_PATH)
    
    if user_id:
        filtered = [t for t in travels if t.get('user_id') == user_id]
        # Sort by entry_time/exit_time descending (handle None values)
        filtered.sort(key=lambda x: (x.get('exit_time') or x.get('entry_time') or ''), reverse=True)
        return filtered[:limit]
    
    # Sort by entry_time/exit_time descending (handle None values)
    travels.sort(key=lambda x: (x.get('exit_time') or x.get('entry_time') or ''), reverse=True)
    return travels[:limit]


def get_last_completed_travel(user_id):
    """
    Return the most recently COMPLETED travel for a user, or None.

    Used by the soft-exit grace window: if a passenger's journey was just
    marked COMPLETED but the gate did not actually open for them, a follow-up
    scan inside the grace window is allowed to pass without charging the fare
    a second time.
    """
    travels = _read_json_file(TRAVELS_DB_PATH)
    completed = [t for t in travels
                 if t.get('user_id') == user_id
                 and t.get('status') == 'COMPLETED'
                 and t.get('exit_time')]
    if not completed:
        return None
    completed.sort(key=lambda x: x.get('exit_time', ''), reverse=True)
    return completed[0]


def cancel_active_travel(user_id):
    """
    Cancel active travel for a user
    
    Args:
        user_id (str): User's ID
        
    Returns:
        bool: True if successful, False if no active travel
    """
    travels = _read_json_file(TRAVELS_DB_PATH)
    
    for i, travel in enumerate(travels):
        if travel.get('user_id') == user_id and travel.get('status') == 'IN_PROGRESS':
            travels[i]['status'] = 'CANCELLED'
            _write_json_file(TRAVELS_DB_PATH, travels)
            return True
    return False


# ============================================================================
# OPERATOR MANAGEMENT FUNCTIONS
# ============================================================================

def get_operator(username):
    """
    Get operator by username
    
    Args:
        username (str): Operator username
        
    Returns:
        dict: Operator data if found, None otherwise
    """
    operators = _read_json_file(OPERATORS_DB_PATH)
    for op in operators:
        if op.get('username') == username:
            return op
    return None


# ============================================================================
# SIMULATION CONFIGURATION FUNCTIONS
# ============================================================================

def get_simulation_config():
    """
    Get simulation configuration
    
    Returns:
        dict: Simulation configuration data
    """
    return _read_json_file(SIM_CONFIG_DB_PATH)


def set_simulation_config(entry_id, exit_id):
    """
    Set simulation configuration
    
    Args:
        entry_id (int): Default entry station ID
        exit_id (int): Default exit station ID
    """
    sim_config = _read_json_file(SIM_CONFIG_DB_PATH)
    sim_config['entry_station_id'] = entry_id
    sim_config['exit_station_id'] = exit_id
    _write_json_file(SIM_CONFIG_DB_PATH, sim_config)


# ============================================================================
# SYSTEM LOGGING FUNCTIONS
# ============================================================================

def add_log(level, message, source=None):
    """
    Add a log entry
    
    Args:
        level (str): Log level ('INFO', 'WARN', 'ERROR')
        message (str): Log message
    """
    logs = _read_json_file(LOGS_DB_PATH)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    if source:
        message = f"{message} [{source}]"
    
    log = {
        'id': len(logs) + 1 if logs else 1,
        'level': level,
        'message': message,
        'time': now
    }
    
    logs.append(log)
    _write_json_file(LOGS_DB_PATH, logs)


def get_logs(limit=50):
    """
    Get log entries
    
    Args:
        limit (int): Maximum number of log entries to return
        
    Returns:
        list: List of log dictionaries
    """
    logs = _read_json_file(LOGS_DB_PATH)
    logs.sort(key=lambda x: x.get('time', ''), reverse=True)
    return logs[:limit]


# ============================================================================
# ACCESS DENIALS - persistent per-user gate-denial notices
# ============================================================================
# Used to drive the "access denied / low balance" popup on the passenger
# dashboard. Previously this was reconstructed by scanning logs for the
# user's name, which silently stopped matching as soon as the log window
# rolled over. A dedicated store keyed by user_id is reliable and also lets
# the dashboard re-show the notice after a page reload.

def record_denial(user_id, reason, message):
    """
    Record that a user was denied platform access.

    A new notice is appended on every denial so the dashboard can raise the
    popup again the next time the gate refuses the same passenger. The id is
    monotonic across the whole file (never reused) because the dashboard
    dedupes on it -- reusing ids, or relying on the 1-second resolution of
    'time', makes repeat denials look identical and the popup only ever fires
    once.

    Args:
        user_id (int): ID of the denied user
        reason (str): Short reason code, e.g. 'Low Balance'
        message (str): Human readable message shown in the popup

    Returns:
        dict: The stored denial notice
    """
    denials = _read_json_file(DENIALS_DB_PATH)

    next_id = 1
    for d in denials:
        try:
            next_id = max(next_id, int(d.get('id', 0)) + 1)
        except (TypeError, ValueError):
            continue

    notice = {
        'id': next_id,
        'user_id': user_id,
        'reason': reason,
        'message': message,
        'time': datetime.now().strftime('%Y-%m-%d %H:%M:%S.%f'),
        'acknowledged': False
    }

    denials.append(notice)

    # Keep the file bounded; the dashboard only ever needs recent history.
    if len(denials) > 200:
        denials = denials[-200:]

    _write_json_file(DENIALS_DB_PATH, denials)

    return notice


def get_denial(user_id):
    """
    Get the newest UNACKNOWLEDGED denial notice for a user.

    Args:
        user_id (int): ID of the user

    Returns:
        dict or None: The pending denial notice, or None if the user has no
            outstanding notice (never denied, or already dismissed it).
    """
    denials = _read_json_file(DENIALS_DB_PATH)
    for d in reversed(denials):
        if d.get('user_id') == user_id and not d.get('acknowledged'):
            return d
    return None


def clear_denial(user_id):
    """
    Acknowledge the user's pending denial notice so it is not shown again
    until they are denied a further time. The row is kept (flagged) rather
    than deleted so its id is never reused.

    Args:
        user_id (int): ID of the user
    """
    denials = _read_json_file(DENIALS_DB_PATH)
    changed = False
    for d in denials:
        if d.get('user_id') == user_id and not d.get('acknowledged'):
            d['acknowledged'] = True
            changed = True
    if changed:
        _write_json_file(DENIALS_DB_PATH, denials)


# ============================================================================
# FRAUD / MALFUNCTION REPORTS - surfaced on the operator dashboard
# ============================================================================
# One shared log of suspicious gate events (e.g. a passenger trying to exit
# without ever having entered). Kept in its own file so the operator panel can
# list them independently of the passenger-facing denial notices.

def record_fraud_report(user_id, user_name, report_type, reason, message,
                        station_name=None, station_id=None):
    """
    Store a fraud / malfunction report for the operator dashboard.
    """
    reports = _read_json_file(FRAUD_REPORTS_DB_PATH)

    next_id = 1
    for r in reports:
        try:
            next_id = max(next_id, int(r.get('id', 0)) + 1)
        except (TypeError, ValueError):
            continue

    report = {
        'id': next_id,
        'user_id': user_id,
        'user_name': user_name,
        'type': report_type,
        'reason': reason,
        'message': message,
        'station': station_name,
        'station_id': station_id,
        'time': datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        'status': 'OPEN',
        'operator_action': None,
        'operator_note': None,
        'penalty_amount': None,
        'penalty_bill_file': None,
        'resolved_at': None,
        'resolved_by': None,
        'exit_allowed': False,
        'override_status': None,
        'travel_entry_time': None,
        'used_at': None
    }
    reports.append(report)
    _write_json_file(FRAUD_REPORTS_DB_PATH, reports)
    return report


def get_fraud_report_by_id(report_id):
    reports = _read_json_file(FRAUD_REPORTS_DB_PATH)
    for r in reports:
        if str(r.get('id')) == str(report_id):
            return r
    return None

def get_fraud_reports(limit=20):
    """Return the newest fraud / malfunction reports first."""
    reports = _read_json_file(FRAUD_REPORTS_DB_PATH)
    reports.sort(key=lambda x: x.get('time', ''), reverse=True)
    return reports[:limit]


# ============================================================================
# DEVICE MANAGEMENT FUNCTIONS
# ============================================================================

def device_ping(device_id, device_type, station, gate_type='AUTO', ip_address=None):
    """
    Record device ping for connectivity tracking.

    Args:
        device_id (str): Device identifier
        device_type (str): Device type (e.g., 'GATE')
        station (str): Station where device is located
        gate_type (str): 'ENTRY', 'EXIT' or 'AUTO' - which side of the
            fare gate this device is. Used to route automatic fingerprint
            sync requests to the correct devices.
        ip_address (str): Last known IP address of the device (optional)

    Returns:
        bool: True if successful

    NOTE: gate_type/ip_address were added as optional keyword-style params
    (with defaults) specifically so this stays backward compatible with any
    older caller that only passes (device_id, device_type, station).
    """
    devices = _read_json_file(DEVICES_DB_PATH)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    for i, device in enumerate(devices):
        if device.get('device_id') == device_id:
            devices[i]['status'] = 'ONLINE'
            devices[i]['station'] = station
            devices[i]['last_ping'] = now
            # Only overwrite gate_type if a real value was supplied - avoids
            # a plain keep-alive ping (which may not know gate_type) from
            # wiping out a previously registered gate_type of 'AUTO'.
            if gate_type and gate_type != 'AUTO':
                devices[i]['gate_type'] = gate_type
            elif 'gate_type' not in devices[i]:
                devices[i]['gate_type'] = gate_type
            if ip_address:
                devices[i]['ip_address'] = ip_address
            _write_json_file(DEVICES_DB_PATH, devices)
            return True

    # Add new device
    new_device = {
        'id': len(devices) + 1 if devices else 1,
        'device_id': device_id,
        'type': device_type,
        'gate_type': gate_type,
        'status': 'ONLINE',
        'station': station,
        'ip_address': ip_address,
        'last_ping': now
    }
    devices.append(new_device)
    _write_json_file(DEVICES_DB_PATH, devices)
    return True


def get_devices_by_gate_type(gate_type, exclude_device_id=None):
    """
    Return all registered devices matching a gate_type ('ENTRY'/'EXIT'),
    optionally excluding one device_id (e.g. the device that just enrolled).
    """
    devices = _read_json_file(DEVICES_DB_PATH)
    result = []
    for d in devices:
        if d.get('gate_type') == gate_type and d.get('device_id') != exclude_device_id:
            result.append(d)
    return result


def get_all_devices():
    """
    Get all registered devices
    
    Returns:
        list: List of device dictionaries
    """
    return _read_json_file(DEVICES_DB_PATH)


# ============================================================================
# ADMIN/STATISTICS FUNCTIONS
# ============================================================================

def admin_set_user_wallet(user_id, new_balance):
    """
    Admin function to set user wallet balance directly
    
    Args:
        user_id (str): User's ID
        new_balance (float): New balance to set
        
    Returns:
        bool: True if successful, False if wallet not found
    """
    return update_wallet_balance(user_id, new_balance)


def get_total_collection():
    """
    Get total collection from all DEBIT transactions (fare deductions)
    
    Returns:
        float: Total amount collected
    """
    transactions = _read_json_file(TRANSACTIONS_DB_PATH)
    total = 0.0
    for t in transactions:
        if t.get('type') == 'DEBIT':
            total += t.get('amount', 0)
    return total


def get_today_trips_count():
    """
    Get count of trips started today
    
    Returns:
        int: Number of trips started today
    """
    travels = _read_json_file(TRAVELS_DB_PATH)
    today = datetime.now().strftime("%Y-%m-%d")
    count = 0
    for travel in travels:
        entry_time = travel.get('entry_time', '')
        if entry_time.startswith(today):
            count += 1
    return count


# ============================================================================
# MAIN EXECUTION
# ============================================================================

# =================== FINGERPRINT SYNC FUNCTIONS ===================
# A device claims a sync job before it starts enrolling, which flips the row to
# 'in_progress'. If the device reboots / loses WiFi / crashes between the claim
# and the confirm, that row is left 'in_progress' FOREVER. Because pending jobs
# are only ever served while they are still 'pending', a single stuck row used
# to silently strand that fingerprint (and everything queued behind it) on the
# exit gate - the passenger then presses a thumb the sensor has never heard of
# and is denied. Any claim older than this is considered abandoned and gets
# handed back to the queue.
SYNC_CLAIM_TIMEOUT_SECONDS = 90


def _parse_sync_timestamp(value):
    """Parse a 'YYYY-MM-DD HH:MM:SS' sync timestamp back into a datetime (or None)."""
    if not value:
        return None
    try:
        return datetime.strptime(str(value), "%Y-%m-%d %H:%M:%S")
    except (ValueError, TypeError):
        return None


def recover_stale_sync_claims(device_id=None, timeout_seconds=SYNC_CLAIM_TIMEOUT_SECONDS):
    """
    Move abandoned 'in_progress' sync claims back to 'pending' so they can be
    retried. A claim is abandoned when it was taken more than
    `timeout_seconds` ago and never confirmed/released.

    This is the safety net for the exit gate dropping a claim: without it a
    device that reboots mid-enrollment permanently removes that fingerprint
    (and every fingerprint queued behind it) from the delivery path.
    """
    sync_file = os.path.join(DB_DIR, 'fingerprint_sync.json')
    if not os.path.exists(sync_file):
        return []

    sync_requests = _read_json_file(sync_file)
    if not sync_requests:
        return []

    now = datetime.now()
    recovered = []

    for i, sync in enumerate(sync_requests):
        if sync.get('sync_status') != 'in_progress':
            continue
        if device_id and sync.get('target_device_id') not in (device_id, '*'):
            continue

        claimed_at = _parse_sync_timestamp(sync.get('claimed_at'))
        if not claimed_at:
            # A claim with no timestamp is unusable bookkeeping - requeue it.
            expired = True
        else:
            expired = (now - claimed_at).total_seconds() > timeout_seconds

        if expired:
            sync_requests[i]['sync_status'] = 'pending'
            sync_requests[i]['claimed_at'] = None
            sync_requests[i]['claimed_by'] = None
            sync_requests[i]['attempts'] = int(sync.get('attempts', 0) or 0) + 1
            recovered.append(sync_requests[i])

    if recovered:
        _write_json_file(sync_file, sync_requests)

    return recovered


def mark_device_local_fingerprints(device_id, fingerprint_ids):
    """
    A gate reports which fingerprint IDs are physically stored in its own
    sensor. Any outstanding sync job for that device whose fingerprint is
    already local is closed immediately.

    Without this, a job whose fingerprint the gate already holds (e.g. the
    driver wiped the sensor and re-enrolled by hand, or the sync completed
    but the confirm HTTP call was lost) is re-armed on every single poll
    cycle forever, which is exactly what starved every newer fingerprint.

    IMPORTANT: loadModel() succeeding only proves the slot is OCCUPIED, not
    that it holds the right finger. A slot left holding a stale print from an
    earlier registration answers loadModel() just as well as a correct one, so
    closing a job purely on that basis silently strands the real owner - they
    board fine and are then never recognised at the exit. Jobs closed this way
    are therefore tagged auto_closed=True and are re-opened by
    reconcile_incomplete_syncs() so the real finger gets verified.
    """
    sync_file = os.path.join(DB_DIR, 'fingerprint_sync.json')
    if not os.path.exists(sync_file):
        return []

    local_ids = set()
    for fp_id in (fingerprint_ids or []):
        try:
            local_ids.add(str(int(fp_id)))
        except (TypeError, ValueError):
            continue

    if not local_ids:
        return []

    sync_requests = _read_json_file(sync_file)
    if not sync_requests:
        return []

    closed = []
    for i, sync in enumerate(sync_requests):
        if sync.get('sync_status') not in ('pending', 'in_progress', 'deferred'):
            continue
        if sync.get('target_device_id') not in (device_id, '*'):
            continue
        if str(sync.get('fingerprint_id')) not in local_ids:
            continue

        sync_requests[i]['sync_status'] = 'completed'
        sync_requests[i]['synced_at'] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        sync_requests[i]['auto_closed'] = True
        closed.append(sync_requests[i])

    if closed:
        _write_json_file(sync_file, sync_requests)

    return closed


def defer_fingerprint_sync(sync_id, device_id=None, reason='too_many_failed_attempts'):
    """
    Park a job the device has tried several times without the right finger ever
    showing up (the passenger simply is not at this gate). A deferred job is not
    offered again on the poll endpoint, so it can no longer block the queue -
    but it is NOT marked completed, so a later re-enrollment of that user (or a
    fresh sync request) picks it up again rather than silently losing it.
    """
    sync_file = os.path.join(DB_DIR, 'fingerprint_sync.json')
    if not os.path.exists(sync_file):
        return False

    sync_requests = _read_json_file(sync_file)

    for i, sync in enumerate(sync_requests):
        if sync.get('id') != sync_id:
            continue
        if sync.get('sync_status') not in ('pending', 'in_progress'):
            return False
        if device_id and sync.get('target_device_id') not in (device_id, '*'):
            return False

        sync_requests[i]['sync_status'] = 'deferred'
        sync_requests[i]['deferred_at'] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        sync_requests[i]['deferred_reason'] = reason
        sync_requests[i]['claimed_at'] = None
        sync_requests[i]['claimed_by'] = None
        _write_json_file(sync_file, sync_requests)
        return True

    return False


def wake_deferred_sync_requests(device_id):
    """
    Move this device's deferred jobs back to 'pending' with a clean attempt
    count.

    Called when the gate physically cannot match the finger that was just
    presented: the passenger standing at the exit is, by definition, the person
    the parked job belongs to, so the job is worth retrying right now. Without
    this, a parked job would stay parked until the user happened to re-enroll
    at the entry gate, and the exit would keep refusing that passenger.
    """
    sync_file = os.path.join(DB_DIR, 'fingerprint_sync.json')
    if not os.path.exists(sync_file):
        return []

    sync_requests = _read_json_file(sync_file)
    if not sync_requests:
        return []

    woken = []
    for i, sync in enumerate(sync_requests):
        if sync.get('sync_status') != 'deferred':
            continue
        if sync.get('target_device_id') not in (device_id, '*'):
            continue
        sync_requests[i]['sync_status'] = 'pending'
        sync_requests[i]['attempts'] = 0
        sync_requests[i]['claimed_at'] = None
        sync_requests[i]['claimed_by'] = None
        woken.append(sync_requests[i])

    if woken:
        _write_json_file(sync_file, sync_requests)

    return woken


def get_fingerprint_template(user_id):
    """Get fingerprint template data for user (internal use)."""
    fingerprints = _read_json_file(FINGERPRINTS_DB_PATH)
    for fp in fingerprints:
        owner = _resolve_fp_user_id(fp)
        if str(owner) == str(user_id):
            return decrypt_fingerprint_template(fp.get('template_data'))
    return None


def create_fingerprint_sync_request(user_id, fingerprint_id, target_device_id):
    """
    Create a fingerprint synchronization request.

    De-duplicates: if a 'pending' or 'in_progress' request already exists
    for this exact (fingerprint_id, target_device_id) pair, that existing
    request's id is returned instead of creating a duplicate. This is what
    prevents two overlapping sync entries (and therefore two conflicting
    enrollment attempts on the same exit gate) for the same fingerprint.
    """
    sync_file = os.path.join(DB_DIR, 'fingerprint_sync.json')

    sync_requests = _read_json_file(sync_file) if os.path.exists(sync_file) else []

    for req in sync_requests:
        if (req.get('target_device_id') == target_device_id and
                str(req.get('fingerprint_id')) == str(fingerprint_id) and
                req.get('sync_status') in ('pending', 'in_progress')):
            return req['id']

    sync_request = {
        'id': (max([r.get('id', 0) for r in sync_requests]) + 1) if sync_requests else 1,
        'user_id': user_id,
        'fingerprint_id': fingerprint_id,
        'target_device_id': target_device_id,
        'sync_status': 'pending',
        'created_at': datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        'claimed_at': None,
        'claimed_by': None,
        'synced_at': None,
        'attempts': 0
    }

    sync_requests.append(sync_request)
    _write_json_file(sync_file, sync_requests)

    return sync_request['id']


def create_sync_requests_for_gate_type(user_id, fingerprint_id, gate_type='EXIT', exclude_device_id=None):
    """
    Automatically fan a newly-enrolled fingerprint out to every registered
    device of the given gate_type (normally 'EXIT'), so the exit gate(s)
    pick it up on their own poll cycle - no manual '/api/sync/template'
    call needed from anywhere.

    Returns the list of sync_ids created/reused (one per target device).
    If no devices of that gate_type have registered yet (e.g. exit gate
    hasn't booted/pinged the backend yet), returns an empty list; the
    request is simply created the next time a matching device pings in,
    because device registration doesn't retroactively create sync rows -
    so we also fall back to a wildcard '*' target that any newly-pinging
    device of that gate_type will pick up. See get_pending_sync_requests().
    """
    targets = get_devices_by_gate_type(gate_type, exclude_device_id=exclude_device_id)
    sync_ids = []

    if not targets:
        # No exit gate has registered with the backend yet. Create a
        # wildcard request so that whichever exit gate registers/pings
        # next will pick this fingerprint up automatically.
        sync_ids.append(create_fingerprint_sync_request(user_id, fingerprint_id, '*'))
        return sync_ids

    for device in targets:
        sync_ids.append(create_fingerprint_sync_request(user_id, fingerprint_id, device['device_id']))

    return sync_ids


def reconcile_incomplete_syncs():
    """
    Audit every enrolled fingerprint against the sync queue and re-queue the
    ones that will never reach the exit gate on their own.

    The automatic queueing that runs at enrollment time (create_sync_requests_
    for_gate_type) is not enough in practice, for reasons that all showed up in
    production:

      * The sync job was created while no EXIT gate had registered yet, or the
        row was closed/deferred and never re-opened.
      * A job was auto-closed by mark_device_local_fingerprints() purely because
        the exit sensor answered loadModel() for that slot. That proves a slot is
        OCCUPIED, not that it holds the right finger - a stale print left in a
        slot by an earlier registration closes the job for the real owner.
      * A job was marked completed when the confirm was posted for a different
        fingerprint, or the confirm response was lost mid-claim.

    Any of those leaves the passenger able to board but permanently unrecognised
    at the exit, with the sync table showing "completed" and nothing to retry.
    This function is the safety net: it re-queues anything that is not provably
    finished, and reports exactly what it changed.

    Never deletes sync rows - only re-opens parked/closed ones - so a job that is
    genuinely fine stays untouched and nothing is lost by running this.
    """
    sync_file = os.path.join(DB_DIR, 'fingerprint_sync.json')
    if not os.path.exists(sync_file):
        return []

    sync_requests = _read_json_file(sync_file)
    fingerprints = _read_json_file(FINGERPRINTS_DB_PATH)
    if not sync_requests or not fingerprints:
        return []

    # Every fingerprint that actually exists must be reachable at the exit.
    # Keyed by (user_id, fingerprint_id) so a re-enrolled user doesn't create
    # phantom gaps.
    wanted = {}
    for fp in fingerprints:
        user_id = fp.get('user_id')
        fp_id = fp.get('fingerprint_id')
        if user_id and fp_id is not None:
            wanted[(str(user_id), str(fp_id))] = fp

    # Which (user, fingerprint) pairs already have a row aimed at a real exit
    # gate, and what state that row is in.
    exit_devices = {d['device_id'] for d in get_devices_by_gate_type('EXIT')}

    repaired = []
    changed = False

    for i, sync in enumerate(sync_requests):
        key = (str(sync.get('user_id')), str(sync.get('fingerprint_id')))
        if key not in wanted:
            # Row for a fingerprint that no longer exists (user/data deleted).
            continue

        target = sync.get('target_device_id')
        status = sync.get('sync_status')

        if target not in exit_devices and target != '*':
            # Aimed at a gate that isn't an exit gate any more (or is gone).
            sync_requests[i]['target_device_id'] = '*'
            sync_requests[i]['sync_status'] = 'pending'
            sync_requests[i]['attempts'] = 0
            sync_requests[i]['auto_closed'] = False
            sync_requests[i]['deferred_at'] = None
            sync_requests[i]['deferred_reason'] = None
            repaired.append({
                'sync_id': sync.get('id'),
                'user_id': sync.get('user_id'),
                'fingerprint_id': sync.get('fingerprint_id'),
                'action': 'retargeted_to_wildcard',
                'reason': f'target {target} is not a registered exit gate',
            })
            changed = True
            continue

        if status == 'completed' and sync.get('auto_closed'):
            # Closed purely on the strength of "the slot is occupied". That is
            # exactly how a passenger ends up boarding but never recognised, so
            # it is re-opened for a real, finger-based verification.
            sync_requests[i]['sync_status'] = 'pending'
            sync_requests[i]['attempts'] = 0
            sync_requests[i]['auto_closed'] = False
            repaired.append({
                'sync_id': sync.get('id'),
                'user_id': sync.get('user_id'),
                'fingerprint_id': sync.get('fingerprint_id'),
                'action': 'reopened_auto_closed',
                'reason': 'was closed by an occupancy report, never finger-verified',
            })
            changed = True

        elif status == 'deferred':
            sync_requests[i]['sync_status'] = 'pending'
            sync_requests[i]['attempts'] = 0
            sync_requests[i]['deferred_at'] = None
            sync_requests[i]['deferred_reason'] = None
            repaired.append({
                'sync_id': sync.get('id'),
                'user_id': sync.get('user_id'),
                'fingerprint_id': sync.get('fingerprint_id'),
                'action': 'unparked_deferred',
                'reason': 'was parked after failed attempts',
            })
            changed = True

    # Persist the reopened/retargeted rows BEFORE creating missing jobs.
    # create_fingerprint_sync_request() re-reads and rewrites the whole file
    # itself, so writing our in-memory copy afterwards would silently discard
    # the rows it just added.
    if changed:
        _write_json_file(sync_file, sync_requests)

    # Any enrolled fingerprint with NO sync row at all gets one created.
    # Re-read first so the rows above are included in the "already has a job"
    # check, and so nothing we just wrote is lost.
    sync_requests = _read_json_file(sync_file)
    existing_keys = set()
    for sync in sync_requests:
        existing_keys.add((str(sync.get('user_id')), str(sync.get('fingerprint_id'))))

    for (user_id, fp_id) in wanted:
        if (user_id, fp_id) in existing_keys:
            continue
        new_id = create_fingerprint_sync_request(user_id, fp_id, '*')
        if new_id:
            repaired.append({
                'sync_id': new_id,
                'user_id': user_id,
                'fingerprint_id': fp_id,
                'action': 'created_missing_job',
                'reason': 'fingerprint was enrolled but never queued for the exit gate',
            })

    return repaired


def find_unsynced_fingerprints():
    """
    Report which enrolled fingerprints are NOT reliably available at the exit
    gate right now, and why. Read-only counterpart of
    reconcile_incomplete_syncs() - safe to call from an operator page.
    """
    sync_file = os.path.join(DB_DIR, 'fingerprint_sync.json')
    sync_requests = _read_json_file(sync_file) if os.path.exists(sync_file) else []
    fingerprints = _read_json_file(FINGERPRINTS_DB_PATH)

    rows = []
    for fp in fingerprints:
        user_id = str(fp.get('user_id'))
        fp_id = str(fp.get('fingerprint_id'))
        user = get_user_by_id(fp.get('user_id')) or {}

        matching = [s for s in sync_requests
                    if str(s.get('user_id')) == user_id
                    and str(s.get('fingerprint_id')) == fp_id]

        if not matching:
            state, reason = 'no_job', 'never queued for the exit gate'
        else:
            latest = matching[-1]
            state = latest.get('sync_status')
            if state == 'completed' and latest.get('auto_closed'):
                reason = 'closed by an occupancy report, not finger-verified'
            elif state == 'completed':
                reason = 'confirmed by the exit gate'
            elif state == 'deferred':
                reason = 'parked after failed attempts'
            else:
                reason = 'waiting for the exit gate'

        rows.append({
            'user_id': user_id,
            'user_name': user.get('name', 'Unknown'),
            'fingerprint_id': fp_id,
            'sync_status': state,
            'reason': reason,
            'has_template': bool(fp.get('template_data')),
        })

    return rows


def update_fingerprint_sync_status(sync_id, status):
    """Update fingerprint synchronization status"""
    sync_file = os.path.join(DB_DIR, 'fingerprint_sync.json')
    
    if not os.path.exists(sync_file):
        return False
    
    sync_requests = _read_json_file(sync_file)
    
    for i, sync in enumerate(sync_requests):
        if sync.get('id') == sync_id:
            sync_requests[i]['sync_status'] = status
            if status == 'in_progress':
                sync_requests[i]['claimed_at'] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            if status == 'completed':
                sync_requests[i]['synced_at'] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            _write_json_file(sync_file, sync_requests)
            return True
    
    return False


def claim_fingerprint_sync(sync_id, device_id):
    """
    Atomically move a sync request from 'pending' to 'in_progress' for a
    specific device. Prevents two exit gates from both trying to enroll
    the same fingerprint_id at the same time (which is where a race would
    otherwise cause conflicting/duplicate local IDs).

    Returns the updated sync request dict on success, or None if it was
    already claimed/completed by someone else (i.e. it is no longer
    pending) or does not exist.

    An 'in_progress' row whose claim has expired is treated as pending again so
    the same device can recover it after a reboot.
    """
    sync_file = os.path.join(DB_DIR, 'fingerprint_sync.json')
    if not os.path.exists(sync_file):
        return None

    recover_stale_sync_claims()

    sync_requests = _read_json_file(sync_file)
    for i, sync in enumerate(sync_requests):
        if sync.get('id') == sync_id and sync.get('sync_status') in ('pending', 'in_progress'):
            # Wildcard requests get bound to the first device that claims them
            if sync.get('target_device_id') == '*':
                sync_requests[i]['target_device_id'] = device_id
            sync_requests[i]['sync_status'] = 'in_progress'
            sync_requests[i]['claimed_by'] = device_id
            sync_requests[i]['attempts'] = int(sync.get('attempts', 0) or 0) + 1
            sync_requests[i]['claimed_at'] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            _write_json_file(sync_file, sync_requests)
            return sync_requests[i]
    return None


def get_device_sync_status(user_id, device_id):
    """Get synchronization status for user and device"""
    sync_file = os.path.join(DB_DIR, 'fingerprint_sync.json')
    
    if not os.path.exists(sync_file):
        return None
    
    sync_requests = _read_json_file(sync_file)
    
    for sync in reversed(sync_requests):
        if sync.get('user_id') == user_id and sync.get('target_device_id') == device_id:
            return sync
    
    return None


def get_pending_sync_requests(device_id):
    """
    Get all pending sync requests for a device - matches requests aimed
    directly at this device_id, plus any wildcard ('*') requests that
    haven't been claimed by another device yet (see create_sync_requests_
    for_gate_type / claim_fingerprint_sync).

    Abandoned 'in_progress' claims are recovered first, so a device that
    rebooted mid-enrollment gets its job back instead of the fingerprint being
    stranded forever. Deferred jobs are deliberately excluded: they are parked,
    not lost, and must not keep consuming the single enrollment slot the device
    has at the sensor.
    """
    sync_file = os.path.join(DB_DIR, 'fingerprint_sync.json')

    if not os.path.exists(sync_file):
        return []

    recover_stale_sync_claims(device_id)

    sync_requests = _read_json_file(sync_file)

    pending = [sync for sync in sync_requests
               if sync.get('sync_status') == 'pending' and
               sync.get('target_device_id') in (device_id, '*')]

    # Oldest job first, but never let one permanently-failing job sit at the
    # head of the line forever: jobs that have already been retried a few
    # times are pushed to the back so newer fingerprints get their turn on the
    # very next poll.
    #
    # Passengers who are actually mid-journey are served before idle accounts.
    # A job for somebody with no active travel cannot possibly be used at the
    # exit gate yet, so holding the single enrollment slot for it only delays
    # the people who are standing at the gate right now.
    def _sort_key(sync):
        try:
            has_active_travel = 0 if get_active_travel(sync.get('user_id')) else 1
        except Exception:
            has_active_travel = 0
        return (has_active_travel, int(sync.get('attempts', 0) or 0), sync.get('id', 0))

    pending.sort(key=_sort_key)

    return pending


def find_sync_request(device_id, fingerprint_id):
    """
    Find the most relevant (non-completed) sync request for a given
    device_id + fingerprint_id, regardless of whether it is still
    'pending' or already 'in_progress' (claimed). Used by /api/sync/confirm
    so a sync that was properly claimed first can still be confirmed.

    Wildcard ('*') rows are matched too, otherwise a confirm is silently
    dropped with a 404 whenever the job was queued before this gate had
    registered - the request then never clears and the device keeps
    re-arming for a fingerprint it already stored.
    """
    sync_file = os.path.join(DB_DIR, 'fingerprint_sync.json')
    if not os.path.exists(sync_file):
        return None

    sync_requests = _read_json_file(sync_file)
    for sync_req in sync_requests:
        if (str(sync_req.get('fingerprint_id')) == str(fingerprint_id) and
                sync_req.get('target_device_id') in (device_id, '*') and
                sync_req.get('sync_status') in ('pending', 'in_progress', 'deferred')):
            return sync_req
    return None


def get_device_by_id(device_id):
    """Get device by device ID"""
    devices = _read_json_file(DEVICES_DB_PATH)
    for device in devices:
        if device.get('device_id') == device_id:
            return device
    return None


def update_fraud_report(report_id, updates):
    reports = _read_json_file(FRAUD_REPORTS_DB_PATH)
    for i, r in enumerate(reports):
        if str(r.get('id')) == str(report_id):
            r.update(updates or {})
            reports[i] = r
            _write_json_file(FRAUD_REPORTS_DB_PATH, reports)
            return r
    return None


def save_penalty_document(file_storage, prefix):
    """Save uploaded penalty bill proof and return filename."""
    if not file_storage or not getattr(file_storage, 'filename', ''):
        return None
    os.makedirs(PENALTY_DOCS_DIR, exist_ok=True)
    orig = os.path.basename(file_storage.filename)
    ext = os.path.splitext(orig)[1].lower()
    if ext not in ('.jpg', '.jpeg', '.png', '.pdf'):
        ext = '.bin' if ext else '.dat'
    safe = re.sub(r'[^A-Za-z0-9._-]', '_', os.path.splitext(orig)[0])[:40] or 'penalty'
    fname = f"{prefix}_{int(time.time())}_{secrets.token_hex(4)}_{safe}{ext}"
    fpath = os.path.join(PENALTY_DOCS_DIR, fname)
    file_storage.save(fpath)
    return fname


def get_active_travel_anomaly_override(user_id):
    """Return active operator-approved anomaly override for a user's IN_PROGRESS travel, if any."""
    travel = get_active_travel(user_id)
    if not travel:
        return None
    reports = _read_json_file(FRAUD_REPORTS_DB_PATH)
    if not isinstance(reports, list):
        return None
    travel_entry = str(travel.get('entry_time') or '').strip()

    # Prefer exact travel match first; then any active approved override for this user.
    fallback = None
    for r in reversed(reports):
        if str(r.get('user_id')) != str(user_id):
            continue
        if (r.get('type') or '').upper() != 'TRAVEL_TIME_ANOMALY':
            continue
        status = (r.get('status') or '').upper()
        override_status = (r.get('override_status') or '').upper()
        exit_allowed = r.get('exit_allowed')
        is_allowed = (exit_allowed is True or str(exit_allowed).lower() == 'true'
                      or status == 'APPROVED_EXIT' or override_status == 'ACTIVE')
        if not is_allowed or override_status == 'USED':
            continue
        rt = str(r.get('travel_entry_time') or '').strip()
        if rt and travel_entry and rt == travel_entry:
            return r
        if fallback is None:
            fallback = r
    # If there is a current stuck travel, an operator-approved ACTIVE override for the same user is valid.
    return fallback


def mark_travel_anomaly_override_used(user_id, report_id):
    reports = _read_json_file(FRAUD_REPORTS_DB_PATH)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    changed = False
    for i, r in enumerate(reports):
        if str(r.get('id')) == str(report_id) and str(r.get('user_id')) == str(user_id):
            r['override_status'] = 'USED'
            r['used_at'] = now
            r['status'] = 'RESOLVED'
            r['exit_allowed'] = False
            reports[i] = r
            changed = True
            break
    if changed:
        _write_json_file(FRAUD_REPORTS_DB_PATH, reports)


def get_fraud_reports(limit=20):
    """Return the newest fraud / malfunction reports first."""
    reports = _read_json_file(FRAUD_REPORTS_DB_PATH)
    reports.sort(key=lambda x: x.get('time', ''), reverse=True)
    return reports[:limit]


# ============================================================================
# DEVICE MANAGEMENT FUNCTIONS
# ============================================================================

def device_ping(device_id, device_type, station, gate_type='AUTO', ip_address=None):
    """
    Record device ping for connectivity tracking.

    Args:
        device_id (str): Device identifier
        device_type (str): Device type (e.g., 'GATE')
        station (str): Station where device is located
        gate_type (str): 'ENTRY', 'EXIT' or 'AUTO' - which side of the
            fare gate this device is. Used to route automatic fingerprint
            sync requests to the correct devices.
        ip_address (str): Last known IP address of the device (optional)

    Returns:
        bool: True if successful

    NOTE: gate_type/ip_address were added as optional keyword-style params
    (with defaults) specifically so this stays backward compatible with any
    older caller that only passes (device_id, device_type, station).
    """
    devices = _read_json_file(DEVICES_DB_PATH)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    for i, device in enumerate(devices):
        if device.get('device_id') == device_id:
            devices[i]['status'] = 'ONLINE'
            devices[i]['station'] = station
            devices[i]['last_ping'] = now
            # Only overwrite gate_type if a real value was supplied - avoids
            # a plain keep-alive ping (which may not know gate_type) from
            # wiping out a previously registered gate_type of 'AUTO'.
            if gate_type and gate_type != 'AUTO':
                devices[i]['gate_type'] = gate_type
            elif 'gate_type' not in devices[i]:
                devices[i]['gate_type'] = gate_type
            if ip_address:
                devices[i]['ip_address'] = ip_address
            _write_json_file(DEVICES_DB_PATH, devices)
            return True

    # Add new device
    new_device = {
        'id': len(devices) + 1 if devices else 1,
        'device_id': device_id,
        'type': device_type,
        'gate_type': gate_type,
        'status': 'ONLINE',
        'station': station,
        'ip_address': ip_address,
        'last_ping': now
    }
    devices.append(new_device)
    _write_json_file(DEVICES_DB_PATH, devices)
    return True


def get_devices_by_gate_type(gate_type, exclude_device_id=None):
    """
    Return all registered devices matching a gate_type ('ENTRY'/'EXIT'),
    optionally excluding one device_id (e.g. the device that just enrolled).
    """
    devices = _read_json_file(DEVICES_DB_PATH)
    result = []
    for d in devices:
        if d.get('gate_type') == gate_type and d.get('device_id') != exclude_device_id:
            result.append(d)
    return result


def get_all_devices():
    """
    Get all registered devices
    
    Returns:
        list: List of device dictionaries
    """
    return _read_json_file(DEVICES_DB_PATH)


# ============================================================================
# ADMIN/STATISTICS FUNCTIONS
# ============================================================================

def admin_set_user_wallet(user_id, new_balance):
    """
    Admin function to set user wallet balance directly
    
    Args:
        user_id (str): User's ID
        new_balance (float): New balance to set
        
    Returns:
        bool: True if successful, False if wallet not found
    """
    return update_wallet_balance(user_id, new_balance)


def get_total_collection():
    """
    Get total collection from all DEBIT transactions (fare deductions)
    
    Returns:
        float: Total amount collected
    """
    transactions = _read_json_file(TRANSACTIONS_DB_PATH)
    total = 0.0
    for t in transactions:
        if t.get('type') == 'DEBIT':
            total += t.get('amount', 0)
    return total


def get_today_trips_count():
    """
    Get count of trips started today
    
    Returns:
        int: Number of trips started today
    """
    travels = _read_json_file(TRAVELS_DB_PATH)
    today = datetime.now().strftime("%Y-%m-%d")
    count = 0
    for travel in travels:
        entry_time = travel.get('entry_time', '')
        if entry_time.startswith(today):
            count += 1
    return count


# ============================================================================
# MAIN EXECUTION
# ============================================================================

# =================== FINGERPRINT SYNC FUNCTIONS ===================
# A device claims a sync job before it starts enrolling, which flips the row to
# 'in_progress'. If the device reboots / loses WiFi / crashes between the claim
# and the confirm, that row is left 'in_progress' FOREVER. Because pending jobs
# are only ever served while they are still 'pending', a single stuck row used
# to silently strand that fingerprint (and everything queued behind it) on the
# exit gate - the passenger then presses a thumb the sensor has never heard of
# and is denied. Any claim older than this is considered abandoned and gets
# handed back to the queue.
SYNC_CLAIM_TIMEOUT_SECONDS = 90


def _parse_sync_timestamp(value):
    """Parse a 'YYYY-MM-DD HH:MM:SS' sync timestamp back into a datetime (or None)."""
    if not value:
        return None
    try:
        return datetime.strptime(str(value), "%Y-%m-%d %H:%M:%S")
    except (ValueError, TypeError):
        return None


def recover_stale_sync_claims(device_id=None, timeout_seconds=SYNC_CLAIM_TIMEOUT_SECONDS):
    """
    Move abandoned 'in_progress' sync claims back to 'pending' so they can be
    retried. A claim is abandoned when it was taken more than
    `timeout_seconds` ago and never confirmed/released.

    This is the safety net for the exit gate dropping a claim: without it a
    device that reboots mid-enrollment permanently removes that fingerprint
    (and every fingerprint queued behind it) from the delivery path.
    """
    sync_file = os.path.join(DB_DIR, 'fingerprint_sync.json')
    if not os.path.exists(sync_file):
        return []

    sync_requests = _read_json_file(sync_file)
    if not sync_requests:
        return []

    now = datetime.now()
    recovered = []

    for i, sync in enumerate(sync_requests):
        if sync.get('sync_status') != 'in_progress':
            continue
        if device_id and sync.get('target_device_id') not in (device_id, '*'):
            continue

        claimed_at = _parse_sync_timestamp(sync.get('claimed_at'))
        if not claimed_at:
            # A claim with no timestamp is unusable bookkeeping - requeue it.
            expired = True
        else:
            expired = (now - claimed_at).total_seconds() > timeout_seconds

        if expired:
            sync_requests[i]['sync_status'] = 'pending'
            sync_requests[i]['claimed_at'] = None
            sync_requests[i]['claimed_by'] = None
            sync_requests[i]['attempts'] = int(sync.get('attempts', 0) or 0) + 1
            recovered.append(sync_requests[i])

    if recovered:
        _write_json_file(sync_file, sync_requests)

    return recovered


def mark_device_local_fingerprints(device_id, fingerprint_ids):
    """
    A gate reports which fingerprint IDs are physically stored in its own
    sensor. Any outstanding sync job for that device whose fingerprint is
    already local is closed immediately.

    Without this, a job whose fingerprint the gate already holds (e.g. the
    driver wiped the sensor and re-enrolled by hand, or the sync completed
    but the confirm HTTP call was lost) is re-armed on every single poll
    cycle forever, which is exactly what starved every newer fingerprint.

    IMPORTANT: loadModel() succeeding only proves the slot is OCCUPIED, not
    that it holds the right finger. A slot left holding a stale print from an
    earlier registration answers loadModel() just as well as a correct one, so
    closing a job purely on that basis silently strands the real owner - they
    board fine and are then never recognised at the exit. Jobs closed this way
    are therefore tagged auto_closed=True and are re-opened by
    reconcile_incomplete_syncs() so the real finger gets verified.
    """
    sync_file = os.path.join(DB_DIR, 'fingerprint_sync.json')
    if not os.path.exists(sync_file):
        return []

    local_ids = set()
    for fp_id in (fingerprint_ids or []):
        try:
            local_ids.add(str(int(fp_id)))
        except (TypeError, ValueError):
            continue

    if not local_ids:
        return []

    sync_requests = _read_json_file(sync_file)
    if not sync_requests:
        return []

    closed = []
    for i, sync in enumerate(sync_requests):
        if sync.get('sync_status') not in ('pending', 'in_progress', 'deferred'):
            continue
        if sync.get('target_device_id') not in (device_id, '*'):
            continue
        if str(sync.get('fingerprint_id')) not in local_ids:
            continue

        sync_requests[i]['sync_status'] = 'completed'
        sync_requests[i]['synced_at'] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        sync_requests[i]['auto_closed'] = True
        closed.append(sync_requests[i])

    if closed:
        _write_json_file(sync_file, sync_requests)

    return closed


def defer_fingerprint_sync(sync_id, device_id=None, reason='too_many_failed_attempts'):
    """
    Park a job the device has tried several times without the right finger ever
    showing up (the passenger simply is not at this gate). A deferred job is not
    offered again on the poll endpoint, so it can no longer block the queue -
    but it is NOT marked completed, so a later re-enrollment of that user (or a
    fresh sync request) picks it up again rather than silently losing it.
    """
    sync_file = os.path.join(DB_DIR, 'fingerprint_sync.json')
    if not os.path.exists(sync_file):
        return False

    sync_requests = _read_json_file(sync_file)

    for i, sync in enumerate(sync_requests):
        if sync.get('id') != sync_id:
            continue
        if sync.get('sync_status') not in ('pending', 'in_progress'):
            return False
        if device_id and sync.get('target_device_id') not in (device_id, '*'):
            return False

        sync_requests[i]['sync_status'] = 'deferred'
        sync_requests[i]['deferred_at'] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        sync_requests[i]['deferred_reason'] = reason
        sync_requests[i]['claimed_at'] = None
        sync_requests[i]['claimed_by'] = None
        _write_json_file(sync_file, sync_requests)
        return True

    return False


def wake_deferred_sync_requests(device_id):
    """
    Move this device's deferred jobs back to 'pending' with a clean attempt
    count.

    Called when the gate physically cannot match the finger that was just
    presented: the passenger standing at the exit is, by definition, the person
    the parked job belongs to, so the job is worth retrying right now. Without
    this, a parked job would stay parked until the user happened to re-enroll
    at the entry gate, and the exit would keep refusing that passenger.
    """
    sync_file = os.path.join(DB_DIR, 'fingerprint_sync.json')
    if not os.path.exists(sync_file):
        return []

    sync_requests = _read_json_file(sync_file)
    if not sync_requests:
        return []

    woken = []
    for i, sync in enumerate(sync_requests):
        if sync.get('sync_status') != 'deferred':
            continue
        if sync.get('target_device_id') not in (device_id, '*'):
            continue
        sync_requests[i]['sync_status'] = 'pending'
        sync_requests[i]['attempts'] = 0
        sync_requests[i]['claimed_at'] = None
        sync_requests[i]['claimed_by'] = None
        woken.append(sync_requests[i])

    if woken:
        _write_json_file(sync_file, sync_requests)

    return woken


def get_fingerprint_template(user_id):
    """Get fingerprint template data for user"""
    fingerprints = _read_json_file(FINGERPRINTS_DB_PATH)
    for fp in fingerprints:
        if fp.get('user_id') == user_id:
            return fp.get('template_data')
    return None


def create_fingerprint_sync_request(user_id, fingerprint_id, target_device_id):
    """
    Create a fingerprint synchronization request.

    De-duplicates: if a 'pending' or 'in_progress' request already exists
    for this exact (fingerprint_id, target_device_id) pair, that existing
    request's id is returned instead of creating a duplicate. This is what
    prevents two overlapping sync entries (and therefore two conflicting
    enrollment attempts on the same exit gate) for the same fingerprint.
    """
    sync_file = os.path.join(DB_DIR, 'fingerprint_sync.json')

    sync_requests = _read_json_file(sync_file) if os.path.exists(sync_file) else []

    for req in sync_requests:
        if (req.get('target_device_id') == target_device_id and
                str(req.get('fingerprint_id')) == str(fingerprint_id) and
                req.get('sync_status') in ('pending', 'in_progress')):
            return req['id']

    sync_request = {
        'id': (max([r.get('id', 0) for r in sync_requests]) + 1) if sync_requests else 1,
        'user_id': user_id,
        'fingerprint_id': fingerprint_id,
        'target_device_id': target_device_id,
        'sync_status': 'pending',
        'created_at': datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        'claimed_at': None,
        'claimed_by': None,
        'synced_at': None,
        'attempts': 0
    }

    sync_requests.append(sync_request)
    _write_json_file(sync_file, sync_requests)

    return sync_request['id']


def create_sync_requests_for_gate_type(user_id, fingerprint_id, gate_type='EXIT', exclude_device_id=None):
    """
    Automatically fan a newly-enrolled fingerprint out to every registered
    device of the given gate_type (normally 'EXIT'), so the exit gate(s)
    pick it up on their own poll cycle - no manual '/api/sync/template'
    call needed from anywhere.

    Returns the list of sync_ids created/reused (one per target device).
    If no devices of that gate_type have registered yet (e.g. exit gate
    hasn't booted/pinged the backend yet), returns an empty list; the
    request is simply created the next time a matching device pings in,
    because device registration doesn't retroactively create sync rows -
    so we also fall back to a wildcard '*' target that any newly-pinging
    device of that gate_type will pick up. See get_pending_sync_requests().
    """
    targets = get_devices_by_gate_type(gate_type, exclude_device_id=exclude_device_id)
    sync_ids = []

    if not targets:
        # No exit gate has registered with the backend yet. Create a
        # wildcard request so that whichever exit gate registers/pings
        # next will pick this fingerprint up automatically.
        sync_ids.append(create_fingerprint_sync_request(user_id, fingerprint_id, '*'))
        return sync_ids

    for device in targets:
        sync_ids.append(create_fingerprint_sync_request(user_id, fingerprint_id, device['device_id']))

    return sync_ids


def reconcile_incomplete_syncs():
    """
    Audit every enrolled fingerprint against the sync queue and re-queue the
    ones that will never reach the exit gate on their own.

    The automatic queueing that runs at enrollment time (create_sync_requests_
    for_gate_type) is not enough in practice, for reasons that all showed up in
    production:

      * The sync job was created while no EXIT gate had registered yet, or the
        row was closed/deferred and never re-opened.
      * A job was auto-closed by mark_device_local_fingerprints() purely because
        the exit sensor answered loadModel() for that slot. That proves a slot is
        OCCUPIED, not that it holds the right finger - a stale print left in a
        slot by an earlier registration closes the job for the real owner.
      * A job was marked completed when the confirm was posted for a different
        fingerprint, or the confirm response was lost mid-claim.

    Any of those leaves the passenger able to board but permanently unrecognised
    at the exit, with the sync table showing "completed" and nothing to retry.
    This function is the safety net: it re-queues anything that is not provably
    finished, and reports exactly what it changed.

    Never deletes sync rows - only re-opens parked/closed ones - so a job that is
    genuinely fine stays untouched and nothing is lost by running this.
    """
    sync_file = os.path.join(DB_DIR, 'fingerprint_sync.json')
    if not os.path.exists(sync_file):
        return []

    sync_requests = _read_json_file(sync_file)
    fingerprints = _read_json_file(FINGERPRINTS_DB_PATH)
    if not sync_requests or not fingerprints:
        return []

    # Every fingerprint that actually exists must be reachable at the exit.
    # Keyed by (user_id, fingerprint_id) so a re-enrolled user doesn't create
    # phantom gaps.
    wanted = {}
    for fp in fingerprints:
        user_id = fp.get('user_id')
        fp_id = fp.get('fingerprint_id')
        if user_id and fp_id is not None:
            wanted[(str(user_id), str(fp_id))] = fp

    # Which (user, fingerprint) pairs already have a row aimed at a real exit
    # gate, and what state that row is in.
    exit_devices = {d['device_id'] for d in get_devices_by_gate_type('EXIT')}

    repaired = []
    changed = False

    for i, sync in enumerate(sync_requests):
        key = (str(sync.get('user_id')), str(sync.get('fingerprint_id')))
        if key not in wanted:
            # Row for a fingerprint that no longer exists (user/data deleted).
            continue

        target = sync.get('target_device_id')
        status = sync.get('sync_status')

        if target not in exit_devices and target != '*':
            # Aimed at a gate that isn't an exit gate any more (or is gone).
            sync_requests[i]['target_device_id'] = '*'
            sync_requests[i]['sync_status'] = 'pending'
            sync_requests[i]['attempts'] = 0
            sync_requests[i]['auto_closed'] = False
            sync_requests[i]['deferred_at'] = None
            sync_requests[i]['deferred_reason'] = None
            repaired.append({
                'sync_id': sync.get('id'),
                'user_id': sync.get('user_id'),
                'fingerprint_id': sync.get('fingerprint_id'),
                'action': 'retargeted_to_wildcard',
                'reason': f'target {target} is not a registered exit gate',
            })
            changed = True
            continue

        if status == 'completed' and sync.get('auto_closed'):
            # Closed purely on the strength of "the slot is occupied". That is
            # exactly how a passenger ends up boarding but never recognised, so
            # it is re-opened for a real, finger-based verification.
            sync_requests[i]['sync_status'] = 'pending'
            sync_requests[i]['attempts'] = 0
            sync_requests[i]['auto_closed'] = False
            repaired.append({
                'sync_id': sync.get('id'),
                'user_id': sync.get('user_id'),
                'fingerprint_id': sync.get('fingerprint_id'),
                'action': 'reopened_auto_closed',
                'reason': 'was closed by an occupancy report, never finger-verified',
            })
            changed = True

        elif status == 'deferred':
            sync_requests[i]['sync_status'] = 'pending'
            sync_requests[i]['attempts'] = 0
            sync_requests[i]['deferred_at'] = None
            sync_requests[i]['deferred_reason'] = None
            repaired.append({
                'sync_id': sync.get('id'),
                'user_id': sync.get('user_id'),
                'fingerprint_id': sync.get('fingerprint_id'),
                'action': 'unparked_deferred',
                'reason': 'was parked after failed attempts',
            })
            changed = True

    # Persist the reopened/retargeted rows BEFORE creating missing jobs.
    # create_fingerprint_sync_request() re-reads and rewrites the whole file
    # itself, so writing our in-memory copy afterwards would silently discard
    # the rows it just added.
    if changed:
        _write_json_file(sync_file, sync_requests)

    # Any enrolled fingerprint with NO sync row at all gets one created.
    # Re-read first so the rows above are included in the "already has a job"
    # check, and so nothing we just wrote is lost.
    sync_requests = _read_json_file(sync_file)
    existing_keys = set()
    for sync in sync_requests:
        existing_keys.add((str(sync.get('user_id')), str(sync.get('fingerprint_id'))))

    for (user_id, fp_id) in wanted:
        if (user_id, fp_id) in existing_keys:
            continue
        new_id = create_fingerprint_sync_request(user_id, fp_id, '*')
        if new_id:
            repaired.append({
                'sync_id': new_id,
                'user_id': user_id,
                'fingerprint_id': fp_id,
                'action': 'created_missing_job',
                'reason': 'fingerprint was enrolled but never queued for the exit gate',
            })

    return repaired


def find_unsynced_fingerprints():
    """
    Report which enrolled fingerprints are NOT reliably available at the exit
    gate right now, and why. Read-only counterpart of
    reconcile_incomplete_syncs() - safe to call from an operator page.
    """
    sync_file = os.path.join(DB_DIR, 'fingerprint_sync.json')
    sync_requests = _read_json_file(sync_file) if os.path.exists(sync_file) else []
    fingerprints = _read_json_file(FINGERPRINTS_DB_PATH)

    rows = []
    for fp in fingerprints:
        user_id = str(fp.get('user_id'))
        fp_id = str(fp.get('fingerprint_id'))
        user = get_user_by_id(fp.get('user_id')) or {}

        matching = [s for s in sync_requests
                    if str(s.get('user_id')) == user_id
                    and str(s.get('fingerprint_id')) == fp_id]

        if not matching:
            state, reason = 'no_job', 'never queued for the exit gate'
        else:
            latest = matching[-1]
            state = latest.get('sync_status')
            if state == 'completed' and latest.get('auto_closed'):
                reason = 'closed by an occupancy report, not finger-verified'
            elif state == 'completed':
                reason = 'confirmed by the exit gate'
            elif state == 'deferred':
                reason = 'parked after failed attempts'
            else:
                reason = 'waiting for the exit gate'

        rows.append({
            'user_id': user_id,
            'user_name': user.get('name', 'Unknown'),
            'fingerprint_id': fp_id,
            'sync_status': state,
            'reason': reason,
            'has_template': bool(fp.get('template_data')),
        })

    return rows


def update_fingerprint_sync_status(sync_id, status):
    """Update fingerprint synchronization status"""
    sync_file = os.path.join(DB_DIR, 'fingerprint_sync.json')
    
    if not os.path.exists(sync_file):
        return False
    
    sync_requests = _read_json_file(sync_file)
    
    for i, sync in enumerate(sync_requests):
        if sync.get('id') == sync_id:
            sync_requests[i]['sync_status'] = status
            if status == 'in_progress':
                sync_requests[i]['claimed_at'] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            if status == 'completed':
                sync_requests[i]['synced_at'] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            _write_json_file(sync_file, sync_requests)
            return True
    
    return False


def claim_fingerprint_sync(sync_id, device_id):
    """
    Atomically move a sync request from 'pending' to 'in_progress' for a
    specific device. Prevents two exit gates from both trying to enroll
    the same fingerprint_id at the same time (which is where a race would
    otherwise cause conflicting/duplicate local IDs).

    Returns the updated sync request dict on success, or None if it was
    already claimed/completed by someone else (i.e. it is no longer
    pending) or does not exist.

    An 'in_progress' row whose claim has expired is treated as pending again so
    the same device can recover it after a reboot.
    """
    sync_file = os.path.join(DB_DIR, 'fingerprint_sync.json')
    if not os.path.exists(sync_file):
        return None

    recover_stale_sync_claims()

    sync_requests = _read_json_file(sync_file)
    for i, sync in enumerate(sync_requests):
        if sync.get('id') == sync_id and sync.get('sync_status') in ('pending', 'in_progress'):
            # Wildcard requests get bound to the first device that claims them
            if sync.get('target_device_id') == '*':
                sync_requests[i]['target_device_id'] = device_id
            sync_requests[i]['sync_status'] = 'in_progress'
            sync_requests[i]['claimed_by'] = device_id
            sync_requests[i]['attempts'] = int(sync.get('attempts', 0) or 0) + 1
            sync_requests[i]['claimed_at'] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            _write_json_file(sync_file, sync_requests)
            return sync_requests[i]
    return None


def get_device_sync_status(user_id, device_id):
    """Get synchronization status for user and device"""
    sync_file = os.path.join(DB_DIR, 'fingerprint_sync.json')
    
    if not os.path.exists(sync_file):
        return None
    
    sync_requests = _read_json_file(sync_file)
    
    for sync in reversed(sync_requests):
        if sync.get('user_id') == user_id and sync.get('target_device_id') == device_id:
            return sync
    
    return None


def get_pending_sync_requests(device_id):
    """
    Get all pending sync requests for a device - matches requests aimed
    directly at this device_id, plus any wildcard ('*') requests that
    haven't been claimed by another device yet (see create_sync_requests_
    for_gate_type / claim_fingerprint_sync).

    Abandoned 'in_progress' claims are recovered first, so a device that
    rebooted mid-enrollment gets its job back instead of the fingerprint being
    stranded forever. Deferred jobs are deliberately excluded: they are parked,
    not lost, and must not keep consuming the single enrollment slot the device
    has at the sensor.
    """
    sync_file = os.path.join(DB_DIR, 'fingerprint_sync.json')

    if not os.path.exists(sync_file):
        return []

    recover_stale_sync_claims(device_id)

    sync_requests = _read_json_file(sync_file)

    pending = [sync for sync in sync_requests
               if sync.get('sync_status') == 'pending' and
               sync.get('target_device_id') in (device_id, '*')]

    # Oldest job first, but never let one permanently-failing job sit at the
    # head of the line forever: jobs that have already been retried a few
    # times are pushed to the back so newer fingerprints get their turn on the
    # very next poll.
    #
    # Passengers who are actually mid-journey are served before idle accounts.
    # A job for somebody with no active travel cannot possibly be used at the
    # exit gate yet, so holding the single enrollment slot for it only delays
    # the people who are standing at the gate right now.
    def _sort_key(sync):
        try:
            has_active_travel = 0 if get_active_travel(sync.get('user_id')) else 1
        except Exception:
            has_active_travel = 0
        return (has_active_travel, int(sync.get('attempts', 0) or 0), sync.get('id', 0))

    pending.sort(key=_sort_key)

    return pending


def find_sync_request(device_id, fingerprint_id):
    """
    Find the most relevant (non-completed) sync request for a given
    device_id + fingerprint_id, regardless of whether it is still
    'pending' or already 'in_progress' (claimed). Used by /api/sync/confirm
    so a sync that was properly claimed first can still be confirmed.

    Wildcard ('*') rows are matched too, otherwise a confirm is silently
    dropped with a 404 whenever the job was queued before this gate had
    registered - the request then never clears and the device keeps
    re-arming for a fingerprint it already stored.
    """
    sync_file = os.path.join(DB_DIR, 'fingerprint_sync.json')
    if not os.path.exists(sync_file):
        return None

    sync_requests = _read_json_file(sync_file)
    for sync_req in sync_requests:
        if (str(sync_req.get('fingerprint_id')) == str(fingerprint_id) and
                sync_req.get('target_device_id') in (device_id, '*') and
                sync_req.get('sync_status') in ('pending', 'in_progress', 'deferred')):
            return sync_req
    return None


def get_device_by_id(device_id):
    """Get device by device ID"""
    devices = _read_json_file(DEVICES_DB_PATH)
    for device in devices:
        if device.get('device_id') == device_id:
            return device
    return None


# ============================================================================

# ============================================================================
# OFFLINE GATE SYNC (offline-first support)
# ============================================================================

def _init_offline_gate_events_db():
    # kept for compatibility if called earlier; real init above
    if not os.path.exists(OFFLINE_GATE_EVENTS_DB_PATH):
        _write_json_file(OFFLINE_GATE_EVENTS_DB_PATH, [])
    else:
        if not isinstance(_read_json_file(OFFLINE_GATE_EVENTS_DB_PATH), list):
            _write_json_file(OFFLINE_GATE_EVENTS_DB_PATH, [])


def get_offline_gate_event_by_uid(txn_uid):
    events = _read_json_file(OFFLINE_GATE_EVENTS_DB_PATH)
    if not isinstance(events, list):
        return None
    for e in events:
        if e.get('txn_uid') == txn_uid:
            return e
    return None


def _find_travel_by_txn_uid(txn_uid, status=None):
    travels = _read_json_file(TRAVELS_DB_PATH)
    for t in travels:
        if t.get('txn_uid') == txn_uid or t.get('offline_txn_uid') == txn_uid:
            if status is None or t.get('status') == status:
                return t
    return None


def get_gate_bootstrap(device_id=None, gate_type=None, station_id=None):
    """Return cached data needed for offline gate decisions."""
    users = _read_json_file(USERS_DB_PATH)
    fingerprints = _read_json_file(FINGERPRINTS_DB_PATH)
    wallets = _read_json_file(WALLETS_DB_PATH)
    travels = _read_json_file(TRAVELS_DB_PATH)
    stations = get_all_stations()
    fares = _read_json_file(FARES_DB_PATH)

    wallet_by_user = {w.get('user_id'): w for w in wallets if isinstance(w, dict)}
    active_by_user = {}
    for t in travels:
        if t.get('status') == 'IN_PROGRESS' and t.get('user_id'):
            # latest wins
            active_by_user[t.get('user_id')] = t

    fp_map = []
    for fp in fingerprints:
        if not isinstance(fp, dict):
            continue
        fid = fp.get('fingerprint_id')
        uid = _resolve_fp_user_id(fp)
        if fid is None or not uid:
            continue
        user = None
        for u in users:
            if str(u.get('id')) == str(uid):
                user = u
                break
        if not user or user.get('status') != 'active':
            continue
        w = wallet_by_user.get(uid, {})
        active = active_by_user.get(uid)
        fp_map.append({
            'fingerprint_id': int(fid) if str(fid).isdigit() else fid,
            'user_id': uid,
            'name': user.get('name'),
            'balance': float((w or {}).get('balance', 0) or 0),
            'wallet_active': bool(w.get('is_active', False)) if w else False,
            'has_active_travel': bool(active),
            'active_from_station_id': (active or {}).get('from_station_id'),
            'active_from_station': (active or {}).get('from_station'),
            'active_entry_time': (active or {}).get('entry_time'),
            'active_travel_id': (active or {}).get('id'),
        })

    return {
        'success': True,
        'server_time': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        'device_id': device_id,
        'gate_type': gate_type,
        'station_id': station_id,
        'min_balance': 10,
        'stations': stations,
        'fares': fares,
        'fingerprints': fp_map,
    }


def apply_offline_gate_event(event):
    """Apply a single offline gate event idempotently. Returns dict result."""
    if not isinstance(event, dict):
        return {'success': False, 'message': 'Invalid event'}
    txn_uid = event.get('txn_uid') or event.get('event_id')
    if not txn_uid:
        return {'success': False, 'message': 'txn_uid required'}

    existing = get_offline_gate_event_by_uid(txn_uid)
    if existing:
        return {'success': True, 'duplicate': True, 'txn_uid': txn_uid, 'message': 'Already synced'}

    events = _read_json_file(OFFLINE_GATE_EVENTS_DB_PATH)
    if not isinstance(events, list):
        events = []

    action = (event.get('action') or '').upper()
    gate_type = (event.get('gate_type') or action or '').upper()
    device_id = event.get('device_id') or event.get('gate_id') or 'UNKNOWN_DEVICE'
    gate_id = event.get('gate_id') or device_id
    user_id = event.get('user_id')
    fingerprint_id = event.get('fingerprint_id')
    station_id = event.get('station_id')
    station_name = event.get('station_name') or ''
    ts_raw = event.get('timestamp') or event.get('time') or ''
    ts = ts_raw or datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    # ESP8266 offline mode may send boot-relative timestamps (no RTC). Use server receive time but keep raw.
    device_ts_raw = None
    if isinstance(ts, str) and ts.startswith('1970-01-01 00:00:00+ms'):
        device_ts_raw = ts
        ts = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    amount = event.get('amount')
    fare = event.get('fare')

    # resolve user
    user = get_user_by_id(user_id) if user_id else None
    if not user and fingerprint_id is not None:
        user = get_user_by_fingerprint(fingerprint_id)
        if user:
            user_id = user.get('id')
    if not user:
        rec = {'txn_uid': txn_uid, 'status': 'rejected', 'reason': 'user_not_found', 'event': event, 'received_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
        events.append(rec); _write_json_file(OFFLINE_GATE_EVENTS_DB_PATH, events)
        return {'success': False, 'duplicate': False, 'txn_uid': txn_uid, 'message': 'User not found'}

    # resolve station name
    if station_id is not None and not station_name:
        st = get_station_by_id(station_id)
        if st:
            station_name = st.get('name', '')
    if station_name and station_id is None:
        st = get_station_by_name(station_name)
        if st:
            station_id = st.get('id')

    applied = {'applied': False, 'action': action}

    if action == 'ENTRY':
        # idempotent: if travel with this txn_uid exists, skip
        if _find_travel_by_txn_uid(txn_uid):
            applied = {'applied': False, 'duplicate': True, 'action': action}
        else:
            active = get_active_travel(user_id)
            if active:
                # already has active travel; record as duplicate/conflict but don't double-create
                applied = {'applied': False, 'action': action, 'note': 'active_travel_exists'}
            else:
                travels = _read_json_file(TRAVELS_DB_PATH)
                travel = {
                    'id': len(travels) + 1 if travels else 1,
                    'user_id': user_id,
                    'from_station': station_name or 'Unknown',
                    'to_station': None,
                    'from_station_id': station_id,
                    'to_station_id': None,
                    'entry_time': ts,
                    'exit_time': None,
                    'fare': None,
                    'status': 'IN_PROGRESS',
                    'txn_uid': txn_uid,
                    'offline': True,
                    'device_id': device_id,
                    'gate_id': gate_id,
                }
                travels.append(travel)
                _write_json_file(TRAVELS_DB_PATH, travels)
                add_log('INFO', f"OFFLINE ENTRY SYNC: {user.get('name')} at {station_name} device={device_id} txn={txn_uid}", device_id)
                applied = {'applied': True, 'action': action, 'travel_id': travel['id']}

    elif action == 'EXIT':
        if _find_travel_by_txn_uid(txn_uid):
            applied = {'applied': False, 'duplicate': True, 'action': action}
        else:
            # find active travel for user (prefer one matching from context) or latest in-progress
            active = get_active_travel(user_id)
            if not active:
                # maybe already completed; mark as conflict
                rec = {'txn_uid': txn_uid, 'status': 'conflict', 'reason': 'no_active_travel', 'event': event, 'received_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
                events.append(rec); _write_json_file(OFFLINE_GATE_EVENTS_DB_PATH, events)
                add_log('WARN', f"OFFLINE EXIT SYNC CONFLICT: no active travel user={user_id} txn={txn_uid}", device_id)
                return {'success': False, 'duplicate': False, 'txn_uid': txn_uid, 'message': 'No active travel for offline exit'}
            # compute fare if missing
            fare_val = fare if fare is not None else amount
            if fare_val is None:
                try:
                    fare_val = get_fare(active.get('from_station_id'), station_id)
                except Exception:
                    fare_val = 0
            try:
                fare_val = float(fare_val or 0)
            except Exception:
                fare_val = 0.0
            # debit wallet (idempotent by txn_uid on transaction)
            wallet = get_wallet(user_id)
            if wallet:
                new_bal = float(wallet.get('balance', 0)) - fare_val
                update_wallet_balance(user_id, new_bal)
            add_transaction(user_id, fare_val, 'DEBIT', f"Offline Ticket {active.get('from_station','?')} -> {station_name or '?'}", meta={'offline': True, 'device_id': device_id, 'gate_id': gate_id, 'txn_uid': txn_uid}, when=ts, txn_uid=txn_uid)
            # complete travel
            travels = _read_json_file(TRAVELS_DB_PATH)
            done = False
            for i, t in enumerate(travels):
                if t.get('id') == active.get('id'):
                    travels[i]['to_station'] = station_name or travels[i].get('to_station')
                    travels[i]['to_station_id'] = station_id
                    travels[i]['exit_time'] = ts
                    travels[i]['fare'] = fare_val
                    travels[i]['status'] = 'COMPLETED'
                    travels[i]['offline_exit_txn_uid'] = txn_uid
                    travels[i]['offline'] = True
                    travels[i]['exit_device_id'] = device_id
                    travels[i]['exit_gate_id'] = gate_id
                    done = True
                    break
            if done:
                _write_json_file(TRAVELS_DB_PATH, travels)
            add_log('INFO', f"OFFLINE EXIT SYNC: {user.get('name')} {active.get('from_station')}->{station_name} fare={fare_val} device={device_id} txn={txn_uid}", device_id)
            applied = {'applied': True, 'action': action, 'fare': fare_val, 'travel_id': active.get('id')}
    else:
        rec = {'txn_uid': txn_uid, 'status': 'rejected', 'reason': 'unknown_action', 'event': event, 'received_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
        events.append(rec); _write_json_file(OFFLINE_GATE_EVENTS_DB_PATH, events)
        return {'success': False, 'duplicate': False, 'txn_uid': txn_uid, 'message': 'Unknown action'}

    rec = {
        'txn_uid': txn_uid,
        'status': 'applied' if applied.get('applied') else ('duplicate' if applied.get('duplicate') or applied.get('note') else 'recorded'),
        'action': action,
        'user_id': user_id,
        'fingerprint_id': fingerprint_id,
        'gate_id': gate_id,
        'device_id': device_id,
        'station_id': station_id,
        'station_name': station_name,
        'timestamp': ts,
        'device_timestamp_raw': device_ts_raw,
        'fare': fare_val if action == 'EXIT' else None,
        'received_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        'applied': bool(applied.get('applied')),
    }
    events.append(rec)
    _write_json_file(OFFLINE_GATE_EVENTS_DB_PATH, events)
    return {'success': True, 'duplicate': not applied.get('applied') and (applied.get('duplicate') or applied.get('note') == 'active_travel_exists'), 'txn_uid': txn_uid, 'applied': applied.get('applied', False)}


def apply_offline_gate_events(events):
    results = []
    for ev in (events or []):
        try:
            results.append(apply_offline_gate_event(ev))
        except Exception as e:
            results.append({'success': False, 'txn_uid': (ev or {}).get('txn_uid'), 'message': str(e)})
    return results

# CONCESSION MANAGEMENT
# ============================================================================

def _parse_dob(dob_str):
    try:
        return datetime.strptime((dob_str or '').strip(), '%Y-%m-%d').date()
    except Exception:
        return None


def calculate_age(dob_str, on_date=None):
    dob = _parse_dob(dob_str)
    if not dob:
        return None
    today = on_date or datetime.now().date()
    years = today.year - dob.year - ((today.month, today.day) < (dob.month, dob.day))
    return years


def _concession_validity_days(category):
    if (category or '').upper() == 'STUDENT':
        return CONCESSION_VALIDITY_DAYS_STUDENT
    return CONCESSION_VALIDITY_DAYS_SENIOR


def _concession_discount_percent(category):
    if (category or '').upper() == 'STUDENT':
        return STUDENT_DISCOUNT_PERCENT
    return SENIOR_DISCOUNT_PERCENT


def _normalize_concession_status(rec):
    """Return record with effective status (auto-expire if past validity)."""
    if not rec:
        return rec
    rec = dict(rec)
    status = (rec.get('status') or '').upper()
    valid_until = rec.get('valid_until')
    if status == 'APPROVED' and valid_until:
        try:
            exp = datetime.strptime(valid_until, '%Y-%m-%d').date()
            if datetime.now().date() > exp:
                rec['status'] = 'EXPIRED'
        except Exception:
            pass
    return rec


def get_concessions(user_id=None):
    recs = _read_json_file(CONCESSIONS_DB_PATH)
    if not isinstance(recs, list):
        recs = []
    out = []
    for r in recs:
        rr = _normalize_concession_status(r)
        if user_id is None or str(rr.get('user_id')) == str(user_id):
            out.append(rr)
    # persist auto-expired statuses
    if out:
        changed = False
        by_id = {str(r.get('id')): r for r in out}
        for i, r in enumerate(recs):
            nr = by_id.get(str(r.get('id')))
            if nr and nr.get('status') != r.get('status'):
                recs[i]['status'] = nr['status']
                recs[i]['updated_at'] = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
                changed = True
        if changed:
            _write_json_file(CONCESSIONS_DB_PATH, recs)
    out.sort(key=lambda x: x.get('applied_at') or '', reverse=True)
    return out


def get_concession_by_id(concession_id):
    for r in get_concessions():
        if str(r.get('id')) == str(concession_id):
            return r
    return None


def get_user_concession(user_id):
    """Most recent concession application for a user."""
    recs = get_concessions(user_id=user_id)
    return recs[0] if recs else None


def get_active_concession_for_user(user_id):
    """Approved, non-expired concession for fare discount (or None)."""
    rec = get_user_concession(user_id)
    if not rec:
        return None
    rec = _normalize_concession_status(rec)
    if rec.get('status') != 'APPROVED':
        return None
    # validate age/category still makes sense
    dob = rec.get('dob')
    age = calculate_age(dob) if dob else rec.get('age')
    if age is None:
        return None
    cat = (rec.get('category') or '').upper()
    if cat == 'STUDENT':
        if age < STUDENT_MIN_AGE or age > STUDENT_MAX_AGE:
            return None
    elif cat == 'SENIOR':
        gender = (rec.get('gender') or '').lower()
        min_age = SENIOR_FEMALE_MIN_AGE if gender == 'female' else SENIOR_MALE_MIN_AGE
        if age < min_age:
            return None
    else:
        return None
    # expiry
    valid_until = rec.get('valid_until')
    if valid_until:
        try:
            if datetime.now().date() > datetime.strptime(valid_until, '%Y-%m-%d').date():
                return None
        except Exception:
            return None
    return rec


def user_has_blocking_concession(user_id):
    """True if user already has a pending/approved (non-expired) concession."""
    rec = get_user_concession(user_id)
    if not rec:
        return False
    status = (rec.get('status') or '').upper()
    if status in ('PENDING',):
        return True
    if status == 'APPROVED':
        # approved but expired can reapply
        r = _normalize_concession_status(rec)
        return r.get('status') == 'APPROVED'
    return False


def save_concession_document(file_storage, prefix):
    """Save uploaded document to concession_docs and return filename."""
    if not file_storage or not getattr(file_storage, 'filename', ''):
        return None
    os.makedirs(CONCESSION_DOCS_DIR, exist_ok=True)
    orig = os.path.basename(file_storage.filename)
    ext = os.path.splitext(orig)[1].lower()
    if ext not in ('.jpg', '.jpeg', '.png', '.pdf'):
        ext = '.bin' if ext else '.dat'
    safe = re.sub(r'[^A-Za-z0-9._-]', '_', os.path.splitext(orig)[0])[:40] or 'doc'
    fname = f"{prefix}_{int(time.time())}_{secrets.token_hex(4)}_{safe}{ext}"
    fpath = os.path.join(CONCESSION_DOCS_DIR, fname)
    file_storage.save(fpath)
    return fname


def create_concession_application(user_id, data, files=None):
    """Create a new concession application. Returns (record, error)."""
    files = files or {}
    category = (data.get('category') or '').upper().strip()
    if category not in ('STUDENT', 'SENIOR'):
        return None, 'Invalid concession category.'

    existing = get_user_concession(user_id)
    if existing:
        st = (existing.get('status') or '').upper()
        if st == 'PENDING':
            return None, 'You already have a pending concession application.'
        if st == 'APPROVED':
            return None, 'You already have an approved concession. Renew or wait for expiry.'

    full_name = (data.get('full_name') or '').strip()
    dob = (data.get('dob') or '').strip()
    if not full_name or not dob:
        return None, 'Full name and date of birth are required.'
    age = calculate_age(dob)
    if age is None:
        return None, 'Invalid date of birth.'
    if age < 0 or age > 120:
        return None, 'Invalid date of birth.'

    rec = {
        'id': secrets.token_hex(8),
        'user_id': str(user_id),
        'category': category,
        'full_name': full_name,
        'dob': dob,
        'age': age,
        'gender': (data.get('gender') or '').strip().lower(),
        'discount_percent': _concession_discount_percent(category),
        'status': 'PENDING',
        'applied_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        'updated_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        'reviewed_at': None,
        'reviewed_by': None,
        'valid_from': None,
        'valid_until': None,
        'remarks': '',
    }

    if category == 'STUDENT':
        if age < STUDENT_MIN_AGE or age > STUDENT_MAX_AGE:
            return None, f'Student concession is available for age {STUDENT_MIN_AGE}-{STUDENT_MAX_AGE} years only.'
        rec['college_name'] = (data.get('college_name') or '').strip()
        rec['student_id_number'] = (data.get('student_id_number') or '').strip()
        rec['course'] = (data.get('course') or '').strip()
        rec['academic_year'] = (data.get('academic_year') or '').strip()
        for field, label in [('college_name','College/School name'),('student_id_number','Student ID'),('course','Course'),('academic_year','Academic year')]:
            if not rec[field]:
                return None, f'{label} is required for student concession.'
        id_doc = save_concession_document(files.get('student_id_card'), f"{user_id}_student_id")
        bonafide = save_concession_document(files.get('bonafide_certificate'), f"{user_id}_bonafide")
        if not id_doc or not bonafide:
            return None, 'Student ID card and current bonafide certificate uploads are required.'
        rec['student_id_card_file'] = id_doc
        rec['bonafide_file'] = bonafide

    else:  # SENIOR
        gender = rec['gender']
        if gender not in ('male', 'female', 'other'):
            return None, 'Gender is required for senior citizen concession.'
        min_age = SENIOR_FEMALE_MIN_AGE if gender == 'female' else SENIOR_MALE_MIN_AGE
        if age < min_age:
            label = 'Women' if gender == 'female' else 'Men'
            return None, f'Senior concession eligibility: {label} aged {min_age}+.'
        rec['govt_id_type'] = (data.get('govt_id_type') or '').strip()
        rec['govt_id_number'] = (data.get('govt_id_number') or '').strip()
        if not rec['govt_id_type'] or not rec['govt_id_number']:
            return None, 'Government ID type and ID number are required.'
        age_proof = save_concession_document(files.get('age_proof'), f"{user_id}_ageproof")
        if not age_proof:
            return None, 'Age-proof document upload is required.'
        rec['age_proof_file'] = age_proof

    recs = _read_json_file(CONCESSIONS_DB_PATH)
    if not isinstance(recs, list):
        recs = []
    # remove old rejected/expired/revoked record for same user
    recs = [r for r in recs if not (str(r.get('user_id')) == str(user_id) and (r.get('status') or '').upper() in ('REJECTED','EXPIRED','REVOKED'))]
    recs.append(rec)
    _write_json_file(CONCESSIONS_DB_PATH, recs)
    return rec, None


def review_concession(concession_id, action, reviewer='operator', remarks=''):
    """Approve/reject/revoke/renew a concession."""
    action = (action or '').upper().strip()
    recs = _read_json_file(CONCESSIONS_DB_PATH)
    if not isinstance(recs, list):
        recs = []
    now = datetime.now()
    now_str = now.strftime('%Y-%m-%d %H:%M:%S')
    for i, r in enumerate(recs):
        if str(r.get('id')) != str(concession_id):
            continue
        status = (r.get('status') or '').upper()
        if action == 'APPROVE':
            if status != 'PENDING':
                return None, 'Only pending applications can be approved.'
            r['status'] = 'APPROVED'
            r['valid_from'] = now.date().isoformat()
            days = _concession_validity_days(r.get('category'))
            r['valid_until'] = (now.date() + __import__('datetime').timedelta(days=days)).isoformat()
        elif action == 'REJECT':
            if status != 'PENDING':
                return None, 'Only pending applications can be rejected.'
            r['status'] = 'REJECTED'
        elif action == 'REVOKE':
            if status not in ('APPROVED', 'PENDING'):
                return None, 'Only approved or pending applications can be revoked.'
            r['status'] = 'REVOKED'
        elif action == 'RENEW':
            if status not in ('APPROVED', 'EXPIRED'):
                return None, 'Only approved or expired applications can be renewed.'
            r['status'] = 'APPROVED'
            r['valid_from'] = now.date().isoformat()
            days = _concession_validity_days(r.get('category'))
            r['valid_until'] = (now.date() + __import__('datetime').timedelta(days=days)).isoformat()
        else:
            return None, 'Invalid action.'
        r['reviewed_at'] = now_str
        r['reviewed_by'] = reviewer
        r['remarks'] = (remarks or '').strip()
        r['updated_at'] = now_str
        if r.get('dob'):
            age = calculate_age(r['dob'])
            if age is not None:
                r['age'] = age
        recs[i] = r
        _write_json_file(CONCESSIONS_DB_PATH, recs)
        return _normalize_concession_status(r), None
    return None, 'Concession application not found.'



if __name__ == '__main__':
    """
    Initialize database when run directly
    Usage: python json_db.py
    """
    init_db()

