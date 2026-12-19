import os
import sys
import json
import random
import re
import secrets
import threading
import time
import csv
import io
from datetime import datetime, timedelta
from dotenv import load_dotenv

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from flask import Flask, render_template, request, redirect, url_for, session, jsonify, flash, send_file
from werkzeug.security import generate_password_hash, check_password_hash
from flask_mail import Mail, Message

import json_db as db
import services as svc
import i18n
import payment_service

load_dotenv(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), '.env'))

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TEMPLATE_DIR = os.path.join(BASE_DIR, 'templates')
STATIC_DIR = os.path.join(BASE_DIR, 'static')

app = Flask(__name__, template_folder=TEMPLATE_DIR, static_folder=STATIC_DIR)

@app.before_request
def _set_lang_from_request():
    lang = request.args.get('lang')
    if lang in i18n.SUPPORTED_LANGS:
        session['lang'] = lang

@app.route('/set-language/<lang>')
def set_language(lang):
    if lang in i18n.SUPPORTED_LANGS:
        session['lang'] = lang
    nxt = request.args.get('next') or request.referrer or url_for('login')
    if not isinstance(nxt, str) or not nxt.startswith('/'):
        nxt = url_for('login')
    return redirect(nxt)

@app.context_processor
def _inject_i18n():
    lang = i18n.get_lang()
    station_map = i18n.STATION_NAMES.get(lang, {})
    def station_name(name):
        if not name: return name
        return station_map.get(str(name), station_map.get(str(name).strip(), name))
    return {
        't': i18n.T.get(lang, i18n.T['en']),
        'current_lang': lang,
        'lang_names': i18n.LANG_NAMES,
        'supported_langs': i18n.SUPPORTED_LANGS,
        'station_name': station_name,
        'station_names_map': station_map
    }

MINIMUM_BALANCE = 50.0
DEFAULT_OP_USER = 'operator'
DEFAULT_OP_PASS = 'operator123'

CONFIG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'config.json')
# Load optional .env (simple KEY=VALUE) so SMTP can be configured without code edits.
_env_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '.env')
try:
    if os.path.exists(_env_path):
        with open(_env_path, 'r', encoding='utf-8') as _ef:
            for _line in _ef:
                _line = _line.strip()
                if not _line or _line.startswith('#') or '=' not in _line:
                    continue
                _k, _v = _line.split('=', 1)
                _k = _k.strip(); _v = _v.strip().strip('"').strip("'")
                if _k and _k not in os.environ:
                    os.environ[_k] = _v
except Exception:
    pass

try:
    with open(CONFIG_PATH, 'r') as f:
        params = json.load(f).get('param', {})
except (FileNotFoundError, json.JSONDecodeError):
    params = {}

def _cfg(*keys, default=''):
    for k in keys:
        v = params.get(k)
        if v not in (None, ''):
            return v
        v = os.environ.get(k)
        if v not in (None, ''):
            return v
        # also support common env names
        v = os.environ.get(k.upper().replace('-', '_'))
        if v not in (None, ''):
            return v
    return default

# Sessions are signed with SECRET_KEY. It is generated per run when not set
# explicitly, which keeps sessions working locally without shipping a fixed
# signing key in source control. Set it in config.json (or the environment) to
# keep sessions valid across restarts.
_secret = _cfg('secret-key', 'SECRET_KEY', default='') or os.environ.get('SECRET_KEY')
if not _secret:
    _secret = secrets.token_hex(32)
app.secret_key = _secret

_mail_server = _cfg('MAIL_SERVER', 'mail_server', default='smtp.gmail.com')
_mail_port = int(_cfg('MAIL_PORT', 'mail_port', default='587') or 587)
_mail_user = _cfg('gmail-user', 'MAIL_USERNAME', 'mail_username', default='').strip()
_mail_pass = _cfg('gmail-password', 'MAIL_PASSWORD', 'mail_password', default='').strip()
# Gmail app passwords are often copied with spaces; normalize for Gmail.
if 'gmail' in _mail_server.lower():
    _mail_pass = _mail_pass.replace(' ', '')
_mail_tls = str(_cfg('MAIL_USE_TLS', 'mail_use_tls', default='true')).lower() not in ('0','false','no')
_mail_ssl = str(_cfg('MAIL_USE_SSL', 'mail_use_ssl', default='false')).lower() in ('1','true','yes')
if _mail_ssl:
    _mail_tls = False
app.config.update({
    'MAIL_SERVER': _mail_server,
    'MAIL_PORT': _mail_port,
    'MAIL_USERNAME': _mail_user,
    'MAIL_PASSWORD': _mail_pass,
    'MAIL_USE_TLS': _mail_tls,
    'MAIL_USE_SSL': _mail_ssl,
    'MAIL_DEFAULT_SENDER': _cfg('MAIL_DEFAULT_SENDER', 'mail_default_sender', default=_mail_user or 'no-reply@abrfds.local'),
    'MAIL_SUPPRESS_SEND': False,
})

mail = Mail(app)
MAIL_CONFIGURED = bool(app.config.get('MAIL_USERNAME') and app.config.get('MAIL_PASSWORD'))
OTP_EXPIRY_SECONDS = 300

ENROLL_SESSION_TIMEOUT = 300
_ENROLL_LOCK = threading.RLock()


def _runtime_db_file(name):
    return os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'database', name))


def _enroll_session_dir():
    path = _runtime_db_file('enroll_sessions')
    os.makedirs(path, exist_ok=True)
    return path


def _valid_enroll_token(token):
    return bool(token) and bool(re.fullmatch(r'[A-Za-z0-9_-]{8,64}', str(token)))


def _enroll_session_path(kind, token):
    if not _valid_enroll_token(token):
        return None
    return os.path.join(_enroll_session_dir(), '%s_%s.json' % (kind, token))


def _write_enroll_session(kind, token, data):
    path = _enroll_session_path(kind, token)
    if not path:
        raise ValueError('Invalid enrollment token')
    payload = dict(data or {})
    payload.update({
        'token': str(token),
        'kind': kind,
        'enrollment_active': True,
        'timestamp': float(payload.get('timestamp') or time.time()),
    })
    with _ENROLL_LOCK:
        tmp = path + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(payload, f)
        os.replace(tmp, path)
    return payload


def _read_enroll_session(kind, token):
    path = _enroll_session_path(kind, token)
    if not path or not os.path.exists(path):
        return None
    try:
        with open(path, 'r', encoding='utf-8') as f:
            return json.load(f)
    except Exception:
        return None


def _delete_enroll_session(kind, token):
    path = _enroll_session_path(kind, token)
    if not path:
        return
    try:
        with _ENROLL_LOCK:
            if os.path.exists(path):
                os.remove(path)
    except Exception:
        pass


def _list_enroll_sessions(kind):
    sessions = []
    with _ENROLL_LOCK:
        names = sorted(os.listdir(_enroll_session_dir()))
        for name in names:
            if not name.startswith(kind + '_') or not name.endswith('.json'):
                continue
            if '_result_' in name:
                continue
            token = name[len(kind) + 1:-5]
            if not _valid_enroll_token(token):
                continue
            data = _read_enroll_session(kind, token)
            if not data:
                continue
            age = time.time() - float(data.get('timestamp') or 0)
            if not data.get('enrollment_active') or age > ENROLL_SESSION_TIMEOUT:
                _delete_enroll_session(kind, token)
                continue
            sessions.append(data)
    sessions.sort(key=lambda s: float(s.get('timestamp') or 0))
    return sessions


def _resolve_enroll_session(kind, token=None, email=None):
    if token:
        session = _read_enroll_session(kind, token)
        if not session or not session.get('enrollment_active'):
            return None, 'Enrollment session expired or invalid. Please click Register again.'
        if time.time() - float(session.get('timestamp') or 0) > ENROLL_SESSION_TIMEOUT:
            _delete_enroll_session(kind, token)
            return None, 'Enrollment session expired. Please click Register again.'
        if email and (session.get('email') or '').strip().lower() != email.strip().lower():
            return None, 'Email mismatch for active enrollment.'
        return session, None

    sessions = _list_enroll_sessions(kind)
    if email:
        sessions = [s for s in sessions
                    if (s.get('email') or '').strip().lower() == email.strip().lower()]
    if not sessions:
        return None, 'No active enrollment. Please click Register again.'
    if len(sessions) > 1:
        return None, 'Multiple enrollments are pending. Complete one registration at a time.'
    return sessions[0], None


def _write_enroll_result(kind, token, payload, legacy_path):
    data = dict(payload or {})
    data['token'] = token
    data['timestamp'] = data.get('timestamp', time.time())
    result_dir = _enroll_session_dir()
    with _ENROLL_LOCK:
        if _valid_enroll_token(token):
            tmp = os.path.join(result_dir, '%s_result_%s.json.tmp' % (kind, token))
            final = os.path.join(result_dir, '%s_result_%s.json' % (kind, token))
            with open(tmp, 'w', encoding='utf-8') as f:
                json.dump(data, f)
            os.replace(tmp, final)
        tmp = legacy_path + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(data, f)
        os.replace(tmp, legacy_path)


def _read_enroll_result(kind, token, legacy_path):
    with _ENROLL_LOCK:
        if _valid_enroll_token(token):
            path = os.path.join(_enroll_session_dir(), '%s_result_%s.json' % (kind, token))
            if os.path.exists(path):
                with open(path, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                os.remove(path)
                if os.path.exists(legacy_path):
                    try:
                        with open(legacy_path, 'r', encoding='utf-8') as f:
                            legacy = json.load(f)
                        if str(legacy.get('token')) == str(token):
                            os.remove(legacy_path)
                    except Exception:
                        pass
                return data
            return None
        if os.path.exists(legacy_path):
            with open(legacy_path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            os.remove(legacy_path)
            return data
    return None


def _request_enroll_token():
    return secrets.token_hex(16)


def _write_enroll_pending(kind, token, data, legacy_path):
    session = _write_enroll_session(kind, token, data)
    os.makedirs(os.path.dirname(legacy_path), exist_ok=True)
    with _ENROLL_LOCK:
        tmp = legacy_path + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(session, f)
        os.replace(tmp, legacy_path)
    return session


def _clear_enroll_pending(kind, token, legacy_path):
    _delete_enroll_session(kind, token)
    with _ENROLL_LOCK:
        if not os.path.exists(legacy_path):
            return
        try:
            with open(legacy_path, 'r', encoding='utf-8') as f:
                pending = json.load(f)
            if pending.get('token') != token:
                return
        except Exception:
            pass
        try:
            os.remove(legacy_path)
        except Exception:
            pass


def _clear_enroll_result(kind, token, legacy_path):
    with _ENROLL_LOCK:
        if _valid_enroll_token(token):
            path = os.path.join(_enroll_session_dir(), '%s_result_%s.json' % (kind, token))
            try:
                if os.path.exists(path):
                    os.remove(path)
            except Exception:
                pass
        if not os.path.exists(legacy_path):
            return
        if token:
            try:
                with open(legacy_path, 'r', encoding='utf-8') as f:
                    result = json.load(f)
                if str(result.get('token')) != str(token):
                    return
            except Exception:
                pass
        try:
            os.remove(legacy_path)
        except Exception:
            pass


def _next_available_fingerprint_id():
    with _ENROLL_LOCK:
        used = []
        for fp in db.get_all_fingerprints() or []:
            try:
                used.append(int(fp['fingerprint_id']))
            except (TypeError, ValueError):
                pass
        for session in _list_enroll_sessions('fingerprint'):
            try:
                used.append(int(session['assigned_fingerprint_id']))
            except (KeyError, TypeError, ValueError):
                pass
        return max(used) + 1 if used else 1


@app.before_request
def initialize():
    if not hasattr(app, 'db_initialized'):
        db.init_db()
        app.db_initialized = True


def _generate_otp():
    return ''.join([str(random.randint(0, 9)) for _ in range(6)])


# Single practical email pattern: one @, no spaces, a dotted domain with a
# 2+ character TLD. Deliberately not RFC 5322 -- the full grammar accepts
# addresses that real mail providers reject.
_EMAIL_RE = re.compile(
    r'^[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}$'
)


def is_valid_email(email):
    ok, _ = validate_email(email)
    return ok


def validate_email(email):
    """Validate an email address. Returns (is_valid, error_message)."""
    email = (email or '').strip()

    if not email:
        return False, 'Email is required.'

    if len(email) > 254:
        return False, 'Email address is too long.'

    if not _EMAIL_RE.match(email):
        return False, 'Please enter a valid email address (e.g. name@example.com).'

    if '..' in email:
        return False, 'Please enter a valid email address (e.g. name@example.com).'

    local_part = email.split('@')[0]
    if local_part.startswith('.') or local_part.endswith('.') or '..' in local_part:
        return False, 'Please enter a valid email address (e.g. name@example.com).'

    return True, None


def validate_mobile(mobile):
    """Validate an Indian mobile number: exactly 10 digits starting 6-9."""
    mobile = (mobile or '').strip()

    if not mobile:
        return False, 'Mobile number is required.'

    # Reject anything that is not purely digits, so '98abc12345' or a number
    # carrying spaces/dashes is caught instead of silently truncated.
    if not re.fullmatch(r'\d{10}', mobile):
        return False, 'Mobile number must be exactly 10 digits.'

    if not re.match(r'^[6-9]', mobile):
        return False, 'Mobile number must start with 6, 7, 8 or 9.'

    return True, None


def _mail_status():
    return {
        'configured': MAIL_CONFIGURED,
        'server': app.config.get('MAIL_SERVER'),
        'port': app.config.get('MAIL_PORT'),
        'username_set': bool(app.config.get('MAIL_USERNAME')),
        'password_set': bool(app.config.get('MAIL_PASSWORD')),
        'use_tls': app.config.get('MAIL_USE_TLS'),
        'use_ssl': app.config.get('MAIL_USE_SSL'),
        'sender': app.config.get('MAIL_DEFAULT_SENDER'),
    }

def _send_otp_email(to_email, otp, user_name='Passenger'):
    if not MAIL_CONFIGURED:
        app.logger.warning('SMTP not configured (MAIL_USERNAME/MAIL_PASSWORD missing). OTP email not sent. Status=%s', _mail_status())
        return False, 'SMTP not configured'
    try:
        lang = i18n.get_lang()
        msg = Message(
            subject=i18n.tr('otp_email_subject'),
            recipients=[to_email],
            html=render_template(
                'otp_email.html',
                otp=otp,
                user_name=user_name,
                expiry_minutes=OTP_EXPIRY_SECONDS // 60,
                t=i18n.T.get(lang, i18n.T['en']),
                current_lang=lang
            )
        )
        mail.send(msg)
        return True, None
    except Exception as exc:
        # Swallowing this made a dead SMTP config look identical to a working
        # one from the browser: the page just said "failed to send". Log the
        # real reason so the cause is visible in the server console.
        app.logger.exception('OTP email to %s failed: %s', to_email, exc)
        return False, str(exc)


# ==========================================================================
# PASSENGER PORTAL
# ==========================================================================
@app.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    if 'operator_id' in session:
        return redirect(url_for('operator_dashboard'))
    return render_template('login.html', mail_configured=MAIL_CONFIGURED)


@app.route('/login', methods=['GET'])
def login():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    session.pop('otp_value', None)
    session.pop('otp_email', None)
    session.pop('otp_expiry', None)
    return render_template('login.html', mail_configured=MAIL_CONFIGURED)


@app.route('/send-otp', methods=['POST'])
def send_otp():
    data = request.get_json(silent=True) or request.form
    email = (data.get('email') or '').strip().lower()
    is_registration = data.get('registration', False)

    if not email:
        return jsonify({'success': False, 'message': 'Email is required.'}), 400

    ok, err = validate_email(email)
    if not ok:
        return jsonify({'success': False, 'message': err}), 400

    # For registration, check if user exists and inform user
    if not is_registration:
        user = db.get_user_by_email(email)
        # A placeholder is a half-finished signup, not a real account: it has
        # the sentinel mobile and no profile yet. Sending a login OTP would drop
        # the passenger onto a dashboard showing mobile 0000000000, so treat it
        # as "not registered" and send them to complete signup instead.
        if not user or db.is_placeholder_user(user):
            return jsonify({'success': False, 'message': 'No account found with this email. Please register first.'}), 404
        user_name = user['name'] if user else 'Passenger'
    else:
        # For registration, check if email already exists
        existing_user = db.get_user_by_email(email)
        # A placeholder row is created by the thumb-enrollment step, which runs
        # before this form is ever submitted. It must not block its own signup.
        if existing_user and not db.is_placeholder_user(existing_user):
            return jsonify({
                'success': False, 
                'message': 'Email already registered. Please login.',
                'user_exists': True
            }), 400
        user_name = 'Passenger'

    otp = _generate_otp()
    
    if is_registration:
        session['reg_otp_value'] = otp
        session['reg_email'] = email
        session['reg_otp_expiry'] = time.time() + OTP_EXPIRY_SECONDS
    else:
        session['otp_value'] = otp
        session['otp_email'] = email
        session['otp_expiry'] = time.time() + OTP_EXPIRY_SECONDS

    sent, send_err = _send_otp_email(email, otp, user_name)
    masked = email[0:2] + '***' + email[email.find('@'):] if '@' in email else email
    if sent:
        return jsonify({
            'success': True,
            'message': f'OTP sent to {email}.',
            'demo_otp': None,
            'masked_email': masked
        })

    # Demo fallback when SMTP not configured or delivery fails (keeps demo usable).
    reason = '' if not MAIL_CONFIGURED else ' (email delivery failed, demo OTP shown)'
    return jsonify({
        'success': True,
        'message': f'Demo OTP{reason}: {otp}',
        'demo_otp': otp,
        'masked_email': masked,
        'smtp_error': send_err if MAIL_CONFIGURED else None
    })


@app.route('/verify-otp', methods=['POST'])
def verify_otp():
    data = request.get_json(silent=True) or request.form
    email = (data.get('email') or '').strip().lower()
    otp_input = (data.get('otp') or '').strip()

    ok, err = validate_email(email)
    if not ok:
        return jsonify({'success': False, 'message': err}), 400

    session_otp = session.get('otp_value')
    session_email = session.get('otp_email')
    session_expiry = session.get('otp_expiry', 0)

    if not session_otp or not session_email:
        return jsonify({'success': False, 'message': 'OTP session expired. Please request a new OTP.'}), 400

    if session_email != email:
        session.pop('otp_value', None)
        session.pop('otp_email', None)
        return jsonify({'success': False, 'message': 'Email mismatch. Please request a new OTP.'}), 400

    if time.time() > session_expiry:
        session.pop('otp_value', None)
        session.pop('otp_email', None)
        session.pop('otp_expiry', None)
        return jsonify({'success': False, 'message': 'OTP has expired. Please request a new OTP.'}), 410

    if otp_input != session_otp:
        return jsonify({'success': False, 'message': 'Invalid OTP. Please try again.'}), 401

    user = db.get_user_by_email(email)
    if not user:
        return jsonify({'success': False, 'message': 'User not found.'}), 404

    session.pop('otp_value', None)
    session.pop('otp_email', None)
    session.pop('otp_expiry', None)

    session['user_id'] = user['id']
    session['user_name'] = user['name']

    # Report the wallet state on login so the page can warn the passenger
    # immediately instead of waiting until they touch the sensor.
    ok, balance = svc.wallet_has_min_balance(user['id'])
    low_balance = not ok
    message = 'Login successful!'
    if low_balance:
        message = f'Login successful, but your wallet balance is low (Rs.{balance:.2f}). Please recharge.'

    return jsonify({
        'success': True,
        'message': message,
        'redirect': url_for('dashboard'),
        'low_balance': low_balance,
        'balance': balance,
        'min_balance': svc.MINIMUM_BALANCE
    })


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        name = request.form.get('name', '').strip()
        email = request.form.get('email', '').strip().lower()
        mobile = request.form.get('mobile', '').strip()
        otp_input = request.form.get('otp', '').strip()
        fingerprint_enabled = request.form.get('fingerprint_enabled', 'true') == 'true'
        face_enabled = request.form.get('face_enabled', 'true') == 'true'
        fingerprint_added = request.form.get('fingerprint_added', 'false')
        fingerprint_id = request.form.get('fingerprint_id', '').strip()
        
        if not all([name, email, mobile]):
            flash(i18n.tr('err_all_fields'), 'error')
            return render_template('register.html')

        ok, err = validate_email(email)
        if not ok:
            flash(err, 'error')
            return render_template('register.html')

        ok, err = validate_mobile(mobile)
        if not ok:
            flash(err, 'error')
            return render_template('register.html')

        face_added = request.form.get('face_added', 'false')
        if fingerprint_enabled and fingerprint_added != 'true':
            flash(i18n.tr('err_add_fingerprint'), 'error')
            return render_template('register.html')

        # Ensure face is enrolled for this user before consuming OTP (only when face is required).
        _face_check_user = db.get_user_by_email(email)
        face_enrolled_db = bool(_face_check_user and db.get_face_by_user(_face_check_user['id']))
        if face_enabled:
            if face_added != 'true' and not face_enrolled_db:
                flash(i18n.tr('err_face_gate'), 'error')
                return render_template('register.html')
            if not face_enrolled_db:
                flash(i18n.tr('err_face_not_registered'), 'error')
                return render_template('register.html')

        if fingerprint_enabled:
            if not fingerprint_id:
                flash(i18n.tr('err_fp_missing'), 'error')
                return render_template('register.html')

            fingerprint_owner = db.get_user_by_fingerprint(fingerprint_id)
            if not fingerprint_owner or str(fingerprint_owner.get('id')) != str((_face_check_user or {}).get('id')):
                flash(i18n.tr('err_fp_mismatch'), 'error')
                return render_template('register.html')
        else:
            fingerprint_id = ''

        # Verify OTP BEFORE any account lookup or session grant. This block
        # used to sit below the existing-user branch, which meant a user
        # created as a placeholder by the thumb step could reach the
        # dashboard with no OTP ever checked.
        session_otp = session.get('reg_otp_value')
        session_email = session.get('reg_email')
        session_expiry = session.get('reg_otp_expiry', 0)
        
        if not session_otp or not session_email:
            flash(i18n.tr('err_send_otp_first'), 'error')
            return render_template('register.html')
        
        if session_email != email:
            flash(i18n.tr('err_email_mismatch'), 'error')
            return render_template('register.html')
        
        if time.time() > session_expiry:
            session.pop('reg_otp_value', None)
            session.pop('reg_email', None)
            session.pop('reg_otp_expiry', None)
            flash(i18n.tr('err_otp_expired'), 'error')
            return render_template('register.html')
        
        if otp_input != session_otp:
            flash(i18n.tr('err_otp_invalid'), 'error')
            return render_template('register.html')

        # OTP is proven. Consume it so it cannot be replayed.
        session.pop('reg_otp_value', None)
        session.pop('reg_email', None)
        session.pop('reg_otp_expiry', None)

        # Check if email already exists
        existing_user = db.get_user_by_email(email)
        if existing_user:
            # Only a placeholder may be completed here. A real account with
            # this email must not have its name/mobile overwritten or be
            # handed a logged-in session by a signup POST.
            if not db.is_placeholder_user(existing_user):
                flash(i18n.tr('err_email_exists'), 'error')
                return render_template('register.html')
            # The thumb-enrollment step runs BEFORE this form is submitted, and
            # it creates the user row as a placeholder (name derived from the
            # email, fingerprint_id null). So an "existing" user here is almost
            # always this same person mid-registration, not a duplicate. Finish
            # linking the details they just typed rather than silently throwing
            # away their real name and the fingerprint they just enrolled.
            if face_enabled and not db.get_face_by_user(existing_user['id']):
                flash(i18n.tr('err_face_not_registered'), 'error')
                return render_template('register.html')
            db.update_user_profile(existing_user['id'], name=name, mobile=mobile)

            if fingerprint_enabled and fingerprint_id:
                try:
                    db.enroll_fingerprint(existing_user['id'], fingerprint_id)
                except db.BiometricConflictError as e:
                    flash(str(e), 'error')
                    return render_template('register.html')
                db.add_log('INFO', f'Fingerprint linked to user on registration - user_id={existing_user["id"]} fingerprint_id={fingerprint_id}')

            session['user_id'] = existing_user['id']
            session['user_name'] = name
            if fingerprint_enabled:
                flash(i18n.tr('reg_success'), 'success')
            else:
                flash(i18n.tr('reg_success_face_only'), 'success')
            return redirect(url_for('dashboard'))
        
        # OTP verified, create user account
        import secrets
        temp_password = secrets.token_hex(16)
        hashed_pw = generate_password_hash(temp_password)
        
        try:
            user_id = db.add_user(name, email, mobile, hashed_pw, fingerprint_id if fingerprint_enabled else None)
        except db.BiometricConflictError as e:
            flash(str(e), 'error')
            return render_template('register.html')
        if user_id:
            # Store fingerprint ID in fingerprints database as well
            if fingerprint_enabled and fingerprint_id:
                try:
                    db.enroll_fingerprint(user_id, fingerprint_id)
                except db.BiometricConflictError as e:
                    flash(str(e), 'error')
                    return render_template('register.html')
            
            # Clear registration session data
            session.pop('reg_otp_value', None)
            session.pop('reg_email', None)
            session.pop('reg_otp_expiry', None)
            
            session['user_id'] = user_id
            session['user_name'] = name
            if fingerprint_enabled and fingerprint_id:
                flash(i18n.tr('reg_success_fp', fp_id=fingerprint_id, user_id=user_id), 'success')
            else:
                flash(i18n.tr('reg_success_face_only_id', user_id=user_id), 'success')
            return redirect(url_for('dashboard'))
        flash(i18n.tr('err_reg_failed'), 'error')
        return render_template('register.html')
    
    return render_template('register.html')


@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    user_id = session['user_id']
    user = db.get_user_by_id(user_id)
    if user is None:
        session.clear()
        flash(i18n.tr('err_user_not_found'), 'error')
        return redirect(url_for('login'))

    wallet = db.get_wallet(user_id)
    fingerprint = db.get_fingerprint(user_id)
    face = db.get_face_by_user(user_id)
    travel_history = db.get_travel_history(user_id, limit=500) or []
    transactions = db.get_transactions(user_id, limit=500) or []
    active_travel = db.get_active_travel(user_id)

    # A missing wallet counts as a zero balance, so a freshly registered
    # passenger immediately sees the insufficient-funds warning instead of a
    # silent "ready to board" state.
    wallet_balance = wallet['balance'] if wallet else 0.0
    insufficient_funds = wallet_balance < svc.MINIMUM_BALANCE

    # Highest BLOCKED event id already rendered, so live updates do not re-add it.
    blocked_max_id = max(
        (t.get('id', 0) for t in transactions if t.get('type') == 'BLOCKED'),
        default=0
    )
    pending_denial = db.get_denial(user_id)

    concession = None
    active_concession = None
    try:
        concession = db.get_user_concession(user_id)
        active_concession = db.get_active_concession_for_user(user_id)
    except Exception:
        concession = None
        active_concession = None

    return render_template(
        'dashboard.html',
        user=user,
        wallet=wallet,
        wallet_balance=wallet_balance,
        insufficient_funds=insufficient_funds,
        fingerprint=fingerprint,
        face=face,
        entries=[],
        transactions=transactions,
        travels=travel_history,
        is_travelling=active_travel is not None,
        active_travel=active_travel,
        min_balance=svc.MINIMUM_BALANCE,
        blocked_max_id=blocked_max_id,
        pending_denial=pending_denial,
        concession=concession,
        active_concession=active_concession
    )


@app.route('/wallet/create', methods=['GET', 'POST'])
def create_wallet():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    user_id = session['user_id']
    user = db.get_user_by_id(user_id)

    # Check if wallet already exists
    existing_wallet = db.get_wallet(user_id)
    if existing_wallet:
        flash(i18n.tr('wallet_exists'), 'info')
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        full_name = request.form.get('full_name', '').strip()
        mobile = request.form.get('mobile', '').strip()
        upi_id = request.form.get('upi_id', '').strip()
        bank_name = request.form.get('bank_name', '').strip()
        account_number = request.form.get('account_number', '').strip()

        if not all([full_name, mobile, upi_id, bank_name, account_number]):
            flash(i18n.tr('err_all_fields'), 'error')
            return render_template('create_wallet.html', user=user)

        wallet_id = db.create_virtual_wallet(user_id, full_name, mobile, upi_id, bank_name, account_number)
        if wallet_id:
            flash(i18n.tr('wallet_created'), 'success')
            return redirect(url_for('dashboard'))
        else:
            flash(i18n.tr('wallet_create_failed'), 'error')

    return render_template('create_wallet.html', user=user)


@app.route('/logout')
def logout():
    session.clear()
    flash(i18n.tr('logout_success'), 'info')
    return redirect(url_for('login'))


@app.route('/wallet/recharge', methods=['POST'])
def wallet_recharge():
    return jsonify({
        'success': False,
        'message': 'Direct wallet recharge is disabled. Complete checkout and backend verification.'
    }), 410


@app.route('/api/payment/create-order', methods=['POST'])
def create_payment_order():
    if 'user_id' not in session:
        return jsonify({'success': False, 'message': 'Please sign in again.'}), 401

    user_id = session['user_id']
    if not db.get_wallet(user_id):
        return jsonify({'success': False, 'message': 'Please create a wallet first.'}), 400

    data = request.get_json(silent=True) or request.form
    try:
        amount = payment_service.validate_recharge_amount(data.get('amount'))
    except ValueError as exc:
        return jsonify({'success': False, 'message': str(exc)}), 400

    internal_reference = f"QTICK-{user_id}-{secrets.token_hex(8)}"
    try:
        gateway_order = payment_service.create_payment_order(amount, internal_reference)
    except payment_service.PaymentConfigurationError as exc:
        return jsonify({'success': False, 'message': str(exc)}), 503
    except payment_service.PaymentGatewayError as exc:
        return jsonify({'success': False, 'message': str(exc)}), 502

    user = db.get_user_by_id(user_id)
    db.create_payment_order_record({
        'internal_reference': internal_reference,
        'user_id': user_id,
        'razorpay_order_id': gateway_order['razorpay_order_id'],
        'amount_paise': gateway_order['amount'],
        'amount': amount,
        'currency': gateway_order['currency'],
        'status': 'CREATED',
        'payment_id': None,
        'signature': None,
        'created_at': datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    })

    return jsonify({
        'success': True,
        'key_id': gateway_order['key_id'],
        'order_id': gateway_order['razorpay_order_id'],
        'amount': gateway_order['amount'],
        'currency': gateway_order['currency'],
        'internal_reference': internal_reference,
        'passenger': {
            'name': user.get('name', '') if user else '',
            'email': user.get('email', '') if user else '',
            'mobile': user.get('mobile', '') if user else '',
        },
    })


@app.route('/api/payment/verify', methods=['POST'])
def verify_payment():
    if 'user_id' not in session:
        return jsonify({'success': False, 'message': 'Please sign in again.'}), 401

    data = request.get_json(silent=True) or request.form
    order_id = str(data.get('razorpay_order_id', '')).strip()
    payment_id = str(data.get('razorpay_payment_id', '')).strip()
    signature = str(data.get('razorpay_signature', '')).strip()

    if not order_id or not payment_id or not signature:
        return jsonify({'success': False, 'message': 'Incomplete payment details.'}), 400

    local_order = db.get_payment_order(order_id)
    if not local_order:
        return jsonify({'success': False, 'message': 'Payment order not found.'}), 404
    if local_order.get('user_id') != session['user_id']:
        return jsonify({'success': False, 'message': 'Payment order does not belong to this passenger.'}), 403

    try:
        verified = payment_service.verify_payment_signature(order_id, payment_id, signature)
    except payment_service.PaymentConfigurationError as exc:
        return jsonify({'success': False, 'message': str(exc)}), 503
    except ValueError as exc:
        return jsonify({'success': False, 'message': str(exc)}), 400
    if not verified:
        return jsonify({'success': False, 'message': 'Invalid payment signature.'}), 400

    try:
        payment = payment_service.fetch_payment(payment_id)
        payment_service.validate_payment(
            payment,
            expected_order_id=order_id,
            expected_amount_paise=local_order['amount_paise'],
        )
    except payment_service.PaymentGatewayError as exc:
        return jsonify({'success': False, 'message': str(exc)}), 502
    except ValueError as exc:
        return jsonify({'success': False, 'message': str(exc)}), 400

    result = db.complete_payment_recharge(order_id, payment_id, signature)
    if not result['success']:
        return jsonify(result), 400

    return jsonify({
        'success': True,
        'duplicate': result['duplicate'],
        'new_balance': result['new_balance'],
        'message': 'Wallet recharge confirmed.' if not result['duplicate'] else 'Payment already confirmed.',
    })


@app.route('/api/payment/webhook', methods=['POST'])
def razorpay_webhook():
    signature = request.headers.get('X-Razorpay-Signature', '').strip()
    if not payment_service.verify_webhook_signature(request.get_data(cache=True), signature):
        return jsonify({'success': False, 'message': 'Invalid webhook signature.'}), 401

    payload = request.get_json(silent=True) or {}
    event = payload.get('event', '')
    if event != 'payment.captured':
        return jsonify({'success': True, 'received': True}), 200

    entity = payload.get('payload', {}).get('payment', {}).get('entity', {})
    order_id = str(entity.get('order_id', '')).strip()
    payment_id = str(entity.get('id', '')).strip()
    amount_paise = entity.get('amount')
    currency = str(entity.get('currency', '')).upper()

    local_order = db.get_payment_order(order_id)
    if not local_order:
        return jsonify({'success': False, 'message': 'Unknown payment order.'}), 404
    if currency != 'INR' or int(amount_paise or -1) != int(local_order['amount_paise']):
        return jsonify({'success': False, 'message': 'Webhook amount or currency mismatch.'}), 400

    try:
        payment = payment_service.fetch_payment(payment_id)
        payment_service.validate_payment(payment, order_id, local_order['amount_paise'])
    except (payment_service.PaymentGatewayError, ValueError):
        return jsonify({'success': True, 'received': True, 'credited': False}), 200

    result = db.complete_payment_recharge(order_id, payment_id, '')
    return jsonify({
        'success': True,
        'received': True,
        'credited': not result.get('duplicate', False),
    }), 200


# ==========================================================================
# OPERATOR PORTAL (SIMULATION MODE)
# ==========================================================================
@app.route('/operator/login', methods=['GET', 'POST'])
def operator_login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        op = db.get_operator(username)
        if not op:
            flash(i18n.tr('err_invalid_credentials'), 'error')
        elif check_password_hash(op['password'], password):
            session['operator_id'] = op['id']
            session['operator_name'] = op['name']
            flash(i18n.tr('op_login_success'), 'success')
            return redirect(url_for('operator_dashboard'))
        else:
            flash(i18n.tr('err_invalid_credentials'), 'error')
    return render_template('operator_login.html')


@app.route('/operator/logout')
def operator_logout():
    session.pop('operator_id', None)
    session.pop('operator_name', None)
    flash(i18n.tr('op_logout_success'), 'info')
    return redirect(url_for('operator_login'))


@app.route('/operator', methods=['GET', 'POST'])
def operator_dashboard():
    if 'operator_id' not in session:
        return redirect(url_for('operator_login'))

    stations = db.get_all_stations() or []
    sim = db.get_simulation_config()
    if sim is None:
        db.init_db()
        sim = db.get_simulation_config() or {'entry_station_id': 1, 'exit_station_id': 3}
    entry_station = db.get_station_by_id(sim['entry_station_id']) if sim else None
    exit_station = db.get_station_by_id(sim['exit_station_id']) if sim else None

    if request.method == 'POST':
        entry_id = int(request.form.get('entry_station_id', 1))
        exit_id = int(request.form.get('exit_station_id', 3))
        db.set_simulation_config(entry_id, exit_id)
        new_entry = db.get_station_by_id(entry_id)
        new_exit = db.get_station_by_id(exit_id)
        fare = db.get_fare(entry_id, exit_id)
        flash('Stations updated: Entry=%s, Exit=%s (Fare Rs.%d).' % (
            (new_entry['name'] if new_entry else '?'),
            (new_exit['name'] if new_exit else '?'),
            int(fare)
        ), 'success')
        return redirect(url_for('operator_dashboard'))

    stats = {
        'total_users': db.get_all_users_count() or 0,
        'total_collection': db.get_total_collection() or 0.0,
        'today_trips': db.get_today_trips_count() or 0,
    }

    recent_travels = db.get_travel_history(limit=15) or []
    hw_status = app.config.get('ESP32_ONLINE', False)
    hw_last = app.config.get('ESP32_LAST_PING', 'Never')
    devices = db.get_all_devices() or []
    logs = db.get_logs(limit=10) or []
    fraud_reports = db.get_fraud_reports(limit=15) or []
    fare_preview = db.get_fare(sim['entry_station_id'], sim['exit_station_id']) if sim else 0
    face_pending = _read_face_pending()
    face_enrollment_active = bool(face_pending and face_pending.get('enrollment_active') and (time.time() - float(face_pending.get('timestamp', 0) or 0) <= FACE_ENROLL_TIMEOUT))

    concessions = []
    concession_rows = []
    try:
        concessions = db.get_concessions() or []
        for c in concessions:
            row = dict(c)
            u = db.get_user_by_id(c.get('user_id'))
            row['user_name'] = (u.get('name') if u else 'Unknown')
            row['user_email'] = (u.get('email') if u else '')
            concession_rows.append(row)
    except Exception:
        concessions = []
        concession_rows = []
    student_concessions = [r for r in concession_rows if (r.get('category') or '').upper() == 'STUDENT']
    senior_concessions = [r for r in concession_rows if (r.get('category') or '').upper() == 'SENIOR']

    return render_template(
        'operator.html',
        stations=stations,
        sim=sim,
        entry_station=entry_station,
        exit_station=exit_station,
        stats=stats,
        recent_travels=recent_travels,
        hw_status=hw_status,
        hw_last=hw_last,
        devices=devices,
        logs=logs,
        fraud_reports=fraud_reports,
        fare_preview=fare_preview or 0,
        face_enrollment_active=face_enrollment_active,
        operator_name=session.get('operator_name', 'Operator'),
        concession_rows=concession_rows,
        student_concessions=student_concessions,
        senior_concessions=senior_concessions
    )


@app.route('/emergency/gate', methods=['POST'])
def emergency_gate():
    action = request.form.get('action', 'OPEN')
    db.add_log('ALERT', f"Emergency Gate {action} triggered by {session.get('operator_name','?')}")
    flash(f'Emergency signal: Gate {action} sent to ESP32.', 'success')
    app.config['EMERGENCY_GATE'] = action
    return redirect(url_for('operator_dashboard'))


# ==========================================================================
# REST API - FINGERPRINT / DEVICE
# ==========================================================================
@app.route('/api/hardware/enroll_request', methods=['POST'])
def api_hardware_enroll_request():
    """Frontend requests to start fingerprint enrollment"""
    data = request.get_json(silent=True) or request.form
    email = (data.get('email') or '').strip().lower()
    
    print(f"DEBUG: ==================================")
    print(f"DEBUG: ENROLLMENT REQUEST RECEIVED")
    print(f"DEBUG: ==================================")
    print(f"DEBUG: Email: {email}")
    print(f"DEBUG: Request IP: {request.remote_addr}")
    print(f"DEBUG: Request time: {time.strftime('%Y-%m-%d %H:%M:%S')}")
    
    # Strong email validation
    if not email:
        print("DEBUG: ERROR - Email is required but missing")
        db.add_log('WARN', 'Enrollment request failed - missing email')
        return jsonify({'status': 'error', 'message': 'Email is required'}), 400
    
    # Email format validation
    import re
    email_pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    if not re.match(email_pattern, email):
        print("DEBUG: ERROR - Invalid email format")
        db.add_log('WARN', f'Enrollment request failed - invalid email format: {email}')
        return jsonify({'status': 'error', 'message': 'Invalid email format'}), 400
    
    # Check if user exists
    user = db.get_user_by_email(email)
    
    print(f"DEBUG: ==================================")
    print(f"DEBUG: USER FOUND: {user}")
    print(f"DEBUG: ==================================")
    
    user_id = None
    
    if user:
        print(f"DEBUG: User found: {user['id']}")
        user_id = user['id']
        
        # Allow re-enrollment - remove email-based fingerprint restriction
        # Users can now register new fingerprints even if they already have one
        existing_fingerprint = db.get_fingerprint_by_user(user['id'])
        if existing_fingerprint:
            print(f"DEBUG: User already has fingerprint enrolled: {existing_fingerprint['fingerprint_id']}")
            print(f"DEBUG: Allowing re-enrollment for user {email}")
            db.add_log('INFO', f"Re-enrollment requested for user {email} (existing ID: {existing_fingerprint['fingerprint_id']})")
            # Continue with enrollment - don't return error
    else:
        print(f"DEBUG: User not found for email: {email}")
        print(f"DEBUG: Creating new user for email: {email}")
        
        # Create proper user with unique ID
        new_user_id = db.create_placeholder_user(email)
        if not new_user_id:
            print(f"DEBUG: Email already exists, returning user info for dashboard")
            # Email already exists, get the existing user
            existing_user = db.get_user_by_email(email)
            if existing_user:
                # Return user exists info to redirect to dashboard
                return jsonify({
                    'status': 'user_exists',
                    'message': 'Email already registered',
                    'user_id': existing_user['id'],
                    'user_name': existing_user['name'],
                    'email': existing_user['email']
                })
            else:
                print(f"DEBUG: Error - email exists but user not found")
                return jsonify({
                    'status': 'error',
                    'message': 'Database inconsistency error'
                }), 500
        else:
            user_id = new_user_id
            print(f"DEBUG: New user created with ID: {user_id}")
            db.add_log('INFO', f'New user created for fingerprint enrollment - user_id={user_id} email={email}')
    
    enroll_file = _runtime_db_file('pending_enrollment.json')
    result_file = _runtime_db_file('enrollment_result.json')
    if os.path.exists(result_file):
        try:
            os.remove(result_file)
        except Exception:
            pass

    token = _request_enroll_token()
    session = _write_enroll_pending('fingerprint', token, {
        'user_id': user_id,
        'email': email,
        'request_ip': request.remote_addr,
        'device_id': (data.get('device_id') or '').strip() or None,
        'gate_type': 'ENTRY',
    }, enroll_file)

    db.add_log('INFO', f'Enrollment requested for {email} (ID: {user_id}) token={token}')
    return jsonify({
        'status': 'success',
        'message': 'Ready for enrollment',
        'user_id': user_id,
        'enrollment_token': token,
        'enrollment_timeout': ENROLL_SESSION_TIMEOUT,
    })


@app.route('/api/hardware/enroll_complete', methods=['POST'])
def api_hardware_enroll_complete():
    """ESP8266 submits fingerprint ID after successful enrollment with email association"""
    data = request.get_json(silent=True) or request.form
    fingerprint_id = data.get('fingerprint_id')
    device_id = data.get('device_id', 'ESP8266-GATE-01')
    template_data = data.get('template_data')
    error = data.get('error')
    token = data.get('enrollment_token') or request.args.get('enrollment_token')

    pending, resolve_err = _resolve_enroll_session('fingerprint', token=token)
    if resolve_err:
        status_code = 409 if 'Multiple' in resolve_err else 400
        return jsonify({'status': 'error', 'success': False, 'message': resolve_err}), status_code

    token = pending.get('token')
    user_id = pending.get('user_id')
    email = pending.get('email')
    enroll_file = _runtime_db_file('pending_enrollment.json')
    result_file = _runtime_db_file('enrollment_result.json')

    def fail_enrollment(error_code, message, status_code=400):
        result = {
            'success': False,
            'status': 'error',
            'error': error_code,
            'message': message,
            'user_id': user_id,
            'email': email,
            'fingerprint_id': fingerprint_id,
            'token': token,
            'timestamp': time.time()
        }
        _clear_enroll_pending('fingerprint', token, enroll_file)
        _write_enroll_result('fingerprint', token, result, result_file)
        db.add_log('WARN', f'Fingerprint enrollment failed - user_id={user_id} reason={message}')
        return jsonify({
            'success': False,
            'status': 'error',
            'mode': 'registration',
            'error': error_code,
            'message': message,
            'fingerprint_id': fingerprint_id,
            'enrollment_token': token
        }), status_code

    if error == 'duplicate_fingerprint' or str(fingerprint_id) == '-1':
        return fail_enrollment('duplicate_fingerprint', 'Fingerprint already registered')

    if not fingerprint_id:
        return fail_enrollment('invalid_fingerprint_id', 'Fingerprint ID required')

    assigned_id = pending.get('assigned_fingerprint_id')
    if assigned_id is not None and str(assigned_id) != str(fingerprint_id):
        return fail_enrollment(
            'fingerprint_id_mismatch',
            'Fingerprint ID does not match this enrollment session',
            status_code=409
        )

    scanned_template = db.decode_fingerprint_template(template_data) if template_data else None
    if scanned_template:
        existing_match, _runner_up = db.match_fingerprint_template(scanned_template)
        if existing_match and str(existing_match.get('user_id')) != str(user_id):
            existing_user = db.get_user_by_id(existing_match.get('user_id')) or {}
            who = existing_user.get('name') or existing_match.get('user_id')
            return fail_enrollment(
                'duplicate_fingerprint',
                f'Fingerprint already registered to another user ({who})',
                status_code=409
            )

    try:
        db.enroll_fingerprint(user_id, fingerprint_id)
    except db.BiometricConflictError as e:
        return fail_enrollment('duplicate_fingerprint', str(e), status_code=409)
    except Exception as e:
        db.add_log('ERROR', f'Fingerprint enrollment error - user_id={user_id}: {str(e)}')
        return jsonify({'status': 'error', 'success': False, 'message': 'Fingerprint enrollment failed'}), 500

    db.add_log('INFO', f'Fingerprint enrolled - user_id={user_id} fingerprint_id={fingerprint_id} email={email} token={token}')

    try:
        sync_ids = db.create_sync_requests_for_gate_type(user_id, fingerprint_id, gate_type='EXIT', exclude_device_id=device_id)
        db.add_log('INFO', f'Auto-queued fingerprint sync - fingerprint_id={fingerprint_id} sync_ids={sync_ids}')
    except Exception as sync_err:
        db.add_log('WARN', f'Could not auto-queue fingerprint sync for fingerprint_id={fingerprint_id}: {str(sync_err)}')

    template_saved = False
    if scanned_template:
        try:
            template_saved = db.save_fingerprint_template(user_id, fingerprint_id, template_data)
            db.add_log('INFO', f'Fingerprint template stored - user_id={user_id} fingerprint_id={fingerprint_id} bytes={len(scanned_template)}')
        except db.BiometricConflictError as e:
            return fail_enrollment('duplicate_fingerprint', str(e), status_code=409)
        except Exception as tpl_err:
            db.add_log('WARN', f'Could not store fingerprint template for user_id={user_id}: {str(tpl_err)}')

    result = {
        'success': True,
        'status': 'success',
        'fingerprint_id': fingerprint_id,
        'user_id': user_id,
        'email': email,
        'template_saved': template_saved,
        'token': token,
        'timestamp': time.time()
    }
    _clear_enroll_pending('fingerprint', token, enroll_file)
    _write_enroll_result('fingerprint', token, result, result_file)
    return jsonify({
        'success': True,
        'status': 'success',
        'mode': 'registration',
        'fingerprint_id': fingerprint_id,
        'user_id': user_id,
        'template_saved': template_saved,
        'enrollment_token': token,
        'message': 'Fingerprint registration successful'
    })


@app.route('/api/hardware/check_enrollment_status', methods=['GET'])
def api_check_enrollment_status():
    """Check if there's a pending enrollment request and return next available ID"""
    token = request.args.get('enrollment_token')
    enroll_file = _runtime_db_file('pending_enrollment.json')
    result_file = _runtime_db_file('enrollment_result.json')

    if token:
        pending, resolve_err = _resolve_enroll_session('fingerprint', token=token)
        if resolve_err:
            # Session may have been cleared after completion; treat as completed
            # when a matching result exists so the frontend can fetch it.
            result_path = os.path.join(_enroll_session_dir(), 'fingerprint_result_%s.json' % token)
            if _valid_enroll_token(token) and (os.path.exists(result_path) or os.path.exists(result_file)):
                return jsonify({
                    'status': 'success',
                    'enrollment_active': False,
                    'completed': True,
                    'enrollment_token': token,
                    'message': 'Enrollment completed'
                })
            # No session and no result: likely expired/invalid token.
            return jsonify({
                'status': 'error',
                'enrollment_active': False,
                'message': resolve_err
            }), 409 if 'Multiple' in resolve_err else 400
    else:
        sessions = _list_enroll_sessions('fingerprint')
        if not sessions and os.path.exists(enroll_file):
            try:
                with open(enroll_file, 'r', encoding='utf-8') as f:
                    legacy = json.load(f)
                age = time.time() - float(legacy.get('timestamp') or 0)
                if legacy.get('enrollment_active') and age <= ENROLL_SESSION_TIMEOUT:
                    sessions = [legacy]
                elif legacy.get('enrollment_active'):
                    _clear_enroll_pending('fingerprint', legacy.get('token'), enroll_file)
                    db.add_log('WARN', f"Stale enrollment request expired - user_id={legacy.get('user_id')}")
            except Exception:
                pass
        if len(sessions) > 1:
            return jsonify({
                'status': 'error',
                'enrollment_active': False,
                'message': 'Multiple enrollments are pending. Complete one registration at a time.'
            }), 409
        pending = sessions[0] if sessions else None

    if not pending:
        return jsonify({
            'status': 'success',
            'enrollment_active': False,
            'next_fingerprint_id': _next_available_fingerprint_id(),
            'user_id': None
        })

    token = pending.get('token')
    if _valid_enroll_token(token) and not pending.get('assigned_fingerprint_id'):
        with _ENROLL_LOCK:
            fresh = _read_enroll_session('fingerprint', token) or pending
            if not fresh.get('assigned_fingerprint_id'):
                fresh['assigned_fingerprint_id'] = _next_available_fingerprint_id()
                pending = _write_enroll_session('fingerprint', token, fresh)
                try:
                    with open(enroll_file, 'r', encoding='utf-8') as f:
                        legacy = json.load(f)
                    if str(legacy.get('token')) == str(token):
                        tmp = enroll_file + '.tmp'
                        with open(tmp, 'w', encoding='utf-8') as f:
                            json.dump(pending, f)
                        os.replace(tmp, enroll_file)
                except Exception:
                    pass

    assigned_id = pending.get('assigned_fingerprint_id') or _next_available_fingerprint_id()
    return jsonify({
        'status': 'success',
        'enrollment_active': True,
        'user_id': pending.get('user_id'),
        'email': pending.get('email'),
        'enrollment_token': token,
        'next_fingerprint_id': assigned_id,
        'assigned_fingerprint_id': assigned_id
    })


@app.route('/api/hardware/get_enrollment_result', methods=['GET'])
def api_get_enrollment_result():
    """Frontend retrieves enrollment result after completion"""
    token = request.args.get('enrollment_token')
    result_file = _runtime_db_file('enrollment_result.json')
    result = _read_enroll_result('fingerprint', token, result_file)
    if not result:
        return jsonify({
            'status': 'pending',
            'message': 'No enrollment result available'
        }), 404

    payload = {
        'status': 'success' if result.get('success') else 'error',
        'success': bool(result.get('success')),
        'fingerprint_id': result.get('fingerprint_id'),
        'user_id': result.get('user_id'),
        'email': result.get('email'),
        'message': result.get('message'),
        'error': result.get('error'),
        'token': result.get('token'),
        'enrollment_token': result.get('token')
    }
    return jsonify(payload)


# --------------------------------------------------------------------------
# REST API - FACE RECOGNITION (ESP32-CAM, server-side)
# --------------------------------------------------------------------------
FACE_ENROLL_FILE = os.path.join(os.path.dirname(__file__), '..', 'database', 'pending_face_enrollment.json')
FACE_RESULT_FILE = os.path.join(os.path.dirname(__file__), '..', 'database', 'face_enrollment_result.json')
FACE_ENROLL_TIMEOUT = 300

def _read_face_pending():
    if not os.path.exists(FACE_ENROLL_FILE):
        return None
    try:
        with open(FACE_ENROLL_FILE, 'r') as f:
            return json.load(f)
    except Exception:
        return None

def _write_face_pending(data):
    os.makedirs(os.path.dirname(FACE_ENROLL_FILE), exist_ok=True)
    with open(FACE_ENROLL_FILE, 'w') as f:
        json.dump(data, f)

def _clear_face_pending(token=None):
    with _ENROLL_LOCK:
        if token:
            _delete_enroll_session('face', token)
            pending = _read_face_pending()
            if pending and pending.get('token') == token:
                try:
                    if os.path.exists(FACE_ENROLL_FILE):
                        os.remove(FACE_ENROLL_FILE)
                except Exception:
                    pass
            return
        for session in _list_enroll_sessions('face'):
            _delete_enroll_session('face', session.get('token'))
        try:
            if os.path.exists(FACE_ENROLL_FILE):
                os.remove(FACE_ENROLL_FILE)
        except Exception:
            pass

def _write_face_result(data, token=None):
    os.makedirs(os.path.dirname(FACE_RESULT_FILE), exist_ok=True)
    if token:
        _write_enroll_result('face', token, data, FACE_RESULT_FILE)
        return
    with open(FACE_RESULT_FILE, 'w') as f:
        json.dump(data, f)

@app.route('/api/face/enroll_request', methods=['POST'])
def api_face_enroll_request():
    data = request.get_json(silent=True) or request.form
    email = (data.get('email') or '').strip().lower()
    if not email:
        return jsonify({'status': 'error', 'message': 'Email is required'}), 400
    ok, err = validate_email(email)
    if not ok:
        return jsonify({'status': 'error', 'message': err}), 400
    user = db.get_user_by_email(email)
    if not user:
        new_user_id = db.create_placeholder_user(email)
        if not new_user_id:
            user = db.get_user_by_email(email)
            if not user:
                return jsonify({'status': 'error', 'message': 'Could not create user for face enrollment'}), 500
            user_id = user['id']
        else:
            user_id = new_user_id
            db.add_log('INFO', f'New user created for face enrollment - user_id={user_id} email={email}')
    else:
        user_id = user['id']
    token = _request_enroll_token()
    session = _write_enroll_pending('face', token, {
        'user_id': user_id,
        'email': email,
        'gate_type': 'ENTRY',
        'device_id': (data.get('device_id') or '').strip() or None,
    }, FACE_ENROLL_FILE)
    db.add_log('INFO', f'Face enrollment requested - user_id={user_id} email={email} token={token}')
    return jsonify({
        'status': 'success',
        'message': 'Ready for face enrollment at entry gate camera',
        'user_id': user_id,
        'enrollment_token': token,
        'enrollment_timeout': FACE_ENROLL_TIMEOUT
    })

@app.route('/api/hardware/face_enrollment_status', methods=['GET'])
def api_face_enrollment_status():
    gate_type = (request.args.get('gate_type') or '').upper()
    if gate_type and gate_type != 'ENTRY':
        return jsonify({'status': 'success', 'enrollment_active': False, 'user_id': None})
    token = request.args.get('enrollment_token')
    if token:
        pending, resolve_err = _resolve_enroll_session('face', token=token)
        if resolve_err:
            return jsonify({
                'status': 'error',
                'enrollment_active': False,
                'message': resolve_err
            }), 409 if 'Multiple' in resolve_err else 400
    else:
        sessions = _list_enroll_sessions('face')
        if not sessions:
            legacy = _read_face_pending()
            if legacy and legacy.get('enrollment_active'):
                age = time.time() - float(legacy.get('timestamp') or 0)
                if age > FACE_ENROLL_TIMEOUT:
                    _clear_face_pending()
                    db.add_log('WARN', f"Stale face enrollment expired - user_id={legacy.get('user_id')}")
                else:
                    sessions = [legacy]
        if len(sessions) > 1:
            return jsonify({
                'status': 'error',
                'enrollment_active': False,
                'message': 'Multiple enrollments are pending. Complete one registration at a time.'
            }), 409
        pending = sessions[0] if sessions else None
    if not pending:
        return jsonify({'status': 'success', 'enrollment_active': False, 'user_id': None})
    return jsonify({
        'status': 'success',
        'enrollment_active': True,
        'user_id': pending.get('user_id'),
        'email': pending.get('email'),
        'enrollment_token': pending.get('token'),
        'gate_type': 'ENTRY'
    })

@app.route('/api/face/enroll_complete', methods=['POST'])
def api_face_enroll_complete():
    # ESP32-CAM (entry gate) submits captured face image(s) for enrollment.
    data = request.get_json(silent=True) or {}
    if not data and request.form:
        data = request.form.to_dict()
    gate_type = (data.get('gate_type') or request.args.get('gate_type') or 'ENTRY').upper()
    if gate_type != 'ENTRY':
        return jsonify({'status': 'error', 'message': 'Face enrollment is allowed only at ENTRY gate'}), 403
    email = (data.get('email') or '').strip().lower() or None
    pending, resolve_err = _resolve_enroll_session(
        'face',
        token=data.get('enrollment_token') or request.args.get('enrollment_token'),
        email=email,
    )
    if resolve_err:
        return jsonify({'status': 'error', 'message': resolve_err}), 409 if 'Multiple' in resolve_err else 400
    user_id = pending.get('user_id')
    email = pending.get('email')
    token = pending.get('token')
    device_id = data.get('device_id', 'ESP32CAM-ENTRY-01')
    images = data.get('images') or []
    single = data.get('image_base64') or data.get('image')
    if single and not images:
        images = [single]
    if not images and request.files:
        for k in ('image', 'frame', 'file'):
            if k in request.files:
                images = [request.files[k].read()]
                break
        if not images:
            images = [f.read() for f in request.files.values()]
    if not images:
        _clear_face_pending(token)
        _write_face_result({'success': False, 'status': 'error', 'user_id': user_id, 'email': email, 'message': 'No face image received'}, token)
        return jsonify({'status': 'error', 'message': 'No face image received'}), 400
    try:
        import face_service
        provider = (params.get('face_provider') if isinstance(params, dict) else None) or os.environ.get('FACE_PROVIDER', 'auto')
        result = face_service.enroll_face_images(user_id, images, device_id=device_id, provider=provider)
    except db.BiometricConflictError as e:
        result = {'success': False, 'message': str(e), 'conflict': True}
    except Exception as e:
        db.add_log('ERROR', f'Face enrollment error - user_id={user_id}: {str(e)}')
        result = {'success': False, 'message': f'Face enrollment error: {str(e)}'}
    if result.get('success'):
        _clear_face_pending(token)
        _write_face_result({'success': True, 'status': 'success', 'user_id': user_id, 'email': email, 'message': result.get('message', 'Face registered successfully')}, token)
        db.add_log('INFO', f"Face enrolled - user_id={user_id} email={email} samples={result.get('samples')} provider={result.get('provider')} token={token}")
        return jsonify({'status': 'success', 'success': True, 'user_id': user_id, 'enrollment_token': token, 'message': result.get('message', 'Face registered successfully')})
    _clear_face_pending(token)
    _write_face_result({'success': False, 'status': 'error', 'user_id': user_id, 'email': email, 'message': result.get('message', 'Face enrollment failed'), 'conflict': bool(result.get('conflict'))}, token)
    db.add_log('WARN', f"Face enrollment failed - user_id={user_id} email={email} reason={result.get('message')}")
    return jsonify({'status': 'error', 'success': False, 'message': result.get('message', 'Face enrollment failed')}), 400

@app.route('/api/face/enroll_result', methods=['GET'])
def api_face_enroll_result():
    token = request.args.get('enrollment_token')
    result = _read_enroll_result('face', token, FACE_RESULT_FILE)
    if not result:
        return jsonify({'status': 'pending', 'message': 'No face enrollment result available'}), 404
    return jsonify({
        'status': 'success' if result.get('success') else 'error',
        'success': bool(result.get('success')),
        'user_id': result.get('user_id'),
        'email': result.get('email'),
        'message': result.get('message', 'Face registered successfully' if result.get('success') else 'Face enrollment failed'),
        'conflict': bool(result.get('conflict')),
        'token': result.get('token'),
        'enrollment_token': result.get('token')
    })


@app.route('/api/face/enroll_cancel', methods=['POST'])
def api_face_enroll_cancel():
    data = request.get_json(silent=True) or request.form
    token = data.get('enrollment_token') or request.args.get('enrollment_token')
    if not token and len(_list_enroll_sessions('face')) > 1:
        return jsonify({
            'status': 'error',
            'message': 'Multiple enrollments are pending. Complete one registration at a time.'
        }), 409
    _clear_face_pending(token)
    _clear_enroll_result('face', token, FACE_RESULT_FILE)
    try:
        pf = _runtime_db_file('face_enroll_preview.json')
        if os.path.exists(pf):
            os.remove(pf)
    except Exception:
        pass
    db.add_log('INFO', f'Face enrollment cancelled - token={token or "legacy"}')
    return jsonify({'status': 'success', 'message': 'Face enrollment cancelled'})


@app.route('/api/face/enroll_preview', methods=['GET'])
def api_face_enroll_preview():
    """UI polls this during face enrollment to show live camera preview/validation."""
    f = os.path.join(os.path.dirname(__file__), '..', 'database', 'face_enroll_preview.json')
    if not os.path.exists(f):
        return jsonify({'status': 'none'})
    try:
        with open(f, 'r') as fh:
            data = json.load(fh)
        if time.time() - float(data.get('timestamp', 0)) > 20:
            return jsonify({'status': 'none'})
        return jsonify({'status': 'ok', **data})
    except Exception:
        return jsonify({'status': 'none'})


@app.route('/api/face/enroll_preview', methods=['POST'])
def api_face_enroll_preview_post():
    """ESP32-CAM posts a preview frame + validation result during enrollment."""
    data = request.get_json(silent=True) or {}
    image = data.get('image_base64') or data.get('image')
    if not image:
        return jsonify({'status': 'error', 'message': 'No image'}), 400
    try:
        import face_service
        provider = (params.get('face_provider') if isinstance(params, dict) else None) or os.environ.get('FACE_PROVIDER', 'auto')
        ok, msg = face_service.preview_face_frame(image, provider=provider)
    except Exception as e:
        ok, msg = False, f'Preview validation error: {str(e)[:80]}'
    payload = {
        'ok': bool(ok),
        'message': msg,
        'image_base64': image if isinstance(image, str) else None,
        'timestamp': time.time(),
        'device_id': data.get('device_id')
    }
    f = os.path.join(os.path.dirname(__file__), '..', 'database', 'face_enroll_preview.json')
    os.makedirs(os.path.dirname(f), exist_ok=True)
    with open(f, 'w') as fh:
        json.dump(payload, fh)
    return jsonify({'status': 'success', 'ok': bool(ok), 'message': msg})

def _is_face_camera_device(d):
    dtype = str((d or {}).get('type') or (d or {}).get('device_type') or '').upper()
    did = str((d or {}).get('device_id') or '').upper()
    # Must be an actual camera device (ESP32-CAM / FACE_CAM). Never ESP8266 gate controller.
    if 'ESP8266' in did or dtype == 'GATE':
        # allow only explicit FACE_CAM markers
        if 'FACE' in dtype or 'FACE' in did or 'CAM' in dtype and 'ESP32' in did:
            return True
        return False
    return ('FACE' in dtype) or ('CAM' in dtype) or ('CAM' in did) or ('ESP32' in did)


# Hardcoded fallback for development/lab setup (manual field remains as secondary option).
DEFAULT_FACE_CAM_IP = '10.41.141.231'
DEFAULT_FACE_CAM_ID = 'ESP32CAM-ENTRY-01'

def _manual_face_camera_config():
    manual_file = os.path.join(os.path.dirname(__file__), '..', 'database', 'face_camera_config.json')
    if os.path.exists(manual_file):
        try:
            with open(manual_file, 'r', encoding='utf-8') as f:
                m = json.load(f)
            ip = (m.get('ip_address') or '').strip()
            if ip:
                return {
                    'device_id': m.get('device_id') or 'ESP32CAM-ENTRY-MANUAL',
                    'type': 'FACE_CAM',
                    'gate_type': (m.get('gate_type') or 'ENTRY').upper(),
                    'ip_address': ip,
                    'stream_url': m.get('stream_url') or f'http://{ip}/stream',
                    'capture_url': m.get('capture_url') or f'http://{ip}/capture',
                    'status_url': m.get('status_url') or f'http://{ip}/status',
                }
        except Exception:
            pass
    # Hardcoded fallback (automatic) - keeps manual field as secondary option.
    ip = (os.environ.get('FACE_CAM_IP') or DEFAULT_FACE_CAM_IP or '').strip()
    if ip:
        return {
            'device_id': DEFAULT_FACE_CAM_ID,
            'type': 'FACE_CAM',
            'gate_type': 'ENTRY',
            'ip_address': ip,
            'stream_url': f'http://{ip}/stream',
            'capture_url': f'http://{ip}/capture',
            'status_url': f'http://{ip}/status',
        }
    return None


def _get_entry_face_camera():
    # Prefer explicit ENTRY face camera device with known capture/stream URL.
    devices = db.get_all_devices() if hasattr(db, 'get_all_devices') else []
    cams = [d for d in devices if _is_face_camera_device(d)]
    manual = _manual_face_camera_config()
    if not cams:
        return manual

    def score(d):
        gtype = str(d.get('gate_type') or '').upper()
        has_url = 1 if (d.get('capture_url') or d.get('stream_url') or d.get('ip_address') or d.get('ip')) else 0
        is_entry = 1 if gtype == 'ENTRY' else 0
        # Prefer most recent last_seen
        ts = str(d.get('last_seen') or d.get('last_ping') or d.get('registered_at') or '')
        return (is_entry, has_url, ts)

    cams.sort(key=score, reverse=True)
    best = cams[0]
    # If best has no IP but manual config exists, use manual
    best_ip = (best.get('ip_address') or best.get('ip') or '').strip()
    if not best_ip and manual:
        return manual
    # merge manual IP as fallback fields
    if manual and best_ip:
        best = dict(best)
        best.setdefault('stream_url', manual.get('stream_url'))
        best.setdefault('capture_url', manual.get('capture_url'))
    return best


@app.route('/api/face/camera_config', methods=['GET'])
def api_face_camera_config():
    """Returns entry camera stream/capture URLs for live registration UI."""
    device_id = request.args.get('device_id')
    gate_type = (request.args.get('gate_type') or 'ENTRY').upper()
    cam = None
    if device_id and hasattr(db, 'get_device_by_id'):
        cam = db.get_device_by_id(device_id)
    if not cam or not _is_face_camera_device(cam):
        cam = _get_entry_face_camera()
    ip = (cam or {}).get('ip_address') or (cam or {}).get('ip')
    # explicit ip override only for manual dev mode
    req_ip = (request.args.get('ip') or '').strip()
    if req_ip and req_ip.replace('.', '').isdigit():
        ip = req_ip
    manual = _manual_face_camera_config()
    if not ip and manual:
        ip = manual.get('ip_address')
    stream_url = (cam or {}).get('stream_url') or (manual or {}).get('stream_url')
    capture_url = (cam or {}).get('capture_url') or (manual or {}).get('capture_url')
    status_url = (cam or {}).get('status_url') or (manual or {}).get('status_url')
    if ip and not stream_url:
        stream_url = f'http://{ip}/stream'
    if ip and not capture_url:
        capture_url = f'http://{ip}/capture'
    if ip and not status_url:
        status_url = f'http://{ip}/status'
    return jsonify({
        'status': 'success',
        'gate_type': gate_type,
        'device_id': (cam or {}).get('device_id') or (manual or {}).get('device_id') or 'ESP32CAM-ENTRY-01',
        'ip_address': ip,
        'stream_url': stream_url,
        'capture_url': capture_url,
        'status_url': status_url,
        'ready': bool(capture_url)
    })


@app.route('/api/face/live_frame', methods=['GET'])
def api_face_live_frame():
    """Server-side proxy: fetch one frame from ESP32-CAM capture endpoint (same-origin for browser)."""
    capture_url = (request.args.get('capture_url') or '').strip()
    device_id = (request.args.get('device_id') or '').strip()
    cam = None
    if not capture_url:
        cam = db.get_device_by_id(device_id) if device_id and hasattr(db, 'get_device_by_id') else None
        if not cam or not _is_face_camera_device(cam):
            cam = _get_entry_face_camera()
        ip = (cam or {}).get('ip_address') or (cam or {}).get('ip')
        capture_url = (cam or {}).get('capture_url') or (f'http://{ip}/capture' if ip else None)
    if not capture_url:
        manual = _manual_face_camera_config()
        if manual:
            capture_url = manual.get('capture_url')
            cam = manual
    if not capture_url:
        return jsonify({'status': 'error', 'message': 'No camera capture URL configured. Register ESP32-CAM device first.'}), 404
    try:
        body = b''
        ct = ''
        try:
            import requests as _req
            r = _req.get(capture_url, timeout=8)
            body = r.content or b''
            ct = (r.headers.get('content-type') or '').lower()
        except Exception:
            from urllib.request import urlopen, Request
            req = Request(capture_url, headers={'Accept': 'application/json,image/jpeg,*/*'})
            with urlopen(req, timeout=8) as resp:
                body = resp.read() or b''
                ct = (resp.headers.get('Content-Type') or '').lower()
        if 'application/json' in ct:
            data = json.loads(body.decode('utf-8', errors='ignore') or '{}')
            if not data.get('success'):
                return jsonify({'status': 'error', 'message': data.get('message', 'Camera capture failed')}), 502
            return jsonify({'status': 'success', 'image_base64': data.get('image_base64'), 'device_id': data.get('device_id') or (cam or {}).get('device_id'), 'gate_type': data.get('gate_type') or (cam or {}).get('gate_type')})
        import base64 as _b64
        return jsonify({'status': 'success', 'image_base64': _b64.b64encode(body).decode('ascii'), 'device_id': (cam or {}).get('device_id'), 'gate_type': (cam or {}).get('gate_type')})
    except Exception as e:
        return jsonify({'status': 'error', 'message': f'Cannot reach camera: {str(e)[:120]}. Check ESP32 IP/power/WiFi.'}), 502


@app.route('/api/face/analyze_frame', methods=['POST'])
def api_face_analyze_frame():
    """Real face detection + quality check for live browser preview (returns bbox)."""
    data = request.get_json(silent=True) or {}
    image = data.get('image_base64') or data.get('image')
    if not image:
        return jsonify({'status': 'error', 'ok': False, 'message': 'No image'}), 400
    try:
        import face_service
        provider = (params.get('face_provider') if isinstance(params, dict) else None) or os.environ.get('FACE_PROVIDER', 'auto')
        result = face_service.analyze_face_frame(image, provider=provider)
    except Exception as e:
        db.add_log('ERROR', f'Face frame analyze error: {str(e)}')
        return jsonify({'status': 'error', 'ok': False, 'face_detected': False, 'face_count': 0, 'message': 'Face analysis error', 'box': None}), 500
    try:
        payload = {
            'ok': bool(result.get('ok')),
            'message': result.get('message'),
            'image_base64': image if isinstance(image, str) else None,
            'timestamp': time.time(),
            'device_id': data.get('device_id'),
            'box': result.get('box'),
            'face_count': result.get('face_count', 0),
            'frame_width': result.get('frame_width'),
            'frame_height': result.get('frame_height'),
        }
        f = os.path.join(os.path.dirname(__file__), '..', 'database', 'face_enroll_preview.json')
        os.makedirs(os.path.dirname(f), exist_ok=True)
        with open(f, 'w') as fh:
            json.dump(payload, fh)
    except Exception:
        pass
    return jsonify({'status': 'success', **result})


@app.route('/api/face/enroll_capture', methods=['POST'])
def api_face_enroll_capture():
    """Browser sends auto-captured high-quality frame after stable real-face detection."""
    data = request.get_json(silent=True) or {}
    email = (data.get('email') or '').strip().lower()
    images = data.get('images') or []
    image = data.get('image_base64') or data.get('image')
    device_id = data.get('device_id', 'ESP32CAM-ENTRY-BROWSER')
    token = data.get('enrollment_token') or request.args.get('enrollment_token')
    if image and not images:
        images = [image]
    if not email or not is_valid_email(email):
        return jsonify({'status': 'error', 'message': 'Valid email is required'}), 400

    pending, resolve_err = _resolve_enroll_session('face', token=token, email=email)
    if resolve_err and not token and 'No active enrollment' in resolve_err:
        legacy = _read_face_pending()
        if legacy and legacy.get('enrollment_active'):
            age = time.time() - float(legacy.get('timestamp') or 0)
            if age > FACE_ENROLL_TIMEOUT:
                _clear_face_pending()
                resolve_err = 'Enrollment session expired. Please click Register again.'
            elif (legacy.get('email') or '').strip().lower() == email:
                pending, resolve_err = legacy, None
    if resolve_err:
        return jsonify({'status': 'error', 'message': resolve_err}), 409 if 'Multiple' in resolve_err else 400
    if not images:
        return jsonify({'status': 'error', 'message': 'No captured face image provided'}), 400

    token = pending.get('token')
    user_id = pending.get('user_id')

    def finish(result, status_code=200):
        success = bool(result.get('success'))
        payload = {
            'success': success,
            'status': 'success' if success else 'error',
            'user_id': user_id,
            'email': email,
            'message': result.get('message', 'Face registered successfully' if success else 'Face enrollment failed'),
            'samples': result.get('samples', 1),
            'conflict': bool(result.get('conflict')),
            'token': token,
            'enrollment_token': token,
            'timestamp': time.time()
        }
        _clear_face_pending(token)
        _write_face_result(payload, token)
        if success:
            db.add_log('INFO', f"Face enrolled (live capture) - user_id={user_id} email={email} samples={payload['samples']} provider={result.get('provider')} token={token}")
        else:
            db.add_log('WARN', f"Face enroll_capture failed - user_id={user_id} email={email} reason={payload['message']}")
        return jsonify(payload), status_code

    try:
        import face_service
        provider = (params.get('face_provider') if isinstance(params, dict) else None) or os.environ.get('FACE_PROVIDER', 'auto')
        validated_images = []
        for img in images[:5]:
            analysis = face_service.analyze_face_frame(img, provider=provider)
            if not analysis.get('ok'):
                return finish({
                    'success': False,
                    'message': analysis.get('message') or 'Face validation failed'
                }, 400)
            validated_images.append(img)
        result = face_service.enroll_face_images(user_id, validated_images, device_id=device_id, provider=provider)
    except db.BiometricConflictError as e:
        result = {'success': False, 'message': str(e), 'conflict': True}
    except Exception as e:
        _clear_face_pending(token)
        db.add_log('ERROR', f'Face enroll_capture error: {str(e)}')
        return jsonify({'status': 'error', 'message': f'Face enrollment error: {str(e)}'}), 500

    return finish(result, 200 if result.get('success') else 400)


@app.route('/api/face/status/<user_id>', methods=['GET'])
def api_face_status(user_id):
    face = db.get_face_by_user(user_id)
    return jsonify({'status': 'success', 'enrolled': bool(face), 'face': {
        'user_id': face.get('user_id'),
        'samples': face.get('samples'),
        'enrolled_at': face.get('enrolled_at'),
        'updated_at': face.get('updated_at'),
        'device_id': face.get('device_id'),
        'encoding_format': face.get('encoding_format')
    } if face else None})


@app.route('/api/face/status_by_email', methods=['POST'])
def api_face_status_by_email():
    data = request.get_json(silent=True) or request.form
    email = (data.get('email') or '').strip().lower()
    if not email or not is_valid_email(email):
        return jsonify({'status': 'error', 'enrolled': False, 'message': 'Valid email required'}), 400
    user = db.get_user_by_email(email)
    if not user:
        return jsonify({'status': 'success', 'enrolled': False, 'user_exists': False})
    face = db.get_face_by_user(user['id'])
    return jsonify({'status': 'success', 'enrolled': bool(face), 'user_exists': True, 'user_id': user['id']})

# Prevent repeated gate openings / duplicate transactions from fast camera polling.
_RECENT_FACE_GRANTS = {}
_FACE_GRANT_COOLDOWN_SECONDS = 12

# Pending gate-open commands for ESP8266 gate controllers.
# ESP32-CAM performs face recognition only; when server grants access it queues
# a one-time open command here for the matching ESP8266 gate controller to consume.
_PENDING_GATE_COMMANDS = {}
_GATE_COMMAND_TTL_SECONDS = 30


def _face_grant_blocked(user_id, action):
    key = f"{user_id}:{action}"
    now = time.time()
    last = _RECENT_FACE_GRANTS.get(key)
    if last and (now - last) < _FACE_GRANT_COOLDOWN_SECONDS:
        return True, int(_FACE_GRANT_COOLDOWN_SECONDS - (now - last))
    return False, 0


def _mark_face_grant(user_id, action):
    _RECENT_FACE_GRANTS[f"{user_id}:{action}"] = time.time()


def _gate_command_key(gate_type, station_id=None, device_id=None):
    gt = (gate_type or '').upper().strip() or 'UNKNOWN'
    if station_id not in (None, '', 'null'):
        return f"{gt}:STATION:{station_id}"
    if device_id:
        return f"{gt}:DEVICE:{device_id}"
    return f"{gt}:ANY"


def _queue_gate_open_command(gate_type, station_id=None, device_id=None, user_name=None, action=None, source='face', open_gate=True):
    now = time.time()
    payload = {
        'open_gate': bool(open_gate),
        'gate_type': (gate_type or '').upper(),
        'station_id': station_id,
        'device_id': device_id,
        'user_name': user_name,
        'action': action,
        'source': source,
        'created_at': now,
        'expires_at': now + _GATE_COMMAND_TTL_SECONDS,
    }
    keys = {
        _gate_command_key(gate_type, station_id=station_id),
        _gate_command_key(gate_type, station_id=None, device_id=None),
    }
    if device_id:
        keys.add(_gate_command_key(gate_type, device_id=device_id))
    for k in keys:
        _PENDING_GATE_COMMANDS[k] = dict(payload)
    return payload


def _pop_gate_open_command(gate_type, station_id=None, device_id=None):
    now = time.time()
    # Prefer most specific key.
    keys = []
    if station_id not in (None, '', 'null'):
        keys.append(_gate_command_key(gate_type, station_id=station_id))
    if device_id:
        keys.append(_gate_command_key(gate_type, device_id=device_id))
    keys.append(_gate_command_key(gate_type))
    for k in keys:
        cmd = _PENDING_GATE_COMMANDS.get(k)
        if not cmd:
            continue
        if cmd.get('expires_at', 0) < now:
            _PENDING_GATE_COMMANDS.pop(k, None)
            continue
        # Consume matching command and clear related keys to avoid duplicate openings.
        for kk in list(_PENDING_GATE_COMMANDS.keys()):
            c = _PENDING_GATE_COMMANDS.get(kk)
            if not c:
                continue
            same = (
                (c.get('gate_type') or '').upper() == (gate_type or '').upper()
                and c.get('created_at') == cmd.get('created_at')
                and c.get('action') == cmd.get('action')
                and c.get('user_name') == cmd.get('user_name')
            )
            if same:
                _PENDING_GATE_COMMANDS.pop(kk, None)
        return cmd
    return None


@app.route('/api/face/verify', methods=['POST'])
def api_face_verify():
    # ESP32-CAM verifies a face (entry or exit gate). Server-side recognition.
    data = request.get_json(silent=True) or {}
    if not data and request.form:
        data = request.form.to_dict()
    image = data.get('image_base64') or data.get('image')
    if not image and request.files:
        for k in ('image', 'frame', 'file'):
            if k in request.files:
                image = request.files[k].read()
                break
    action = (data.get('action') or 'AUTO').upper()
    station_id = data.get('station_id')
    station_name = data.get('station_name')
    device_id = data.get('device_id', 'ESP32CAM-GATE')
    gate_type = (data.get('gate_type') or '').upper()
    if not image:
        return jsonify({'success': False, 'status': 'denied', 'access': 'denied', 'gate_open': False, 'led': 'red', 'beep': 'error', 'message': 'No face image provided'}), 400
    emg = app.config.get('EMERGENCY_GATE')
    if emg == 'OPEN':
        app.config['EMERGENCY_GATE'] = None
        db.add_log('INFO', f'Emergency gate override activated (face) device={device_id}')
        return jsonify({'success': True, 'status': 'success', 'access': 'granted', 'gate_open': True, 'led': 'green', 'beep': 'success', 'message': 'Access granted. Emergency gate opening.'})
    try:
        import face_service
        provider = (params.get('face_provider') if isinstance(params, dict) else None) or os.environ.get('FACE_PROVIDER', 'auto')
        match = face_service.verify_face_image(image, provider=provider)
    except Exception as e:
        db.add_log('ERROR', f'Face verification service error: {str(e)}')
        return jsonify({'success': False, 'status': 'denied', 'access': 'denied', 'gate_open': False, 'led': 'red', 'beep': 'error', 'message': 'Face verification system error'}), 500
    if not match.get('success'):
        db.add_log('WARN', f"Face denied - device={device_id} gate={gate_type} reason={match.get('message')}")
        return jsonify({'success': False, 'status': 'denied', 'access': 'denied', 'gate_open': False, 'led': 'red', 'beep': 'error', 'message': match.get('message', 'Face not recognized')})
    try:
        station_id = int(station_id) if station_id not in (None, '', 'null') else None
    except Exception:
        station_id = None
    user_id = match['user_id']
    user = db.get_user_by_id(user_id)
    if not user:
        return jsonify({'success': False, 'status': 'denied', 'access': 'denied', 'gate_open': False, 'led': 'red', 'beep': 'error', 'message': 'User not found'})
    resolved_action = action
    if action == 'AUTO':
        active = db.get_active_travel(user_id)
        resolved_action = 'EXIT' if active else 'ENTRY'
    if gate_type == 'ENTRY':
        resolved_action = 'ENTRY'
    elif gate_type == 'EXIT':
        resolved_action = 'EXIT'

    blocked, wait_s = _face_grant_blocked(user_id, resolved_action)
    if blocked:
        return jsonify({'success': False, 'status': 'denied', 'access': 'denied', 'gate_open': False, 'led': 'yellow', 'beep': 'warn', 'message': f'Already verified. Please wait {wait_s}s before retry.', 'user_id': user_id, 'user_name': user.get('name'), 'action': resolved_action, 'auth_method': 'face', 'cooldown': True})

    if resolved_action == 'ENTRY':
        result = svc.do_entry(user_id, station_name, station_id)
    else:
        result = svc.do_exit(user_id, station_name, station_id)
    granted = result.get('status') == 'success' or result.get('gate_open') is True
    deny_reason = (result.get('popup_message') or result.get('reason') or match.get('message') or '')
    if granted:
        _mark_face_grant(user_id, resolved_action)
        # ESP32-CAM does NOT control servo/gate. Queue command for ESP8266 gate controller.
        if gate_type in ('ENTRY', 'EXIT'):
            _queue_gate_open_command(gate_type=gate_type, station_id=station_id, device_id=None,
                                     user_name=user.get('name'), action=resolved_action, source='face', open_gate=True)
    else:
        # Queue denied feedback only for identified-user business-rule denials (not noisy no-face frames).
        if gate_type in ('ENTRY', 'EXIT'):
            msg_l = str(deny_reason).lower()
            noisy = ('no face' in msg_l or 'multiple face' in msg_l or 'no face image' in msg_l or 'could not decode' in msg_l or 'not recognized' in msg_l)
            if not noisy:
                _queue_gate_open_command(gate_type=gate_type, station_id=station_id, device_id=None,
                                         user_name=user.get('name'), action=resolved_action, source='face_denied', open_gate=False)
    db.add_log('INFO', f"Face {'granted' if granted else 'denied'} - user_id={user_id} action={resolved_action} gate={gate_type} device={device_id} distance={match.get('distance')}")
    resp = {'success': bool(granted), 'status': result.get('status', 'denied'), 'access': 'granted' if granted else 'denied', 'gate_open': bool(result.get('gate_open', False)), 'led': result.get('led', 'green' if granted else 'red'), 'beep': result.get('beep', 'success' if granted else 'error'), 'message': result.get('popup_message') or result.get('reason') or ('Access granted. Gate opening.' if granted else 'Access denied.'), 'user_id': user_id, 'user_name': user.get('name'), 'balance': result.get('balance'), 'action': resolved_action, 'auth_method': 'face'}
    if result.get('fare') is not None:
        resp['fare'] = result.get('fare')
    return jsonify(resp)

@app.route('/api/fingerprint/enroll', methods=['POST'])
def api_enroll_fingerprint():
    data = request.get_json(silent=True) or request.form
    user_id = data.get('user_id')
    fingerprint_id = data.get('fingerprint_id')
    if not user_id or not fingerprint_id:
        return jsonify({'status': 'error', 'message': 'Missing parameters'}), 400
    try:
        db.enroll_fingerprint(int(user_id), int(fingerprint_id))
        db.add_log('INFO', f'Fingerprint enrolled uid={user_id} fpid={fingerprint_id}')
        return jsonify({'status': 'success', 'message': 'Fingerprint enrolled'})
    except db.BiometricConflictError as e:
        return jsonify({'status': 'error', 'error': 'fingerprint_conflict', 'message': str(e)}), 409
    except Exception as e:
        return jsonify({'status': 'error', 'message': 'Fingerprint enrollment failed'}), 500


@app.route('/api/fingerprint/verify', methods=['POST'])
def api_verify_fingerprint():
    """Enhanced fingerprint verification with proper access/denied responses"""
    data = request.get_json(silent=True) or request.form
    fingerprint_id = data.get('fingerprint_id')
    action = data.get('action', 'AUTO')
    station_id = data.get('station_id')
    station_name = data.get('station_name')
    device_id = data.get('device_id', 'unknown')

    print(f"DEBUG: Fingerprint verification request - ID: {fingerprint_id}, Action: {action}, Device: {device_id}")

    # Validate required parameters
    if not fingerprint_id:
        print("DEBUG: Missing fingerprint_id parameter")
        db.add_log('WARN', 'Fingerprint verification failed - missing fingerprint_id')
        return jsonify({
            'success': False,
            'mode': 'access',
            'access': 'denied',
            'message': 'Access denied. Invalid request.'
        }), 400

    # Convert fingerprint_id to int
    try:
        fp_int = int(fingerprint_id)
    except (ValueError, TypeError) as e:
        print(f"DEBUG: Invalid fingerprint_id format: {fingerprint_id} - {str(e)}")
        db.add_log('WARN', f'Fingerprint verification failed - invalid ID format: {fingerprint_id}')
        return jsonify({
            'success': False,
            'mode': 'access',
            'access': 'denied',
            'message': 'Access denied. Invalid fingerprint format.'
        }), 400

    # Handle -1 case (unregistered fingerprint from sensor)
    if fp_int == -1:
        print("DEBUG: Unregistered fingerprint detected from sensor")
        db.add_log('WARN', 'Access denied - Fingerprint not registered')
        return jsonify({
            'success': False,
            'mode': 'access',
            'access': 'denied',
            'message': 'Access denied. Fingerprint not registered.'
        })

    # Emergency override check
    emg = app.config.get('EMERGENCY_GATE')
    if emg == 'OPEN':
        app.config['EMERGENCY_GATE'] = None
        db.add_log('INFO', 'Emergency gate override activated')
        return jsonify({
            'success': True,
            'mode': 'access',
            'fingerprint_id': fingerprint_id,
            'access': 'granted',
            'message': 'Access granted. Emergency gate opening.'
        })

    # Call device service for verification
    try:
        result = svc.device_handle_verify(fp_int, action=action, station_name=station_name, station_id=station_id)
        print(f"DEBUG: Verification result: {result}")
        
        # Convert result to proper API response format with hardware signals
        if result.get('status') == 'auto_registered':
            db.add_log('WARN', f'Blocked auto-registration grant for fingerprint_id={fingerprint_id}')
            return jsonify({
                'success': False,
                'mode': 'access',
                'fingerprint_id': fingerprint_id,
                'access': 'denied',
                'message': 'Access denied. Register fingerprint and face first.',
                'gate_open': False,
                'led': 'red',
                'beep': 'error'
            })
        if result.get('status') == 'success' or result.get('gate_open') == True:
            return jsonify({
                'success': True,
                'mode': 'access',
                'fingerprint_id': fingerprint_id,
                'access': 'granted',
                'message': 'Access granted. Gate opening.',
                'gate_open': result.get('gate_open', True),
                'led': result.get('led', 'green'),
                'beep': result.get('beep', 'success')
            })
        else:
            return jsonify({
                'success': False,
                'mode': 'access',
                'access': 'denied',
                'message': result.get('reason', 'Access denied. Fingerprint not registered.'),
                'gate_open': result.get('gate_open', False),
                'led': result.get('led', 'red'),
                'beep': result.get('beep', 'error')
            })
    except Exception as e:
        print(f"DEBUG: Verification service error: {str(e)}")
        db.add_log('ERROR', f'Fingerprint verification service error: {str(e)}')
        return jsonify({
            'success': False,
            'mode': 'access',
            'access': 'denied',
            'message': 'Access denied. System error.',
            'gate_open': False,
            'led': 'red',
            'beep': 'error'
        }), 500


@app.route('/api/fingerprint/verify_auto', methods=['POST'])
def api_verify_fingerprint_auto():
    """Automatic exit verification - requires fingerprint ID for user-specific exit"""
    data = request.get_json(silent=True) or request.form
    action = data.get('action', 'AUTO')
    station_id = data.get('station_id')
    station_name = data.get('station_name')
    device_id = data.get('device_id', 'unknown')
    auto_mode = data.get('auto_mode', False)
    fingerprint_id = data.get('fingerprint_id')

    print(f"DEBUG: Automatic exit verification request - Action: {action}, Device: {device_id}, Fingerprint ID: {fingerprint_id}")

    if auto_mode and action == 'EXIT':
        if not fingerprint_id:
            print("DEBUG: No fingerprint ID provided - cannot do user-specific exit")
            db.add_log('WARN', 'Automatic exit denied - fingerprint ID required for user-specific exit')
            return jsonify({
                'success': False,
                'status': 'denied',
                'gate_open': False,
                'message': 'Fingerprint ID required - Please use the same fingerprint you used for entry'
            })
        
        print("DEBUG: User-specific exit mode - finding user by fingerprint ID")
        db.add_log('INFO', f'User-specific exit verification initiated - fingerprint_id={fingerprint_id}')
        
        # Find user by fingerprint ID
        user = db.get_user_by_fingerprint(fingerprint_id)
        
        if not user:
            print("DEBUG: User not found for this fingerprint ID")
            db.add_log('WARN', f'User-specific exit denied - fingerprint_id={fingerprint_id} not found')
            return jsonify({
                'success': False,
                'status': 'denied',
                'gate_open': False,
                'message': 'Fingerprint not registered - Please register first'
            })
        
        user_id = user['id']
        print(f"DEBUG: Found user - user_id: {user_id}, user_name: {user['name']}")
        
        # Check if this user has active travel
        active_travel = db.get_active_travel(user_id)
        
        if not active_travel:
            # Journey just completed but the gate did not open - allow a repeat
            # scan inside the grace window WITHOUT charging the fare twice.
            grace = svc.get_exit_grace_travel(user_id)
            if grace:
                print("DEBUG: Re-scan within exit grace window - approving without extra fare")
                db.add_log('INFO', f'EXIT GRACE: {user["name"]} re-scan within grace window - no extra fare')
                return jsonify({
                    'success': True,
                    'status': 'success',
                    'gate_open': True,
                    'message': f'Exit approved for {user["name"]} - journey already charged',
                    'user_id': user_id,
                    'user_name': user['name'],
                    'fingerprint_id': fingerprint_id,
                    'fare': 0,
                    'balance': (db.get_wallet(user_id) or {}).get('balance', 0),
                    'from_station': grace.get('from_station'),
                    'to_station': grace.get('to_station')
                })
            print("DEBUG: No active travel found for this user")
            db.add_log('ALERT', f'User-specific exit denied - user_id={user_id} has no active travel')
            svc.report_illegal_exit(user, station_name, station_id, device_id)
            return jsonify({
                'success': False,
                'status': 'denied',
                'gate_open': False,
                'malfunction': True,
                'message': f'{user["name"]} has no active travel - Exit blocked and reported to operator'
            })
        
        print(f"DEBUG: Active travel found - from: {active_travel['from_station']}, entry_time: {active_travel['entry_time']}")
        
        # Proceed with exit logic for this specific user
        try:
            result = svc.do_exit(user_id, station_name, station_id)
            
            if result.get('status') == 'success':
                print("DEBUG: User-specific exit successful")
                db.add_log('INFO', f'User-specific exit successful - user_id={user_id} user_name={user["name"]} fare={result.get("fare")}')
                return jsonify({
                    'success': True,
                    'status': 'success',
                    'gate_open': True,
                    'message': f'Exit granted for {user["name"]} - Fare deducted',
                    'user_id': user_id,
                    'user_name': user['name'],
                    'fingerprint_id': fingerprint_id,
                    'fare': result.get('fare'),
                    'balance': result.get('balance'),
                    'from_station': result.get('from'),
                    'to_station': result.get('to')
                })
            else:
                print(f"DEBUG: User-specific exit failed - {result.get('reason')}")
                db.add_log('WARN', f'User-specific exit failed - user_id={user_id} reason={result.get("reason")}')
                return jsonify({
                    'success': False,
                    'status': 'denied',
                    'gate_open': False,
                    'message': result.get('reason', 'Exit denied')
                })
        except Exception as e:
            print(f"DEBUG: Error in user-specific exit: {str(e)}")
            db.add_log('ERROR', f'User-specific exit error: {str(e)}')
            return jsonify({
                'success': False,
                'status': 'error',
                'gate_open': False,
                'message': 'System error during exit'
            }), 500
    
    # Fallback to normal verification
    return jsonify({
        'success': False,
        'status': 'error',
        'gate_open': False,
        'message': 'Invalid verification request'
    }), 400


@app.route('/api/fingerprint/match', methods=['POST'])
def api_match_fingerprint():
    """
    Server-side 1-to-N fingerprint match.

    The exit gate calls this when the finger it scanned is NOT in its own local
    database. The gate uploads the template it just captured and the server
    works out whose finger it is by comparing it against every template captured
    at enrollment time.

    This is what removes the per-passenger enrolment dance from the exit gate:
    a new thumb user enrols once at the entry gate and can then board and exit
    normally, with nothing extra to do at the exit.

    The gate's own local match still runs first, so this is only a fallback for
    the cases the local database cannot answer.
    """
    data = request.get_json(silent=True) or request.form
    template_data = data.get('template_data')
    device_id = data.get('device_id', 'unknown')
    station_id = data.get('station_id')
    station_name = data.get('station_name')
    match_only = str(data.get('match_only', '')).lower() in ('1', 'true', 'yes')

    if not template_data:
        return jsonify({
            'success': False, 'status': 'denied', 'gate_open': False,
            'message': 'No fingerprint template supplied'
        }), 400

    try:
        scanned = db.decrypt_fingerprint_template(template_data) if isinstance(template_data, dict) else db.decode_fingerprint_template(template_data)
    except Exception:
        return jsonify({
            'success': False, 'status': 'denied', 'gate_open': False,
            'message': 'Invalid fingerprint template payload'
        }), 400
    if not scanned:
        return jsonify({
            'success': False, 'status': 'denied', 'gate_open': False,
            'message': 'Fingerprint template could not be read'
        }), 400

    best, runner_up = db.match_fingerprint_template(scanned)
    known = len(db.get_stored_fingerprint_templates())

    if not best:
        top_score = runner_up['score'] if runner_up else 0.0
        print(f"DEBUG: Server-side match FAILED - device={device_id} templates={known} best_score={top_score}")
        db.add_log('WARN', f'Server-side fingerprint match failed - device_id={device_id} best_score={top_score} templates={known}')
        return jsonify({
            'success': False, 'status': 'denied', 'gate_open': False,
            'message': 'Fingerprint not recognised - please enrol at the entry gate',
            'match_score': top_score,
            'templates_checked': known
        })

    user = db.get_user_by_id(best['user_id'])
    if not user:
        print(f"DEBUG: Server-side match hit a template with no user record - user_id={best['user_id']}")
        return jsonify({
            'success': False, 'status': 'denied', 'gate_open': False,
            'message': 'Fingerprint is not linked to any account'
        })

    print(f"DEBUG: Server-side MATCH - user_id={user['id']} name={user['name']} score={best['score']} runner_up={runner_up['score'] if runner_up else 'n/a'}")

    if match_only:
        return jsonify({
            'success': True, 'status': 'matched', 'gate_open': False,
            'user_id': user['id'], 'user_name': user['name'],
            'fingerprint_id': best['fingerprint_id'],
            'match_score': best['score']
        })

    # A fuzzy match is a weaker claim on identity than a local sensor match, so
    # it is logged explicitly rather than slipping through as an ordinary exit.
    db.add_log('INFO', f'Server-side fingerprint match - user_id={user["id"]} user_name={user["name"]} '
                       f'fingerprint_id={best["fingerprint_id"]} score={best["score"]} device_id={device_id}')

    if not db.get_active_travel(user['id']):
        # Journey just completed but the gate did not open - allow a repeat scan
        # inside the grace window WITHOUT charging the fare a second time.
        grace = svc.get_exit_grace_travel(user['id'])
        if grace:
            db.add_log('INFO', f'EXIT GRACE: {user["name"]} re-scan within grace window - no extra fare')
            return jsonify({
                'success': True, 'status': 'success', 'gate_open': True,
                'user_id': user['id'], 'user_name': user['name'],
                'fingerprint_id': best['fingerprint_id'],
                'fare': 0,
                'balance': (db.get_wallet(user['id']) or {}).get('balance', 0),
                'from_station': grace.get('from_station'),
                'to_station': grace.get('to_station'),
                'message': f'Exit approved for {user["name"]} - journey already charged'
            })
        svc.report_illegal_exit(user, station_name, station_id, device_id)
        return jsonify({
            'success': False, 'status': 'denied', 'gate_open': False,
            'malfunction': True,
            'user_id': user['id'], 'user_name': user['name'],
            'message': f'{user["name"]} has no active travel - Exit blocked and reported to operator'
        })

    try:
        result = svc.do_exit(user['id'], station_name, station_id)
    except Exception as e:
        print(f"DEBUG: Error in server-side exit: {str(e)}")
        db.add_log('ERROR', f'Server-side exit error for user_id={user["id"]}: {str(e)}')
        return jsonify({
            'success': False, 'status': 'error', 'gate_open': False,
            'message': 'System error during exit'
        }), 500

    if result.get('status') == 'success':
        db.add_log('INFO', f'Server-side exit successful - user_id={user["id"]} user_name={user["name"]} '
                           f'fare={result.get("fare")} match_score={best["score"]}')
        return jsonify({
            'success': True, 'status': 'success', 'gate_open': True,
            'user_id': user['id'], 'user_name': user['name'],
            'fingerprint_id': best['fingerprint_id'],
            'match_score': best['score'],
            'message': f'Exit granted for {user["name"]} - Fare deducted',
            'fare': result.get('fare'),
            'balance': result.get('balance'),
            'from_station': result.get('from'),
            'to_station': result.get('to')
        })

    db.add_log('WARN', f'Server-side exit denied - user_id={user["id"]} reason={result.get("reason")}')
    return jsonify({
        'success': False, 'status': 'denied', 'gate_open': False,
        'user_id': user['id'], 'user_name': user['name'],
        'match_score': best['score'],
        'message': result.get('reason', 'Exit denied')
    })


@app.route('/api/fingerprint/templates', methods=['GET'])
def api_fingerprint_templates():
    """
    Which users the server can currently recognise by fingerprint.

    Every gate that enrols a thumb SHOULD end up with an entry here. Anyone
    missing is a user who can only be recognised by a gate that happens to have
    them enrolled locally.
    """
    fingerprints = db._read_json_file(db.FINGERPRINTS_DB_PATH)
    entries = []
    for fp in fingerprints:
        raw = db.decrypt_fingerprint_template(fp.get('template_data'))
        owner_id = db._resolve_fp_user_id(fp)
        user = db.get_user_by_id(owner_id) or {}
        entries.append({
            'subject_id': fp.get('subject_id') or fp.get('pseudonymous_id'),
            'user_name': user.get('name', 'Unknown'),
            'fingerprint_id': fp.get('fingerprint_id'),
            'template_saved': bool(raw),
            'template_encrypted': isinstance(fp.get('template_data'), dict) and bool(fp.get('template_data', {}).get('enc')),
            'enrolled_at': fp.get('enrolled_at')
        })

    saved = sum(1 for e in entries if e['template_saved'])
    return jsonify({
        'success': True,
        'total_users': len(entries),
        'recognisable_by_server': saved,
        'entries': entries
    })


@app.route('/api/auto_registered', methods=['GET'])
def api_get_auto_registered():
    """Get latest auto-registered fingerprint for frontend display"""
    import json
    import os
    auto_reg_file = os.path.join(os.path.dirname(__file__), '..', 'database', 'auto_registered.json')
    
    if os.path.exists(auto_reg_file):
        try:
            with open(auto_reg_file, 'r') as f:
                auto_reg_data = json.load(f)
            # Delete file after reading
            os.remove(auto_reg_file)
            return jsonify({'status': 'success', 'data': auto_reg_data})
        except Exception as e:
            print(f"DEBUG: Error reading auto-registration data: {str(e)}")
            return jsonify({'status': 'error', 'message': 'Failed to read auto-registration data'}), 500
    
    return jsonify({'status': 'no_data', 'message': 'No auto-registered fingerprint'})


@app.route('/api/stations', methods=['GET'])
def api_stations():
    stations = [{'id': s['id'], 'name': s['name'], 'code': s['code']} for s in db.get_all_stations()]
    sim = db.get_simulation_config()
    return jsonify({
        'status': 'success',
        'stations': stations,
        'entry_station_id': sim['entry_station_id'] if sim else 1,
        'exit_station_id': sim['exit_station_id'] if sim else 3
    })


@app.route('/api/sim/config', methods=['GET', 'POST'])
def api_sim_config():
    if request.method == 'POST':
        data = request.get_json(silent=True) or request.form
        entry_id = int(data.get('entry_station_id', 1))
        exit_id = int(data.get('exit_station_id', 3))
        db.set_simulation_config(entry_id, exit_id)
    sim = db.get_simulation_config()
    e = db.get_station_by_id(sim['entry_station_id'])
    x = db.get_station_by_id(sim['exit_station_id'])
    fare = db.get_fare(sim['entry_station_id'], sim['exit_station_id'])
    return jsonify({
        'status': 'success',
        'entry_station_id': sim['entry_station_id'],
        'exit_station_id': sim['exit_station_id'],
        'entry_station': e['name'] if e else '',
        'exit_station': x['name'] if x else '',
        'simulation_mode': bool(sim['simulation_mode']),
        'fare_between': fare
    })


@app.route('/api/fare', methods=['GET'])
def api_fare():
    from_id = int(request.args.get('from', 1))
    to_id = int(request.args.get('to', 3))
    f = db.get_station_by_id(from_id)
    t = db.get_station_by_id(to_id)
    fare = db.get_fare(from_id, to_id)
    return jsonify({
        'status': 'success',
        'from_id': from_id, 'to_id': to_id,
        'from_name': f['name'] if f else '',
        'to_name': t['name'] if t else '',
        'fare': fare
    })


# ==========================================================================
# REST API - GENERIC
# ==========================================================================
@app.route('/api/user/<int:user_id>', methods=['GET'])
def api_get_user(user_id):
    user = db.get_user_by_id(user_id)
    if not user:
        return jsonify({'status': 'error', 'message': 'User not found'}), 404
    wallet = db.get_wallet(user_id)
    fp = db.get_fingerprint(user_id)
    active = db.get_active_travel(user_id)
    return jsonify({
        'status': 'success',
        'user': {'id': user['id'], 'name': user['name'], 'email': user['email'], 'mobile': user['mobile']},
        'wallet_balance': wallet['balance'] if wallet else 0,
        'fingerprint_enrolled': fp is not None,
        'fingerprint_id': fp['fingerprint_id'] if fp else None,
        'travelling': active is not None
    })


@app.route('/api/wallet/<int:user_id>', methods=['GET'])
def api_get_wallet(user_id):
    wallet = db.get_wallet(user_id)
    if not wallet:
        return jsonify({'status': 'error', 'message': 'Wallet not found'}), 404
    return jsonify({
        'status': 'success', 'user_id': user_id,
        'balance': wallet['balance'], 'updated_at': wallet['updated_at']
    })


@app.route('/api/entry', methods=['POST'])
def api_entry_manual():
    data = request.get_json(silent=True) or request.form
    user_id = data.get('user_id')
    if not user_id:
        return jsonify({'status': 'error', 'message': 'Missing user_id'}), 400
    station_id = data.get('station_id')
    station_name = data.get('station_name')
    try:
        station_id = int(station_id) if station_id else None
    except (TypeError, ValueError):
        return jsonify({'status': 'error', 'message': 'station_id must be numeric'}), 400
    # user_id is a string like 'B1001', not numeric - don't coerce with int()
    res = svc.do_entry(user_id, station_name, station_id)
    return jsonify(res)


@app.route('/api/hardware/ping', methods=['GET', 'POST'])
def api_hardware_ping():
    data = request.get_json(silent=True) or request.form or {}
    device_id = data.get('device_id', 'ESP32-GATE-01')
    device_type = data.get('type', 'ENTRY_GATE')
    station = data.get('station', 'Unknown')
    gate_type = data.get('gate_type', 'AUTO')  # ENTRY, EXIT, or AUTO
    app.config['ESP32_ONLINE'] = True
    app.config['ESP32_LAST_PING'] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    db.device_ping(device_id, device_type, station, gate_type)
    sim = db.get_simulation_config()
    
    # Get detailed station information
    entry_station = db.get_station_by_id(sim['entry_station_id']) if sim else None
    exit_station = db.get_station_by_id(sim['exit_station_id']) if sim else None
    
    # Determine which station this gate should use based on gate_type
    assigned_station_id = None
    assigned_station_name = None
    
    if gate_type == 'ENTRY':
        assigned_station_id = sim['entry_station_id'] if sim else 1
        assigned_station_name = entry_station['name'] if entry_station else 'Unknown'
    elif gate_type == 'EXIT':
        assigned_station_id = sim['exit_station_id'] if sim else 3
        assigned_station_name = exit_station['name'] if exit_station else 'Unknown'
    else:  # AUTO - use entry by default
        assigned_station_id = sim['entry_station_id'] if sim else 1
        assigned_station_name = entry_station['name'] if entry_station else 'Unknown'
    
    return jsonify({
        'status': 'connected',
        'message': 'ESP32 Connected',
        'server_time': datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        'sim_entry_station_id': sim['entry_station_id'] if sim else 1,
        'sim_exit_station_id': sim['exit_station_id'] if sim else 3,
        'entry_station_name': entry_station['name'] if entry_station else 'Unknown',
        'exit_station_name': exit_station['name'] if exit_station else 'Unknown',
        'assigned_station_id': assigned_station_id,
        'assigned_station_name': assigned_station_name,
        'gate_type': gate_type
    })



@app.route('/api/hardware/gate_command', methods=['GET'])
def api_hardware_gate_command():
    """ESP8266 gate controller polls this for server-authorized open/deny actions."""
    device_id = request.args.get('device_id')
    gate_type = (request.args.get('gate_type') or 'AUTO').upper()
    station_id = request.args.get('station_id')
    try:
        station_id = int(station_id) if station_id not in (None, '', 'null') else None
    except Exception:
        station_id = None
    if station_id is None:
        sim = db.get_simulation_config()
        if gate_type == 'ENTRY':
            station_id = sim.get('entry_station_id') if sim else 1
        elif gate_type == 'EXIT':
            station_id = sim.get('exit_station_id') if sim else 3
    cmd = _pop_gate_open_command(gate_type, station_id=station_id, device_id=device_id)
    return jsonify({'status': 'success', 'gate_command': cmd, 'server_time': datetime.now().strftime('%Y-%m-%d %H:%M:%S')})

@app.route('/api/hardware/config', methods=['GET'])
def api_hardware_config():
    """Get current gate configuration - reflects operator changes immediately"""
    device_id = request.args.get('device_id', 'ESP32-GATE-01')
    gate_type = request.args.get('gate_type', 'AUTO')  # ENTRY, EXIT, or AUTO
    
    sim = db.get_simulation_config()
    
    # Get detailed station information
    entry_station = db.get_station_by_id(sim['entry_station_id']) if sim else None
    exit_station = db.get_station_by_id(sim['exit_station_id']) if sim else None
    
    # Determine which station this gate should use based on gate_type
    assigned_station_id = None
    assigned_station_name = None
    
    if gate_type == 'ENTRY':
        assigned_station_id = sim['entry_station_id'] if sim else 1
        assigned_station_name = entry_station['name'] if entry_station else 'Unknown'
    elif gate_type == 'EXIT':
        assigned_station_id = sim['exit_station_id'] if sim else 3
        assigned_station_name = exit_station['name'] if exit_station else 'Unknown'
    else:  # AUTO - use entry by default
        assigned_station_id = sim['entry_station_id'] if sim else 1
        assigned_station_name = entry_station['name'] if entry_station else 'Unknown'
    
    # Calculate fare between entry and exit
    fare = db.get_fare(sim['entry_station_id'], sim['exit_station_id']) if sim else 0
    
    gate_command = _pop_gate_open_command(gate_type.upper(), station_id=assigned_station_id, device_id=device_id)
    return jsonify({
        'status': 'success',
        'message': 'Current gate configuration',
        'device_id': device_id,
        'gate_type': gate_type,
        'assigned_station_id': assigned_station_id,
        'assigned_station_name': assigned_station_name,
        'sim_entry_station_id': sim['entry_station_id'] if sim else 1,
        'sim_exit_station_id': sim['exit_station_id'] if sim else 3,
        'entry_station_name': entry_station['name'] if entry_station else 'Unknown',
        'exit_station_name': exit_station['name'] if exit_station else 'Unknown',
        'fare_between_stations': fare,
        'config_updated_at': datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        'gate_command': gate_command
    })


@app.route('/api/hardware/status', methods=['GET'])
def api_hardware_status():
    online = app.config.get('ESP32_ONLINE', False)
    last_ping = app.config.get('ESP32_LAST_PING', 'Never')
    return jsonify({'status': 'online' if online else 'offline', 'last_ping': last_ping})


@app.route('/api/user/recent-denial', methods=['GET'])
def api_recent_denial():
    """Pending access-denial notice for the logged-in user (dashboard popup).

    The notice is stored per user at the moment the gate denies them, so it
    survives a page reload and does not depend on a log-scan window.
    """
    if 'user_id' not in session:
        return jsonify({'has_denial': False})

    notice = db.get_denial(session['user_id'])
    if not notice:
        return jsonify({'has_denial': False})

    return jsonify({
        'has_denial': True,
        'id': notice['id'],
        'reason': notice['reason'],
        'message': notice['message'],
        'timestamp': notice['time']
    })


@app.route('/api/user/clear-denial', methods=['POST'])
def api_clear_denial():
    """Dismiss the popup so it is not shown again until the next denial."""
    if 'user_id' not in session:
        return jsonify({'success': False}), 401
    db.clear_denial(session['user_id'])
    return jsonify({'success': True})


@app.route('/api/user/blocked-events', methods=['GET'])
def api_user_blocked_events():
    """Recent BLOCKED gate events for the logged-in user.

    The dashboard polls this to render a blocked entry/exit LIVE in the wallet
    transaction list instead of waiting for the next full page reload.
    """
    if 'user_id' not in session:
        return jsonify({'success': False}), 401
    tx = db.get_transactions(session['user_id'], limit=30) or []
    blocked = [{
        'id': t['id'],
        'time': t.get('time'),
        'description': t.get('description'),
        'type': t.get('type')
    } for t in tx if t.get('type') == 'BLOCKED']
    return jsonify({'success': True, 'blocked': blocked})


def _parse_dt(value):
    for fmt in ('%Y-%m-%d %H:%M:%S.%f', '%Y-%m-%d %H:%M:%S', '%Y-%m-%d'):
        try:
            return datetime.strptime(str(value), fmt)
        except (TypeError, ValueError):
            continue
    return None


def _in_period(dt, period, now):
    if not dt:
        return False
    today = now.date()
    if period == 'yesterday':
        return dt.date() == (today - timedelta(days=1))
    if period == 'this_week':
        start = today - timedelta(days=today.weekday())
        return start <= dt.date() <= today
    if period == 'last_30_days':
        return dt >= (now - timedelta(days=30))
    if period == 'last_month':
        first_this = today.replace(day=1)
        last_month_end = first_this - timedelta(days=1)
        last_month_start = last_month_end.replace(day=1)
        return last_month_start <= dt.date() <= last_month_end
    if period == 'last_12_months':
        return dt >= (now - timedelta(days=365))
    return True  # all


@app.route('/api/user/transactions')
def api_user_transactions():
    """Filtered transaction history for dashboard analysis/export."""
    if 'user_id' not in session:
        return jsonify({'status': 'error', 'message': 'Unauthorized'}), 401
    period = request.args.get('period', 'all')
    now = datetime.now()
    txns = db.get_transactions(session['user_id'], limit=5000) or []
    items = []
    for t in txns:
        dt = _parse_dt(t.get('time'))
        if not _in_period(dt, period, now):
            continue
        items.append({
            'id': t.get('id'),
            'time': t.get('time'),
            'description': t.get('description', ''),
            'type': t.get('type', ''),
            'amount': float(t.get('amount') or 0)
        })
    total_credit = sum(i['amount'] for i in items if i['type'] == 'CREDIT')
    total_debit = sum(i['amount'] for i in items if i['type'] == 'DEBIT')
    return jsonify({
        'status': 'success', 'period': period, 'transactions': items,
        'count': len(items), 'total_credit': total_credit, 'total_debit': total_debit
    })


@app.route('/api/user/transactions/export')
def api_user_transactions_export():
    """Export filtered transaction history as CSV."""
    if 'user_id' not in session:
        return redirect(url_for('login'))
    period = request.args.get('period', 'all')
    now = datetime.now()
    txns = db.get_transactions(session['user_id'], limit=5000) or []
    rows = [['Time', 'Type', 'Description', 'Amount (Rs)']]
    for t in txns:
        dt = _parse_dt(t.get('time'))
        if not _in_period(dt, period, now):
            continue
        rows.append([t.get('time', ''), t.get('type', ''), t.get('description', ''), t.get('amount', 0)])
    buf = io.StringIO()
    csv.writer(buf).writerows(rows)
    out = io.BytesIO(buf.getvalue().encode('utf-8-sig'))
    out.seek(0)
    name = f"transactions_{session['user_id']}_{period}_{now.strftime('%Y%m%d')}.csv"
    return send_file(out, mimetype='text/csv', as_attachment=True, download_name=name)


@app.route('/api/hardware/enroll', methods=['POST'])
def api_hardware_enroll():
    """Trigger fingerprint enrollment on ESP32 hardware"""
    data = request.get_json(silent=True) or request.form or {}
    action = data.get('action', 'start')  # start, check_status, update_status, complete
    
    if action == 'start':
        # Check if user is logged in
        if 'user_id' not in session:
            return jsonify({
                'status': 'error',
                'message': 'Please login to enroll fingerprint'
            }), 401
        
        user_id = session['user_id']
        
        # Check if user already has a fingerprint
        user = db.get_user_by_id(user_id)
        if not user:
            return jsonify({
                'status': 'error',
                'message': 'User not found'
            }), 404
        
        fp = db.get_fingerprint(user_id)
        if fp is not None:
            # User already has a fingerprint enrolled
            db.add_log('WARN', f"Fingerprint enrollment attempted for user {user_id} who already has fingerprint_id {user['fingerprint_id']}")
            return jsonify({
                'status': 'error',
                'message': 'Fingerprint already exists - Please try with a new user or contact admin to reset',
                'enrollment_active': False,
                'already_enrolled': True
            }), 400
        
        # Store enrollment request in a global variable that ESP32 can poll
        app.config['ENROLLMENT_REQUEST'] = {
            'active': True,
            'user_id': user_id,
            'timestamp': datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            'status': 'waiting_for_hardware',
            'message': 'Waiting for hardware to respond...'
        }
        db.add_log('INFO', f'Hardware enrollment requested for user {user_id}')
        return jsonify({
            'status': 'success',
            'message': 'Enrollment request sent to hardware',
            'enrollment_active': True
        })
    
    elif action == 'check_status':
        enrollment = app.config.get('ENROLLMENT_REQUEST', {})
        if enrollment.get('active', False):
            return jsonify({
                'status': 'success',
                'enrollment_active': True,
                'enrollment_status': enrollment.get('status', 'waiting'),
                'fingerprint_id': enrollment.get('fingerprint_id'),
                'message': enrollment.get('message', 'Waiting for hardware...')
            })
        else:
            return jsonify({
                'status': 'success',
                'enrollment_active': False,
                'message': 'No active enrollment'
            })
    
    elif action == 'update_status':
        # Called by ESP32 to update enrollment progress
        status = data.get('status')
        message = data.get('message', '')
        if status:
            enrollment = app.config.get('ENROLLMENT_REQUEST', {})
            enrollment['status'] = status
            if message:
                enrollment['message'] = message
            app.config['ENROLLMENT_REQUEST'] = enrollment
            return jsonify({'status': 'success', 'message': 'Status updated'})
        else:
            return jsonify({'status': 'error', 'message': 'Missing status'}), 400
    
    elif action == 'complete':
        # Called by ESP32 when enrollment is complete
        fingerprint_id = data.get('fingerprint_id')
        if fingerprint_id:
            # Check if this fingerprint_id is already assigned to another user
            existing_user = db.get_user_by_fingerprint(fingerprint_id)
            if existing_user:
                # Fingerprint ID already in use by another user
                db.add_log('WARN', f"Fingerprint ID {fingerprint_id} already assigned to user {existing_user['id']}")
                app.config['ENROLLMENT_REQUEST'] = {
                    'active': False,
                    'status': 'failed',
                    'message': f'Fingerprint ID {fingerprint_id} already registered to another user',
                    'timestamp': datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                }
                return jsonify({
                    'status': 'error',
                    'message': f'Fingerprint ID {fingerprint_id} already registered to another user. Please use a different fingerprint.'
                }), 400
            
            app.config['ENROLLMENT_REQUEST'] = {
                'active': False,
                'status': 'completed',
                'fingerprint_id': fingerprint_id,
                'message': 'Fingerprint enrolled successfully',
                'timestamp': datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            }
            db.add_log('INFO', f'Hardware enrollment completed: {fingerprint_id}')
            return jsonify({'status': 'success', 'message': 'Enrollment completed'})
        else:
            # Enrollment failed
            app.config['ENROLLMENT_REQUEST'] = {
                'active': False,
                'status': 'failed',
                'message': 'Enrollment failed on hardware',
                'timestamp': datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            }
            db.add_log('WARN', 'Hardware enrollment failed')
            return jsonify({'status': 'error', 'message': 'Enrollment failed'})
    
    return jsonify({'status': 'error', 'message': 'Invalid action'}), 400


@app.route('/api/stats', methods=['GET'])
def api_stats():
    return jsonify({
        'status': 'success',
        'total_users': db.get_all_users_count(),
        'total_collection': db.get_total_collection(),
        'today_trips': db.get_today_trips_count()
    })


# ==========================================================================
# REST API - FINGERPRINT TEMPLATE SYNCHRONIZATION
# ==========================================================================
@app.route('/api/sync/template', methods=['POST'])
def api_sync_template():
    """API for simple fingerprint ID synchronization (no template data)"""
    data = request.get_json(silent=True) or request.form
    user_id = data.get('user_id')
    fingerprint_id = data.get('fingerprint_id')
    device_id = data.get('device_id', 'ESP8266-EXIT-01')
    
    if not user_id or not fingerprint_id:
        return jsonify({'success': False, 'message': 'Missing required parameters'}), 400
    
    # Simple sync - just create sync request with fingerprint ID
    # Exit gate will use this fingerprint ID for local enrollment
    sync_id = db.create_fingerprint_sync_request(user_id, fingerprint_id, device_id)
    
    db.add_log('INFO', f'Simple sync request created - user_id={user_id} fp_id={fingerprint_id} sync_id={sync_id}')
    
    return jsonify({
        'success': True,
        'message': 'Fingerprint ID sync request created',
        'sync_id': sync_id,
        'fingerprint_id': fingerprint_id,
        'user_id': user_id
    })


@app.route('/api/sync/status/<user_id>', methods=['GET'])
def api_sync_status(user_id):
    """Check synchronization status for user"""
    device_id = request.args.get('device_id', 'ESP8266-EXIT-01')
    status = db.get_device_sync_status(user_id, device_id)
    if status is None:
        return jsonify({'success': True, 'sync_status': 'none', 'message': 'No sync record for this user/device'})
    return jsonify({'success': True, 'sync': status})


@app.route('/api/sync/pending/<device_id>', methods=['GET'])
def api_pending_syncs(device_id):
    """Get pending sync requests for a device (includes unclaimed wildcard requests)"""
    pending = db.get_pending_sync_requests(device_id)
    return jsonify({
        'success': True,
        'pending_syncs': [
            {
                'id': p['id'],
                'user_id': p['user_id'],
                'fingerprint_id': p['fingerprint_id'],
                'attempts': p.get('attempts', 0),
                'user_name': (db.get_user_by_id(p['user_id']) or {}).get('name', 'Unknown')
            } for p in pending
        ]
    })


@app.route('/api/sync/report_local', methods=['POST'])
def api_sync_report_local():
    """
    A gate reports the fingerprint IDs it currently has in its own sensor.

    The server closes any outstanding sync job for this device whose
    fingerprint is already stored locally. This is what stops a job whose
    fingerprint is genuinely already on the gate (lost confirm response, manual
    re-enrollment after a sensor wipe, ...) from being re-armed on every poll
    forever - the endless claim/release loop that used to starve every newer
    fingerprint waiting behind it.
    """
    data = request.get_json(silent=True) or request.form
    device_id = data.get('device_id')
    fingerprint_ids = data.get('fingerprint_ids', [])

    if not device_id:
        return jsonify({'success': False, 'message': 'device_id is required'}), 400

    if not isinstance(fingerprint_ids, list):
        try:
            fingerprint_ids = [fp for fp in str(fingerprint_ids).split(',') if fp.strip()]
        except Exception:
            fingerprint_ids = []

    closed = db.mark_device_local_fingerprints(device_id, fingerprint_ids)
    for sync in closed:
        db.add_log('INFO', f'Sync auto-closed - device_id={device_id} fingerprint_id={sync.get("fingerprint_id")} sync_id={sync.get("id")} (already in sensor)')

    return jsonify({
        'success': True,
        'local_count': len(fingerprint_ids),
        'closed_syncs': [s['id'] for s in closed]
    })


@app.route('/api/sync/reconcile', methods=['POST'])
def api_sync_reconcile():
    """
    Re-queue any enrolled fingerprint that will never reach the exit gate.

    Enrollment-time auto-queueing is best-effort, and a sync job can be closed,
    deferred or lost without the finger ever being verified at the exit. When
    that happens the passenger can board but is never recognised on the way out,
    while the sync table still reads "completed" - so there is nothing left to
    retry. This endpoint finds those cases and puts the work back in the queue.
    """
    repaired = db.reconcile_incomplete_syncs()

    if repaired:
        for r in repaired:
            db.add_log('WARN',
                       f'Sync reconciliation - {r["action"]} sync_id={r["sync_id"]} '
                       f'user_id={r["user_id"]} fingerprint_id={r["fingerprint_id"]} ({r["reason"]})')

    return jsonify({
        'success': True,
        'repaired_count': len(repaired),
        'repaired': repaired,
        'status': db.find_unsynced_fingerprints()
    })


@app.route('/api/sync/audit', methods=['GET'])
def api_sync_audit():
    """Read-only report of every enrolled fingerprint and its exit-gate sync state."""
    return jsonify({
        'success': True,
        'fingerprints': db.find_unsynced_fingerprints()
    })

@app.route('/api/gate/bootstrap', methods=['GET'])
def api_gate_bootstrap():
    # Offline-first bootstrap: gate downloads auth/cache snapshot for local decisions.
    device_id = request.args.get('device_id')
    gate_type = (request.args.get('gate_type') or '').upper()
    station_id = request.args.get('station_id')
    try:
        station_id = int(station_id) if station_id is not None and str(station_id) != '' else None
    except Exception:
        station_id = None
    data = db.get_gate_bootstrap(device_id=device_id, gate_type=gate_type, station_id=station_id)
    data['offline_mode_supported'] = True
    data['server_online'] = True
    return jsonify(data)


@app.route('/api/gate/sync', methods=['POST'])
def api_gate_sync():
    # Receive offline gate transactions (idempotent) and return fresh bootstrap.
    payload = request.get_json(silent=True) or {}
    device_id = payload.get('device_id') or request.args.get('device_id')
    gate_type = (payload.get('gate_type') or request.args.get('gate_type') or '').upper()
    station_id = payload.get('station_id') or request.args.get('station_id')
    try:
        station_id = int(station_id) if station_id is not None and str(station_id) != '' else None
    except Exception:
        station_id = None
    events = payload.get('events') or payload.get('transactions') or []
    if isinstance(events, dict):
        events = [events]
    if not isinstance(events, list):
        return jsonify({'success': False, 'message': 'events must be a list'}), 400

    results = db.apply_offline_gate_events(events)
    applied = sum(1 for r in results if r.get('success') and r.get('applied'))
    duplicates = sum(1 for r in results if r.get('duplicate'))
    rejected = sum(1 for r in results if not r.get('success'))

    if events:
        db.add_log('INFO', f"OFFLINE SYNC RECEIVED: device={device_id} events={len(events)} applied={applied} duplicates={duplicates} rejected={rejected}", device_id)

    bootstrap = db.get_gate_bootstrap(device_id=device_id, gate_type=gate_type, station_id=station_id)
    return jsonify({
        'success': True,
        'device_id': device_id,
        'received': len(events),
        'applied': applied,
        'duplicates': duplicates,
        'rejected': rejected,
        'results': results,
        'bootstrap': bootstrap,
        'server_time': bootstrap.get('server_time')
    })



@app.route('/api/sync/defer', methods=['POST'])
def api_sync_defer():
    """
    A device parks a sync job it has retried several times without the matching
    finger ever showing up (that passenger is simply not at this gate).

    Deferred jobs are skipped by the poll endpoint so a single impossible job
    can never block the queue again, but they are NOT completed - the next
    enrollment/sync request for that fingerprint re-queues it.
    """
    data = request.get_json(silent=True) or request.form
    sync_id = data.get('sync_id')
    device_id = data.get('device_id')
    reason = data.get('reason', 'too_many_failed_attempts')

    if not sync_id:
        return jsonify({'success': False, 'message': 'sync_id is required'}), 400

    try:
        sync_id = int(sync_id)
    except (TypeError, ValueError):
        return jsonify({'success': False, 'message': 'sync_id must be numeric'}), 400

    deferred = db.defer_fingerprint_sync(sync_id, device_id=device_id, reason=reason)
    if not deferred:
        return jsonify({'success': False, 'message': 'Sync request not found or not deferrable'}), 404

    db.add_log('WARN', f'Sync deferred - sync_id={sync_id} device_id={device_id} reason={reason}')
    return jsonify({'success': True, 'sync_id': sync_id, 'sync_status': 'deferred'})


@app.route('/api/sync/nudge', methods=['POST'])
def api_sync_nudge():
    """
    The gate just presented a finger it could NOT match locally. A passenger
    physically standing at the exit is exactly the person any parked job for
    that gate belongs to, so all deferred jobs for this device are woken up and
    the device re-polls immediately.

    This is what makes the exit gate self-healing: a thumb press that cannot be
    matched immediately triggers the missing enrolment instead of just beeping
    a flat denial, so the passenger can press once more and be let through.
    """
    data = request.get_json(silent=True) or request.form
    device_id = data.get('device_id')

    if not device_id:
        return jsonify({'success': False, 'message': 'device_id is required'}), 400

    woken = db.wake_deferred_sync_requests(device_id)
    if woken:
        db.add_log('INFO', f'Sync nudged - device_id={device_id} requeued={len(woken)} (finger presented but not recognised)')

    return jsonify({
        'success': True,
        'requeued': [s['id'] for s in woken],
        'requeued_fingerprint_ids': [s['fingerprint_id'] for s in woken]
    })


@app.route('/api/sync/claim', methods=['POST'])
def api_claim_sync():
    """
    A device calls this BEFORE it starts locally enrolling a synced
    fingerprint. This atomically flips the request to 'in_progress' so a
    second device (or the same device polling twice) can't also pick up
    the same pending sync and race to enroll the same fingerprint_id -
    this is the piece that removes sync conflicts.
    """
    data = request.get_json(silent=True) or request.form
    sync_id = data.get('sync_id')
    device_id = data.get('device_id')

    if not sync_id or not device_id:
        return jsonify({'success': False, 'message': 'sync_id and device_id are required'}), 400

    try:
        sync_id = int(sync_id)
    except (TypeError, ValueError):
        return jsonify({'success': False, 'message': 'sync_id must be numeric'}), 400

    claimed = db.claim_fingerprint_sync(sync_id, device_id)
    if not claimed:
        db.add_log('WARN', f'Sync claim failed - sync_id={sync_id} device_id={device_id} (already claimed or missing)')
        return jsonify({'success': False, 'message': 'Sync request already claimed, completed, or not found'}), 409

    db.add_log('INFO', f'Sync claimed - sync_id={sync_id} device_id={device_id} fingerprint_id={claimed.get("fingerprint_id")}')
    return jsonify({
        'success': True,
        'sync_id': claimed['id'],
        'fingerprint_id': claimed['fingerprint_id'],
        'user_id': claimed['user_id']
    })


@app.route('/api/sync/confirm', methods=['POST'])
def api_confirm_sync():
    """API for exit gate to confirm fingerprint sync completion"""
    data = request.get_json(silent=True) or request.form
    fingerprint_id = data.get('fingerprint_id')
    device_id = data.get('device_id', 'ESP8266-EXIT-01')
    sync_status = data.get('sync_status', 'completed')
    
    if not fingerprint_id:
        return jsonify({'success': False, 'message': 'Fingerprint ID required'}), 400
    
    # Find the sync request - it may still be 'pending' (never claimed) or
    # already 'in_progress' (claimed via /api/sync/claim before enrolling).
    sync_req = db.find_sync_request(device_id, fingerprint_id)
    sync_id = sync_req['id'] if sync_req else None
    
    if sync_id:
        db.update_fingerprint_sync_status(sync_id, sync_status)
        db.add_log('INFO', f'Sync confirmed - fingerprint_id={fingerprint_id} device_id={device_id} status={sync_status}')
        return jsonify({
            'success': True,
            'message': 'Sync confirmation received',
            'fingerprint_id': fingerprint_id
        })
    else:
        db.add_log('WARN', f'Sync confirmation failed - no pending sync found for fingerprint_id={fingerprint_id}')
        return jsonify({
            'success': False,
            'message': 'No pending sync request found'
        }), 404


@app.route('/api/hardware/receive_template', methods=['POST'])
def api_receive_template():
    """API for ESP8266 to receive synchronized template"""
    data = request.get_json(silent=True) or request.form
    user_id = data.get('user_id')
    fingerprint_id = data.get('fingerprint_id')
    template_data = data.get('template_data')
    sync_id = data.get('sync_id')
    
    if not all([user_id, fingerprint_id, template_data]):
        return jsonify({'success': False, 'message': 'Missing required parameters'}), 400
    
    # Decode template data (templates only; images rejected). Stored encrypted.
    import base64
    try:
        template_bytes = base64.b64decode(template_data)
    except Exception as e:
        db.add_log('ERROR', f'Template decode error: {str(e)}')
        return jsonify({'success': False, 'message': 'Invalid template data'}), 400
    try:
        db.enroll_fingerprint(user_id, fingerprint_id, template_bytes)
    except Exception as e:
        db.add_log('WARN', f'Template rejected: {str(e)}')
        return jsonify({'success': False, 'message': 'Invalid or disallowed fingerprint template'}), 400
    
    # Update sync status
    if sync_id:
        db.update_fingerprint_sync_status(sync_id, 'completed')
    
    db.add_log('INFO', f'Template received and stored - user_id={user_id} fp_id={fingerprint_id}')
    
    return jsonify({'success': True, 'message': 'Template received successfully'})


@app.route('/api/hardware/export_template/<int:fingerprint_id>', methods=['GET'])
def api_export_template(fingerprint_id):
    """Export fingerprint ID for simple synchronization (no template data)"""
    user = db.get_user_by_fingerprint(fingerprint_id)
    if not user:
        return jsonify({'success': False, 'message': 'Fingerprint not found'}), 404
    
    # Simple sync - just return fingerprint ID and user info
    # Exit gate will use this fingerprint ID to enroll in its local sensor
    return jsonify({
        'success': True,
        'user_id': user['id'],
        'user_name': user['name'],
        'fingerprint_id': fingerprint_id,
        'message': 'Use this fingerprint ID for local enrollment'
    })


@app.route('/api/device/register', methods=['POST'])
def api_register_device():
    """Register a new device with gate type"""
    data = request.get_json(silent=True) or request.form
    device_id = data.get('device_id')
    device_type = data.get('type', 'GATE')
    gate_type = data.get('gate_type', 'ENTRY')  # ENTRY or EXIT
    station = data.get('station', 'Unknown')
    ip_address = data.get('ip_address') or request.remote_addr
    stream_url = data.get('stream_url')
    capture_url = data.get('capture_url')
    
    if not device_id:
        return jsonify({'success': False, 'message': 'Device ID required'}), 400
    
    # Use device_ping function to register/update device
    db.device_ping(device_id, device_type, station, gate_type, ip_address)

    # Also store camera URLs for live registration UI (best-effort, keeps backward compat)
    try:
        devices = db.get_all_devices()
        for d in devices:
            if d.get('device_id') == device_id:
                if stream_url:
                    d['stream_url'] = stream_url
                if capture_url:
                    d['capture_url'] = capture_url
                if ip_address:
                    d['ip_address'] = ip_address
                break
        else:
            devices.append({
                'id': (max([d.get('id', 0) for d in devices]) + 1) if devices else 1,
                'device_id': device_id,
                'name': device_id,
                'type': device_type,
                'location': station,
                'gate_type': gate_type,
                'ip_address': ip_address,
                'stream_url': stream_url,
                'capture_url': capture_url,
                'status': 'online',
                'registered_at': datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                'last_seen': datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            })
        db_path = os.path.join(os.path.dirname(__file__), '..', 'database', 'devices.json')
        # write through internal helper if present
        try:
            from json_db import _write_json_file, DEVICES_DB_PATH
            _write_json_file(DEVICES_DB_PATH, devices)
        except Exception:
            with open(db_path, 'w', encoding='utf-8') as fh:
                json.dump(devices, fh, indent=2, ensure_ascii=False)
    except Exception as e:
        db.add_log('WARN', f'Device URL store warning for {device_id}: {str(e)}')
    
    db.add_log('INFO', f'Device registered - {device_id} type={gate_type} ip={ip_address}')
    
    return jsonify({'success': True, 'message': 'Device registered successfully'})


@app.route('/api/face/camera_ip', methods=['POST'])
def api_face_camera_ip_set():
    data = request.get_json(silent=True) or {}
    ip = (data.get('ip_address') or data.get('ip') or '').strip()
    if not ip:
        return jsonify({'status':'error','message':'ip_address required'}), 400
    try:
        manual_file = os.path.join(os.path.dirname(__file__), '..', 'database', 'face_camera_config.json')
        os.makedirs(os.path.dirname(manual_file), exist_ok=True)
        with open(manual_file,'w',encoding='utf-8') as f:
            json.dump({'ip_address':ip,'stream_url':f'http://{ip}/stream','capture_url':f'http://{ip}/capture','updated_at':time.time()}, f)
    except Exception:
        pass
    try:
        devices = db.get_all_devices()
        found = False
        for d in devices:
            if d.get('device_id') == 'ESP32CAM-ENTRY-MANUAL' or (str(d.get('gate_type','')).upper()=='ENTRY' and 'CAM' in str(d.get('type','')).upper()):
                d['ip_address'] = ip
                d['stream_url'] = f'http://{ip}/stream'
                d['capture_url'] = f'http://{ip}/capture'
                d['last_seen'] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                d['status'] = 'online'
                found = True
                break
        if not found:
            devices.append({'id': (max([d.get('id',0) for d in devices])+1) if devices else 1,'device_id':'ESP32CAM-ENTRY-MANUAL','name':'ESP32CAM-ENTRY-MANUAL','type':'FACE_CAM','gate_type':'ENTRY','location':'Manual','ip_address':ip,'stream_url':f'http://{ip}/stream','capture_url':f'http://{ip}/capture','status':'online','registered_at':datetime.now().strftime("%Y-%m-%d %H:%M:%S"),'last_seen':datetime.now().strftime("%Y-%m-%d %H:%M:%S")})
        try:
            from json_db import _write_json_file, DEVICES_DB_PATH
            _write_json_file(DEVICES_DB_PATH, devices)
        except Exception:
            pass
    except Exception:
        pass
    return jsonify({'status':'success','ip_address':ip,'stream_url':f'http://{ip}/stream','capture_url':f'http://{ip}/capture'})




@app.route('/concession/apply', methods=['POST'])
def concession_apply():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    user_id = session['user_id']
    user = db.get_user_by_id(user_id)
    if not user:
        session.clear()
        return redirect(url_for('login'))
    try:
        rec, err = db.create_concession_application(user_id, request.form, request.files)
    except Exception as e:
        rec, err = None, f'Could not submit concession application: {str(e)}'
    if err:
        flash(err, 'error')
        return redirect(url_for('dashboard') + '#concession')
    db.add_log('INFO', f"CONCESSION APPLIED: user={user_id} category={rec.get('category')} id={rec.get('id')}")
    flash('Concession application submitted. Status: PENDING (operator approval required).', 'success')
    return redirect(url_for('dashboard') + '#concession')


@app.route('/concession/document/<concession_id>/<doc_type>')
def concession_document(concession_id, doc_type):
    # operator can view any; passenger can view own
    rec = db.get_concession_by_id(concession_id)
    if not rec:
        return jsonify({'status': 'error', 'message': 'Not found'}), 404
    if 'operator' not in session:
        if 'user_id' not in session or str(session.get('user_id')) != str(rec.get('user_id')):
            return jsonify({'status': 'error', 'message': 'Unauthorized'}), 403
    fname = None
    if doc_type == 'student_id':
        fname = rec.get('student_id_card_file')
    elif doc_type == 'bonafide':
        fname = rec.get('bonafide_file')
    elif doc_type == 'age_proof':
        fname = rec.get('age_proof_file')
    if not fname:
        return jsonify({'status': 'error', 'message': 'Document not found'}), 404
    path = os.path.join(db.CONCESSION_DOCS_DIR, fname)
    if not os.path.exists(path):
        return jsonify({'status': 'error', 'message': 'File missing'}), 404
    return send_file(path)


@app.route('/operator/concession/<concession_id>/<action>', methods=['POST'])
def operator_concession_action(concession_id, action):
    if 'operator' not in session:
        return redirect(url_for('operator_login'))
    reviewer = session.get('operator', 'operator')
    remarks = (request.form.get('remarks') or '').strip()
    try:
        rec, err = db.review_concession(concession_id, action, reviewer=reviewer, remarks=remarks)
    except Exception as e:
        rec, err = None, str(e)
    if err:
        flash(err, 'error')
        return redirect(url_for('operator_dashboard') + '#concessions')
    db.add_log('INFO', f"CONCESSION {action.upper()}: id={concession_id} user={rec.get('user_id')} status={rec.get('status')} by={reviewer}")
    flash(f'Concession {action.lower()}d successfully.', 'success')
    return redirect(url_for('operator_dashboard') + '#concessions')
if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True, threaded=True)
