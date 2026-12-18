import sqlite3
import os
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.path.join(BASE_DIR, 'database', 'abrfds.db')


def get_db_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


STATIONS = [
    ('Kalyan',   1),
    ('Dombivli', 2),
    ('Thane',    3),
    ('Mulund',   4),
    ('Ghatkopar',5),
    ('Kurla',    6),
    ('Sion',     7),
    ('Dadar',    8),
]

FARE_MATRIX_SRC_DST_FARE = [
    (1, 2, 10),  (1, 3, 20),  (1, 4, 25), (1, 5, 30), (1, 6, 35),
    (1, 7, 45),  (1, 8, 50),
    (2, 1, 10),  (2, 3, 15),  (2, 4, 20), (2, 5, 25), (2, 6, 30),
    (2, 7, 40),  (2, 8, 45),
    (3, 1, 20),  (3, 2, 15),  (3, 4, 10), (3, 5, 15), (3, 6, 20),
    (3, 7, 25),  (3, 8, 30),
    (4, 1, 25),  (4, 2, 20),  (4, 3, 10), (4, 5, 10), (4, 6, 15),
    (4, 7, 20),  (4, 8, 25),
    (5, 1, 30),  (5, 2, 25),  (5, 3, 15), (5, 4, 10), (5, 6, 10),
    (5, 7, 15),  (5, 8, 20),
    (6, 1, 35),  (6, 2, 30),  (6, 3, 20), (6, 4, 15), (6, 5, 10),
    (6, 7, 10),  (6, 8, 15),
    (7, 1, 45),  (7, 2, 40),  (7, 3, 25), (7, 4, 20), (7, 5, 15),
    (7, 6, 10),  (7, 8, 10),
    (8, 1, 50),  (8, 2, 45),  (8, 3, 30), (8, 4, 25), (8, 5, 20),
    (8, 6, 15),  (8, 7, 10),
]


def generate_4digit_user_id():
    """Generate a unique 4-digit user ID"""
    import random
    while True:
        user_id = random.randint(1000, 9999)
        conn = get_db_connection()
        existing = conn.execute('SELECT id FROM users WHERE id = ?', (user_id,)).fetchone()
        conn.close()
        if not existing:
            return user_id


def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            mobile TEXT NOT NULL,
            password TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'passenger',
            created_at TEXT NOT NULL,
            otp TEXT,
            otp_expiry TEXT
        )
    ''')
    try:
        cursor.execute('ALTER TABLE users ADD COLUMN otp TEXT')
    except sqlite3.OperationalError:
        pass
    try:
        cursor.execute('ALTER TABLE users ADD COLUMN otp_expiry TEXT')
    except sqlite3.OperationalError:
        pass

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS fingerprints (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL UNIQUE,
            fingerprint_id TEXT NOT NULL,
            enrolled_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
        )
    ''')

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS wallet (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL UNIQUE,
            balance REAL NOT NULL DEFAULT 0,
            updated_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
        )
    ''')

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS stations (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL UNIQUE,
            code TEXT
        )
    ''')

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS fare_matrix (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            from_station_id INTEGER NOT NULL,
            to_station_id INTEGER NOT NULL,
            fare REAL NOT NULL,
            UNIQUE(from_station_id, to_station_id)
        )
    ''')

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS travel (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            from_station TEXT,
            to_station TEXT,
            from_station_id INTEGER,
            to_station_id INTEGER,
            entry_time TEXT,
            exit_time TEXT,
            fare REAL,
            status TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
        )
    ''')

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS transactions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            amount REAL NOT NULL,
            type TEXT NOT NULL,
            description TEXT,
            time TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
        )
    ''')

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS operators (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password TEXT NOT NULL,
            name TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    ''')

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS devices (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id TEXT UNIQUE,
            type TEXT,
            status TEXT,
            station TEXT,
            last_ping TEXT,
            gate_type TEXT,
            ip_address TEXT
        )
    ''')

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            level TEXT,
            message TEXT,
            time TEXT NOT NULL
        )
    ''')

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS simulation_config (
            id INTEGER PRIMARY KEY CHECK (id=1),
            entry_station_id INTEGER,
            exit_station_id INTEGER,
            simulation_mode INTEGER DEFAULT 1
        )
    ''')

    _seed_stations(cursor)
    _seed_fares(cursor)
    _seed_default_operator(cursor)
    _seed_simulation_config(cursor)
    
    # Add ip_address column to devices table if it doesn't exist
    try:
        cursor.execute('ALTER TABLE devices ADD COLUMN ip_address TEXT')
    except sqlite3.OperationalError:
        pass
    try:
        cursor.execute('ALTER TABLE devices ADD COLUMN gate_type TEXT')
    except sqlite3.OperationalError:
        pass
    
    # Add template_data column to fingerprints table if it doesn't exist
    try:
        cursor.execute('ALTER TABLE fingerprints ADD COLUMN template_data BLOB')
    except sqlite3.OperationalError:
        pass
    
    # Create fingerprint_sync table if it doesn't exist
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS fingerprint_sync (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            fingerprint_id INTEGER NOT NULL,
            target_device_id TEXT NOT NULL,
            sync_status TEXT DEFAULT 'pending',
            created_at TEXT NOT NULL,
            synced_at TEXT,
            FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
        )
    ''')

    conn.commit()
    conn.close()
    print("Database initialized with Stations & Fare Matrix.")


def _seed_stations(cursor):
    for name, sid in STATIONS:
        cursor.execute('INSERT OR IGNORE INTO stations (id, name, code) VALUES (?, ?, ?)',
                       (sid, name, name[:3].upper()))


def _seed_fares(cursor):
    for f, t, fare in FARE_MATRIX_SRC_DST_FARE:
        cursor.execute('INSERT OR IGNORE INTO fare_matrix (from_station_id, to_station_id, fare) VALUES (?, ?, ?)',
                       (f, t, fare))


def _seed_default_operator(cursor):
    from werkzeug.security import generate_password_hash
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cursor.execute('INSERT OR IGNORE INTO operators (username, password, name, created_at) VALUES (?, ?, ?, ?)',
                   ('operator', generate_password_hash('operator123'), 'Default Operator', now))


def _seed_simulation_config(cursor):
    cursor.execute('INSERT OR IGNORE INTO simulation_config (id, entry_station_id, exit_station_id, simulation_mode) VALUES (1, ?, ?, 1)',
                   (1, 3))   # Entry=Kalyan(1), Exit=Thane(3)


# ------------------ USER ------------------
def add_user(name, email, mobile, password, role='passenger'):
    conn = get_db_connection()
    cursor = conn.cursor()
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        # Generate 4-digit user ID
        user_id = generate_4digit_user_id()
        
        cursor.execute(
            'INSERT INTO users (id, name, email, mobile, password, role, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
            (user_id, name, email, mobile, password, role, now)
        )
        cursor.execute(
            'INSERT INTO wallet (user_id, balance, updated_at) VALUES (?, ?, ?)',
            (user_id, 0.0, now)
        )
        conn.commit()
        return user_id
    except sqlite3.IntegrityError:
        return None
    finally:
        conn.close()


def get_user_by_email(email):
    conn = get_db_connection()
    user = conn.execute('SELECT * FROM users WHERE email = ?', (email,)).fetchone()
    conn.close()
    return user


def get_user_by_id(user_id):
    conn = get_db_connection()
    user = conn.execute('SELECT * FROM users WHERE id = ?', (user_id,)).fetchone()
    conn.close()
    return user


def get_all_users():
    conn = get_db_connection()
    users = conn.execute('SELECT * FROM users ORDER BY id ASC').fetchall()
    conn.close()
    return users


def update_user_mobile(user_id, mobile):
    conn = get_db_connection()
    conn.execute('UPDATE users SET mobile = ? WHERE id = ?', (mobile, user_id))
    conn.commit()
    conn.close()


# ------------------ OTP (Signup-style per reference pattern) ------------------
def set_user_otp(email, otp_code, otp_expiry_str=None):
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute('UPDATE users SET otp = ?, otp_expiry = ? WHERE email = ?',
                (otp_code, otp_expiry_str, email))
    conn.commit()
    conn.close()


def get_user_otp_by_email(email):
    conn = get_db_connection()
    row = conn.execute('SELECT otp, otp_expiry FROM users WHERE email = ?', (email,)).fetchone()
    conn.close()
    return row


def create_placeholder_user(email):
    from werkzeug.security import generate_password_hash
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn = get_db_connection()
    cursor = conn.cursor()
    placeholder_name = email.split('@')[0].replace('.', ' ').title()
    try:
        cursor.execute(
            'INSERT INTO users (name, email, mobile, password, role, created_at) VALUES (?, ?, ?, ?, ?, ?)',
            (placeholder_name, email, '0000000000', generate_password_hash('__placeholder__' + email), 'passenger', now)
        )
        user_id = cursor.lastrowid
        cursor.execute(
            'INSERT INTO wallet (user_id, balance, updated_at) VALUES (?, ?, ?)',
            (user_id, 500.0, now)
        )
        cursor.execute(
            'INSERT INTO transactions (user_id, amount, type, description, time) VALUES (?, ?, ?, ?, ?)',
            (user_id, 500.0, 'CREDIT', 'Signup Bonus', now)
        )
        conn.commit()
        return user_id
    except sqlite3.IntegrityError:
        return None
    finally:
        conn.close()


# ------------------ WALLET ------------------
def get_wallet(user_id):
    conn = get_db_connection()
    wallet = conn.execute('SELECT * FROM wallet WHERE user_id = ?', (user_id,)).fetchone()
    conn.close()
    return wallet


def update_wallet_balance(user_id, new_balance):
    conn = get_db_connection()
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn.execute('UPDATE wallet SET balance = ?, updated_at = ? WHERE user_id = ?',
                 (new_balance, now, user_id))
    conn.commit()
    conn.close()


def add_transaction(user_id, amount, trans_type, description):
    conn = get_db_connection()
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn.execute(
        'INSERT INTO transactions (user_id, amount, type, description, time) VALUES (?, ?, ?, ?, ?)',
        (user_id, amount, trans_type, description, now)
    )
    conn.commit()
    conn.close()


def get_transactions(user_id=None, limit=50):
    conn = get_db_connection()
    if user_id:
        rows = conn.execute('SELECT t.*, u.name as user_name FROM transactions t LEFT JOIN users u ON t.user_id=u.id WHERE t.user_id = ? ORDER BY t.time DESC LIMIT ?',
                            (user_id, limit)).fetchall()
    else:
        rows = conn.execute('SELECT t.*, u.name as user_name FROM transactions t LEFT JOIN users u ON t.user_id=u.id ORDER BY t.time DESC LIMIT ?',
                            (limit,)).fetchall()
    conn.close()
    return rows


# ------------------ FINGERPRINT ------------------
def enroll_fingerprint(user_id, fingerprint_id, template_data=None):
    conn = get_db_connection()
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    existing = conn.execute('SELECT * FROM fingerprints WHERE user_id = ?', (user_id,)).fetchone()
    if existing:
        conn.execute('UPDATE fingerprints SET fingerprint_id = ?, enrolled_at = ? WHERE user_id = ?',
                     (fingerprint_id, now, user_id))
        if template_data:
            conn.execute('UPDATE fingerprints SET template_data = ? WHERE user_id = ?',
                         (template_data, user_id))
    else:
        conn.execute(
            'INSERT INTO fingerprints (user_id, fingerprint_id, enrolled_at, template_data) VALUES (?, ?, ?, ?)',
            (user_id, fingerprint_id, now, template_data)
        )
    conn.commit()
    conn.close()


def get_fingerprint(user_id):
    conn = get_db_connection()
    fp = conn.execute('SELECT * FROM fingerprints WHERE user_id = ?', (user_id,)).fetchone()
    conn.close()
    return fp


def get_user_by_fingerprint(fingerprint_id):
    conn = get_db_connection()
    fp = conn.execute('SELECT * FROM fingerprints WHERE fingerprint_id = ?', (fingerprint_id,)).fetchone()
    user = None
    if fp:
        user = conn.execute('SELECT * FROM users WHERE id = ?', (fp['user_id'],)).fetchone()
    conn.close()
    return user


# ------------------ STATIONS / FARES ------------------
def get_all_stations():
    conn = get_db_connection()
    stations = conn.execute('SELECT * FROM stations ORDER BY id ASC').fetchall()
    conn.close()
    return stations


def get_station_by_id(station_id):
    conn = get_db_connection()
    st = conn.execute('SELECT * FROM stations WHERE id = ?', (station_id,)).fetchone()
    conn.close()
    return st


def get_fare(from_id, to_id):
    if from_id == to_id:
        return 5.0
    conn = get_db_connection()
    row = conn.execute('SELECT fare FROM fare_matrix WHERE from_station_id=? AND to_station_id=?',
                       (from_id, to_id)).fetchone()
    conn.close()
    if row:
        return row['fare']
    return 30.0


# ------------------ TRAVEL ------------------
def start_travel(user_id, station_name, station_id):
    conn = get_db_connection()
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn.execute(
        'INSERT INTO travel (user_id, from_station, from_station_id, entry_time, status) VALUES (?, ?, ?, ?, ?)',
        (user_id, station_name, station_id, now, 'IN_PROGRESS')
    )
    conn.commit()
    travel_id = conn.execute('SELECT last_insert_rowid()').fetchone()[0]
    conn.close()
    return travel_id


def get_active_travel(user_id):
    conn = get_db_connection()
    row = conn.execute('SELECT * FROM travel WHERE user_id = ? AND status = ? ORDER BY entry_time DESC LIMIT 1',
                       (user_id, 'IN_PROGRESS')).fetchone()
    conn.close()
    return row


def get_all_active_travels():
    """Get all active travels (status = IN_PROGRESS)"""
    conn = get_db_connection()
    rows = conn.execute('SELECT * FROM travel WHERE status = ? ORDER BY entry_time ASC',
                       ('IN_PROGRESS',)).fetchall()
    conn.close()
    return rows


def complete_travel(travel_id, to_station_name, to_station_id, fare):
    conn = get_db_connection()
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn.execute('UPDATE travel SET to_station=?, to_station_id=?, exit_time=?, fare=?, status=? WHERE id=?',
                 (to_station_name, to_station_id, now, fare, 'COMPLETED', travel_id))
    conn.commit()
    conn.close()


def get_travel_history(user_id=None, limit=30):
    conn = get_db_connection()
    if user_id:
        rows = conn.execute('SELECT * FROM travel WHERE user_id = ? ORDER BY COALESCE(exit_time, entry_time) DESC LIMIT ?',
                            (user_id, limit)).fetchall()
    else:
        rows = conn.execute('SELECT t.*, u.name as user_name FROM travel t LEFT JOIN users u ON t.user_id=u.id ORDER BY COALESCE(t.exit_time, t.entry_time) DESC LIMIT ?',
                            (limit,)).fetchall()
    conn.close()
    return rows


def cancel_active_travel(user_id):
    conn = get_db_connection()
    conn.execute('UPDATE travel SET status=? WHERE user_id=? AND status=?',
                 ('CANCELLED', user_id, 'IN_PROGRESS'))
    conn.commit()
    conn.close()


# ------------------ SIMULATION / OPERATOR ------------------
def get_simulation_config():
    conn = get_db_connection()
    row = conn.execute('SELECT * FROM simulation_config WHERE id=1').fetchone()
    conn.close()
    return row


def set_simulation_config(entry_id, exit_id):
    conn = get_db_connection()
    conn.execute('UPDATE simulation_config SET entry_station_id=?, exit_station_id=? WHERE id=1',
                 (entry_id, exit_id))
    conn.commit()
    conn.close()


def get_operator(username):
    conn = get_db_connection()
    row = conn.execute('SELECT * FROM operators WHERE username = ?', (username,)).fetchone()
    conn.close()
    return row


# ------------------ REPORTS / STATS ------------------
def get_all_users_count():
    conn = get_db_connection()
    count = conn.execute('SELECT COUNT(*) as cnt FROM users').fetchone()
    conn.close()
    return count['cnt']


def get_total_collection():
    conn = get_db_connection()
    row = conn.execute("SELECT COALESCE(SUM(amount),0) as total FROM transactions WHERE type='DEBIT'").fetchone()
    conn.close()
    return row['total']


def get_today_trips_count():
    conn = get_db_connection()
    today = datetime.now().strftime("%Y-%m-%d") + '%'
    row = conn.execute('SELECT COUNT(*) as cnt FROM travel WHERE entry_time LIKE ?', (today,)).fetchone()
    conn.close()
    return row['cnt']


# ------------------ LOGS / DEVICES ------------------
def add_log(level, message):
    conn = get_db_connection()
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn.execute('INSERT INTO logs (level, message, time) VALUES (?, ?, ?)', (level, message, now))
    conn.commit()
    conn.close()


def get_logs(limit=50):
    conn = get_db_connection()
    rows = conn.execute('SELECT * FROM logs ORDER BY time DESC LIMIT ?', (limit,)).fetchall()
    conn.close()
    return rows


def device_ping(device_id, device_type, station, gate_type=None, ip_address=None):
    conn = get_db_connection()
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    existing = conn.execute('SELECT * FROM devices WHERE device_id = ?', (device_id,)).fetchone()
    if existing:
        update_query = 'UPDATE devices SET status=?, station=?, last_ping=?'
        update_params = ['ONLINE', station, now]
        
        if gate_type:
            update_query += ', gate_type=?'
            update_params.append(gate_type)
        if ip_address:
            update_query += ', ip_address=?'
            update_params.append(ip_address)
            
        update_query += ' WHERE device_id=?'
        update_params.append(device_id)
        conn.execute(update_query, update_params)
    else:
        conn.execute('INSERT INTO devices (device_id, type, status, station, last_ping, gate_type, ip_address) VALUES (?, ?, ?, ?, ?, ?, ?)',
                     (device_id, device_type, 'ONLINE', station, now, gate_type, ip_address))
    conn.commit()
    conn.close()


def get_all_devices():
    conn = get_db_connection()
    rows = conn.execute('SELECT * FROM devices ORDER BY id ASC').fetchall()
    conn.close()
    return rows


def admin_set_user_wallet(user_id, new_balance):
    conn = get_db_connection()
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn.execute('UPDATE wallet SET balance=?, updated_at=? WHERE user_id=?',
                 (new_balance, now, user_id))
    conn.commit()
    conn.close()


def get_device_by_id(device_id):
    conn = get_db_connection()
    row = conn.execute('SELECT * FROM devices WHERE device_id=?', (device_id,)).fetchone()
    conn.close()
    return row

def get_fingerprint_by_user(user_id):
    conn = get_db_connection()
    row = conn.execute('SELECT * FROM fingerprints WHERE user_id=?', (user_id,)).fetchone()
    conn.close()
    return row


def get_all_fingerprints():
    """Get all fingerprints from database"""
    conn = get_db_connection()
    fingerprints = conn.execute('SELECT * FROM fingerprints ORDER BY id ASC').fetchall()
    conn.close()
    return fingerprints


def update_user_fingerprint(user_id, fingerprint_id):
    """Update user's fingerprint ID"""
    conn = get_db_connection()
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn.execute('UPDATE fingerprints SET fingerprint_id=?, enrolled_at=? WHERE user_id=?',
                 (fingerprint_id, now, user_id))
    conn.commit()
    conn.close()


def get_fingerprint_template(user_id):
    """Get fingerprint template data for user"""
    conn = get_db_connection()
    row = conn.execute('SELECT template_data FROM fingerprints WHERE user_id=?', (user_id,)).fetchone()
    conn.close()
    if row:
        return row['template_data']
    return None


# =================== FINGERPRINT SYNC FUNCTIONS ===================
def create_fingerprint_sync_request(user_id, fingerprint_id, target_device_id):
    """Create a fingerprint synchronization request"""
    conn = get_db_connection()
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    # Check if sync table exists, create if not
    conn.execute('''
        CREATE TABLE IF NOT EXISTS fingerprint_sync (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            fingerprint_id INTEGER NOT NULL,
            target_device_id TEXT NOT NULL,
            sync_status TEXT DEFAULT 'pending',
            created_at TEXT NOT NULL,
            synced_at TEXT,
            FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
        )
    ''')
    
    cursor = conn.cursor()
    cursor.execute(
        'INSERT INTO fingerprint_sync (user_id, fingerprint_id, target_device_id, sync_status, created_at) VALUES (?, ?, ?, ?, ?)',
        (user_id, fingerprint_id, target_device_id, 'pending', now)
    )
    sync_id = cursor.lastrowid
    conn.commit()
    conn.close()
    return sync_id


def update_fingerprint_sync_status(sync_id, status):
    """Update fingerprint synchronization status"""
    conn = get_db_connection()
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    if status == 'completed':
        conn.execute('UPDATE fingerprint_sync SET sync_status=?, synced_at=? WHERE id=?',
                     (status, now, sync_id))
    else:
        conn.execute('UPDATE fingerprint_sync SET sync_status=? WHERE id=?',
                     (status, sync_id))
    
    conn.commit()
    conn.close()


def get_device_sync_status(user_id, device_id):
    """Get synchronization status for user and device"""
    conn = get_db_connection()
    row = conn.execute('''
        SELECT * FROM fingerprint_sync 
        WHERE user_id=? AND target_device_id=? 
        ORDER BY created_at DESC LIMIT 1
    ''', (user_id, device_id)).fetchone()
    conn.close()
    return row


def get_pending_sync_requests(device_id):
    """Get all pending sync requests for a device"""
    conn = get_db_connection()
    rows = conn.execute('''
        SELECT * FROM fingerprint_sync 
        WHERE target_device_id=? AND sync_status='pending' 
        ORDER BY created_at ASC
    ''', (device_id,)).fetchall()
    conn.close()
    return rows

def update_user_fingerprint(user_id, fingerprint_id):
    conn = get_db_connection()
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn.execute('UPDATE users SET fingerprint_id=? WHERE id=?', (fingerprint_id, user_id))
    conn.commit()
    conn.close()


if __name__ == '__main__':
    init_db()
