"""
ABRFDS registration-flow test fixtures.

Every test runs against an isolated temporary database directory. The real
database/ folder is never read or written.

The backend package is not installed, so its directory is added to sys.path
before `app`/`json_db` are imported.
"""

import os
import sys

import pytest

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BACKEND_DIR = os.path.join(PROJECT_ROOT, 'backend')

if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

import app as app_module  # noqa: E402
import json_db  # noqa: E402

DB_FILES = {
    'USERS_DB_PATH': 'users.json',
    'WALLETS_DB_PATH': 'wallets.json',
    'TRANSACTIONS_DB_PATH': 'transactions.json',
    'FINGERPRINTS_DB_PATH': 'fingerprints.json',
    'FACES_DB_PATH': 'faces.json',
    'TRAVELS_DB_PATH': 'travels.json',
    'STATIONS_DB_PATH': 'stations.json',
    'FARES_DB_PATH': 'fares.json',
    'OPERATORS_DB_PATH': 'operators.json',
    'LOGS_DB_PATH': 'logs.json',
    'DEVICES_DB_PATH': 'devices.json',
    'SIM_CONFIG_DB_PATH': 'simulation_config.json',
    'DENIALS_DB_PATH': 'denials.json',
    'FRAUD_REPORTS_DB_PATH': 'fraud_reports.json',
    'OFFLINE_GATE_EVENTS_DB_PATH': 'offline_gate_events.json',
    'OFFLINE_SCANS_DB_PATH': 'offline_scans.json',
    'CONCESSIONS_DB_PATH': 'concessions.json',
    'PAYMENT_ORDERS_DB_PATH': 'payment_orders.json',
}


@pytest.fixture()
def db_paths(tmp_path, monkeypatch):
    """
    Point every json_db store at a fresh temporary directory and re-arm the
    app's one-time database initialiser so the next request inits the temp
    stores instead of the real ones.

    The hardware enrollment endpoints persist their handshake state
    (pending_enrollment.json / enrollment_result.json) relative to
    app.__file__; that module attribute is re-pointed into the same temp
    directory so the real database/ never sees those files either.
    """
    for attr, name in DB_FILES.items():
        if hasattr(json_db, attr):
            monkeypatch.setattr(json_db, attr, str(tmp_path / name))
        else:
            # Keep test isolation even if path constant name differs.
            monkeypatch.setattr(json_db, attr, str(tmp_path / name), raising=False)
    monkeypatch.setattr(json_db, 'DB_DIR', str(tmp_path))
    if hasattr(json_db, 'CONCESSION_DOCS_DIR'):
        monkeypatch.setattr(json_db, 'CONCESSION_DOCS_DIR', str(tmp_path / 'concession_docs'))
    if hasattr(json_db, 'PENALTY_DOCS_DIR'):
        monkeypatch.setattr(json_db, 'PENALTY_DOCS_DIR', str(tmp_path / 'penalty_docs'))
    monkeypatch.setattr(app_module, '__file__', str(tmp_path / 'runner' / 'app.py'))
    monkeypatch.setattr(app_module, 'FACE_ENROLL_FILE', str(tmp_path / 'pending_face_enrollment.json'))
    monkeypatch.setattr(app_module, 'FACE_RESULT_FILE', str(tmp_path / 'face_enrollment_result.json'))

    # The real config has SMTP credentials. Tests must NOT send real mail or
    # depend on the network, so force the TEST MODE branch that returns the
    # OTP in the JSON response (demo_otp).
    monkeypatch.setattr(app_module, 'MAIL_CONFIGURED', False)

    app_module.app.config['TESTING'] = True
    app_module.app.db_initialized = False

    return tmp_path


@pytest.fixture()
def client(db_paths):
    """Flask test client bound to the isolated database."""
    return app_module.app.test_client()


@pytest.fixture()
def db(db_paths):
    return json_db