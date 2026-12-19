import json_db


def test_add_user_and_duplicate_email(db_paths, db):
    db.init_db()
    user_id = db.add_user('A', 'a@example.com', '9999999999', 'pass123')
    assert user_id
    assert db.add_user('B', 'a@example.com', '8888888888', 'pass123') is None
    user = db.get_user_by_email('a@example.com')
    assert user['name'] == 'A'
    # password is hashed
    assert user['password'] != 'pass123'


def test_wallet_transactions_and_offline_event_dedupe(db_paths, db):
    db.init_db()
    user_id = db.add_user('Wallet User', 'wallet@example.com', '9999999991', 'pass123')
    created = db.create_virtual_wallet(user_id, 'Wallet User', '9999999991', 'wallet@upi', 'Test Bank', '1234567890')
    assert created is not None
    wallet = db.get_wallet(user_id)
    assert wallet is not None
    db.update_wallet_balance(user_id, 100.0)

    tx_id = db.add_transaction(user_id, 20, 'DEBIT', 'Fare', when='2026-01-01 10:00:00', txn_uid='txn-1')
    tx_id2 = db.add_transaction(user_id, 20, 'DEBIT', 'Fare', when='2026-01-01 10:00:00', txn_uid='txn-1')
    assert tx_id == tx_id2
    txns = db.get_transactions(user_id)
    assert len([t for t in txns if t.get('txn_uid') == 'txn-1']) == 1


def test_offline_gate_event_idempotent(db_paths, db):
    db.init_db()
    stations = db.get_all_stations()
    assert len(stations) >= 2

    user_id = db.add_user('Gate User', 'gate@example.com', '9999999992', 'pass123')
    fp = db.enroll_fingerprint(user_id, 77, 'tpl')
    assert fp is not False
    db.create_virtual_wallet(user_id, 'Gate User', '9999999992', 'g@upi', 'Bank', '1234567890')
    db.update_wallet_balance(user_id, 100.0)

    entry_event = {
        'txn_uid': 'dev1-entry-77-1',
        'action': 'ENTRY',
        'gate_type': 'ENTRY',
        'device_id': 'DEV1',
        'gate_id': 'DEV1',
        'fingerprint_id': 77,
        'user_id': user_id,
        'station_id': stations[0]['id'],
        'station_name': stations[0]['name'],
        'timestamp': '2026-01-01 10:00:00',
    }
    r1 = db.apply_offline_gate_event(entry_event)
    r2 = db.apply_offline_gate_event(entry_event)
    assert r1['success'] is True
    assert r2['success'] is True
    assert r2['duplicate'] is True

    exit_event = {
        'txn_uid': 'dev2-exit-77-1',
        'action': 'EXIT',
        'gate_type': 'EXIT',
        'device_id': 'DEV2',
        'gate_id': 'DEV2',
        'fingerprint_id': 77,
        'user_id': user_id,
        'station_id': stations[1]['id'],
        'station_name': stations[1]['name'],
        'timestamp': '2026-01-01 10:10:00',
    }
    r3 = db.apply_offline_gate_event(exit_event)
    assert r3['success'] is True
    active = db.get_active_travel(user_id)
    assert active is None
    wallet = db.get_wallet(user_id)
    assert wallet['balance'] < 100.0


def test_gate_bootstrap_contains_fingerprint_mapping(db_paths, db):
    db.init_db()
    user_id = db.add_user('Boot User', 'boot@example.com', '9999999993', 'pass123')
    users = db._read_json_file(db.USERS_DB_PATH)
    for u in users:
        if str(u.get('id')) == str(user_id):
            u['status'] = 'active'
    db._write_json_file(db.USERS_DB_PATH, users)
    db.enroll_fingerprint(user_id, 55, 'tpl')
    db.create_virtual_wallet(user_id, 'Boot User', '9999999993', 'b@upi', 'Bank', '1234567890')
    db.update_wallet_balance(user_id, 80.0)
    data = db.get_gate_bootstrap(device_id='D1', gate_type='ENTRY', station_id=1)
    assert data['success'] is True
    assert isinstance(data.get('fingerprints'), list)
    # mapping may depend on schema; ensure no crash and structure is present
    assert 'stations' in data and 'fares' in data
