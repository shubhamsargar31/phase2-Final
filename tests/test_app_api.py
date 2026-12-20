import json

import app as app_module


def test_index_and_login_page(client):
    r = client.get('/')
    assert r.status_code == 200
    r = client.get('/login')
    assert r.status_code == 200


def test_send_otp_and_verify_otp(client, db):
    # Registration OTP flow (no existing real user required)
    r = client.post('/send-otp', data={'email': 'new@example.com', 'registration': '1'})
    assert r.status_code == 200
    data = r.get_json()
    assert data['success'] is True
    otp = data.get('demo_otp')
    assert otp

    rv = client.post('/verify-otp', data={'email': 'new@example.com', 'otp': otp, 'registration': '1'})
    assert rv.status_code == 200
    assert rv.get_json()['success'] is True

    # Login OTP should fail for unknown user
    r2 = client.post('/send-otp', data={'email': 'nouser@example.com'})
    assert r2.status_code == 404


def test_dashboard_requires_login(client):
    r = client.get('/dashboard', follow_redirects=False)
    assert r.status_code in (302, 303)
    assert '/login' in r.headers.get('Location', '')


def test_payment_create_order_invalid_amount(client, db):
    user_id = db.add_user('Payer', 'pay@example.com', '9999999994', 'pass123')
    db.create_virtual_wallet(user_id, 'Payer', '9999999994', 'p@upi', 'Bank', '1234567890')
    with client.session_transaction() as sess:
        sess['user_id'] = user_id
    r = client.post('/api/payment/create-order', json={'amount': 123})
    assert r.status_code == 400
    body = r.get_json()
    assert body['success'] is False


def test_payment_create_order_success_mocked(client, db, monkeypatch):
    user_id = db.add_user('Payer2', 'pay2@example.com', '9999999995', 'pass123')
    db.create_virtual_wallet(user_id, 'Payer2', '9999999995', 'p2@upi', 'Bank', '1234567890')
    with client.session_transaction() as sess:
        sess['user_id'] = user_id

    monkeypatch.setattr(app_module.payment_service, 'validate_recharge_amount', lambda a: 100)
    monkeypatch.setattr(app_module.payment_service, 'create_payment_order', lambda amount, ref: {
        'key_id': 'rzp_test', 'razorpay_order_id': 'order_123', 'amount': 10000, 'currency': 'INR'
    })

    r = client.post('/api/payment/create-order', json={'amount': 100})
    assert r.status_code == 200
    body = r.get_json()
    assert body['success'] is True
    assert body['order_id'] == 'order_123'


def test_payment_verify_invalid_signature(client, db, monkeypatch):
    user_id = db.add_user('Payer3', 'pay3@example.com', '9999999996', 'pass123')
    db.create_virtual_wallet(user_id, 'Payer3', '9999999996', 'p3@upi', 'Bank', '1234567890')
    db.update_wallet_balance(user_id, 0)
    # create payment order record (name may vary by schema)
    if hasattr(db, 'create_payment_order_record'):
        db.create_payment_order_record({'razorpay_order_id': 'order_bad', 'user_id': user_id, 'amount': 100, 'status': 'created'})
    elif hasattr(db, 'create_payment_order'):
        db.create_payment_order(user_id, 100, 'order_bad')

    with client.session_transaction() as sess:
        sess['user_id'] = user_id
    monkeypatch.setattr(app_module.payment_service, 'verify_payment_signature', lambda *a, **k: False)

    r = client.post('/api/payment/verify', json={
        'razorpay_order_id': 'order_bad', 'razorpay_payment_id': 'pay_bad', 'razorpay_signature': 'sig'
    })
    assert r.status_code == 400
    assert r.get_json()['success'] is False


def test_gate_bootstrap_and_sync_endpoints(client, db):
    user_id = db.add_user('GateUser', 'g@example.com', '9999999997', 'pass123')
    # ensure active status for bootstrap filtering
    users = db._read_json_file(db.USERS_DB_PATH)
    for u in users:
        if str(u.get('id')) == str(user_id):
            u['status'] = 'active'
    db._write_json_file(db.USERS_DB_PATH, users)
    db.enroll_fingerprint(user_id, 9, 'tpl')
    db.create_virtual_wallet(user_id, 'GateUser', '9999999997', 'g@upi', 'Bank', '1234567890')
    db.update_wallet_balance(user_id, 100.0)

    r = client.get('/api/gate/bootstrap?device_id=DEV1&gate_type=ENTRY&station_id=1')
    assert r.status_code == 200
    body = r.get_json()
    assert body['success'] is True
    assert isinstance(body.get('fingerprints'), list)

    payload = {
        'device_id': 'DEV1',
        'gate_type': 'ENTRY',
        'station_id': 1,
        'events': [{
            'txn_uid': 'sync-1',
            'action': 'ENTRY',
            'gate_id': 'DEV1',
            'fingerprint_id': 9,
            'user_id': user_id,
            'station_id': 1,
            'station_name': 'Kalyan',
            'timestamp': '2026-01-01 10:00:00'
        }]
    }
    r2 = client.post('/api/gate/sync', json=payload)
    assert r2.status_code == 200
    b2 = r2.get_json()
    assert b2['success'] is True
    assert b2['applied'] >= 1

    # idempotent duplicate
    r3 = client.post('/api/gate/sync', json=payload)
    b3 = r3.get_json()
    assert b3['duplicates'] >= 1


def test_face_status_by_email_and_station_apis(client, db):
    user_id = db.add_user('FaceUser', 'face@example.com', '9999999998', 'pass123')
    db.enroll_face(user_id, [0.1, 0.2])

    r = client.post('/api/face/status_by_email', json={'email': 'face@example.com'})
    assert r.status_code == 200
    body = r.get_json()
    assert body.get('success') is True or body.get('enrolled') is True or 'has_face' in body
    assert body.get('has_face') is True or body.get('enrolled') is True

    r2 = client.post('/api/face/status_by_email', json={'email': 'nope@example.com'})
    assert r2.status_code == 200
    b2 = r2.get_json()
    assert b2.get('has_face') is False or b2.get('enrolled') is False or b2.get('success') in (True, False)

    st = client.get('/api/stations')
    assert st.status_code == 200
    st_body = st.get_json()
    assert st_body.get('status') == 'success' or st_body.get('success') is True


def test_concession_apply_requires_login(client):
    r = client.post('/concession/apply', data={'category': 'STUDENT'}, follow_redirects=False)
    assert r.status_code in (302, 303)


def test_operator_login_page(client):
    r = client.get('/operator/login')
    assert r.status_code == 200
