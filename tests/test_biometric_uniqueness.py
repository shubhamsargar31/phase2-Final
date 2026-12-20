import base64

import pytest

import face_service


def vec(angle):
    import math
    values = [math.cos(angle), math.sin(angle)] + [0.0] * 126
    return values


def template(value):
    return base64.b64encode(bytes([value]) * 96).decode('ascii')


def captured_jpeg():
    return base64.b64encode(b'\xff\xd8\xff' + (b'\x00' * 2048)).decode('ascii')


def enroll_request(client, email):
    resp = client.post('/api/hardware/enroll_request', json={'email': email})
    assert resp.status_code == 200, resp.get_data(as_text=True)
    data = resp.get_json()
    assert data['status'] == 'success', data
    assert data.get('enrollment_token')
    return data['user_id'], data['enrollment_token']


def test_fingerprint_id_is_unique_per_user(db):
    user_a = db.create_placeholder_user('fp-a@example.com')
    user_b = db.create_placeholder_user('fp-b@example.com')

    assert db.enroll_fingerprint(user_a, '77') is True
    with pytest.raises(db.BiometricConflictError, match='another user'):
        db.enroll_fingerprint(user_b, '77')
    assert str(db.get_user_by_fingerprint('77')['id']) == str(user_a)


def test_fingerprint_id_in_users_json_blocks_another_user(db):
    user_a = db.create_placeholder_user('direct-a@example.com')
    user_b = db.create_placeholder_user('direct-b@example.com')
    users = db.get_all_users()
    for user in users:
        if str(user['id']) == str(user_a):
            user['fingerprint_id'] = '91'
    db._write_json_file(db.USERS_DB_PATH, users)

    with pytest.raises(db.BiometricConflictError, match='another user'):
        db.enroll_fingerprint(user_b, '91')


def test_ambiguous_fingerprint_template_match_is_denied(db):
    user_a = db.create_placeholder_user('fp-near-a@example.com')
    user_b = db.create_placeholder_user('fp-near-b@example.com')
    assert db.enroll_fingerprint(user_a, '61')
    assert db.enroll_fingerprint(user_b, '62')
    assert db.save_fingerprint_template(user_a, '61', template(10))
    assert db.save_fingerprint_template(user_b, '62', template(12))

    best, runner_up = db.match_fingerprint_template(template(11))
    assert best is None
    assert runner_up is not None


def test_unknown_fingerprint_verification_is_denied(client, db):
    resp = client.post('/api/fingerprint/verify', json={
        'fingerprint_id': 999,
        'action': 'ENTRY',
    })
    data = resp.get_json()
    assert data['success'] is False
    assert data['access'] == 'denied'
    assert db.get_all_users_count() == 0


def test_face_encoding_is_unique_per_user(db):
    user_a = db.create_placeholder_user('face-a@example.com')
    user_b = db.create_placeholder_user('face-b@example.com')

    assert db.enroll_face(user_a, vec(0.0), encoding_format='test')
    with pytest.raises(db.BiometricConflictError, match='another user'):
        db.enroll_face(user_b, vec(0.0), encoding_format='test')
    assert db.get_face_by_user(user_b) is None


def test_ambiguous_face_match_is_denied(db):
    user_a = db.create_placeholder_user('near-a@example.com')
    user_b = db.create_placeholder_user('near-b@example.com')
    assert db.enroll_face(user_a, vec(0.0), encoding_format='test')
    assert db.enroll_face(user_b, vec(1.0472), encoding_format='test')

    best, runner_up = db.match_face_encoding(
        vec(0.5236), threshold=0.38, margin=0.06, provider='test'
    )
    assert best is None
    assert runner_up is not None


def test_two_tokenized_fingerprint_enrollments_stay_separate(client, db):
    user_a, token_a = enroll_request(client, 'token-a@example.com')
    user_b, token_b = enroll_request(client, 'token-b@example.com')

    status_a = client.get('/api/hardware/check_enrollment_status', query_string={'enrollment_token': token_a})
    status_b = client.get('/api/hardware/check_enrollment_status', query_string={'enrollment_token': token_b})
    assert status_a.get_json()['enrollment_active'] is True
    assert status_b.get_json()['enrollment_active'] is True
    fp_a = status_a.get_json()['assigned_fingerprint_id']
    fp_b = status_b.get_json()['assigned_fingerprint_id']
    assert int(fp_a) != int(fp_b)

    complete_a = client.post('/api/hardware/enroll_complete', json={
        'fingerprint_id': fp_a,
        'enrollment_token': token_a,
    })
    complete_b = client.post('/api/hardware/enroll_complete', json={
        'fingerprint_id': fp_b,
        'enrollment_token': token_b,
    })
    assert complete_a.get_json()['success'] is True
    assert complete_b.get_json()['success'] is True
    assert db.get_user_by_fingerprint(fp_a)['id'] == user_a
    assert db.get_user_by_fingerprint(fp_b)['id'] == user_b

    result_a = client.get('/api/hardware/get_enrollment_result', query_string={'enrollment_token': token_a})
    assert result_a.get_json()['status'] == 'success'
    assert result_a.get_json()['token'] == token_a
    assert client.get('/api/hardware/get_enrollment_result', query_string={'enrollment_token': token_a}).status_code == 404


def test_enrollment_status_without_token_rejects_ambiguous_sessions(client):
    enroll_request(client, 'ambig-a@example.com')
    enroll_request(client, 'ambig-b@example.com')

    resp = client.get('/api/hardware/check_enrollment_status')
    assert resp.status_code == 409
    assert 'Multiple enrollments' in resp.get_json()['message']


def test_duplicate_fingerprint_writes_token_specific_conflict_result(client, db):
    _user_a, token_a = enroll_request(client, 'dup-a@example.com')
    assert client.post('/api/hardware/enroll_complete', json={
        'fingerprint_id': '88',
        'enrollment_token': token_a,
    }).status_code == 200

    _user_b, token_b = enroll_request(client, 'dup-b@example.com')
    resp = client.post('/api/hardware/enroll_complete', json={
        'fingerprint_id': '88',
        'enrollment_token': token_b,
    })
    assert resp.status_code == 409
    assert 'another user' in resp.get_json()['message']

    result = client.get('/api/hardware/get_enrollment_result', query_string={'enrollment_token': token_b})
    data = result.get_json()
    assert data['status'] == 'error'
    assert data['error'] == 'duplicate_fingerprint'
    assert data['token'] == token_b


def test_registration_rejects_fingerprint_belonging_to_another_user(client, db):
    user_a = db.create_placeholder_user('owner-a@example.com')
    user_b = db.create_placeholder_user('owner-b@example.com')
    assert db.enroll_fingerprint(user_a, '71')
    assert db.enroll_face(user_b, vec(0.2), encoding_format='test')

    otp_resp = client.post('/send-otp', json={
        'email': 'owner-b@example.com',
        'registration': True,
    })
    otp = otp_resp.get_json()['demo_otp']
    resp = client.post('/register', data={
        'name': 'Wrong Owner',
        'email': 'owner-b@example.com',
        'mobile': '9876543210',
        'otp': otp,
        'fingerprint_added': 'true',
        'fingerprint_id': '71',
        'face_added': 'true',
    })
    assert resp.status_code == 200
    assert b'same user' in resp.data.lower()
    assert db.is_placeholder_user(db.get_user_by_email('owner-b@example.com')) is True


def test_registration_allows_face_only_when_fingerprint_disabled(client, db):
    user_id = db.create_placeholder_user('face-only@example.com')
    assert db.enroll_face(user_id, vec(0.3), encoding_format='test')

    otp_resp = client.post('/send-otp', json={
        'email': 'face-only@example.com',
        'registration': True,
    })
    otp = otp_resp.get_json()['demo_otp']
    resp = client.post('/register', data={
        'name': 'Face Only',
        'email': 'face-only@example.com',
        'mobile': '9876543210',
        'otp': otp,
        'fingerprint_enabled': 'false',
        'fingerprint_added': 'false',
        'fingerprint_id': '',
        'face_added': 'true',
    })

    assert resp.status_code == 302
    user = db.get_user_by_email('face-only@example.com')
    assert user['name'] == 'Face Only'
    assert db.get_fingerprint_by_user(user['id']) is None
    assert db.get_face_by_user(user['id']) is not None


def test_tokenized_face_capture_uses_own_session(client, db, monkeypatch):
    monkeypatch.setattr(
        face_service,
        'analyze_face_frame',
        lambda image, provider='auto': {'ok': True, 'message': 'Face detected'},
    )

    def enroll(user_id, images, device_id=None, provider='auto'):
        assert db.enroll_face(user_id, vec(0.2), samples=len(images), device_id=device_id, encoding_format='test')
        return {
            'success': True,
            'message': 'Face registered successfully',
            'samples': len(images),
            'provider': 'test',
        }

    monkeypatch.setattr(face_service, 'enroll_face_images', enroll)

    resp = client.post('/api/face/enroll_request', json={'email': 'face-token@example.com'})
    data = resp.get_json()
    assert data['status'] == 'success'
    token = data['enrollment_token']

    capture = client.post('/api/face/enroll_capture', json={
        'email': 'face-token@example.com',
        'enrollment_token': token,
        'image_base64': captured_jpeg(),
        'biometric_consent': True,
        'name': 'Payment Tester',
        'mobile': '9876543210',
    })
    assert capture.status_code == 200
    assert capture.get_json()['token'] == token

    result = client.get('/api/face/enroll_result', query_string={'enrollment_token': token})
    assert result.get_json()['status'] == 'success'
    assert result.get_json()['token'] == token
    assert db.get_face_by_user(data['user_id']) is not None


def test_face_conflict_is_returned_as_professional_error(client, db, monkeypatch):
    monkeypatch.setattr(
        face_service,
        'analyze_face_frame',
        lambda image, provider='auto': {'ok': True, 'message': 'Face detected'},
    )

    def conflict(*args, **kwargs):
        raise db.BiometricConflictError('Face already registered to another user')

    monkeypatch.setattr(face_service, 'enroll_face_images', conflict)

    resp = client.post('/api/face/enroll_request', json={'email': 'face-conflict@example.com'})
    token = resp.get_json()['enrollment_token']
    capture = client.post('/api/face/enroll_capture', json={
        'email': 'face-conflict@example.com',
        'enrollment_token': token,
        'image_base64': captured_jpeg(),
        'biometric_consent': True,
        'name': 'Face Conflict',
        'mobile': '9876543211',
    })
    assert capture.status_code == 400
    assert 'another user' in capture.get_json()['message']

    result = client.get('/api/face/enroll_result', query_string={'enrollment_token': token})
    assert result.get_json()['conflict'] is True


def test_face_auto_capture_requires_consent_and_details(client, db):
    resp = client.post('/api/face/enroll_request', json={'email': 'consent@example.com'})
    token = resp.get_json()['enrollment_token']
    capture = client.post('/api/face/enroll_capture', json={
        'email': 'consent@example.com',
        'enrollment_token': token,
        'image_base64': captured_jpeg(),
        'biometric_consent': False,
        'name': 'Consent Test',
        'mobile': '9876543213',
    })
    assert capture.status_code == 400
    assert 'consent' in capture.get_json()['message'].lower()


def test_face_capture_missing_session_is_rejected(client, db):
    response = client.post('/api/face/enroll_capture', json={
        'email': 'missing-session@example.com',
        'image_base64': captured_jpeg(),
        'biometric_consent': True,
        'name': 'Missing Session',
        'mobile': '9876543214',
    })
    assert response.status_code == 400
    assert 'No active enrollment' in response.get_json()['message']


def test_face_capture_invalid_session_is_rejected(client, db):
    response = client.post('/api/face/enroll_capture', json={
        'email': 'invalid-session@example.com',
        'enrollment_token': 'bad!',
        'image_base64': captured_jpeg(),
        'biometric_consent': True,
        'name': 'Invalid Session',
        'mobile': '9876543215',
    })
    assert response.status_code == 400
    assert 'expired or invalid' in response.get_json()['message'].lower()


def test_face_capture_expired_session_is_rejected(client, db, monkeypatch):
    import app as app_module
    import time

    resp = client.post('/api/face/enroll_request', json={'email': 'expired-session@example.com'})
    token = resp.get_json()['enrollment_token']
    session = app_module._read_enroll_session('face', token)
    session['timestamp'] = time.time() - app_module.ENROLL_SESSION_TIMEOUT - 1
    app_module._write_enroll_session('face', token, session)

    response = client.post('/api/face/enroll_capture', json={
        'email': 'expired-session@example.com',
        'enrollment_token': token,
        'image_base64': captured_jpeg(),
        'biometric_consent': True,
        'name': 'Expired Session',
        'mobile': '9876543216',
    })
    assert response.status_code == 400
    assert 'expired' in response.get_json()['message'].lower()


def test_repeated_face_capture_returns_existing_success(client, db, monkeypatch):
    monkeypatch.setattr(
        face_service,
        'analyze_face_frame',
        lambda image, provider='auto': {'ok': True, 'message': 'Face detected'},
    )

    def enroll_images(user_id, images, device_id=None, provider='auto'):
        return {
            'success': db.enroll_face(
                user_id,
                [0.1] * 128,
                samples=1,
                device_id=device_id,
                encoding_format='opencv_sface',
            ),
            'samples': 1,
            'provider': 'test',
        }

    monkeypatch.setattr(face_service, 'enroll_face_images', enroll_images)
    resp = client.post('/api/face/enroll_request', json={'email': 'repeat-session@example.com'})
    token = resp.get_json()['enrollment_token']
    payload = {
        'email': 'repeat-session@example.com',
        'enrollment_token': token,
        'image_base64': captured_jpeg(),
        'biometric_consent': True,
        'name': 'Repeat Session',
        'mobile': '9876543217',
    }

    first = client.post('/api/face/enroll_capture', json=payload)
    second = client.post('/api/face/enroll_capture', json=payload)
    assert first.status_code == 200
    assert first.get_json()['success'] is True
    assert second.status_code == 200
    assert second.get_json()['success'] is True
    assert second.get_json()['duplicate'] is True


def test_face_session_touch_remains_valid_for_capture(client, db):
    import app as app_module
    import time

    resp = client.post('/api/face/enroll_request', json={'email': 'touch-session@example.com'})
    token = resp.get_json()['enrollment_token']
    session = app_module._read_enroll_session('face', token)
    session['timestamp'] = time.time() - 2
    app_module._write_enroll_session('face', token, session)

    pending, error = app_module._resolve_enroll_session(
        'face',
        token=token,
        email='touch-session@example.com',
    )
    assert error is None
    assert pending['token'] == token
    refreshed = app_module._read_enroll_session('face', token)
    assert time.time() - float(refreshed['timestamp']) < 5
