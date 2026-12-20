"""
Registration flow tests for the ABRFDS fingerprint-based signup.

The flow is: email -> fingerprint enrollment (creates a placeholder user) ->
send OTP -> verify OTP -> complete registration. These tests prove that a
half-finished enrollment is never mistaken for an already-registered account,
while a genuinely registered email IS rejected as a duplicate.

All tests use an isolated temp database (see conftest.py).
"""

import threading
from werkzeug.security import generate_password_hash

EMAIL_A = 'New.User@Example.com'      # mixed case + will be typed with spaces
EMAIL_A_NORM = 'new.user@example.com'
EMAIL_B = 'second@example.com'
MOBILE = '9876543210'
FP_ID = '42'


def users(db):
    return db.get_all_users()


def user_by_email(db, email):
    return db.get_user_by_email(email)


def send_otp(client, email, registration=True):
    return client.post('/send-otp', json={'email': email, 'registration': registration})


def demo_otp(response):
    data = response.get_json()
    assert data['success'] is True, data
    assert data.get('demo_otp'), 'expected TEST MODE demo OTP'
    return data['demo_otp']


def enroll_fingerprint(client, email, fp_id=FP_ID):
    """Full hardware-style enrollment: request -> sensor completes."""
    resp = client.post('/api/hardware/enroll_request', json={'email': email})
    assert resp.status_code == 200, resp.get_data(as_text=True)
    data = resp.get_json()
    assert data['status'] == 'success', data
    user_id = data['user_id']

    resp = client.post('/api/hardware/enroll_complete', json={'fingerprint_id': fp_id})
    assert resp.status_code == 200, resp.get_data(as_text=True)
    data = resp.get_json()
    assert data.get('success') is True, data
    return user_id


def enroll_face(db, user_id):
    """Simulate successful entry-gate face enrollment (stored centrally on server)."""
    suffix = ''.join(ch for ch in str(user_id) if ch.isdigit())
    index = (int(suffix or 0) - 1000) % 128
    enc = [0.0] * 128
    enc[index] = 1.0
    assert db.enroll_face(user_id, enc, samples=3, device_id='TEST-CAM-ENTRY', encoding_format='test')
    return True


def complete_registration(client, email, otp, mobile=MOBILE, fp_id=FP_ID,
                          name='Test Passenger', fingerprint_added='true', face_added='true',
                          fingerprint_enabled='true'):
    """Submit the signup form exactly like templates/register.html does."""
    return client.post('/register', data={
        'name': name,
        'email': email,
        'mobile': mobile,
        'otp': otp,
        'fingerprint_added': fingerprint_added,
        'fingerprint_id': fp_id,
        'face_added': face_added,
        'fingerprint_enabled': fingerprint_enabled,
        'face_enabled': 'true',
    })


def register_new_user(client, db, email=EMAIL_A, mobile=MOBILE, fp_id=FP_ID):
    """Run the whole happy-path registration and return the completed user dict."""
    user_id = enroll_fingerprint(client, email, fp_id)
    enroll_face(db, user_id)  # compulsory face enrollment (saved centrally in faces.json)
    otp = demo_otp(send_otp(client, email))
    resp = complete_registration(client, email, otp, mobile=mobile, fp_id=fp_id)
    assert resp.status_code == 302, resp.get_data(as_text=True)
    assert resp.location.endswith('/dashboard'), resp.location
    return user_by_email(db, email)


# ---------------------------------------------------------------------------
# 1. A new email can start registration.
# ---------------------------------------------------------------------------
def test_new_email_can_start_registration(client, db):
    resp = send_otp(client, EMAIL_A)
    assert resp.status_code == 200
    data = resp.get_json()
    assert data['success'] is True
    assert not data.get('user_exists')
    assert demo_otp(resp)


# ---------------------------------------------------------------------------
# 2. A new user can enroll a fingerprint before completing registration.
#    Core regression: after enrollment writes the fingerprint_id onto the
#    placeholder row, that row must STILL count as an unfinished signup.
# ---------------------------------------------------------------------------
def test_fingerprint_enrollment_before_registration_keeps_user_incomplete(client, db):
    user_id = enroll_fingerprint(client, EMAIL_A, FP_ID)

    user = user_by_email(db, EMAIL_A)
    assert user is not None
    assert user['id'] == user_id
    assert user['fingerprint_id'] == FP_ID
    assert db.is_placeholder_user(user) is True, (
        'placeholder with enrolled fingerprint must not look like a real account'
    )
    assert user['is_placeholder'] is True
    assert user['mobile'] == '0000000000'


# ---------------------------------------------------------------------------
# 3. The same incomplete user can request an OTP after fingerprint enrollment.
# ---------------------------------------------------------------------------
def test_incomplete_user_can_request_otp_after_enrollment(client, db):
    enroll_fingerprint(client, EMAIL_A, FP_ID)
    resp = send_otp(client, EMAIL_A)
    assert resp.status_code == 200
    data = resp.get_json()
    assert data['success'] is True
    assert not data.get('user_exists')
    assert 'already registered' not in str(data.get('message', '')).lower()


# ---------------------------------------------------------------------------
# 4. Correct OTP verification allows registration to complete.
# ---------------------------------------------------------------------------
def test_otp_verification_completes_registration(client, db):
    user = register_new_user(client, db)

    complete = user_by_email(db, EMAIL_A_NORM)
    assert complete is not None
    assert complete['is_placeholder'] is False
    assert db.is_placeholder_user(complete) is False
    assert complete['name'] == 'Test Passenger'
    assert complete['mobile'] == MOBILE
    assert complete['email'] == EMAIL_A_NORM
    assert complete['fingerprint_id'] == FP_ID


# ---------------------------------------------------------------------------
# 5. A fully registered email is rejected during duplicate registration.
# ---------------------------------------------------------------------------
def test_fully_registered_email_rejected_on_duplicate_registration(client, db):
    register_new_user(client, db, email=EMAIL_B)

    resp = send_otp(client, EMAIL_B)
    assert resp.status_code == 400
    data = resp.get_json()
    assert data['success'] is False
    assert data.get('user_exists') is True
    assert 'already registered' in data['message'].lower()


# ---------------------------------------------------------------------------
# 6. Email comparison is case-insensitive and ignores surrounding whitespace.
# ---------------------------------------------------------------------------
def test_email_comparison_case_insensitive_and_trims_whitespace(client, db):
    user = register_new_user(client, db)  # typed as 'New.User@Example.com '
    assert user['email'] == EMAIL_A_NORM

    assert user_by_email(db, '  NEW.USER@EXAMPLE.COM  ')['id'] == user['id']
    assert user_by_email(db, 'new.user@example.com')['id'] == user['id']

    resp = send_otp(client, '  NEW.USER@EXAMPLE.COM ')
    assert resp.status_code == 400
    assert resp.get_json()['user_exists'] is True


# ---------------------------------------------------------------------------
# 7. An OTP for one email cannot be used to register another email.
# ---------------------------------------------------------------------------
def test_otp_for_one_email_cannot_register_another(client, db):
    # Prepare EMAIL_B so it passes compulsory fingerprint+face checks, then try to
    # complete registration with an OTP that was issued for EMAIL_A.
    user_id_b = enroll_fingerprint(client, EMAIL_B, '43')
    enroll_face(db, user_id_b)
    otp = demo_otp(send_otp(client, EMAIL_A))  # registration OTP for EMAIL_A
    resp = complete_registration(client, EMAIL_B, otp, fp_id='43')  # form submitted for EMAIL_B
    assert resp.status_code == 200
    assert b'Email mismatch' in resp.data
    # EMAIL_B should remain incomplete (placeholder) after rejected completion.
    user_b = user_by_email(db, EMAIL_B)
    assert user_b is not None
    assert db.is_placeholder_user(user_b) is True

    # Login OTP for one email must also not verify against another email.
    register_new_user(client, db, email=EMAIL_A, fp_id=FP_ID)
    otp = demo_otp(send_otp(client, EMAIL_A, registration=False))
    resp = client.post('/verify-otp', json={'email': EMAIL_B, 'otp': otp})
    assert resp.status_code == 400
    assert 'mismatch' in resp.get_json()['message'].lower()


# ---------------------------------------------------------------------------
# 8. Existing (registered) users can still log in.
# ---------------------------------------------------------------------------
def test_existing_users_can_login(client, db):
    register_new_user(client, db, email=EMAIL_B)
    login_user = user_by_email(db, EMAIL_B)
    assert login_user is not None

    resp = send_otp(client, EMAIL_B, registration=False)
    assert resp.status_code == 200
    otp = demo_otp(resp)

    resp = client.post('/verify-otp', json={'email': EMAIL_B, 'otp': otp})
    assert resp.status_code == 200
    data = resp.get_json()
    assert data['success'] is True
    assert data['redirect'].endswith('/dashboard')


# ---------------------------------------------------------------------------
# 9. Existing fingerprint records remain unchanged across registration.
# ---------------------------------------------------------------------------
def test_fingerprint_records_preserved(client, db):
    enroll_fingerprint(client, EMAIL_A, FP_ID)
    fp_row_before = db.get_fingerprint_by_user(user_by_email(db, EMAIL_A_NORM)['id'])

    register_new_user(client, db, email=EMAIL_A, fp_id=FP_ID)

    complete = user_by_email(db, EMAIL_A_NORM)
    fp_row_after = db.get_fingerprint_by_user(complete['id'])
    assert complete['fingerprint_id'] == FP_ID
    # ignore timestamp fields; enrollment may legitimately refresh the same record
    before = {k:v for k,v in (fp_row_before or {}).items() if k != 'enrolled_at'}
    after = {k:v for k,v in (fp_row_after or {}).items() if k != 'enrolled_at'}
    assert after == before
    assert len(db.get_all_fingerprints()) == 1


# ---------------------------------------------------------------------------
# 10. Repeated requests do not create duplicate user records.
# ---------------------------------------------------------------------------
def test_repeated_enroll_requests_do_not_create_duplicates(client, db):
    enroll_fingerprint(client, EMAIL_A, FP_ID)
    user_id_first = user_by_email(db, EMAIL_A_NORM)['id']

    resp = client.post('/api/hardware/enroll_request', json={'email': EMAIL_A})
    assert resp.get_json()['status'] == 'success'
    user_id_second = user_by_email(db, EMAIL_A_NORM)['id']
    assert user_id_second == user_id_first

    matches = [u for u in users(db) if u['email'] == EMAIL_A_NORM]
    assert len(matches) == 1


def test_concurrent_placeholder_creation_is_single_row(db):
    """DB_LOCK must keep parallel enroll-step calls from inserting duplicates."""
    email = 'race@example.com'
    errors = []

    def create():
        try:
            db.create_placeholder_user(email)
        except Exception as exc:  # pragma: no cover - defensive
            errors.append(exc)

    barrier = threading.Barrier(20)
    ready = threading.Event()

    def worker():
        ready.wait()
        barrier.wait()
        create()

    threads = [threading.Thread(target=worker) for _ in range(20)]
    for t in threads:
        t.start()
    ready.set()
    for t in threads:
        t.join()

    assert not errors
    matches = [u for u in users(db) if u['email'] == email]
    assert len(matches) == 1


# ---------------------------------------------------------------------------
# 11. Legacy JSON records without the new status field are handled safely.
# ---------------------------------------------------------------------------
def _write_legacy_row(db_paths, row):
    import json
    path = db_paths / 'users.json'
    path.write_text(json.dumps([row], indent=2), encoding='utf-8')


def test_legacy_incomplete_record_still_completes(client, db, db_paths):
    # Row written before the is_placeholder flag existed: sentinel mobile,
    # placeholder-derived password, fingerprint already saved.
    email = 'legacy@example.com'
    legacy = {
        'id': 'B1001',
        'name': 'Legacy',
        'email': email,
        'mobile': '0000000000',
        'password': generate_password_hash('__placeholder__' + email),
        'fingerprint_id': '9',
        'role': 'passenger',
        'created_at': '2025-01-01 00:00:00',
        'otp': None,
        'otp_expiry': None,
    }
    _write_legacy_row(db_paths, legacy)
    assert db.is_placeholder_user(legacy) is True
    enroll_face(db, legacy['id'])

    resp = send_otp(client, email)
    assert resp.status_code == 200
    otp = demo_otp(resp)

    resp = complete_registration(client, email, otp, mobile=MOBILE, fp_id='9')
    assert resp.status_code == 302
    assert resp.location.endswith('/dashboard')

    complete = user_by_email(db, email)
    assert complete['mobile'] == MOBILE
    assert complete['fingerprint_id'] == '9'  # preserved, not wiped


def test_legacy_real_record_is_not_treated_as_placeholder(client, db, db_paths):
    # A real pre-flag account: real mobile and a real (non-placeholder) password.
    email = 'real.user@example.com'
    real = {
        'id': 'B1002',
        'name': 'Real User',
        'email': email,
        'mobile': '9123456789',
        'password': generate_password_hash('a-real-password'),
        'fingerprint_id': '1',
        'role': 'passenger',
        'created_at': '2025-01-01 00:00:00',
        'otp': None,
        'otp_expiry': None,
    }
    _write_legacy_row(db_paths, real)
    assert db.is_placeholder_user(real) is False

    resp = send_otp(client, email)
    assert resp.status_code == 400
    assert resp.get_json()['user_exists'] is True

    resp = send_otp(client, email, registration=False)
    assert resp.status_code == 200
    otp = demo_otp(resp)
    resp = client.post('/verify-otp', json={'email': email, 'otp': otp})
    assert resp.status_code == 200
    assert resp.get_json()['success'] is True


# ---------------------------------------------------------------------------
# 12. Invalid OTPs cannot complete registration.
# ---------------------------------------------------------------------------
def test_invalid_otp_cannot_complete_registration(client, db):
    user_id = enroll_fingerprint(client, EMAIL_A, FP_ID)
    enroll_face(db, user_id)
    demo_otp(send_otp(client, EMAIL_A))

    resp = complete_registration(client, EMAIL_A, otp='000000')
    assert resp.status_code == 200
    assert b'Invalid OTP' in resp.data

    user = user_by_email(db, EMAIL_A_NORM)
    assert user['is_placeholder'] is True
    assert user['mobile'] == '0000000000'
    assert db.get_all_users_count() == 1


def test_face_only_mode_requires_no_fingerprint_for_registration(client, db):
    sim = db.get_simulation_config()
    sim = sim if isinstance(sim, dict) else {}
    db.set_simulation_config(
        sim.get('entry_station_id', 10),
        sim.get('exit_station_id', 6),
        face_only_test_mode=True,
    )

    user_id = db.create_placeholder_user(EMAIL_A)
    assert user_id
    enroll_face(db, user_id)
    otp = demo_otp(send_otp(client, EMAIL_A))

    resp = complete_registration(
        client,
        EMAIL_A,
        otp,
        fingerprint_added='false',
        fp_id='',
        fingerprint_enabled='false',
    )
    assert resp.status_code == 302
    assert resp.location.endswith('/dashboard')

    user = user_by_email(db, EMAIL_A_NORM)
    assert user['fingerprint_id'] is None
    assert db.get_face_by_user(user['id']) is not None


def test_face_only_mode_denies_fingerprint_verification(client, db):
    sim = db.get_simulation_config()
    sim = sim if isinstance(sim, dict) else {}
    db.set_simulation_config(
        sim.get('entry_station_id', 10),
        sim.get('exit_station_id', 6),
        face_only_test_mode=True,
    )
    response = client.post('/api/fingerprint/verify', json={
        'fingerprint_id': '42',
        'action': 'AUTO',
    })
    assert response.status_code == 403
    assert 'disabled' in response.get_json()['message'].lower()


def test_face_only_mode_api_toggle(client, db):
    response = client.post('/api/sim/config', json={
        'entry_station_id': 10,
        'exit_station_id': 6,
        'face_only_test_mode': True,
    })
    assert response.status_code == 200
    data = response.get_json()
    assert data['face_only_test_mode'] is True


def test_partial_placeholder_completion_is_not_duplicate(client, db):
    user_id = db.create_placeholder_user(EMAIL_A)
    assert user_id
    enroll_face(db, user_id)

    # Simulate an earlier partial completion that set is_placeholder=False
    # while retaining the placeholder password.
    assert db.update_user_profile(user_id, name='Partial Name', mobile='9876543210')
    partially_completed = user_by_email(db, EMAIL_A_NORM)
    assert db.is_placeholder_user(partially_completed) is True

    otp_response = send_otp(client, EMAIL_A)
    assert otp_response.status_code == 200
    otp = demo_otp(otp_response)
    complete = complete_registration(
        client,
        EMAIL_A,
        otp,
        name='Final Name',
        mobile='9876543210',
        fingerprint_added='false',
        fingerprint_enabled='false',
    )
    assert complete.status_code == 302

    final_user = user_by_email(db, EMAIL_A_NORM)
    assert final_user['is_placeholder'] is False
    assert final_user['name'] == 'Final Name'
    assert final_user['mobile'] == '9876543210'
    assert db.is_placeholder_user(final_user) is False
    assert db.get_face_by_user(final_user['id']) is not None

    duplicate = send_otp(client, EMAIL_A, registration=True)
    assert duplicate.status_code == 400
    assert duplicate.get_json()['user_exists'] is True