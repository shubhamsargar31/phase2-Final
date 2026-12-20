import os
import base64
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

import app as app_module
import camera_service
import face_service
import json_db
import services


class MockResponse:
    def __init__(self, status_code=200, content=b'', content_type='image/jpeg'):
        self.status_code = status_code
        self.content = content
        self.headers = {'content-type': content_type}
        self.ok = 200 <= status_code < 400

    def close(self):
        pass


def set_camera_credentials(monkeypatch):
    monkeypatch.setenv('QTICKK_ENTRY_CAMERA_USERNAME', 'entry-user')
    monkeypatch.setenv('QTICKK_ENTRY_CAMERA_PASSWORD', 'entry-pass')
    monkeypatch.setenv('QTICKK_EXIT_CAMERA_USERNAME', 'exit-user')
    monkeypatch.setenv('QTICKK_EXIT_CAMERA_PASSWORD', 'exit-pass')


@pytest.mark.parametrize(
    ('gate', 'device_id', 'ip'),
    [
        ('ENTRY', 'QTICKK-ANDROID-ENTRY-01', '10.104.1.133'),
        ('EXIT', 'QTICKK-ANDROID-EXIT-01', '10.104.0.91'),
    ],
)
def test_android_camera_configuration_is_isolated(gate, device_id, ip):
    config = camera_service._config(gate)
    assert config['device_id'] == device_id
    assert config['ip_address'] == ip
    assert config['port'] == 8080
    assert config['snapshot_path'] == '/shot.jpg'
    assert config['stream_path'] == '/video'


def test_entry_and_exit_credentials_are_separate(monkeypatch):
    set_camera_credentials(monkeypatch)
    assert camera_service._config('ENTRY')['username'] == 'entry-user'
    assert camera_service._config('EXIT')['username'] == 'exit-user'
    assert camera_service._config('ENTRY')['password'] == 'entry-pass'
    assert camera_service._config('EXIT')['password'] == 'exit-pass'


def test_missing_credentials_reported(monkeypatch):
    for name in (
        'QTICKK_ENTRY_CAMERA_USERNAME',
        'QTICKK_ENTRY_CAMERA_PASSWORD',
        'QTICKK_EXIT_CAMERA_USERNAME',
        'QTICKK_EXIT_CAMERA_PASSWORD',
    ):
        monkeypatch.delenv(name, raising=False)
    frame, error = camera_service.fetch_snapshot('ENTRY')
    assert frame is None
    assert 'credentials are not configured' in error


def test_snapshot_retrieval_with_basic_auth(monkeypatch):
    set_camera_credentials(monkeypatch)
    called = {}

    def fake_get(url, **kwargs):
        called['url'] = url
        called['auth'] = kwargs['auth']
        return MockResponse(content=b'jpeg-body')

    monkeypatch.setattr(camera_service.requests, 'get', fake_get)
    frame, error = camera_service.fetch_snapshot('ENTRY')
    assert error is None
    assert frame == b'jpeg-body'
    assert '/shot.jpg' in called['url']
    assert '10.104.1.133' in called['url']


def test_digest_auth_retry_on_basic_challenge(monkeypatch):
    set_camera_credentials(monkeypatch)
    calls = []

    def fake_get(url, **kwargs):
        calls.append(kwargs['auth'])
        if len(calls) == 1:
            return MockResponse(status_code=401)
        return MockResponse(content=b'digest-jpeg')

    monkeypatch.setattr(camera_service.requests, 'get', fake_get)
    frame, error = camera_service.fetch_snapshot('EXIT')
    assert error is None
    assert frame == b'digest-jpeg'
    assert len(calls) == 2


def test_authentication_failure(monkeypatch):
    set_camera_credentials(monkeypatch)
    monkeypatch.setattr(
        camera_service.requests,
        'get',
        lambda *args, **kwargs: MockResponse(status_code=403),
    )
    frame, error = camera_service.fetch_snapshot('ENTRY')
    assert frame is None
    assert 'authentication failed' in error.lower()


def test_invalid_image_response(monkeypatch):
    set_camera_credentials(monkeypatch)
    monkeypatch.setattr(
        camera_service.requests,
        'get',
        lambda *args, **kwargs: MockResponse(content=b'not-image', content_type='text/html'),
    )
    frame, error = camera_service.fetch_snapshot('ENTRY')
    assert frame is None
    assert 'invalid image response' in error.lower()


def test_offline_camera(monkeypatch):
    set_camera_credentials(monkeypatch)

    def timeout(*args, **kwargs):
        raise camera_service.requests.Timeout()

    monkeypatch.setattr(camera_service.requests, 'get', timeout)
    frame, error = camera_service.fetch_snapshot('EXIT')
    assert frame is None
    assert 'offline or unreachable' in error.lower()


def test_camera_config_api_does_not_expose_credentials(client):
    response = client.get('/api/face/camera_config?gate_type=ENTRY')
    assert response.status_code == 200
    data = response.get_json()
    assert data['device_id'] == 'QTICKK-ANDROID-ENTRY-01'
    assert 'username' not in data
    assert 'password' not in data
    assert 'QTICKK_ENTRY_CAMERA_USERNAME' not in str(data)


def test_live_frame_isolated_by_gate(client, monkeypatch):
    set_camera_credentials(monkeypatch)
    monkeypatch.setattr(
        camera_service,
        'fetch_snapshot',
        lambda gate, **kwargs: (b'entry-frame' if gate == 'ENTRY' else b'exit-frame', None),
    )
    entry = client.get('/api/face/live_frame?gate_type=ENTRY')
    exit_frame = client.get('/api/face/live_frame?gate_type=EXIT')
    assert entry.status_code == 200
    assert exit_frame.status_code == 200
    assert entry.get_json()['device_id'] == 'QTICKK-ANDROID-ENTRY-01'
    assert exit_frame.get_json()['device_id'] == 'QTICKK-ANDROID-EXIT-01'


def test_capture_endpoint_fetches_and_validates_real_frame(client, monkeypatch):
    set_camera_credentials(monkeypatch)
    jpeg = b'\xff\xd8\xff' + (b'\x00' * 2048)
    monkeypatch.setattr(camera_service, 'fetch_snapshot', lambda gate, **kwargs: (jpeg, None))
    monkeypatch.setattr(
        face_service,
        'analyze_face_frame',
        lambda image, provider='auto': {
            'ok': True,
            'face_detected': True,
            'face_count': 1,
            'message': 'Face detected. Ready to capture.',
            'box': {'x': 10, 'y': 10, 'w': 100, 'h': 100},
            'frame_width': 320,
            'frame_height': 240,
        },
    )
    response = client.post('/api/face/capture', json={'gate_type': 'ENTRY'})
    assert response.status_code == 200
    data = response.get_json()
    assert data['ok'] is True
    assert data['face_count'] == 1
    assert data['image_base64']
    assert data['device_id'] == 'QTICKK-ANDROID-ENTRY-01'


def test_confirmed_capture_is_stored_and_linked(client, db, monkeypatch):
    jpeg = b'\xff\xd8\xff' + (b'\x00' * 2048)
    encoded = base64.b64encode(jpeg).decode('ascii')
    monkeypatch.setattr(
        face_service,
        'analyze_face_frame',
        lambda image, provider='auto': {
            'ok': True,
            'face_detected': True,
            'face_count': 1,
            'message': 'Face detected. Ready to capture.',
        },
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
    request = client.post('/api/face/enroll_request', json={'email': 'capture-store@example.com'})
    token = request.get_json()['enrollment_token']
    response = client.post('/api/face/enroll_capture', json={
        'email': 'capture-store@example.com',
        'enrollment_token': token,
        'image_base64': encoded,
        'device_id': 'QTICKK-ANDROID-ENTRY-01',
        'biometric_consent': True,
        'name': 'Capture Store',
        'mobile': '9876543212',
    })
    assert response.status_code == 200
    face = db.get_face_by_user(request.get_json()['user_id'])
    assert face is not None
    assert 'image_path' not in face
    assert 'image_filename' not in face


def test_registration_template_uses_only_entry_gate_query(client):
    response = client.get('/register')
    assert response.status_code == 200
    source = response.get_data(as_text=True)
    assert '/api/face/live_frame?' in source
    assert "params.set('gate_type', 'ENTRY')" in source
    assert 'capture_url=' not in source
    assert 'ESP32CAM-ENTRY-01' not in source
    assert '10.11.61.207' not in source
    assert 'const FACE_STABLE_MS = 1500' in source
    assert 'Capture Face' not in source
    assert 'Confirm &amp; Save' not in source
    assert 'biometric_consent' in source


def test_legacy_live_frame_params_do_not_return_403(client, monkeypatch):
    set_camera_credentials(monkeypatch)
    monkeypatch.setattr(
        camera_service,
        'fetch_snapshot',
        lambda gate, **kwargs: (b'entry-frame', None),
    )
    response = client.get(
        '/api/face/live_frame',
        query_string={
            'capture_url': 'http://10.11.61.207/capture',
            'device_id': 'ESP32CAM-ENTRY-01',
            'gate_type': 'ENTRY',
        },
    )
    assert response.status_code == 200
    assert response.get_json()['gate_type'] == 'ENTRY'


def test_legacy_live_frame_params_without_gate_type_use_entry(client, monkeypatch):
    set_camera_credentials(monkeypatch)
    monkeypatch.setattr(camera_service, 'fetch_snapshot', lambda gate, **kwargs: (b'entry-frame', None))
    response = client.get(
        '/api/face/live_frame',
        query_string={
            'capture_url': 'http://10.11.61.207/capture',
            'device_id': 'ESP32CAM-ENTRY-01',
        },
    )
    assert response.status_code == 200
    assert response.get_json()['gate_type'] == 'ENTRY'
    assert response.get_json()['device_id'] == 'QTICKK-ANDROID-ENTRY-01'


def test_missing_camera_credentials_returns_401(client, monkeypatch):
    monkeypatch.delenv('QTICKK_ENTRY_CAMERA_USERNAME', raising=False)
    monkeypatch.delenv('QTICKK_ENTRY_CAMERA_PASSWORD', raising=False)
    response = client.get('/api/face/live_frame?gate_type=ENTRY')
    assert response.status_code == 401
    assert 'authentication credentials' in response.get_json()['message'].lower()


def test_camera_auth_rejection_returns_403(client, monkeypatch):
    set_camera_credentials(monkeypatch)
    monkeypatch.setattr(
        camera_service.requests,
        'get',
        lambda *args, **kwargs: MockResponse(status_code=403),
    )
    response = client.get('/api/face/live_frame?gate_type=ENTRY')
    assert response.status_code == 403
    assert 'authentication failed' in response.get_json()['message'].lower()


def test_registration_has_connect_dialog_and_live_stream(client):
    response = client.get('/register')
    assert response.status_code == 200
    source = response.get_data(as_text=True)
    assert 'Register New Face' in source
    assert 'camera-login-modal' in source
    assert '/api/face/camera/connect' in source
    assert '/api/face/live_stream?gate_type=ENTRY' in source
    assert 'localStorage' not in source


def test_camera_connect_stores_credentials_only_in_server_session(client, monkeypatch):
    monkeypatch.setattr(camera_service, 'fetch_snapshot', lambda gate, **kwargs: (b'jpeg', None))
    response = client.post('/api/face/camera/connect', json={
        'gate_type': 'ENTRY',
        'username': 'dialog-user',
        'password': 'dialog-pass',
    })
    assert response.status_code == 200
    data = response.get_json()
    assert data['connected'] is True
    assert 'dialog-user' not in str(data)
    assert 'dialog-pass' not in str(data)


def test_camera_connect_rejects_missing_credentials(client):
    response = client.post('/api/face/camera/connect', json={
        'gate_type': 'ENTRY',
        'username': '',
        'password': '',
    })
    assert response.status_code == 400


def test_camera_connect_accepts_runtime_ip_and_port(client, monkeypatch):
    monkeypatch.setattr(camera_service, 'fetch_snapshot', lambda gate, **kwargs: (b'jpeg', None))
    response = client.post('/api/face/camera/connect', json={
        'gate_type': 'ENTRY',
        'username': 'runtime-user',
        'password': 'runtime-pass',
        'ip_address': '10.104.1.200',
        'port': '8081',
    })
    assert response.status_code == 200
    assert os.environ.get('QTICKK_ENTRY_CAMERA_IP') == '10.104.1.200'
    assert os.environ.get('QTICKK_ENTRY_CAMERA_PORT') == '8081'


def test_face_entry_stores_journey_reference_and_exit_requires_match(client, db, monkeypatch):
    app_module._RECENT_FACE_GRANTS.clear()
    db.init_db()
    user_id = db.add_user(
        'Journey Face Tester',
        'journey-face@example.com',
        '9876543220',
        'test-password',
        None,
    )
    db.create_virtual_wallet(
        user_id,
        'Journey Face Tester',
        '9876543220',
        'journey-face@qtick',
        'Test Bank',
        '1234567890',
    )
    db.update_wallet_balance(user_id, 500.0)

    encoding = [1.0] + ([0.0] * 127)
    monkeypatch.setattr(camera_service, 'fetch_snapshot', lambda gate, **kwargs: (b'jpeg-frame', None))
    monkeypatch.setattr(
        face_service,
        'verify_face_image',
        lambda image, provider='auto': {'success': True, 'user_id': user_id, 'distance': 0.01},
    )
    monkeypatch.setattr(
        face_service,
        'extract_face_encoding',
        lambda image, provider='auto': (encoding, None, 'opencv_sface'),
    )

    entry = client.post('/api/face/verify', json={
        'gate_type': 'ENTRY',
        'action': 'ENTRY',
    })
    assert entry.status_code == 200
    assert entry.get_json()['success'] is True
    active = db.get_active_travel(user_id)
    assert active is not None
    assert active.get('entry_face_encoding')

    exit_response = client.post('/api/face/verify', json={
        'gate_type': 'EXIT',
        'action': 'EXIT',
    })
    assert exit_response.status_code == 200
    assert exit_response.get_json()['success'] is True
    assert exit_response.get_json()['action'] == 'EXIT'


def test_exit_face_is_blocked_without_entry_reference(client, db, monkeypatch):
    app_module._RECENT_FACE_GRANTS.clear()
    db.init_db()
    user_id = db.add_user(
        'Missing Reference Tester',
        'missing-reference@example.com',
        '9876543221',
        'test-password',
        None,
    )
    db.create_virtual_wallet(
        user_id,
        'Missing Reference Tester',
        '9876543221',
        'missing-reference@qtick',
        'Test Bank',
        '1234567891',
    )
    db.update_wallet_balance(user_id, 500.0)
    db.start_travel(user_id, 'Central Station', 10)

    monkeypatch.setattr(camera_service, 'fetch_snapshot', lambda gate, **kwargs: (b'jpeg-frame', None))
    monkeypatch.setattr(
        face_service,
        'verify_face_image',
        lambda image, provider='auto': {'success': True, 'user_id': user_id, 'distance': 0.01},
    )
    monkeypatch.setattr(
        face_service,
        'extract_face_encoding',
        lambda image, provider='auto': ([1.0] + ([0.0] * 127), None, 'opencv_sface'),
    )

    response = client.post('/api/face/verify', json={
        'gate_type': 'EXIT',
        'action': 'EXIT',
    })
    assert response.status_code == 200
    assert response.get_json()['success'] is False
    assert 'entry face reference' in response.get_json()['message'].lower()


@pytest.mark.parametrize(
    ('elapsed_seconds', 'exceeded'),
    [
        (1799, False),
        (1800, False),
        (1801, True),
    ],
)
def test_travel_validity_window_is_30_minutes(elapsed_seconds, exceeded):
    now = datetime.now().replace(microsecond=0)
    entry_time = (now - timedelta(seconds=elapsed_seconds)).strftime('%Y-%m-%d %H:%M:%S')
    active = {
        'from_station_id': 10,
        'entry_time': entry_time,
    }
    result = services.evaluate_travel_time(active, 6, now=now)
    assert result['allowed_seconds'] == 1800
    assert result['valid_minutes'] == 30
    assert result['exceeded'] is exceeded


def test_operator_dashboard_has_no_face_scan_ui(client):
    response = client.get('/operator/login')
    assert response.status_code == 200
    with client.session_transaction() as sess:
        sess['operator_id'] = 1
        sess['operator_name'] = 'Test Operator'
    response = client.get('/operator')
    assert response.status_code == 200
    source = response.get_data(as_text=True)
    assert 'Face Gate Scan' not in source
    assert 'entry-camera-status' not in source
    assert 'startContinuousScanning' not in source
    assert 'Scan Entry Camera' not in source
    assert 'Scan Exit Camera' not in source


def test_passenger_dashboard_starts_hidden_gate_scanner(client, db):
    user_id = db.add_user(
        'Dashboard Scanner Tester',
        'dashboard-scanner@example.com',
        '9876543223',
        'test-password',
        None,
    )
    db.create_virtual_wallet(
        user_id,
        'Dashboard Scanner Tester',
        '9876543223',
        'dashboard-scanner@qtick',
        'Test Bank',
        '1234567893',
    )
    with client.session_transaction() as sess:
        sess['user_id'] = user_id
        sess['user_name'] = 'Dashboard Scanner Tester'
    response = client.get('/dashboard')
    assert response.status_code == 200
    source = response.get_data(as_text=True)
    assert 'startPassengerAutoScan' in source
    assert "pollPassengerGate(passengerGateType)" in source
    assert 'passengerGateType' in source
    assert 'entry-camera-status' not in source
    assert 'Face Gate Scan' not in source


def test_camera_status_includes_configurable_detection_cooldown(client):
    response = client.get('/api/face/camera_status')
    assert response.status_code == 200
    data = response.get_json()
    assert data['entry']['gate_type'] == 'ENTRY'
    assert data['exit']['gate_type'] == 'EXIT'
    assert isinstance(data['cooldown_seconds'], int)
    assert data['cooldown_seconds'] >= 1


def test_face_verify_repeated_request_is_duplicate_blocked(client, db, monkeypatch):
    app_module._RECENT_FACE_GRANTS.clear()
    db.init_db()
    user_id = db.add_user(
        'Duplicate Scan Tester',
        'duplicate-scan@example.com',
        '9876543222',
        'test-password',
        None,
    )
    db.create_virtual_wallet(
        user_id,
        'Duplicate Scan Tester',
        '9876543222',
        'duplicate-scan@qtick',
        'Test Bank',
        '1234567892',
    )
    db.update_wallet_balance(user_id, 500.0)

    monkeypatch.setattr(
        face_service,
        'verify_face_image',
        lambda image, provider='auto': {'success': True, 'user_id': user_id, 'distance': 0.01},
    )
    monkeypatch.setattr(
        face_service,
        'extract_face_encoding',
        lambda image, provider='auto': ([1.0] + ([0.0] * 127), None, 'opencv_sface'),
    )

    payload = {
        'gate_type': 'ENTRY',
        'action': 'ENTRY',
        'image_base64': base64.b64encode(b'\xff\xd8\xff' + (b'\x00' * 2048)).decode('ascii'),
    }
    first = client.post('/api/face/verify', json=payload)
    second = client.post('/api/face/verify', json=payload)
    assert first.status_code == 200
    assert first.get_json()['success'] is True
    assert second.status_code == 200
    assert second.get_json()['cooldown'] is True
