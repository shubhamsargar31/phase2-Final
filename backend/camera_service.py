import os
import time

import requests
from requests.auth import HTTPBasicAuth, HTTPDigestAuth
from dotenv import load_dotenv


PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
load_dotenv(os.path.join(PROJECT_ROOT, '.env'), override=True)


CAMERAS = {
    'ENTRY': {
        'device_id': 'QTICKK-ANDROID-ENTRY-01',
        'gate_type': 'ENTRY',
        'ip_address': '10.104.1.133',
        'port': 8080,
        'snapshot_path': '/shot.jpg',
        'stream_path': '/video',
        'timeout': 8,
        'username_env': 'QTICKK_ENTRY_CAMERA_USERNAME',
        'password_env': 'QTICKK_ENTRY_CAMERA_PASSWORD',
    },
    'EXIT': {
        'device_id': 'QTICKK-ANDROID-EXIT-01',
        'gate_type': 'EXIT',
        'ip_address': '10.104.0.91',
        'port': 8080,
        'snapshot_path': '/shot.jpg',
        'stream_path': '/video',
        'timeout': 8,
        'username_env': 'QTICKK_EXIT_CAMERA_USERNAME',
        'password_env': 'QTICKK_EXIT_CAMERA_PASSWORD',
    },
}


_STATUS = {}


def _config(gate_type):
    gate = str(gate_type or '').upper()
    if gate not in CAMERAS:
        raise ValueError('Camera gate type must be ENTRY or EXIT.')

    config = dict(CAMERAS[gate])
    prefix = gate.lower()
    config['ip_address'] = os.environ.get(f'QTICKK_{gate}_CAMERA_IP', config['ip_address']).strip()
    config['port'] = int(os.environ.get(f'QTICKK_{gate}_CAMERA_PORT', config['port']))
    config['snapshot_path'] = os.environ.get(
        f'QTICKK_{gate}_CAMERA_SNAPSHOT_PATH',
        config['snapshot_path'],
    ).strip()
    config['stream_path'] = os.environ.get(
        f'QTICKK_{gate}_CAMERA_STREAM_PATH',
        config['stream_path'],
    ).strip()
    config['timeout'] = float(os.environ.get('QTICKK_CAMERA_TIMEOUT', config['timeout']))
    config['username'] = os.environ.get(config['username_env'], '').strip()
    config['password'] = os.environ.get(config['password_env'], '').strip()
    config['base_url'] = f"http://{config['ip_address']}:{config['port']}"
    config['snapshot_url'] = config['base_url'] + config['snapshot_path']
    config['stream_url'] = config['base_url'] + config['stream_path']
    return config


def public_config(gate_type):
    config = _config(gate_type)
    status = _STATUS.get(config['gate_type'], {})
    return {
        'status': 'success',
        'gate_type': config['gate_type'],
        'device_id': config['device_id'],
        'ip_address': config['ip_address'],
        'port': config['port'],
        'snapshot_endpoint': config['snapshot_path'],
        'stream_endpoint': config['stream_path'],
        'stream_url': None,
        'capture_url': f"/api/face/live_frame?gate_type={config['gate_type']}",
        'connection_status': status.get('connection_status', 'unknown'),
        'last_successful_connection': status.get('last_successful_connection'),
        'error_status': status.get('error_status'),
        'ready': bool(status.get('connection_status') == 'connected'),
    }


def _set_status(gate_type, connection_status, error_status=None):
    status = {
        'connection_status': connection_status,
        'error_status': error_status,
        'last_successful_connection': _STATUS.get(gate_type, {}).get('last_successful_connection'),
    }
    if connection_status == 'connected':
        status['last_successful_connection'] = time.time()
    _STATUS[gate_type] = status


def http_error_status(gate_type):
    status = _STATUS.get(str(gate_type).upper(), {})
    connection_status = status.get('connection_status')
    if connection_status == 'authentication_required':
        return 401
    if connection_status == 'authentication_failed':
        return 403
    if connection_status == 'endpoint_not_found':
        return 404
    return 502


def fetch_snapshot(gate_type, username=None, password=None):
    config = _config(gate_type)
    if username is not None:
        config['username'] = str(username).strip()
    if password is not None:
        config['password'] = str(password).strip()
    if not config['username'] or not config['password']:
        _set_status(config['gate_type'], 'authentication_required',
                    f"Set {config['username_env']} and {config['password_env']}.")
        return None, 'Camera authentication credentials are not configured.'

    response = None
    last_connection_error = None
    for attempt in range(3):
        try:
            response = requests.get(
                config['snapshot_url'],
                auth=HTTPBasicAuth(config['username'], config['password']),
                timeout=config['timeout'],
                headers={'Accept': 'image/jpeg,image/*,*/*'},
            )
            if response.status_code == 401:
                response.close()
                response = requests.get(
                    config['snapshot_url'],
                    auth=HTTPDigestAuth(config['username'], config['password']),
                    timeout=config['timeout'],
                    headers={'Accept': 'image/jpeg,image/*,*/*'},
                )
            if response.status_code in (401, 403):
                _set_status(config['gate_type'], 'authentication_failed',
                            'Camera authentication rejected the configured credentials.')
                return None, 'Camera authentication failed. Check the phone credentials.'
            if response.status_code == 404:
                _set_status(config['gate_type'], 'endpoint_not_found',
                            f"Snapshot endpoint {config['snapshot_path']} returned 404.")
                return None, f"Camera snapshot endpoint not found: {config['snapshot_path']}."
            if not response.ok:
                _set_status(config['gate_type'], 'offline',
                            f"Camera returned HTTP {response.status_code}.")
                return None, f"Camera returned HTTP {response.status_code}."

            content_type = (response.headers.get('content-type') or '').lower()
            body = response.content
            if 'image/' not in content_type:
                _set_status(config['gate_type'], 'invalid_response',
                            'Camera response did not contain an image.')
                return None, 'Camera returned an invalid image response.'
            if not body:
                _set_status(config['gate_type'], 'invalid_response',
                            'Camera returned an empty image.')
                return None, 'Camera returned an empty image.'

            _set_status(config['gate_type'], 'connected')
            return body, None
        except requests.Timeout:
            last_connection_error = 'timeout'
        except requests.RequestException as exc:
            last_connection_error = 'network'
        finally:
            if response is not None:
                response.close()
                response = None
        if attempt < 2:
            time.sleep(0.35)

    if last_connection_error == 'timeout':
        _set_status(config['gate_type'], 'offline', 'Camera request timed out.')
        return None, f"{config['gate_type']} camera is offline or unreachable. Verify IP Webcam is running on port {config['port']}."
    _set_status(config['gate_type'], 'offline', 'Network request failed.')
    return None, f"{config['gate_type']} camera is offline or unreachable. Verify {config['base_url']} is reachable and IP Webcam is running."
