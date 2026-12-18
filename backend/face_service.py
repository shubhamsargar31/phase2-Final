"""
Server-side face recognition for ABRFDS (ESP32-CAM captures image, server verifies).

Providers (auto): OpenCV SFace (128-d, local model) preferred when available,
then face_recognition (dlib 128-d), then OpenCV fallback embedding.
Fingerprint flow is independent of this module.
"""
import base64
import os
import urllib.request

try:
    import numpy as np
except Exception:  # pragma: no cover
    np = None

try:
    import cv2
except Exception:  # pragma: no cover
    cv2 = None

try:
    import face_recognition
except Exception:  # pragma: no cover
    face_recognition = None

# One good frame is enough for enrollment when quality checks pass.
FACE_MIN_SAMPLES = 1
# Cosine-distance thresholds (lower = stricter). Per-provider defaults applied below.
FACE_MATCH_THRESHOLD = float(os.environ.get('FACE_MATCH_THRESHOLD', '0.38'))
FACE_MATCH_MARGIN = float(os.environ.get('FACE_MATCH_MARGIN', '0.06'))
FACE_ENROLL_DUPLICATE_THRESHOLD = float(os.environ.get('FACE_ENROLL_DUPLICATE_THRESHOLD', '0.32'))

_SFACE_MODEL_URL = 'https://github.com/opencv/opencv_zoo/raw/main/models/face_recognition_sface/face_recognition_sface_2021dec.onnx'
_YUNET_MODEL_URL = 'https://github.com/opencv/opencv_zoo/raw/main/models/face_detection_yunet/face_detection_yunet_2023mar.onnx'
_MODEL_DIR = os.path.join(os.path.dirname(__file__), 'models')
_SFACE_MODEL_PATH = os.path.join(_MODEL_DIR, 'face_recognition_sface_2021dec.onnx')
_YUNET_MODEL_PATH = os.path.join(_MODEL_DIR, 'face_detection_yunet_2023mar.onnx')
_sface_cache = None
_yunet_cache = None


def _decode_image(image_data):
    if not image_data:
        return None, 'No image data provided'
    if isinstance(image_data, (bytes, bytearray)):
        raw = bytes(image_data)
    else:
        s = str(image_data).strip()
        if ',' in s and s.lower().startswith('data:'):
            s = s.split(',', 1)[1]
        try:
            raw = base64.b64decode(s, validate=False)
        except Exception:
            return None, 'Invalid base64 image data'
    if not raw:
        return None, 'Empty image data'
    if np is None or cv2 is None:
        return None, 'Face recognition dependencies missing on server (install numpy and opencv-python-headless)'
    arr = np.frombuffer(raw, dtype=np.uint8)
    img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
    if img is None:
        return None, 'Could not decode image'
    return img, None


def _ensure_model(path, url):
    if os.path.exists(path) and os.path.getsize(path) > 100_000:
        return path, None
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + '.tmp'
    try:
        req = urllib.request.Request(url, headers={'User-Agent': 'ABRFDS-face-model-downloader'})
        with urllib.request.urlopen(req, timeout=30) as resp, open(tmp, 'wb') as f:
            f.write(resp.read())
        if os.path.getsize(tmp) < 100_000:
            raise RuntimeError('Downloaded model is too small')
        os.replace(tmp, path)
        return path, None
    except Exception as e:
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except Exception:
            pass
        if os.path.exists(path) and os.path.getsize(path) > 100_000:
            return path, None
        return None, f'Could not download face model ({os.path.basename(path)}): {str(e)[:120]}'


def _get_yunet():
    global _yunet_cache
    if _yunet_cache is not None:
        return _yunet_cache, None
    if cv2 is None or not hasattr(cv2, 'FaceDetectorYN_create'):
        return None, 'YuNet face detector unavailable in this OpenCV build'
    model_path, err = _ensure_model(_YUNET_MODEL_PATH, _YUNET_MODEL_URL)
    if err:
        return None, err
    try:
        detector = cv2.FaceDetectorYN_create(model_path, '', (320, 320), 0.85, 0.3, 5000)
        _yunet_cache = detector
        return _yunet_cache, None
    except Exception as e:
        return None, f'YuNet init failed: {str(e)[:120]}'


def _get_sface():
    global _sface_cache
    if _sface_cache is not None:
        return _sface_cache, None
    if cv2 is None or not hasattr(cv2, 'FaceRecognizerSF_create'):
        return None, 'OpenCV SFace unavailable in this OpenCV build'
    model_path, err = _ensure_model(_SFACE_MODEL_PATH, _SFACE_MODEL_URL)
    if err:
        return None, err
    try:
        recognizer = cv2.FaceRecognizerSF_create(model_path, '')
        _sface_cache = recognizer
        return _sface_cache, None
    except Exception as e:
        return None, f'SFace init failed: {str(e)[:120]}'


def _detect_faces(img):
    """Return list of face boxes (x,y,w,h). Prefers YuNet, falls back to Haar."""
    if cv2 is None:
        return [], 'OpenCV is not installed on server'

    # Prefer YuNet (more accurate than Haar) when model/build is available.
    detector, _ = _get_yunet()
    if detector is not None:
        try:
            h, w = img.shape[:2]
            detector.setInputSize((w, h))
            _res, faces = detector.detect(img)
            out = []
            if faces is not None:
                for row in faces:
                    x, y, bw, bh = row[:4]
                    score = float(row[14]) if len(row) > 14 else 1.0
                    if score < 0.75:
                        continue
                    x, y, bw, bh = int(x), int(y), int(bw), int(bh)
                    if bw >= 60 and bh >= 60:
                        out.append((max(0, x), max(0, y), bw, bh))
            if out:
                return out, None
            # Fall through to Haar only if YuNet found nothing (camera angle/lighting).
        except Exception:
            pass

    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    cascade_path = os.path.join(getattr(cv2.data, 'haarcascades', ''), 'haarcascade_frontalface_default.xml')
    haar = cv2.CascadeClassifier(cascade_path)
    if haar.empty():
        return [], 'Face detector unavailable on server'
    faces = haar.detectMultiScale(gray, scaleFactor=1.1, minNeighbors=5, minSize=(60, 60))
    return [(int(x), int(y), int(w), int(h)) for (x, y, w, h) in faces], None


def _detect_face_roi(img):
    faces, err = _detect_faces(img)
    if err:
        return None, err
    if len(faces) == 0:
        return None, 'No face detected. Please look directly at the camera.'
    if len(faces) > 1:
        return None, 'Multiple faces detected. Only one passenger must be visible.'
    x, y, w, h = faces[0]
    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    pad = int(0.15 * max(w, h))
    x0 = max(0, x - pad)
    y0 = max(0, y - pad)
    x1 = min(gray.shape[1], x + w + pad)
    y1 = min(gray.shape[0], y + h + pad)
    roi = gray[y0:y1, x0:x1]
    if roi.size == 0:
        return None, 'Face crop failed'
    return roi, None


def _sface_embedding(img):
    """High-accuracy 128-d embedding using OpenCV FaceDetectorYN + SFace (local ONNX)."""
    detector, derr = _get_yunet()
    recognizer, rerr = _get_sface()
    if detector is None:
        return None, derr or 'YuNet unavailable'
    if recognizer is None:
        return None, rerr or 'SFace unavailable'
    h, w = img.shape[:2]
    detector.setInputSize((w, h))
    _res, faces = detector.detect(img)
    if faces is None or len(faces) == 0:
        return None, 'No face detected. Please look directly at the camera.'
    # Keep confident detections only.
    rows = [row for row in faces if len(row) < 15 or float(row[14]) >= 0.75]
    if len(rows) == 0:
        return None, 'No face detected. Please look directly at the camera.'
    if len(rows) > 1:
        # pick largest only if second is much smaller; otherwise reject
        rows_sorted = sorted(rows, key=lambda r: float(r[2]) * float(r[3]), reverse=True)
        a = float(rows_sorted[0][2]) * float(rows_sorted[0][3])
        b = float(rows_sorted[1][2]) * float(rows_sorted[1][3])
        if b > (a * 0.45):
            return None, 'Multiple faces detected. Only one passenger must be visible.'
        rows = [rows_sorted[0]]
    face = rows[0]
    try:
        aligned = recognizer.alignCrop(img, face)
        feat = recognizer.feature(aligned)
        feat = np.asarray(feat, dtype='float32').flatten()
        norm = float(np.linalg.norm(feat))
        if norm <= 0:
            return None, 'Could not encode face'
        feat = feat / norm
        return [float(x) for x in feat], None
    except Exception as e:
        return None, f'Face encoding failed: {str(e)[:100]}'


def _opencv_embedding(img):
    roi, err = _detect_face_roi(img)
    if err:
        return None, err
    if roi is None or roi.size == 0:
        return None, 'No face detected'
    roi = cv2.resize(roi, (128, 128))
    roi = cv2.equalizeHist(roi)
    # LBP-like simple histogram + pixel grid embedding (lightweight, no dlib)
    small = cv2.resize(roi, (32, 32)).astype('float32') / 255.0
    grid = small.flatten()
    hist = cv2.calcHist([roi], [0], None, [64], [0, 256]).flatten().astype('float32')
    hist = hist / (np.linalg.norm(hist) + 1e-7)
    # block means for spatial info
    blocks = []
    for by in range(4):
        for bx in range(4):
            block = roi[by*32:(by+1)*32, bx*32:(bx+1)*32].astype('float32') / 255.0
            blocks.append(float(block.mean()))
            blocks.append(float(block.std()))
    feat = np.concatenate([grid * 0.25, hist, np.array(blocks, dtype='float32')])
    norm = np.linalg.norm(feat) + 1e-7
    return (feat / norm).astype('float32').tolist(), None


def _face_recognition_embedding(img):
    if face_recognition is None:
        return None, 'face_recognition library not installed'
    rgb = cv2.cvtColor(img, cv2.COLOR_BGR2RGB)
    boxes = face_recognition.face_locations(rgb, model='hog')
    if len(boxes) == 0:
        boxes = face_recognition.face_locations(rgb, number_of_times_to_upsample=1, model='hog')
    if len(boxes) == 0:
        return None, 'No face detected. Please look directly at the camera.'
    if len(boxes) > 1:
        return None, 'Multiple faces detected. Only one passenger must be visible.'
    encodings = face_recognition.face_encodings(rgb, known_face_locations=boxes, num_jitters=1)
    if not encodings:
        return None, 'Could not encode face'
    return [float(x) for x in encodings[0]], None


def extract_face_encoding(image_data, provider='auto'):
    img, err = _decode_image(image_data)
    if err:
        return None, err, None
    provider = (provider or 'auto').lower()

    # Preferred: OpenCV SFace (accurate, no external dlib dependency, works on Windows).
    if provider in ('auto', 'opencv_sface', 'sface', 'opencv'):
        enc, sface_err = _sface_embedding(img)
        if enc:
            return enc, None, 'opencv_sface'
        # If user explicitly selected SFace/OpenCV path, surface the real error (including
        # "No face detected"/"Multiple faces") instead of silently switching models.
        if provider in ('opencv_sface', 'sface', 'opencv'):
            # As a last resort for explicit opencv mode on older builds, try histogram fallback.
            enc2, cv_err = _opencv_embedding(img)
            if enc2:
                return enc2, None, 'opencv_legacy'
            return None, sface_err or cv_err or 'Face encoding failed', 'opencv_sface'
        # Auto mode: for real detection failures, stop here (don't switch model).
        if sface_err and ('No face detected' in sface_err or 'Multiple faces detected' in sface_err):
            return None, sface_err, 'opencv_sface'
        # Auto mode fallback to face_recognition only when SFace unavailable.
        if face_recognition is not None:
            enc2, fr_err = _face_recognition_embedding(img)
            if enc2:
                return enc2, None, 'face_recognition'
            if fr_err and ('No face detected' in fr_err or 'Multiple faces detected' in fr_err):
                return None, fr_err, 'face_recognition'
        enc2, cv_err = _opencv_embedding(img)
        if enc2:
            return enc2, None, 'opencv_legacy'
        return None, sface_err or cv_err or 'Face encoding failed', 'opencv_sface'

    if provider in ('face_recognition', 'dlib'):
        enc, fr_err = _face_recognition_embedding(img)
        if enc:
            return enc, None, 'face_recognition'
        return None, fr_err or 'Face encoding failed', 'face_recognition'

    return None, f'Unknown face provider: {provider}', provider


def average_encodings(encodings):
    vecs = [np.array(e, dtype='float32') for e in encodings if e]
    if not vecs:
        return None
    # use same length
    n = min(len(v) for v in vecs)
    stacked = np.stack([v[:n] for v in vecs], axis=0)
    avg = np.mean(stacked, axis=0)
    norm = np.linalg.norm(avg) + 1e-7
    return (avg / norm).astype('float32').tolist()


def enroll_face_images(user_id, images, device_id=None, provider='auto'):
    if not user_id:
        return {'success': False, 'message': 'Missing user_id'}
    if not images:
        return {'success': False, 'message': 'No face images provided'}
    encodings = []
    used_provider = None
    errors = []
    for img in images[:8]:
        enc, err, used = extract_face_encoding(img, provider=provider)
        if enc:
            encodings.append(enc)
            used_provider = used or provider
        elif err:
            errors.append(err)
            # Fail fast for invalid capture conditions.
            if 'No face detected' in err or 'Multiple faces detected' in err:
                return {'success': False, 'message': f'Face enrollment failed: {err}', 'provider': used}
    if len(encodings) < FACE_MIN_SAMPLES:
        msg = errors[-1] if errors else 'No face detected. Please look directly at the camera.'
        return {'success': False, 'message': f'Face enrollment failed: {msg}', 'provider': used_provider}
    avg = average_encodings(encodings)
    if not avg:
        return {'success': False, 'message': 'Could not compute face encoding'}

    import json_db as db
    # Prevent the same face being registered to a different account.
    dup_threshold = FACE_ENROLL_DUPLICATE_THRESHOLD
    if (used_provider or '').lower() == 'opencv_legacy':
        dup_threshold = min(dup_threshold, 0.18)
    existing, _runner_up = db.match_face_encoding(avg, threshold=dup_threshold, margin=0.0, provider=used_provider)
    if existing and str(existing.get('user_id')) != str(user_id):
        existing_user = db.get_user_by_id(existing.get('user_id')) or {}
        who = existing_user.get('name') or existing.get('user_id')
        return {
            'success': False,
            'conflict': True,
            'message': f'This face is already registered to another user ({who}). Use the correct account or contact operator.',
            'provider': used_provider,
            'duplicate_user_id': existing.get('user_id'),
            'distance': existing.get('distance'),
        }

    try:
        ok = db.enroll_face(user_id, avg, samples=len(encodings), device_id=device_id, encoding_format=used_provider or 'unknown')
    except db.BiometricConflictError as e:
        existing_user = db.get_user_by_id(user_id) or {}
        return {
            'success': False,
            'conflict': True,
            'message': str(e) or 'Face already registered to another user',
            'provider': used_provider,
            'duplicate_user_id': existing_user.get('id'),
        }
    if not ok:
        return {'success': False, 'message': 'Failed to save face encoding'}
    return {'success': True, 'user_id': user_id, 'samples': len(encodings), 'provider': used_provider, 'message': 'Face registered successfully'}


def verify_face_image(image_data, provider='auto', threshold=None, margin=None):
    enc, err, used = extract_face_encoding(image_data, provider=provider)
    if not enc:
        return {'success': False, 'message': err or 'No face detected', 'provider': used}
    import json_db as db
    # Stricter thresholds for weak fallback embedding.
    default_th = FACE_MATCH_THRESHOLD
    default_mg = FACE_MATCH_MARGIN
    if (used or '').lower() == 'opencv_legacy':
        default_th = min(default_th, 0.18)
        default_mg = max(default_mg, 0.03)
    elif (used or '').lower() == 'face_recognition':
        default_th = min(default_th, 0.42)
        default_mg = max(default_mg, 0.05)
    th = default_th if threshold is None else float(threshold)
    mg = default_mg if margin is None else float(margin)

    best, runner_up = db.match_face_encoding(enc, threshold=th, margin=mg, provider=used)
    if not best:
        reason = 'Face not recognized'
        if runner_up:
            reason = 'Face not recognized (no confident match)'
        return {
            'success': False,
            'message': reason,
            'provider': used,
            'distance': (runner_up or {}).get('distance'),
            'closest_user_id': (runner_up or {}).get('user_id'),
        }
    user = db.get_user_by_id(best['user_id'])
    if not user:
        return {'success': False, 'message': 'Matched user not found', 'provider': used}
    return {
        'success': True,
        'user_id': user['id'],
        'user_name': user.get('name'),
        'distance': best.get('distance'),
        'score': best.get('score'),
        'provider': used,
        'threshold': th,
        'message': 'Face matched'
    }


def _face_quality_metrics(img, face_box):
    # face_box: (x,y,w,h) in pixel coords
    x, y, w, h = [int(v) for v in face_box]
    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    ih, iw = gray.shape[:2]
    x0 = max(0, x); y0 = max(0, y); x1 = min(iw, x+w); y1 = min(ih, y+h)
    roi = gray[y0:y1, x0:x1]
    if roi.size == 0:
        return {'ok': False, 'reason': 'Face crop failed'}
    brightness = float(np.mean(roi))
    sharpness = float(cv2.Laplacian(roi, cv2.CV_64F).var())
    face_area_ratio = float((w * h) / max(1.0, (iw * ih)))
    cx = x + w / 2.0; cy = y + h / 2.0
    center_offset_x = abs((cx - iw / 2.0) / max(1.0, iw))
    center_offset_y = abs((cy - ih / 2.0) / max(1.0, ih))
    metrics = {
        'brightness': round(brightness, 2),
        'sharpness': round(sharpness, 2),
        'face_area_ratio': round(face_area_ratio, 4),
        'center_offset_x': round(center_offset_x, 4),
        'center_offset_y': round(center_offset_y, 4),
        'frame_width': iw,
        'frame_height': ih,
    }
    # thresholds tuned for ESP32-CAM QVGA frames
    if brightness < 45:
        return {'ok': False, 'reason': 'Face too dark. Improve lighting.', **metrics}
    if brightness > 230:
        return {'ok': False, 'reason': 'Face too bright. Reduce light/glare.', **metrics}
    if sharpness < 35:
        return {'ok': False, 'reason': 'Image blurry. Hold still and face camera.', **metrics}
    if face_area_ratio < 0.04:
        return {'ok': False, 'reason': 'Move closer to the camera.', **metrics}
    if face_area_ratio > 0.75:
        return {'ok': False, 'reason': 'Move slightly back from camera.', **metrics}
    if center_offset_x > 0.28 or center_offset_y > 0.30:
        return {'ok': False, 'reason': 'Center your face in the frame.', **metrics}
    return {'ok': True, 'reason': 'Face position OK. Hold still...', **metrics}


def analyze_face_frame(image_data, provider='auto'):
    """Real face detection + quality validation. Returns bbox for UI overlay."""
    img, err = _decode_image(image_data)
    if err:
        return {'ok': False, 'face_detected': False, 'face_count': 0, 'message': err, 'box': None}
    provider = (provider or 'auto').lower()
    boxes = []
    used = provider

    # Use face_recognition detector when available/selected (real detection).
    if provider in ('auto', 'face_recognition') and face_recognition is not None:
        try:
            rgb = cv2.cvtColor(img, cv2.COLOR_BGR2RGB)
            fr_boxes = face_recognition.face_locations(rgb, model='hog')
            if len(fr_boxes) == 0:
                fr_boxes = face_recognition.face_locations(rgb, number_of_times_to_upsample=1, model='hog')
            # face_recognition returns (top, right, bottom, left)
            boxes = [(int(left), int(top), int(right-left), int(bottom-top)) for (top, right, bottom, left) in fr_boxes]
            used = 'face_recognition'
        except Exception:
            boxes = []
            used = 'opencv'

    # OpenCV Haar real detection (fallback / default when face_recognition unavailable).
    if not boxes and used != 'face_recognition':
        cv_faces, ferr = _detect_faces(img)
        if ferr:
            return {'ok': False, 'face_detected': False, 'face_count': 0, 'message': ferr, 'box': None, 'provider': 'opencv'}
        boxes = [(int(x), int(y), int(w), int(h)) for (x, y, w, h) in cv_faces]
        used = 'opencv'
    elif not boxes and used == 'face_recognition':
        # detector ran but found none
        pass

    ih, iw = img.shape[:2]
    if len(boxes) == 0:
        return {'ok': False, 'face_detected': False, 'face_count': 0, 'message': 'No face detected. Center your face in the frame.', 'box': None, 'frame_width': iw, 'frame_height': ih, 'provider': used}
    if len(boxes) > 1:
        # return largest box for UI but mark invalid
        boxes_sorted = sorted(boxes, key=lambda b: b[2]*b[3], reverse=True)
        x,y,w,h = boxes_sorted[0]
        return {'ok': False, 'face_detected': True, 'face_count': len(boxes), 'message': 'Multiple faces detected. Only one passenger should be visible.', 'box': {'x':x,'y':y,'w':w,'h':h}, 'frame_width': iw, 'frame_height': ih, 'provider': used}

    x,y,w,h = boxes[0]
    metrics = _face_quality_metrics(img, (x,y,w,h))
    return {
        'ok': bool(metrics.get('ok')),
        'face_detected': True,
        'face_count': 1,
        'message': metrics.get('reason'),
        'box': {'x': int(x), 'y': int(y), 'w': int(w), 'h': int(h)},
        'frame_width': iw,
        'frame_height': ih,
        'provider': used,
        **{k:v for k,v in metrics.items() if k not in ('ok','reason')}
    }


def preview_face_frame(image_data, provider='auto'):
    """Lightweight validation for live registration preview (no DB match)."""
    result = analyze_face_frame(image_data, provider=provider)
    return bool(result.get('ok')), result.get('message') or 'Face not ready'

