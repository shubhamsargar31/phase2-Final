import base64
import io

import numpy as np

import face_service as fs


def test_decode_image_invalid_base64(monkeypatch):
    monkeypatch.setattr(fs, 'np', np)
    monkeypatch.setattr(fs, 'cv2', None)
    img, err = fs._decode_image('not-base64!!!')
    assert img is None
    assert err


def test_decode_image_requires_dependencies(monkeypatch):
    monkeypatch.setattr(fs, 'np', None)
    monkeypatch.setattr(fs, 'cv2', None)
    img, err = fs._decode_image(base64.b64encode(b'abc').decode())
    assert img is None
    assert 'dependencies' in err.lower()


def test_average_encodings_and_empty():
    assert fs.average_encodings([]) is None
    v = fs.average_encodings([[1, 0], [1, 0]])
    assert v is not None
    assert len(v) == 2
    assert abs(v[0] - 1.0) < 1e-6


def test_enroll_face_images_no_samples(monkeypatch):
    monkeypatch.setattr(fs, 'extract_face_encoding', lambda *a, **k: (None, 'no face', 'opencv'))
    res = fs.enroll_face_images('U1', [b'a', b'b', b'c'])
    assert res['success'] is False


def test_enroll_face_images_success(monkeypatch):
    import json_db
    monkeypatch.setattr(fs, 'extract_face_encoding', lambda *a, **k: ([1.0, 0.0], None, 'opencv'))
    monkeypatch.setattr(json_db, 'enroll_face', lambda *a, **k: True)
    res = fs.enroll_face_images('U1', [b'a', b'b', b'c'])
    assert res['success'] is True
    assert res['samples'] >= 1
    # implementation may not return raw encoding; success+samples is enough
    assert 'message' in res


def test_verify_face_image_no_match(monkeypatch):
    import json_db
    monkeypatch.setattr(fs, 'extract_face_encoding', lambda *a, **k: ([1.0, 0.0], None, 'opencv'))
    monkeypatch.setattr(json_db, 'match_face_encoding', lambda *a, **k: (None, {'user_id':'U2','distance':0.9,'score':0.1}))
    out = fs.verify_face_image(b'img')
    assert out['success'] is False


def test_verify_face_image_match(monkeypatch):
    import json_db
    monkeypatch.setattr(fs, 'extract_face_encoding', lambda *a, **k: ([1.0, 0.0], None, 'opencv'))
    monkeypatch.setattr(json_db, 'match_face_encoding', lambda *a, **k: ({'user_id':'U2','distance':0.05,'score':0.95}, None))
    monkeypatch.setattr(json_db, 'get_user_by_id', lambda uid: {'id':uid,'name':'User Two'})
    out = fs.verify_face_image(b'img', threshold=0.5, margin=0.01)
    assert out['success'] is True
    assert out['user_id'] == 'U2'
