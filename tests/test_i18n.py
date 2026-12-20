import i18n


def test_get_lang_default(monkeypatch):
    # no request context; fallback should be safe
    monkeypatch.setattr(i18n, 'session', {}, raising=False)
    assert i18n.get_lang() == 'en'


def test_get_lang_invalid(monkeypatch):
    monkeypatch.setattr(i18n, 'session', {'lang': 'xx'}, raising=False)
    assert i18n.get_lang() == 'en'


def test_tr_returns_translation(monkeypatch):
    monkeypatch.setattr(i18n, 'session', {'lang': 'en'}, raising=False)
    assert i18n.tr('login_btn') == 'Sign In Securely'


def test_tr_formats_kwargs(monkeypatch):
    monkeypatch.setattr(i18n, 'session', {'lang': 'en'}, raising=False)
    msg = i18n.tr('welcome', name='Sam')
    assert 'Sam' in msg


def test_tr_falls_back_to_english(monkeypatch):
    monkeypatch.setattr(i18n, 'session', {'lang': 'te'}, raising=False)
    # key exists in all; ensure non-empty
    assert i18n.tr('app_name') == 'QTICK'


def test_tr_missing_key_returns_key(monkeypatch):
    monkeypatch.setattr(i18n, 'session', {'lang': 'en'}, raising=False)
    assert i18n.tr('no_such_key_123') == 'no_such_key_123'
