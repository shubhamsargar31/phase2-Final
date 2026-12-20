import hashlib
import hmac

import pytest

import payment_service as ps


def test_validate_recharge_amount_accepts_supported():
    assert ps.validate_recharge_amount(100) == 100
    assert ps.validate_recharge_amount('500') == 500


def test_validate_recharge_amount_rejects_invalid():
    with pytest.raises(ValueError):
        ps.validate_recharge_amount(200)
    with pytest.raises(ValueError):
        ps.validate_recharge_amount('abc')


def test_get_credentials_reads_env(monkeypatch):
    monkeypatch.setenv('RAZORPAY_KEY_ID', 'kid')
    monkeypatch.setenv('RAZORPAY_KEY_SECRET', 'sec')
    assert ps.get_credentials() == ('kid', 'sec')


def test_get_client_missing_config(monkeypatch):
    monkeypatch.delenv('RAZORPAY_KEY_ID', raising=False)
    monkeypatch.delenv('RAZORPAY_KEY_SECRET', raising=False)
    with pytest.raises(ps.PaymentConfigurationError):
        ps.get_client()


def test_create_payment_order_success(monkeypatch):
    monkeypatch.setenv('RAZORPAY_KEY_ID', 'kid')
    monkeypatch.setenv('RAZORPAY_KEY_SECRET', 'sec')

    class FakeClient:
        class order:
            @staticmethod
            def create(payload):
                assert payload['amount'] == 10000
                assert payload['currency'] == 'INR'
                return {'id': 'order_1', 'amount': 10000, 'currency': 'INR'}

    monkeypatch.setattr(ps, 'get_client', lambda: FakeClient())
    out = ps.create_payment_order(100, 'rcpt1')
    assert out['razorpay_order_id'] == 'order_1'
    assert out['key_id'] == 'kid'


def test_create_payment_order_invalid_response(monkeypatch):
    monkeypatch.setenv('RAZORPAY_KEY_ID', 'kid')
    monkeypatch.setenv('RAZORPAY_KEY_SECRET', 'sec')

    class FakeClient:
        class order:
            @staticmethod
            def create(payload):
                return {}

    monkeypatch.setattr(ps, 'get_client', lambda: FakeClient())
    with pytest.raises(ps.PaymentGatewayError):
        ps.create_payment_order(100, 'rcpt1')


def test_verify_payment_signature_hmac_fallback(monkeypatch):
    monkeypatch.setenv('RAZORPAY_KEY_ID', 'kid')
    monkeypatch.setenv('RAZORPAY_KEY_SECRET', 'secret')

    class FakeUtility:
        def verify_payment_signature(self, payload):
            raise AttributeError('not available')

    class FakeClient:
        utility = FakeUtility()

    monkeypatch.setattr(ps, 'get_client', lambda: FakeClient())
    sig = hmac.new(b'secret', b'order_1|pay_1', hashlib.sha256).hexdigest()
    assert ps.verify_payment_signature('order_1', 'pay_1', sig) is True
    assert ps.verify_payment_signature('order_1', 'pay_1', 'bad') is False


def test_fetch_payment_and_validate(monkeypatch):
    class FakeClient:
        class payment:
            @staticmethod
            def fetch(pid):
                return {'id': pid, 'order_id': 'order_1', 'currency': 'INR', 'amount': 50000, 'status': 'captured'}

    monkeypatch.setattr(ps, 'get_client', lambda: FakeClient())
    payment = ps.fetch_payment('pay_1')
    assert ps.validate_payment(payment, 'order_1', 50000) is True

    with pytest.raises(ValueError):
        ps.validate_payment(payment, 'wrong', 50000)
    with pytest.raises(ValueError):
        ps.validate_payment({**payment, 'status': 'failed'}, 'order_1', 50000)


def test_verify_webhook_signature(monkeypatch):
    monkeypatch.setenv('RAZORPAY_WEBHOOK_SECRET', 'whsec')
    body = b'{"event":"payment.captured"}'
    sig = hmac.new(b'whsec', body, hashlib.sha256).hexdigest()
    assert ps.verify_webhook_signature(body, sig) is True
    assert ps.verify_webhook_signature(body, 'bad') is False
    assert ps.verify_webhook_signature(b'', sig) is False
