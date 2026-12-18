import hashlib
import hmac
import os

import razorpay


SUPPORTED_RECHARGE_AMOUNTS = {100, 500, 1000}


class PaymentConfigurationError(RuntimeError):
    pass


class PaymentGatewayError(RuntimeError):
    pass


def get_credentials():
    key_id = os.environ.get('RAZORPAY_KEY_ID', '').strip()
    key_secret = os.environ.get('RAZORPAY_KEY_SECRET', '').strip()
    return key_id, key_secret


def get_webhook_secret():
    return os.environ.get('RAZORPAY_WEBHOOK_SECRET', '').strip()


def get_client():
    key_id, key_secret = get_credentials()
    if not key_id or not key_secret:
        raise PaymentConfigurationError(
            'Razorpay is not configured. Set RAZORPAY_KEY_ID and RAZORPAY_KEY_SECRET.'
        )
    try:
        return razorpay.Client(auth=(key_id, key_secret))
    except Exception as exc:
        raise PaymentGatewayError('Unable to initialize the payment gateway.') from exc


def validate_recharge_amount(amount):
    try:
        amount_value = int(amount)
    except (TypeError, ValueError):
        raise ValueError('Invalid recharge amount.')
    if amount_value not in SUPPORTED_RECHARGE_AMOUNTS:
        raise ValueError('Recharge amount must be 100, 500 or 1000 INR.')
    return amount_value


def create_payment_order(amount, internal_order_reference):
    key_id, _ = get_credentials()
    client = get_client()
    try:
        order = client.order.create({
            'amount': int(amount) * 100,
            'currency': 'INR',
            'receipt': internal_order_reference,
        })
    except Exception as exc:
        raise PaymentGatewayError('Unable to create a Razorpay payment order.') from exc

    if not isinstance(order, dict) or not order.get('id'):
        raise PaymentGatewayError('Razorpay returned an invalid payment order.')

    return {
        'key_id': key_id,
        'razorpay_order_id': order['id'],
        'amount': int(order.get('amount', int(amount) * 100)),
        'currency': order.get('currency', 'INR'),
    }


def verify_payment_signature(order_id, payment_id, signature):
    _, key_secret = get_credentials()
    if not key_secret:
        raise PaymentConfigurationError(
            'Razorpay is not configured. Set RAZORPAY_KEY_ID and RAZORPAY_KEY_SECRET.'
        )
    if not all((order_id, payment_id, signature)):
        raise ValueError('Incomplete payment verification details.')

    client = get_client()
    try:
        client.utility.verify_payment_signature({
            'razorpay_order_id': order_id,
            'razorpay_payment_id': payment_id,
            'razorpay_signature': signature,
        })
        return True
    except AttributeError:
        expected = hmac.new(
            key_secret.encode('utf-8'),
            f'{order_id}|{payment_id}'.encode('utf-8'),
            hashlib.sha256,
        ).hexdigest()
        return hmac.compare_digest(expected, signature)
    except Exception:
        return False


def fetch_payment(payment_id):
    client = get_client()
    try:
        payment = client.payment.fetch(payment_id)
    except Exception as exc:
        raise PaymentGatewayError('Unable to verify the Razorpay payment.') from exc
    if not isinstance(payment, dict):
        raise PaymentGatewayError('Razorpay returned invalid payment details.')
    return payment


def validate_payment(payment, expected_order_id, expected_amount_paise):
    if str(payment.get('order_id', '')).strip() != str(expected_order_id).strip():
        raise ValueError('Payment does not belong to the expected Razorpay order.')
    if str(payment.get('currency', '')).upper() != 'INR':
        raise ValueError('Payment currency mismatch.')
    try:
        amount = int(payment.get('amount'))
    except (TypeError, ValueError):
        raise ValueError('Invalid payment amount.')
    if amount != int(expected_amount_paise):
        raise ValueError('Payment amount mismatch.')
    if str(payment.get('status', '')).lower() != 'captured':
        raise ValueError('Payment has not been captured.')
    return True


def verify_webhook_signature(raw_body, signature):
    webhook_secret = get_webhook_secret()
    if not webhook_secret:
        return False
    if not raw_body or not signature:
        return False
    expected = hmac.new(
        webhook_secret.encode('utf-8'),
        raw_body,
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(expected, signature)
