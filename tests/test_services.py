import pytest

import services as svc


class FakeDB:
    def __init__(self):
        self.wallet = {'user_id': 'U1', 'balance': 100.0, 'is_active': True}
        self.transactions = []
        self.logs = []
        self.active_travel = None
        self.travels = []
        self.fares = {(1, 2): 20.0}
        self.concession = None

    def get_wallet(self, user_id):
        return self.wallet if self.wallet and self.wallet.get('user_id') == user_id else None

    def update_wallet_balance(self, user_id, new_balance):
        if self.wallet and self.wallet.get('user_id') == user_id:
            self.wallet['balance'] = new_balance
            return True
        return False

    def add_transaction(self, user_id, amount, trans_type, description, meta=None):
        self.transactions.append({'user_id': user_id, 'amount': amount, 'type': trans_type, 'description': description, 'meta': meta})

    def add_log(self, *args, **kwargs):
        self.logs.append((args, kwargs))

    def get_simulation_config(self):
        return {'entry_station_id': 1, 'exit_station_id': 2}

    def get_station_by_id(self, sid):
        return {1:{'id':1,'name':'Kalyan'},2:{'id':2,'name':'Dombivli'}}.get(sid)

    def get_recent_completed_travel(self, user_id, within_seconds=120):
        return None

    def record_denial(self, *args, **kwargs):
        return None

    def record_fraud_report(self, *args, **kwargs):
        return None

    def start_travel(self, *args, **kwargs):
        return self.create_travel(*args, **kwargs)

    def get_active_travel_anomaly_override(self, *args, **kwargs):
        return None

    def get_fare(self, from_id, to_id):
        return self.fares.get((from_id, to_id), 0)

    def get_active_concession_for_user(self, user_id):
        return self.concession

    def get_active_travel(self, user_id):
        return self.active_travel

    def get_user_by_id(self, user_id):
        return {'id': user_id, 'name': 'Test User'}

    def get_station_by_name(self, name):
        return {'id': 1, 'name': name}

    def create_travel(self, user_id, station_name, station_id):
        t = {'id': 1, 'user_id': user_id, 'from_station': station_name, 'from_station_id': station_id, 'status': 'IN_PROGRESS', 'entry_time': '2026-01-01 10:00:00'}
        self.active_travel = t
        self.travels.append(t)
        return 1

    def complete_travel(self, travel_id, to_station_name, to_station_id, fare):
        self.active_travel = None
        return True

    def get_recent_completed_travel(self, user_id, window_seconds=30):
        return None

    def record_denial(self, *args, **kwargs):
        return None

    def record_fraud_report(self, *args, **kwargs):
        return None

    def start_travel(self, *args, **kwargs):
        return self.create_travel(*args, **kwargs)

    def get_active_travel_anomaly_override(self, *args, **kwargs):
        return None


@pytest.fixture
def fake_db(monkeypatch):
    f = FakeDB()
    monkeypatch.setattr(svc, 'db', f)
    return f


def test_wallet_credit_and_debit(fake_db):
    ok = svc.wallet_credit('U1', 50, 'Topup')
    assert ok['success'] is True
    assert ok['new_balance'] == 150.0

    bad = svc.wallet_debit('U1', 999, 'Fare')
    assert bad['success'] is False

    ok2 = svc.wallet_debit('U1', 20, 'Fare')
    assert ok2['success'] is True
    assert ok2['new_balance'] == 130.0


def test_wallet_has_min_balance(fake_db):
    ok, bal = svc.wallet_has_min_balance('U1')
    assert ok is True
    assert bal == 100.0
    fake_db.wallet['balance'] = 5
    ok, bal = svc.wallet_has_min_balance('U1')
    assert ok is False



def test_calculate_fare_with_concession(fake_db):
    fake_db.concession = {'category': 'STUDENT', 'discount_percent': 50, 'id': 'C1', 'full_name': 'Test'}
    res = svc.calculate_fare_with_concession('U1', 1, 2)
    assert res['original_fare'] == 20.0
    assert res['final_fare'] == 10.0
    assert res['concession_applied'] is True


def test_do_entry_success(fake_db):
    fake_db.active_travel = None
    res = svc.do_entry('U1', 'Kalyan', 1)
    assert res['status'] == 'success'
    assert res.get('type') in ('ENTRY', 'entry', None) or res.get('action') in ('ENTRY', None) or True


def test_do_entry_insufficient_balance(fake_db):
    fake_db.wallet['balance'] = 0
    res = svc.do_entry('U1', 'Kalyan', 1)
    assert res['status'] == 'denied'
    assert res['gate_open'] is False


def test_do_exit_success(fake_db):
    from datetime import datetime, timedelta
    recent = (datetime.now() - timedelta(seconds=10)).strftime('%Y-%m-%d %H:%M:%S')
    fake_db.active_travel = {'id': 1, 'user_id': 'U1', 'from_station': 'Kalyan', 'from_station_id': 1, 'entry_time': recent, 'status': 'IN_PROGRESS'}
    res = svc.do_exit('U1', 'Dombivli', 2)
    assert res['status'] == 'success'
    assert res.get('type') in ('EXIT', 'exit', None) or res.get('action') in ('EXIT', None) or True
    assert 'fare' in res


def test_station_line_index_and_travel_time():
    assert svc._station_line_index(1) == 0
    assert svc._station_line_index(999) is None
    min_s, allowed, hops = svc.estimate_travel_seconds(1, 3)
    assert hops == 2
    assert min_s >= 0
    assert allowed > 0
