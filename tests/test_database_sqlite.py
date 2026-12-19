import database as sqldb


def test_sqlite_database_basic_flow(tmp_path, monkeypatch):
    db_path = tmp_path / 'test.db'
    monkeypatch.setattr(sqldb, 'DB_PATH', str(db_path))
    sqldb.init_db()

    conn = sqldb.get_db_connection()
    conn.execute("INSERT INTO users (id,name,email,mobile,password,role,created_at) VALUES (1001,'U','u@example.com','9999999999','hash','passenger','2026-01-01 00:00:00')")
    conn.commit()
    conn.close()

    conn = sqldb.get_db_connection()
    row = conn.execute('SELECT * FROM users WHERE id=?', (1001,)).fetchone()
    conn.close()
    assert row['email'] == 'u@example.com'

    fare = None
    conn = sqldb.get_db_connection()
    row = conn.execute('SELECT fare FROM fare_matrix WHERE from_station_id=? AND to_station_id=?', (1, 2)).fetchone()
    conn.close()
    fare = row['fare'] if row else None
    assert fare == 10
