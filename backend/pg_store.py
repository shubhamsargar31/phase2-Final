"""
PostgreSQL storage backend for ABRFDS.

Stores each JSON collection as a single JSONB row in `app_collections`,
and can also import legacy SQLite tables into real PostgreSQL tables.

Enabled when DATABASE_URL / POSTGRES_* config is provided.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any

_lock = threading.RLock()
_config: dict[str, Any] = {
    'enabled': False,
    'dsn': None,
    '_loaded': False,
}


def _load_config() -> None:
    global _config
    if _config.get('_loaded'):
        return
    # Env takes precedence
    dsn = os.environ.get('DATABASE_URL') or os.environ.get('POSTGRES_URL')
    # Also allow DB_* style
    host = os.environ.get('POSTGRES_HOST') or os.environ.get('PGHOST')
    dbname = os.environ.get('POSTGRES_DB') or os.environ.get('PGDATABASE')
    user = os.environ.get('POSTGRES_USER') or os.environ.get('PGUSER')
    password = os.environ.get('POSTGRES_PASSWORD') or os.environ.get('PGPASSWORD')
    port = os.environ.get('POSTGRES_PORT') or os.environ.get('PGPORT')

    # Fallback: config.json next to this file
    cfg_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'config.json')
    file_cfg = {}
    if os.path.exists(cfg_path):
        try:
            with open(cfg_path, 'r', encoding='utf-8') as f:
                file_cfg = json.load(f) or {}
        except Exception:
            file_cfg = {}
    pg = file_cfg.get('postgres') if isinstance(file_cfg.get('postgres'), dict) else {}
    # flat keys also supported
    dsn = dsn or file_cfg.get('DATABASE_URL') or file_cfg.get('POSTGRES_URL') or pg.get('url') or pg.get('dsn')
    if isinstance(dsn, str):
        dsn = dsn.strip()
        for prefix in ('DATABASE_URL=', 'POSTGRES_URL='):
            if dsn.upper().startswith(prefix):
                dsn = dsn.split('=', 1)[1].strip()
        if len(dsn) >= 2 and dsn[0] == dsn[-1] and dsn[0] in ('"', "'"):
            dsn = dsn[1:-1].strip()
        dsn = dsn or None
    host = host or file_cfg.get('POSTGRES_HOST') or pg.get('host')
    dbname = dbname or file_cfg.get('POSTGRES_DB') or pg.get('database') or pg.get('dbname')
    user = user or file_cfg.get('POSTGRES_USER') or pg.get('user')
    password = password or file_cfg.get('POSTGRES_PASSWORD') or pg.get('password')
    port = port or file_cfg.get('POSTGRES_PORT') or pg.get('port')

    # Determine explicit enabled flag (must distinguish False from "not set")
    enabled_flag = None
    if 'USE_POSTGRES' in os.environ:
        enabled_flag = os.environ.get('USE_POSTGRES')
    elif 'USE_POSTGRES' in file_cfg:
        enabled_flag = file_cfg.get('USE_POSTGRES')
    elif isinstance(pg, dict) and 'enabled' in pg:
        enabled_flag = pg.get('enabled')
    if isinstance(enabled_flag, str):
        enabled_flag = enabled_flag.strip().lower() in ('1', 'true', 'yes', 'on')
    elif isinstance(enabled_flag, (int, float)):
        enabled_flag = bool(enabled_flag)
    elif isinstance(enabled_flag, bool):
        enabled_flag = bool(enabled_flag)

    if not dsn and host and dbname and user:
        # Build DSN
        parts = [f"host={host}", f"dbname={dbname}", f"user={user}"]
        if password:
            parts.append(f"password={password}")
        if port:
            parts.append(f"port={port}")
        dsn = ' '.join(parts)

    _config['dsn'] = dsn
    _config['enabled'] = bool(dsn) if enabled_flag is None else bool(enabled_flag and dsn)
    _config['_loaded'] = True


def pg_enabled() -> bool:
    _load_config()
    return bool(_config.get('enabled') and _config.get('dsn'))


def get_dsn() -> str | None:
    _load_config()
    return _config.get('dsn')


def _connect():
    _load_config()
    dsn = _config.get('dsn')
    if not dsn:
        raise RuntimeError('PostgreSQL is not configured (set DATABASE_URL or POSTGRES_* in backend/config.json)')
    try:
        import psycopg2  # type: ignore
    except Exception as e:
        raise RuntimeError(
            'psycopg2 is required for PostgreSQL support. Install with: pip install psycopg2-binary'
        ) from e
    conn = psycopg2.connect(dsn)
    conn.autocommit = False
    return conn


@contextmanager
def get_conn():
    conn = _connect()
    try:
        yield conn
        conn.commit()
    except Exception:
        try:
            conn.rollback()
        except Exception:
            pass
        raise
    finally:
        try:
            conn.close()
        except Exception:
            pass


def init_pg_schema() -> None:
    """Create required PostgreSQL tables for ABRFDS storage."""
    if not pg_enabled():
        return
    with _lock:
        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS app_collections (
                        name TEXT PRIMARY KEY,
                        data JSONB NOT NULL,
                        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                    )
                    """
                )
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS migration_meta (
                        key TEXT PRIMARY KEY,
                        value JSONB NOT NULL,
                        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                    )
                    """
                )


def _collection_name_from_path(path: str) -> str:
    base = os.path.basename(str(path))
    name = os.path.splitext(base)[0]
    return name.strip().lower()


def collection_exists(name_or_path: str) -> bool:
    if not pg_enabled():
        p = str(name_or_path)
        return os.path.exists(p)
    init_pg_schema()
    name = _collection_name_from_path(name_or_path)
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT 1 FROM app_collections WHERE name = %s", (name,))
            return cur.fetchone() is not None


def read_collection(name_or_path: str, default: Any = None) -> Any:
    if not pg_enabled():
        # filesystem fallback (original behavior)
        path = str(name_or_path)
        if not os.path.exists(path):
            return [] if default is None else default
        try:
            with open(path, 'r', encoding='utf-8') as f:
                return json.load(f)
        except (json.JSONDecodeError, FileNotFoundError):
            return [] if default is None else default
    init_pg_schema()
    name = _collection_name_from_path(name_or_path)
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT data FROM app_collections WHERE name = %s", (name,))
            row = cur.fetchone()
            if row is None:
                return [] if default is None else default
            return row[0]


def write_collection(name_or_path: str, data: Any) -> None:
    if not pg_enabled():
        path = str(name_or_path)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        return
    init_pg_schema()
    name = _collection_name_from_path(name_or_path)
    payload = json.dumps(data, ensure_ascii=False, default=str)
    with _lock:
        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO app_collections (name, data, updated_at)
                    VALUES (%s, %s::jsonb, NOW())
                    ON CONFLICT (name) DO UPDATE SET data = EXCLUDED.data, updated_at = NOW()
                    """,
                    (name, payload),
                )


def list_collections() -> list[str]:
    if not pg_enabled():
        return []
    init_pg_schema()
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT name FROM app_collections ORDER BY name")
            return [r[0] for r in cur.fetchall()]


def migrate_json_dir(db_dir: str, overwrite: bool = False) -> dict[str, Any]:
    """Import all *.json files from db_dir into PostgreSQL app_collections."""
    if not pg_enabled():
        raise RuntimeError('PostgreSQL is not configured')
    init_pg_schema()
    result = {'migrated': [], 'skipped': [], 'errors': []}
    if not os.path.isdir(db_dir):
        return result
    for fname in sorted(os.listdir(db_dir)):
        if not fname.lower().endswith('.json'):
            continue
        path = os.path.join(db_dir, fname)
        if not os.path.isfile(path):
            continue
        name = _collection_name_from_path(path)
        try:
            with open(path, 'r', encoding='utf-8') as f:
                data = json.load(f)
        except Exception as e:
            result['errors'].append({'file': fname, 'error': str(e)})
            continue
        if (not overwrite) and collection_exists(name):
            result['skipped'].append(name)
            continue
        write_collection(name, data)
        result['migrated'].append({'name': name, 'file': fname, 'records': len(data) if isinstance(data, list) else 1})
    # record meta
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO migration_meta (key, value, updated_at)
                VALUES ('last_json_migration', %s::jsonb, NOW())
                ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()
                """,
                (json.dumps({'at': datetime.now(timezone.utc).isoformat(), 'result': result}, ensure_ascii=False),),
            )
    return result


def _pg_ident(name: str) -> str:
    # very small whitelist-style sanitizer for identifiers
    safe = ''.join(ch if (ch.isalnum() or ch == '_') else '_' for ch in str(name))
    if not safe or safe[0].isdigit():
        safe = 't_' + safe
    return safe[:63]


def migrate_sqlite_db(sqlite_path: str, overwrite: bool = False) -> dict[str, Any]:
    """Import all tables from a SQLite DB into PostgreSQL.
    Creates tables with original column names/types (best-effort) and copies rows.
    Also stores a JSON snapshot per table in app_collections as 'sqlite__<table>'.
    """
    if not pg_enabled():
        raise RuntimeError('PostgreSQL is not configured')
    init_pg_schema()
    result = {'db': sqlite_path, 'tables': [], 'errors': []}
    if not os.path.exists(sqlite_path):
        result['errors'].append({'error': f'sqlite db not found: {sqlite_path}'})
        return result

    src = sqlite3.connect(sqlite_path)
    src.row_factory = sqlite3.Row
    try:
        tables = [r[0] for r in src.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
        ).fetchall()]
        for table in tables:
            tname = _pg_ident(table)
            try:
                cols = src.execute(f"PRAGMA table_info('{table}')").fetchall()
                col_defs = []
                col_names = []
                pk_cols = []
                for c in cols:
                    cname = _pg_ident(c['name'])
                    col_names.append(cname)
                    ctype = (c['type'] or '').upper()
                    if 'INT' in ctype:
                        pgtype = 'BIGINT'
                    elif 'REAL' in ctype or 'FLOA' in ctype or 'DOUB' in ctype:
                        pgtype = 'DOUBLE PRECISION'
                    elif 'BLOB' in ctype:
                        pgtype = 'BYTEA'
                    else:
                        pgtype = 'TEXT'
                    notnull = ' NOT NULL' if c['notnull'] else ''
                    col_defs.append(f'"{cname}" {pgtype}{notnull}')
                    if c['pk']:
                        pk_cols.append(f'"{cname}"')
                if not col_defs:
                    continue
                rows = src.execute(f'SELECT * FROM "{table}"').fetchall()
                row_dicts = [dict(r) for r in rows]

                with get_conn() as conn:
                    with conn.cursor() as cur:
                        table_sql = f'CREATE TABLE IF NOT EXISTS "{tname}" ({", ".join(col_defs)}'
                        if pk_cols:
                            table_sql += f', PRIMARY KEY ({", ".join(pk_cols)})'
                        table_sql += ')'
                        cur.execute(table_sql)
                        if overwrite:
                            cur.execute(f'DELETE FROM "{tname}"')
                        inserted = 0
                        for row in row_dicts:
                            cols_list = [_pg_ident(k) for k in row.keys()]
                            vals = [row[k] for k in row.keys()]
                            placeholders = ','.join(['%s'] * len(cols_list))
                            colsql = ','.join([f'"{c}"' for c in cols_list])
                            sql = f'INSERT INTO "{tname}" ({colsql}) VALUES ({placeholders})'
                            if pk_cols and not overwrite:
                                sql += ' ON CONFLICT DO NOTHING'
                            cur.execute(sql, vals)
                            inserted += 1
                        # also store JSON snapshot for easy single-DB access
                        snapshot_name = f"sqlite__{tname}"
                        cur.execute(
                            """
                            INSERT INTO app_collections (name, data, updated_at)
                            VALUES (%s, %s::jsonb, NOW())
                            ON CONFLICT (name) DO UPDATE SET data = EXCLUDED.data, updated_at = NOW()
                            """,
                            (snapshot_name, json.dumps(row_dicts, ensure_ascii=False, default=str)),
                        )
                result['tables'].append({'table': table, 'pg_table': tname, 'rows': len(row_dicts)})
            except Exception as e:
                result['errors'].append({'table': table, 'error': str(e)})
        # record meta
        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO migration_meta (key, value, updated_at)
                    VALUES ('last_sqlite_migration', %s::jsonb, NOW())
                    ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()
                    """,
                    (json.dumps({'at': datetime.now(timezone.utc).isoformat(), 'result': result}, ensure_ascii=False),),
                )
    finally:
        try:
            src.close()
        except Exception:
            pass
    return result
