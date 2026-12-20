"""
One-shot migration: JSON files + legacy SQLite -> PostgreSQL (single DB).

Usage:
  python backend/migrate_to_postgres.py
  python backend/migrate_to_postgres.py --overwrite

Requires PostgreSQL config in backend/config.json or env DATABASE_URL.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(BASE_DIR)
DB_DIR = os.path.join(ROOT_DIR, 'database')
SQLITE_PATH = os.path.join(DB_DIR, 'abrfds.db')

sys.path.insert(0, BASE_DIR)

import pg_store  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description='Migrate ABRFDS JSON/SQLite data to PostgreSQL')
    parser.add_argument('--overwrite', action='store_true', help='Overwrite existing PostgreSQL collections/tables')
    parser.add_argument('--sqlite', default=SQLITE_PATH, help='Path to legacy SQLite db (default: database/abrfds.db)')
    parser.add_argument('--json-dir', default=DB_DIR, help='Path to JSON database directory (default: database/)')
    parser.add_argument('--dry-run', action='store_true', help='Show what would be migrated (no DB writes)')
    args = parser.parse_args()

    if args.dry_run:
        # Validate source data without touching PostgreSQL
        import glob
        json_dir = args.json_dir
        files = sorted([f for f in os.listdir(json_dir) if f.lower().endswith('.json')]) if os.path.isdir(json_dir) else []
        print('== DRY RUN (no PostgreSQL writes, no source files modified) ==')
        print(f'JSON dir: {json_dir}')
        total = 0
        for fname in files:
            path = os.path.join(json_dir, fname)
            try:
                with open(path, 'r', encoding='utf-8') as fh:
                    data = json.load(fh)
                n = len(data) if isinstance(data, list) else (len(data.keys()) if isinstance(data, dict) else 1)
                total += n
                print(f'  OK  {fname}: {type(data).__name__} records={n}')
            except Exception as e:
                print(f'  ERR {fname}: {e}')
        print(f'TOTAL_FILES={len(files)} TOTAL_RECORDS={total}')
        sqlite_path = args.sqlite
        if os.path.exists(sqlite_path):
            import sqlite3
            src = sqlite3.connect(sqlite_path)
            tables = [r[0] for r in src.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").fetchall()]
            print(f'SQLite DB: {sqlite_path} tables={len(tables)}')
            for t in tables:
                c = src.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0]
                print(f'  OK  table {t}: rows={c}')
            src.close()
        else:
            print(f'SQLite DB: not found ({sqlite_path})')
        print('Dry run complete. No data was changed.')
        return 0

    if not pg_store.pg_enabled():
        print('ERROR: PostgreSQL is not configured.')
        print('Set DATABASE_URL or POSTGRES_* in backend/config.json / environment.')
        print('Example backend/config.json:')
        print(json.dumps({
            "USE_POSTGRES": True,
            "postgres": {
                "host": "localhost",
                "port": 5432,
                "database": "abrfds",
                "user": "postgres",
                "password": "Shubham@2006"
            }
        }, indent=2))
        return 2

    print('PostgreSQL enabled. DSN configured:', 'yes' if pg_store.get_dsn() else 'no')
    pg_store.init_pg_schema()

    print(f"\n== Migrating JSON collections from: {args.json_dir} ==")
    json_result = pg_store.migrate_json_dir(args.json_dir, overwrite=args.overwrite)
    print(f"  migrated: {len(json_result.get('migrated', []))}")
    for item in json_result.get('migrated', []):
        print(f"    - {item['name']} ({item.get('records')} records) <- {item.get('file')}")
    print(f"  skipped (already exist): {len(json_result.get('skipped', []))}")
    for name in json_result.get('skipped', []):
        print(f"    - {name}")
    if json_result.get('errors'):
        print(f"  errors: {len(json_result['errors'])}")
        for err in json_result['errors']:
            print(f"    - {err}")

    sqlite_path = args.sqlite
    if os.path.exists(sqlite_path):
        print(f"\n== Migrating SQLite DB from: {sqlite_path} ==")
        sq = pg_store.migrate_sqlite_db(sqlite_path, overwrite=args.overwrite)
        for t in sq.get('tables', []):
            print(f"  - {t['table']} -> {t['pg_table']} ({t['rows']} rows)")
        if sq.get('errors'):
            print(f"  errors: {len(sq['errors'])}")
            for err in sq['errors']:
                print(f"    - {err}")
    else:
        print(f"\n== SQLite DB not found, skipping: {sqlite_path} ==")

    print('\n== Verification ==')
    cols = pg_store.list_collections()
    print(f"Collections in PostgreSQL: {len(cols)}")
    for c in cols:
        data = pg_store.read_collection(c, default=None)
        n = len(data) if isinstance(data, list) else (1 if isinstance(data, dict) else 0)
        print(f"  - {c}: {n} records")

    print('\nMigration complete.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
