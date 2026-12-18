"""
Wipe every passenger-owned record so registration can start from scratch.

Clears:   users, wallets, fingerprints, transactions, travels, denials,
          fingerprint_sync, logs, plus the transient enrollment hand-off files.
Keeps:    stations, fares, operators, devices, simulation_config.

A timestamped copy of database/ is written to database_backup_<ts>_pre_user_wipe/
before anything is touched. Pass --no-backup to skip that.

Usage:
    python reset_user_data.py
    python reset_user_data.py --no-backup
"""

import json
import os
import shutil
import sys
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_DIR = os.path.join(BASE_DIR, 'database')

CLEARED_LISTS = [
    'users.json',
    'wallets.json',
    'fingerprints.json',
    'transactions.json',
    'travels.json',
    'denials.json',
    'fingerprint_sync.json',
    'logs.json',
]

REMOVED_FILES = [
    'pending_enrollment.json',
    'enrollment_result.json',
]


def backup():
    dest = os.path.join(
        BASE_DIR,
        'database_backup_{}_pre_user_wipe'.format(datetime.now().strftime('%Y%m%d_%H%M%S'))
    )
    shutil.copytree(DB_DIR, dest)
    return dest


def main():
    if not os.path.isdir(DB_DIR):
        print('No database directory at {}'.format(DB_DIR))
        return 1

    if '--no-backup' not in sys.argv:
        dest = backup()
        print('Backup written to {}\n'.format(os.path.basename(dest)))

    for name in CLEARED_LISTS:
        path = os.path.join(DB_DIR, name)
        before = 'missing'
        if os.path.exists(path):
            try:
                with open(path, 'r', encoding='utf-8') as f:
                    before = str(len(json.load(f))) + ' records'
            except (json.JSONDecodeError, OSError):
                before = 'unreadable'
        with open(path, 'w', encoding='utf-8') as f:
            json.dump([], f, indent=2, ensure_ascii=False)
        print('cleared {:<24} was {}'.format(name, before))

    for name in REMOVED_FILES:
        path = os.path.join(DB_DIR, name)
        if os.path.exists(path):
            os.remove(path)
            print('removed {}'.format(name))

    print('\nUser data wiped. The next registration will get User ID B1001 '
          'and fingerprint ID 1.')
    return 0


if __name__ == '__main__':
    sys.exit(main())