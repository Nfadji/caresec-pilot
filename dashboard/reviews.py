"""Store human dispositions separately from experiment evidence."""
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

DISPOSITIONS = ('Confirmed', 'Dismissed', 'Needs more evidence')


def connect(root):
    return sqlite3.connect(Path(root) / 'reports' / 'local_reviews.sqlite3')


def history(root, run):
    if not (Path(root) / 'reports' / 'local_reviews.sqlite3').is_file():
        return {}
    with closing(connect(root)) as db:
        rows = db.execute(
            'SELECT variant, disposition, reason, recorded_at FROM reviews '
            'WHERE run = ? ORDER BY id', (run,)
        ).fetchall()
    result = {}
    for variant, disposition, reason, recorded_at in rows:
        result.setdefault(variant, []).append({
            'disposition': disposition, 'reason': reason, 'recorded_at': recorded_at,
        })
    return result


def save(root, run_data, payload):
    variant = payload.get('variant')
    disposition = payload.get('disposition')
    reason = payload.get('reason')
    if (
        disposition not in DISPOSITIONS or not isinstance(reason, str)
        or not 1 <= len(reason.strip()) <= 500
    ):
        raise ValueError('Select an outcome and enter a reason of 1 to 500 characters.')
    if run_data['run']['status'] != 'Completed' or not any(
        row['variant'] == variant and row['action'] == 'ESCALATE'
        for row in run_data['records']
    ):
        raise ValueError('Choose an escalated finding from a completed run.')
    run = run_data['run']['id']
    stamp = datetime.now(timezone.utc).isoformat(timespec='seconds')
    with closing(connect(root)) as db, db:
        db.execute('CREATE TABLE IF NOT EXISTS reviews (id INTEGER PRIMARY KEY, '
                   'run TEXT, variant TEXT, disposition TEXT, reason TEXT, recorded_at TEXT)')
        db.execute('INSERT INTO reviews (run, variant, disposition, reason, recorded_at) '
                   'VALUES (?, ?, ?, ?, ?)', (run, variant, disposition, reason.strip(), stamp))
    return {'reviews': history(root, run).get(variant, [])}
