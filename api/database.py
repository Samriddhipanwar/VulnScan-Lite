
import sqlite3
import json
from pathlib import Path
from datetime import datetime, timezone
from contextlib import contextmanager

DB_PATH = Path(__file__).resolve().parent.parent / "reports" / "vulnscan.db"

@contextmanager
def get_connection():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(DB_PATH, timeout=10)
    connection.row_factory = sqlite3.Row

    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()

def init_db():
    with get_connection() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                scan_id TEXT PRIMARY KEY,
                url TEXT NOT NULL,
                status TEXT NOT NULL,
                result_json TEXT,
                error TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)


def create_scan(scan_id, url):
    now = datetime.now(timezone.utc).isoformat()

    with get_connection() as connection:
        connection.execute("""
            INSERT INTO scans (
                scan_id, url, status, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?)
        """, (scan_id, url, "pending", now, now))


def update_scan(scan_id, status, result=None, error=None):
    now = datetime.now(timezone.utc).isoformat()

    result_json = (
        json.dumps(result)
        if result is not None
        else None
    )

    with get_connection() as connection:
        connection.execute("""
            UPDATE scans
            SET status = ?,
                result_json = ?,
                error = ?,
                updated_at = ?
            WHERE scan_id = ?
        """, (status, result_json, error, now, scan_id))


def get_scan(scan_id):
    with get_connection() as connection:
        row = connection.execute(
            "SELECT * FROM scans WHERE scan_id = ?",
            (scan_id,)
        ).fetchone()

    if row is None:
        return None

    scan = dict(row)

    if scan["result_json"]:
        scan["result"] = json.loads(scan["result_json"])
    else:
        scan["result"] = None

    del scan["result_json"]

    return scan


def get_all_scans(limit=50):
    with get_connection() as connection:
        rows = connection.execute("""
            SELECT scan_id, url, status, created_at, updated_at
            FROM scans
            ORDER BY created_at DESC
            LIMIT ?
        """, (limit,)).fetchall()

    return [dict(row) for row in rows]
def recover_interrupted_scans():
    now = datetime.now(timezone.utc).isoformat()

    with get_connection() as connection:
        connection.execute("""
            UPDATE scans
            SET status = 'failed',
                error = 'Application restarted before scan finished.',
                updated_at = ?
            WHERE status IN ('pending', 'running')
        """, (now,))