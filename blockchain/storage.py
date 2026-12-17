import re
import time
"""SQLite storage for verified VulnCloud blockchain report records."""

import sqlite3
from pathlib import Path


def initialize_integrity_store(db_path):
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    with sqlite3.connect(str(path), timeout=10) as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS report_integrity (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                assessment_id INTEGER NOT NULL,
                report_sha256 TEXT NOT NULL UNIQUE,
                transaction_hash TEXT NOT NULL UNIQUE,
                chain_id INTEGER NOT NULL,
                contract_address TEXT NOT NULL,
                anchored_by TEXT NOT NULL,
                block_number INTEGER NOT NULL,
                anchored_at INTEGER NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_report_integrity_assessment
            ON report_integrity(assessment_id)
        """)


def save_integrity_record(db_path, record):
    required = (
        "assessment_id",
        "report_sha256",
        "transaction_hash",
        "chain_id",
        "contract_address",
        "anchored_by",
        "block_number",
        "anchored_at",
    )

    if any(key not in record for key in required):
        raise ValueError("Blockchain integrity record is incomplete.")

    with sqlite3.connect(str(db_path), timeout=10) as connection:
        connection.row_factory = sqlite3.Row

        existing = connection.execute(
            """
            SELECT * FROM report_integrity
            WHERE report_sha256 = ? OR transaction_hash = ?
            """,
            (record["report_sha256"], record["transaction_hash"]),
        ).fetchone()

        if existing:
            existing = dict(existing)
            if (
                existing["report_sha256"] == record["report_sha256"]
                and existing["transaction_hash"] == record["transaction_hash"]
                and existing["assessment_id"] == record["assessment_id"]
            ):
                return existing
            raise ValueError("This report hash or transaction is already recorded.")

        connection.execute(
            """
            INSERT INTO report_integrity (
                assessment_id,
                report_sha256,
                transaction_hash,
                chain_id,
                contract_address,
                anchored_by,
                block_number,
                anchored_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            tuple(record[key] for key in required),
        )

        saved = connection.execute(
            """
            SELECT * FROM report_integrity
            WHERE transaction_hash = ?
            """,
            (record["transaction_hash"],),
        ).fetchone()

        return dict(saved)


def get_integrity_record(db_path, report_sha256):
    with sqlite3.connect(str(db_path), timeout=10) as connection:
        connection.row_factory = sqlite3.Row
        row = connection.execute(
            """
            SELECT * FROM report_integrity
            WHERE report_sha256 = ?
            """,
            (report_sha256.lower(),),
        ).fetchone()

    return dict(row) if row else None


def list_integrity_records(db_path, assessment_id):
    with sqlite3.connect(str(db_path), timeout=10) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            """
            SELECT * FROM report_integrity
            WHERE assessment_id = ?
            ORDER BY id DESC
            """,
            (assessment_id,),
        ).fetchall()

    return [dict(row) for row in rows]

def register_pending_report(db_path, assessment_id, report_sha256, ttl_seconds=900):
    """Register a freshly generated PDF hash for a short time before anchoring."""
    report_sha256 = str(report_sha256 or "").lower()

    if not re.fullmatch(r"[0-9a-f]{64}", report_sha256):
        raise ValueError("Invalid PDF SHA-256 hash.")

    if not isinstance(assessment_id, int) or assessment_id <= 0:
        raise ValueError("Invalid assessment ID.")

    now = int(time.time())
    expires_at = now + ttl_seconds

    with sqlite3.connect(str(db_path), timeout=10) as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS pending_report_integrity (
                report_sha256 TEXT PRIMARY KEY,
                assessment_id INTEGER NOT NULL,
                expires_at INTEGER NOT NULL
            )
        """)

        connection.execute(
            "DELETE FROM pending_report_integrity WHERE expires_at < ?",
            (now,),
        )

        existing = connection.execute(
            """SELECT assessment_id FROM pending_report_integrity
               WHERE report_sha256 = ? AND expires_at >= ?""",
            (report_sha256, now),
        ).fetchone()

        if existing and existing[0] != assessment_id:
            raise ValueError("This PDF hash is already pending for another assessment.")

        connection.execute(
            """INSERT OR REPLACE INTO pending_report_integrity
               (report_sha256, assessment_id, expires_at)
               VALUES (?, ?, ?)""",
            (report_sha256, assessment_id, expires_at),
        )

    return {"report_sha256": report_sha256, "expires_at": expires_at}


def get_pending_report(db_path, assessment_id, report_sha256):
    """Retrieve a valid, unexpired PDF hash registration."""
    now = int(time.time())

    with sqlite3.connect(str(db_path), timeout=10) as connection:
        connection.row_factory = sqlite3.Row
        row = connection.execute(
            """SELECT * FROM pending_report_integrity
               WHERE assessment_id = ?
               AND report_sha256 = ?
               AND expires_at >= ?""",
            (assessment_id, report_sha256.lower(), now),
        ).fetchone()

    return dict(row) if row else None


def delete_pending_report(db_path, report_sha256):
    """Remove a temporary hash registration after successful anchoring."""
    with sqlite3.connect(str(db_path), timeout=10) as connection:
        connection.execute(
            "DELETE FROM pending_report_integrity WHERE report_sha256 = ?",
            (report_sha256.lower(),),
        )
