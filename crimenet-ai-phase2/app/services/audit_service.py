"""Server-side SHA-256 hash-chained audit logging and integrity verification."""

from datetime import datetime, timezone
import hashlib
import sqlite3
from threading import Lock
from typing import Any

_AUDIT_WRITE_LOCK = Lock()


def compute_audit_hash(
    prev_hash: str, ts: str, action: str, actor: str, target_id: str | None
) -> str:
    """Compute the SHA-256 digest linking an audit record to the prior hash."""
    payload = f"{prev_hash}|{ts}|{action}|{actor}|{target_id or ''}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def log_action(
    conn: sqlite3.Connection,
    action: str,
    actor: str,
    target_id: str | None = None,
) -> dict[str, Any]:
    """Append a tamper-evident SHA-256 chained audit record inside an immediate transaction."""
    with _AUDIT_WRITE_LOCK:
        # Serialize concurrent writers across connections as well as threads.
        conn.execute("BEGIN IMMEDIATE")
        try:
            last = conn.execute(
                "SELECT hash FROM audit_logs ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            prev_hash = last["hash"] if last is not None else "GENESIS"
            ts = datetime.now(timezone.utc).isoformat()
            entry_hash = compute_audit_hash(prev_hash, ts, action, actor, target_id)
            cursor = conn.execute(
                """
                INSERT INTO audit_logs (ts, action, actor, target_id, prev_hash, hash)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (ts, action, actor, target_id, prev_hash, entry_hash),
            )
            conn.commit()
        except Exception:
            conn.rollback()
            raise

        return {
            "seq": cursor.lastrowid,
            "ts": ts,
            "action": action,
            "actor": actor,
            "target_id": target_id,
            "prev_hash": prev_hash,
            "hash": entry_hash,
        }


def list_audit_logs(
    conn: sqlite3.Connection, limit: int = 100, offset: int = 0
) -> list[dict[str, Any]]:
    """Return audit entries ordered newest-first."""
    rows = conn.execute(
        """
        SELECT seq, ts, action, actor, target_id, prev_hash, hash
        FROM audit_logs
        ORDER BY seq DESC
        LIMIT ? OFFSET ?
        """,
        (limit, offset),
    ).fetchall()
    return [dict(row) for row in rows]


def verify_audit_chain(conn: sqlite3.Connection) -> dict[str, Any]:
    """Recompute every SHA-256 link from GENESIS and report chain integrity."""
    rows = conn.execute(
        """
        SELECT seq, ts, action, actor, target_id, prev_hash, hash
        FROM audit_logs
        ORDER BY seq ASC
        """
    ).fetchall()

    expected_prev = "GENESIS"
    latest_hash: str | None = None

    for row in rows:
        recomputed = compute_audit_hash(
            expected_prev,
            row["ts"],
            row["action"],
            row["actor"],
            row["target_id"],
        )
        if row["prev_hash"] != expected_prev or row["hash"] != recomputed:
            return {
                "valid": False,
                "total_entries": len(rows),
                "broken_at_seq": row["seq"],
                "latest_hash": latest_hash,
            }
        expected_prev = row["hash"]
        latest_hash = row["hash"]

    return {
        "valid": True,
        "total_entries": len(rows),
        "broken_at_seq": None,
        "latest_hash": latest_hash,
    }
