"""Citizen/user notification creation, listing, and read-state management."""

import sqlite3
import time
from typing import Any

from fastapi import HTTPException, status

from app.services.audit_service import log_action


def _now_ms() -> int:
    return int(time.time() * 1000)


def _serialize_notification(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "user_id": row["user_id"],
        "complaint_id": row["complaint_id"],
        "message": row["message"],
        "is_read": bool(row["is_read"]),
        "created_at": row["created_at"],
    }


def create_notification(
    conn: sqlite3.Connection,
    *,
    user_id: str,
    complaint_id: str | None,
    message: str,
    created_at: int | None = None,
) -> int:
    """Insert a notification row (caller manages outer transaction if needed)."""
    ts = created_at if created_at is not None else _now_ms()
    cursor = conn.execute(
        """
        INSERT INTO notifications (user_id, complaint_id, message, is_read, created_at)
        VALUES (?, ?, ?, 0, ?)
        """,
        (user_id, complaint_id, message, ts),
    )
    return int(cursor.lastrowid)


def list_user_notifications(
    conn: sqlite3.Connection,
    user_id: str,
    unread_only: bool = False,
) -> list[dict[str, Any]]:
    """List notifications strictly belonging to the given user, newest first."""
    sql = """
        SELECT id, user_id, complaint_id, message, is_read, created_at
        FROM notifications
        WHERE user_id = ?
    """
    params: list[Any] = [user_id]
    if unread_only:
        sql += " AND is_read = 0"
    sql += " ORDER BY created_at DESC, id DESC"
    rows = conn.execute(sql, tuple(params)).fetchall()
    return [_serialize_notification(r) for r in rows]


def mark_notification_read(
    conn: sqlite3.Connection,
    *,
    user_id: str,
    notification_id: int,
    actor_label: str,
) -> dict[str, Any]:
    """Mark one notification as read after verifying ownership (403 if another user owns it)."""
    row = conn.execute(
        """
        SELECT id, user_id, complaint_id, message, is_read, created_at
        FROM notifications
        WHERE id = ?
        """,
        (notification_id,),
    ).fetchone()

    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Notification not found.",
        )

    if row["user_id"] != user_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access forbidden: cannot access another user's notification.",
        )

    if not row["is_read"]:
        with conn:
            conn.execute(
                "UPDATE notifications SET is_read = 1 WHERE id = ?",
                (notification_id,),
            )
        log_action(
            conn,
            f"Notification {notification_id} marked as read",
            actor=actor_label,
            target_id=row["complaint_id"],
        )

    updated = conn.execute(
        """
        SELECT id, user_id, complaint_id, message, is_read, created_at
        FROM notifications
        WHERE id = ?
        """,
        (notification_id,),
    ).fetchone()
    return _serialize_notification(updated)


def mark_all_notifications_read(
    conn: sqlite3.Connection, *, user_id: str, actor_label: str
) -> int:
    """Mark all unread notifications for the user as read."""
    with conn:
        cursor = conn.execute(
            "UPDATE notifications SET is_read = 1 WHERE user_id = ? AND is_read = 0",
            (user_id,),
        )
        updated_count = cursor.rowcount
    if updated_count > 0:
        log_action(
            conn,
            f"Marked {updated_count} notification(s) as read",
            actor=actor_label,
        )
    return updated_count
