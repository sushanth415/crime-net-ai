"""Private investigator notes and per-complaint investigation task checklist services."""

import json
import sqlite3
import time
from typing import Any
import uuid

from fastapi import HTTPException, status

from app.security import AuthenticatedUser
from app.services.audit_service import log_action
from app.services.complaint_service import assert_complaint_access


def _now_ms() -> int:
    return int(time.time() * 1000)


def _actor_label(user: AuthenticatedUser) -> str:
    return f"{user.role}:{user.username or user.id}"


def _serialize_note(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "investigator_id": row["investigator_id"],
        "case_id": row["case_id"],
        "title": row["title"],
        "text": row["text"],
        "priority": row["priority"],
        "tags": json.loads(row["tags_json"]),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def _serialize_task(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "complaint_id": row["complaint_id"],
        "investigator_id": row["investigator_id"],
        "text": row["text"],
        "done": bool(row["done"]),
        "created_at": row["created_at"],
        "done_at": row["done_at"],
    }


def _validate_case_access(
    conn: sqlite3.Connection, case_id: str, investigator: AuthenticatedUser
) -> None:
    complaint = conn.execute(
        "SELECT * FROM complaints WHERE id = ?", (case_id,)
    ).fetchone()
    if complaint is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Complaint not found."
        )
    assert_complaint_access(complaint, investigator)


def create_note(
    conn: sqlite3.Connection,
    *,
    investigator: AuthenticatedUser,
    title: str,
    text: str,
    priority: str,
    tags: list[str],
    case_id: str | None = None,
) -> dict[str, Any]:
    """Create a private note owned by the authenticated investigator."""
    if case_id:
        _validate_case_access(conn, case_id, investigator)

    note_id = f"NOTE-{uuid.uuid4().hex[:10].upper()}"
    now = _now_ms()
    clean_tags = [t.strip() for t in tags if t.strip()]

    with conn:
        conn.execute(
            """
            INSERT INTO investigation_notes (
                id, investigator_id, case_id, title, text, priority, tags_json, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                note_id,
                investigator.id,
                case_id,
                title.strip(),
                text.strip(),
                priority,
                json.dumps(clean_tags),
                now,
                now,
            ),
        )

    log_action(
        conn,
        f"Private investigation note {note_id} created (content redacted)",
        actor=_actor_label(investigator),
        target_id=case_id or note_id,
    )
    row = conn.execute(
        "SELECT * FROM investigation_notes WHERE id = ?", (note_id,)
    ).fetchone()
    return _serialize_note(row)


def list_notes(
    conn: sqlite3.Connection,
    *,
    investigator: AuthenticatedUser,
    case_id: str | None = None,
) -> list[dict[str, Any]]:
    """List only notes owned by the authenticated investigator."""
    if case_id:
        _validate_case_access(conn, case_id, investigator)
        rows = conn.execute(
            """
            SELECT * FROM investigation_notes
            WHERE investigator_id = ? AND case_id = ?
            ORDER BY updated_at DESC, id DESC
            """,
            (investigator.id, case_id),
        ).fetchall()
    else:
        rows = conn.execute(
            """
            SELECT * FROM investigation_notes
            WHERE investigator_id = ?
            ORDER BY updated_at DESC, id DESC
            """,
            (investigator.id,),
        ).fetchall()
    return [_serialize_note(r) for r in rows]


def _fetch_owned_note(
    conn: sqlite3.Connection, note_id: str, investigator: AuthenticatedUser
) -> sqlite3.Row:
    row = conn.execute(
        "SELECT * FROM investigation_notes WHERE id = ?", (note_id,)
    ).fetchone()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Investigation note not found."
        )
    if row["investigator_id"] != investigator.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access forbidden: private note belongs to another investigator.",
        )
    return row


def get_note(
    conn: sqlite3.Connection, *, note_id: str, investigator: AuthenticatedUser
) -> dict[str, Any]:
    """Read a single private note after verifying ownership."""
    return _serialize_note(_fetch_owned_note(conn, note_id, investigator))


def update_note(
    conn: sqlite3.Connection,
    *,
    note_id: str,
    investigator: AuthenticatedUser,
    title: str | None = None,
    text: str | None = None,
    priority: str | None = None,
    tags: list[str] | None = None,
    case_id: str | None = None,
    update_case_id: bool = False,
) -> dict[str, Any]:
    """Update a private note owned by the authenticated investigator."""
    existing = _fetch_owned_note(conn, note_id, investigator)

    next_case_id = existing["case_id"]
    if update_case_id:
        if case_id:
            _validate_case_access(conn, case_id, investigator)
        next_case_id = case_id

    next_title = title.strip() if title is not None else existing["title"]
    next_text = text.strip() if text is not None else existing["text"]
    next_priority = priority if priority is not None else existing["priority"]
    next_tags_json = (
        json.dumps([t.strip() for t in tags if t.strip()])
        if tags is not None
        else existing["tags_json"]
    )
    now = _now_ms()

    with conn:
        conn.execute(
            """
            UPDATE investigation_notes
            SET case_id = ?, title = ?, text = ?, priority = ?, tags_json = ?, updated_at = ?
            WHERE id = ?
            """,
            (next_case_id, next_title, next_text, next_priority, next_tags_json, now, note_id),
        )

    log_action(
        conn,
        f"Private investigation note {note_id} updated (content redacted)",
        actor=_actor_label(investigator),
        target_id=next_case_id or note_id,
    )
    updated = conn.execute(
        "SELECT * FROM investigation_notes WHERE id = ?", (note_id,)
    ).fetchone()
    return _serialize_note(updated)


def delete_note(
    conn: sqlite3.Connection, *, note_id: str, investigator: AuthenticatedUser
) -> None:
    """Delete a private note owned by the authenticated investigator."""
    existing = _fetch_owned_note(conn, note_id, investigator)
    with conn:
        conn.execute("DELETE FROM investigation_notes WHERE id = ?", (note_id,))
    log_action(
        conn,
        f"Private investigation note {note_id} deleted (content redacted)",
        actor=_actor_label(investigator),
        target_id=existing["case_id"] or note_id,
    )


def create_task(
    conn: sqlite3.Connection,
    *,
    complaint_id: str,
    investigator: AuthenticatedUser,
    text: str,
) -> dict[str, Any]:
    """Create a task on a complaint assigned to the authenticated investigator."""
    _validate_case_access(conn, complaint_id, investigator)
    task_id = f"TASK-{uuid.uuid4().hex[:10].upper()}"
    now = _now_ms()
    with conn:
        conn.execute(
            """
            INSERT INTO investigation_tasks (
                id, complaint_id, investigator_id, text, done, created_at, done_at
            ) VALUES (?, ?, ?, ?, 0, ?, NULL)
            """,
            (task_id, complaint_id, investigator.id, text.strip(), now),
        )
    log_action(
        conn,
        f"Investigation task {task_id} added to case {complaint_id} (text redacted)",
        actor=_actor_label(investigator),
        target_id=complaint_id,
    )
    row = conn.execute(
        "SELECT * FROM investigation_tasks WHERE id = ?", (task_id,)
    ).fetchone()
    return _serialize_task(row)


def list_tasks(
    conn: sqlite3.Connection,
    *,
    complaint_id: str,
    investigator: AuthenticatedUser,
) -> list[dict[str, Any]]:
    """List tasks for a complaint assigned to the authenticated investigator."""
    _validate_case_access(conn, complaint_id, investigator)
    rows = conn.execute(
        """
        SELECT * FROM investigation_tasks
        WHERE complaint_id = ?
        ORDER BY created_at ASC, id ASC
        """,
        (complaint_id,),
    ).fetchall()
    return [_serialize_task(r) for r in rows]


def _fetch_owned_task(
    conn: sqlite3.Connection, task_id: str, investigator: AuthenticatedUser
) -> sqlite3.Row:
    row = conn.execute(
        "SELECT * FROM investigation_tasks WHERE id = ?", (task_id,)
    ).fetchone()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Investigation task not found."
        )
    if row["investigator_id"] != investigator.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access forbidden: task belongs to another investigator.",
        )
    _validate_case_access(conn, row["complaint_id"], investigator)
    return row


def update_task(
    conn: sqlite3.Connection,
    *,
    task_id: str,
    investigator: AuthenticatedUser,
    done: bool | None = None,
    text: str | None = None,
) -> dict[str, Any]:
    """Toggle task completion or update text after verifying ownership & assignment."""
    existing = _fetch_owned_task(conn, task_id, investigator)
    next_done = bool(existing["done"]) if done is None else done
    next_done_at = existing["done_at"]
    if done is not None:
        next_done_at = _now_ms() if done else None
    next_text = text.strip() if text is not None else existing["text"]

    with conn:
        conn.execute(
            "UPDATE investigation_tasks SET text = ?, done = ?, done_at = ? WHERE id = ?",
            (next_text, 1 if next_done else 0, next_done_at, task_id),
        )

    state_label = "completed" if next_done else "updated"
    log_action(
        conn,
        f"Investigation task {task_id} {state_label} on case {existing['complaint_id']} (text redacted)",
        actor=_actor_label(investigator),
        target_id=existing["complaint_id"],
    )
    updated = conn.execute(
        "SELECT * FROM investigation_tasks WHERE id = ?", (task_id,)
    ).fetchone()
    return _serialize_task(updated)


def delete_task(
    conn: sqlite3.Connection, *, task_id: str, investigator: AuthenticatedUser
) -> None:
    """Delete an investigation task owned by the authenticated investigator."""
    existing = _fetch_owned_task(conn, task_id, investigator)
    with conn:
        conn.execute("DELETE FROM investigation_tasks WHERE id = ?", (task_id,))
    log_action(
        conn,
        f"Investigation task {task_id} deleted from case {existing['complaint_id']} (text redacted)",
        actor=_actor_label(investigator),
        target_id=existing["complaint_id"],
    )
