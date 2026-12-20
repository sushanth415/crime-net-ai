"""Complaint registration, station routing, investigator assignment, and status workflow."""

import json
import secrets
import sqlite3
import time
from typing import Any

from fastapi import HTTPException, status

from app.security import AuthenticatedUser, mask_mobile
from app.services.audit_service import log_action
from app.services.crime_service import (
    LEGAL_REFERENCE,
    PUBLIC_STAGE,
    GENERIC_STEPS,
    DEFAULT_STEPS,
    pick_station_investigator,
    route_station,
    generate_ai_assessment,
)
from app.services.notification_service import create_notification

ALLOWED_TRANSITIONS: dict[str, set[str]] = {
    "Filed": {"Assigned"},
    "Assigned": {"Investigating", "Closed"},
    "Investigating": {"Closed"},
    "Closed": set(),
}


def _now_ms() -> int:
    return int(time.time() * 1000)


def _base36(value: int) -> str:
    chars = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    if value == 0:
        return "0"
    out = []
    while value:
        value, rem = divmod(value, 36)
        out.append(chars[rem])
    return "".join(reversed(out))


def _generate_complaint_id() -> str:
    return f"CMP-{_base36(_now_ms())}-{secrets.token_hex(3).upper()}"


def _actor_label(user: AuthenticatedUser) -> str:
    ident = user.username or mask_mobile(user.mobile) or user.id
    return f"{user.role}:{ident}"


def _fetch_complaint_row(
    conn: sqlite3.Connection, complaint_id: str
) -> sqlite3.Row | None:
    return conn.execute(
        """
        SELECT c.*, s.name AS station_name, s.city AS station_city,
               u.name AS investigator_name
        FROM complaints c
        JOIN stations s ON s.id = c.station_id
        LEFT JOIN users u ON u.id = c.investigator_id
        WHERE c.id = ?
        """,
        (complaint_id,),
    ).fetchone()


def _serialize_complaint(
    conn: sqlite3.Connection, row: sqlite3.Row, *, include_history: bool = True
) -> dict[str, Any]:
    crime_types = json.loads(row["crime_types_json"])
    legal = [
        {"type": t, **LEGAL_REFERENCE[t]}
        for t in crime_types
        if t in LEGAL_REFERENCE
    ]
    steps: list[str] = []
    for t in crime_types:
        for step in GENERIC_STEPS.get(t, ()):
            if step not in steps:
                steps.append(step)
    if not steps:
        steps = list(DEFAULT_STEPS)

    data: dict[str, Any] = {
        "id": row["id"],
        "citizen_user_id": row["citizen_user_id"],
        "mobile_masked": row["mobile_masked"],
        "text": row["text"],
        "city": row["city"],
        "crime_types": crime_types,
        "primary_type": row["primary_type"],
        "priority": row["priority"],
        "station_id": row["station_id"],
        "station_name": row["station_name"],
        "investigator_id": row["investigator_id"],
        "investigator_name": row["investigator_name"],
        "status": row["status"],
        "public_stage": PUBLIC_STAGE.get(row["status"], row["status"]),
        "incident_at": row["incident_at"],
        "filed_at": row["filed_at"],
        "legal": legal,
        "steps": steps,
    }
    if include_history:
        history_rows = conn.execute(
            """
            SELECT id, status, note, actor_id, ts
            FROM status_history
            WHERE complaint_id = ?
            ORDER BY id ASC
            """,
            (row["id"],),
        ).fetchall()
        data["status_history"] = [
            {
                "id": h["id"],
                "status": h["status"],
                "public_stage": PUBLIC_STAGE.get(h["status"], h["status"]),
                "note": h["note"],
                "actor_id": h["actor_id"],
                "ts": h["ts"],
            }
            for h in history_rows
        ]
    return data


def assert_complaint_access(
    complaint_row: sqlite3.Row, user: AuthenticatedUser
) -> None:
    """Enforce citizen ownership and investigator station/assignment access (403 otherwise)."""
    if user.role == "citizen":
        if complaint_row["citizen_user_id"] != user.id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access forbidden: you can only access your own complaints.",
            )
        return

    if user.role == "investigator":
        if (
            not user.station_id
            or complaint_row["station_id"] != user.station_id
            or complaint_row["investigator_id"] != user.id
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access forbidden: case is not assigned to you at your station.",
            )
        return

    if user.role != "authorities":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access forbidden.",
        )


def register_complaint(
    conn: sqlite3.Connection,
    *,
    citizen: AuthenticatedUser,
    text: str,
    city: str | None = None,
    incident_at: int | None = None,
) -> dict[str, Any]:
    """Validate, classify, route, assign, and persist a new citizen complaint."""
    cleaned_text = text.strip()
    assessment = generate_ai_assessment(cleaned_text)
    station, resolved_city = route_station(conn, city, cleaned_text)
    investigator = pick_station_investigator(conn, station["id"])

    now = _now_ms()
    complaint_id = _generate_complaint_id()
    initial_status = "Assigned" if investigator is not None else "Filed"
    mobile_masked = mask_mobile(citizen.mobile) or "***"

    with conn:
        conn.execute(
            """
            INSERT INTO complaints (
                id, citizen_user_id, mobile_masked, text, city,
                crime_types_json, primary_type, priority,
                station_id, investigator_id, status, incident_at, filed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                complaint_id,
                citizen.id,
                mobile_masked,
                cleaned_text,
                resolved_city,
                json.dumps(assessment["crime_types"]),
                assessment["primary_type"],
                assessment["priority"],
                station["id"],
                investigator["id"] if investigator is not None else None,
                initial_status,
                incident_at if incident_at is not None else now,
                now,
            ),
        )
        conn.execute(
            """
            INSERT INTO status_history (complaint_id, status, note, actor_id, ts)
            VALUES (?, 'Filed', 'Complaint submitted by citizen.', ?, ?)
            """,
            (complaint_id, citizen.id, now),
        )
        if investigator is not None:
            conn.execute(
                """
                INSERT INTO status_history (complaint_id, status, note, actor_id, ts)
                VALUES (?, 'Assigned', ?, NULL, ?)
                """,
                (
                    complaint_id,
                    f"Routed to {station['name']} — assigned to {investigator['name']}.",
                    now,
                ),
            )
            create_notification(
                conn,
                user_id=citizen.id,
                complaint_id=complaint_id,
                message=(
                    f"Complaint {complaint_id} routed to {station['name']} and "
                    f"assigned to {investigator['name']}."
                ),
                created_at=now,
            )
        else:
            create_notification(
                conn,
                user_id=citizen.id,
                complaint_id=complaint_id,
                message=(
                    f"Complaint {complaint_id} filed and routed to {station['name']}."
                ),
                created_at=now,
            )

    actor = _actor_label(citizen)
    log_action(
        conn,
        f"Complaint {complaint_id} filed and routed to {station['name']}",
        actor=actor,
        target_id=complaint_id,
    )
    if investigator is not None:
        log_action(
            conn,
            f"Complaint {complaint_id} assigned to {investigator['name']} ({station['id']})",
            actor="system:router",
            target_id=complaint_id,
        )

    row = _fetch_complaint_row(conn, complaint_id)
    assert row is not None
    return _serialize_complaint(conn, row)


def list_complaints_for_user(
    conn: sqlite3.Connection,
    *,
    user: AuthenticatedUser,
    status_filter: str | None = None,
    priority_filter: str | None = None,
) -> list[dict[str, Any]]:
    """List complaints filtered strictly by the caller's role and ownership."""
    clauses: list[str] = []
    params: list[Any] = []

    if user.role == "citizen":
        clauses.append("c.citizen_user_id = ?")
        params.append(user.id)
    elif user.role == "investigator":
        if not user.station_id:
            return []
        clauses.append("c.station_id = ? AND c.investigator_id = ?")
        params.extend([user.station_id, user.id])
    elif user.role != "authorities":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Access forbidden."
        )

    if status_filter:
        clauses.append("c.status = ?")
        params.append(status_filter)
    if priority_filter:
        clauses.append("c.priority = ?")
        params.append(priority_filter)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    rows = conn.execute(
        f"""
        SELECT c.*, s.name AS station_name, s.city AS station_city,
               u.name AS investigator_name
        FROM complaints c
        JOIN stations s ON s.id = c.station_id
        LEFT JOIN users u ON u.id = c.investigator_id
        {where_sql}
        ORDER BY c.filed_at DESC, c.id DESC
        """,
        tuple(params),
    ).fetchall()
    return [_serialize_complaint(conn, r, include_history=False) for r in rows]


def get_complaint_detail(
    conn: sqlite3.Connection, *, user: AuthenticatedUser, complaint_id: str
) -> dict[str, Any]:
    """Fetch a single complaint with full status history after enforcing RBAC."""
    row = _fetch_complaint_row(conn, complaint_id)
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Complaint not found."
        )
    assert_complaint_access(row, user)
    return _serialize_complaint(conn, row, include_history=True)


def assign_investigator(
    conn: sqlite3.Connection,
    *,
    actor: AuthenticatedUser,
    complaint_id: str,
    investigator_id: str,
    note: str | None = None,
) -> dict[str, Any]:
    """Assign or reassign a complaint to an investigator belonging to the same station."""
    row = _fetch_complaint_row(conn, complaint_id)
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Complaint not found."
        )
    if row["status"] == "Closed":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot reassign a closed complaint.",
        )

    inv = conn.execute(
        "SELECT id, role, name, station_id FROM users WHERE id = ?",
        (investigator_id,),
    ).fetchone()
    if inv is None or inv["role"] != "investigator":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Investigator account not found.",
        )
    if inv["station_id"] != row["station_id"]:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Investigator does not belong to the complaint's assigned station.",
        )

    now = _now_ms()
    next_status = "Assigned" if row["status"] == "Filed" else row["status"]
    history_note = (
        (note or "").strip()
        or f"Assigned to {inv['name']} at {row['station_name']} by {actor.name}."
    )

    with conn:
        conn.execute(
            "UPDATE complaints SET investigator_id = ?, status = ? WHERE id = ?",
            (inv["id"], next_status, complaint_id),
        )
        conn.execute(
            """
            INSERT INTO status_history (complaint_id, status, note, actor_id, ts)
            VALUES (?, ?, ?, ?, ?)
            """,
            (complaint_id, next_status, history_note, actor.id, now),
        )
        if row["citizen_user_id"]:
            create_notification(
                conn,
                user_id=row["citizen_user_id"],
                complaint_id=complaint_id,
                message=f"Complaint {complaint_id} assigned to {inv['name']}.",
                created_at=now,
            )

    log_action(
        conn,
        f"Complaint {complaint_id} assigned to {inv['name']} ({row['station_id']})",
        actor=_actor_label(actor),
        target_id=complaint_id,
    )
    updated = _fetch_complaint_row(conn, complaint_id)
    assert updated is not None
    return _serialize_complaint(conn, updated, include_history=True)


def transition_complaint_status(
    conn: sqlite3.Connection,
    *,
    actor: AuthenticatedUser,
    complaint_id: str,
    new_status: str,
    note: str | None = None,
) -> dict[str, Any]:
    """Transition a complaint along ALLOWED_TRANSITIONS, recording history, notification, and audit."""
    row = _fetch_complaint_row(conn, complaint_id)
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Complaint not found."
        )
    assert_complaint_access(row, actor)

    current_status = row["status"]
    allowed = ALLOWED_TRANSITIONS.get(current_status, set())
    if new_status not in allowed:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid status transition from '{current_status}' to '{new_status}'.",
        )
    if new_status == "Assigned" and not row["investigator_id"]:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot move to 'Assigned' without an assigned investigator.",
        )

    now = _now_ms()
    history_note = (note or "").strip() or f"Status updated to {new_status} by {actor.name}."

    with conn:
        conn.execute(
            "UPDATE complaints SET status = ? WHERE id = ?",
            (new_status, complaint_id),
        )
        conn.execute(
            """
            INSERT INTO status_history (complaint_id, status, note, actor_id, ts)
            VALUES (?, ?, ?, ?, ?)
            """,
            (complaint_id, new_status, history_note, actor.id, now),
        )
        if row["citizen_user_id"]:
            stage_label = PUBLIC_STAGE.get(new_status, new_status)
            create_notification(
                conn,
                user_id=row["citizen_user_id"],
                complaint_id=complaint_id,
                message=f"Complaint {complaint_id} status updated to {stage_label}.",
                created_at=now,
            )

    log_action(
        conn,
        f"Complaint {complaint_id} status changed from {current_status} to {new_status}",
        actor=_actor_label(actor),
        target_id=complaint_id,
    )
    updated = _fetch_complaint_row(conn, complaint_id)
    assert updated is not None
    return _serialize_complaint(conn, updated, include_history=True)
