"""Evidence persistence, integrity verification, custody tracking, and download access."""

import hmac
import json
from pathlib import Path
import sqlite3
import time
from typing import Any
import uuid

from fastapi import HTTPException, UploadFile, status

from app.config import get_settings
from app.security import AuthenticatedUser, mask_mobile
from app.services.audit_service import log_action
from app.services.complaint_service import assert_complaint_access
from app.services.file_service import (
    compute_sha256_file,
    read_validated_upload,
    save_upload_bytes,
)


def _now_ms() -> int:
    return int(time.time() * 1000)


def _actor_label(user: AuthenticatedUser) -> str:
    ident = user.username or mask_mobile(user.mobile) or user.id
    return f"{user.role}:{ident}"


def _fetch_complaint_or_404(
    conn: sqlite3.Connection, complaint_id: str
) -> sqlite3.Row:
    row = conn.execute(
        "SELECT * FROM complaints WHERE id = ?", (complaint_id,)
    ).fetchone()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Complaint not found."
        )
    return row


def _fetch_evidence_or_404(
    conn: sqlite3.Connection, evidence_id: str
) -> sqlite3.Row:
    row = conn.execute(
        """
        SELECT e.*, c.citizen_user_id, c.station_id, c.investigator_id
        FROM evidence e
        JOIN complaints c ON c.id = e.complaint_id
        WHERE e.id = ?
        """,
        (evidence_id,),
    ).fetchone()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Evidence item not found."
        )
    return row


def _serialize_custody_row(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "evidence_id": row["evidence_id"],
        "event": row["event"],
        "from_party": row["from_party"],
        "to_party": row["to_party"],
        "purpose": row["purpose"],
        "actor_id": row["actor_id"],
        "ts": row["ts"],
    }


def _serialize_evidence(
    conn: sqlite3.Connection, row: sqlite3.Row, *, include_custody: bool = True
) -> dict[str, Any]:
    metadata = json.loads(row["exif_json"]) if row["exif_json"] else {}
    result: dict[str, Any] = {
        "id": row["id"],
        "complaint_id": row["complaint_id"],
        "original_filename": row["original_filename"],
        "mime_type": row["mime_type"],
        "file_type": row["file_type"],
        "size_bytes": row["size_bytes"],
        "size_kb": round((row["size_bytes"] or 0) / 1024, 2),
        "sha256_hash": row["sha256_hash"],
        "forensic_metadata": metadata,
        "note": row["note"],
        "check_note": row["check_note"],
        "verified": bool(row["verified"]),
        "verified_at": row["verified_at"],
        "uploaded_by": row["uploaded_by"],
        "ts": row["ts"],
    }
    if include_custody:
        custody_rows = conn.execute(
            "SELECT * FROM evidence_custody WHERE evidence_id = ? ORDER BY id ASC",
            (row["id"],),
        ).fetchall()
        result["custody"] = [_serialize_custody_row(c) for c in custody_rows]
    return result


async def upload_evidence(
    conn: sqlite3.Connection,
    *,
    complaint_id: str,
    uploader: AuthenticatedUser,
    file: UploadFile,
    note: str | None = None,
) -> dict[str, Any]:
    """Validate, hash, store file outside static/, and log initial chain-of-custody."""
    complaint = _fetch_complaint_or_404(conn, complaint_id)
    if uploader.role == "authorities":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access forbidden: only the complainant or assigned investigator may upload evidence.",
        )
    assert_complaint_access(complaint, uploader)

    now = _now_ms()
    inspected, raw_bytes = await read_validated_upload(file, now)
    saved_path = save_upload_bytes(inspected.stored_filename, raw_bytes)

    evidence_id = f"EVD-{uuid.uuid4().hex[:10].upper()}"
    from_party = (
        "Citizen upload"
        if uploader.role == "citizen"
        else f"Investigator upload ({uploader.name})"
    )
    cleaned_note = (note or "").strip() or None

    try:
        with conn:
            conn.execute(
                """
                INSERT INTO evidence (
                    id, complaint_id, original_filename, stored_filename,
                    mime_type, file_type, size_bytes, sha256_hash, exif_json,
                    note, check_note, verified, verified_at, uploaded_by, ts
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, ?, ?)
                """,
                (
                    evidence_id,
                    complaint_id,
                    inspected.original_filename,
                    inspected.stored_filename,
                    inspected.mime_type,
                    inspected.file_type,
                    inspected.size_bytes,
                    inspected.sha256_hash,
                    json.dumps(inspected.forensic_metadata),
                    cleaned_note,
                    inspected.check_note,
                    uploader.id,
                    now,
                ),
            )
            conn.execute(
                """
                INSERT INTO evidence_custody (
                    evidence_id, event, from_party, to_party, purpose, actor_id, ts
                ) VALUES (?, 'RECEIVED / LOGGED', ?, 'Evidence Registry', ?, ?, ?)
                """,
                (
                    evidence_id,
                    from_party,
                    "Evidence submitted and hashed on server",
                    uploader.id,
                    now,
                ),
            )
    except Exception:
        saved_path.unlink(missing_ok=True)
        raise

    log_action(
        conn,
        f"Evidence {evidence_id} ({inspected.original_filename}) uploaded for case {complaint_id}",
        actor=_actor_label(uploader),
        target_id=evidence_id,
    )
    row = _fetch_evidence_or_404(conn, evidence_id)
    return _serialize_evidence(conn, row, include_custody=True)


def list_complaint_evidence(
    conn: sqlite3.Connection, *, complaint_id: str, user: AuthenticatedUser
) -> list[dict[str, Any]]:
    """List evidence items for a complaint after verifying complaint access."""
    complaint = _fetch_complaint_or_404(conn, complaint_id)
    assert_complaint_access(complaint, user)
    rows = conn.execute(
        "SELECT * FROM evidence WHERE complaint_id = ? ORDER BY ts ASC, id ASC",
        (complaint_id,),
    ).fetchall()
    return [_serialize_evidence(conn, r, include_custody=True) for r in rows]


def get_evidence_detail(
    conn: sqlite3.Connection, *, evidence_id: str, user: AuthenticatedUser
) -> dict[str, Any]:
    """Fetch a single evidence record with custody history after enforcing RBAC."""
    row = _fetch_evidence_or_404(conn, evidence_id)
    assert_complaint_access(row, user)
    return _serialize_evidence(conn, row, include_custody=True)


def verify_evidence_integrity(
    conn: sqlite3.Connection, *, evidence_id: str, user: AuthenticatedUser
) -> dict[str, Any]:
    """Recompute SHA-256 of the stored evidence binary and compare to SQLite."""
    row = _fetch_evidence_or_404(conn, evidence_id)
    assert_complaint_access(row, user)

    upload_dir = get_settings().resolved_upload_dir().resolve()
    stored_name = Path(row["stored_filename"] or "").name
    target_path = (upload_dir / stored_name).resolve()

    file_exists = (
        bool(stored_name)
        and target_path.parent == upload_dir
        and target_path.is_file()
    )
    computed_hash: str | None = None
    integrity_valid = False
    if file_exists and row["sha256_hash"]:
        computed_hash = compute_sha256_file(target_path)
        integrity_valid = hmac.compare_digest(computed_hash, row["sha256_hash"])

    now = _now_ms()
    log_action(
        conn,
        f"Integrity check on evidence {evidence_id}: {'VALID' if integrity_valid else 'MISMATCH'}",
        actor=_actor_label(user),
        target_id=evidence_id,
    )
    return {
        "evidence_id": evidence_id,
        "complaint_id": row["complaint_id"],
        "stored_hash": row["sha256_hash"],
        "computed_hash": computed_hash,
        "file_exists": file_exists,
        "integrity_valid": integrity_valid,
        "checked_at": now,
    }


def mark_evidence_verified(
    conn: sqlite3.Connection,
    *,
    evidence_id: str,
    actor: AuthenticatedUser,
    verified: bool,
    purpose: str | None = None,
) -> dict[str, Any]:
    """Mark evidence as verified/unverified by assigned investigator and record custody."""
    row = _fetch_evidence_or_404(conn, evidence_id)
    if actor.role != "investigator":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access forbidden: only the assigned investigator can verify evidence.",
        )
    assert_complaint_access(row, actor)

    now = _now_ms()
    verified_at = now if verified else None
    event_name = (
        "EXAMINATION ACCESS / VERIFICATION" if verified else "VERIFICATION REVOKED"
    )
    event_purpose = (
        (purpose or "").strip()
        or ("Investigator review / verification" if verified else "Verification status cleared")
    )

    with conn:
        conn.execute(
            "UPDATE evidence SET verified = ?, verified_at = ? WHERE id = ?",
            (1 if verified else 0, verified_at, evidence_id),
        )
        conn.execute(
            """
            INSERT INTO evidence_custody (
                evidence_id, event, from_party, to_party, purpose, actor_id, ts
            ) VALUES (?, ?, 'Evidence Registry', ?, ?, ?, ?)
            """,
            (evidence_id, event_name, actor.name, event_purpose, actor.id, now),
        )

    log_action(
        conn,
        f"Evidence {evidence_id} marked {'verified' if verified else 'unverified'} by {actor.name}",
        actor=_actor_label(actor),
        target_id=evidence_id,
    )
    updated = _fetch_evidence_or_404(conn, evidence_id)
    return _serialize_evidence(conn, updated, include_custody=True)


def add_custody_event(
    conn: sqlite3.Connection,
    *,
    evidence_id: str,
    actor: AuthenticatedUser,
    event: str,
    from_party: str,
    to_party: str,
    purpose: str,
) -> dict[str, Any]:
    """Append an immutable chain-of-custody event (assigned investigator or authorities)."""
    row = _fetch_evidence_or_404(conn, evidence_id)
    assert_complaint_access(row, actor)

    now = _now_ms()
    with conn:
        cursor = conn.execute(
            """
            INSERT INTO evidence_custody (
                evidence_id, event, from_party, to_party, purpose, actor_id, ts
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                evidence_id,
                event.strip(),
                from_party.strip(),
                to_party.strip(),
                purpose.strip(),
                actor.id,
                now,
            ),
        )
        custody_id = int(cursor.lastrowid)

    log_action(
        conn,
        f"Custody event '{event.strip()}' recorded for evidence {evidence_id} ({from_party.strip()} -> {to_party.strip()})",
        actor=_actor_label(actor),
        target_id=evidence_id,
    )
    created = conn.execute(
        "SELECT * FROM evidence_custody WHERE id = ?", (custody_id,)
    ).fetchone()
    return _serialize_custody_row(created)


def get_custody_history(
    conn: sqlite3.Connection, *, evidence_id: str, user: AuthenticatedUser
) -> list[dict[str, Any]]:
    """Return full chronological chain of custody for an evidence item."""
    row = _fetch_evidence_or_404(conn, evidence_id)
    assert_complaint_access(row, user)
    rows = conn.execute(
        "SELECT * FROM evidence_custody WHERE evidence_id = ? ORDER BY id ASC",
        (evidence_id,),
    ).fetchall()
    return [_serialize_custody_row(r) for r in rows]


def get_evidence_download_info(
    conn: sqlite3.Connection, *, evidence_id: str, user: AuthenticatedUser
) -> tuple[Path, str, str]:
    """Authorize evidence download and return (disk_path, original_filename, mime_type)."""
    row = _fetch_evidence_or_404(conn, evidence_id)
    assert_complaint_access(row, user)

    upload_dir = get_settings().resolved_upload_dir().resolve()
    stored_name = Path(row["stored_filename"] or "").name
    target_path = (upload_dir / stored_name).resolve()
    if (
        not stored_name
        or target_path.parent != upload_dir
        or not target_path.is_file()
    ):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Stored evidence file not found on server.",
        )

    log_action(
        conn,
        f"Evidence {evidence_id} downloaded",
        actor=_actor_label(user),
        target_id=evidence_id,
    )
    return (
        target_path,
        row["original_filename"] or stored_name,
        row["mime_type"] or "application/octet-stream",
    )
