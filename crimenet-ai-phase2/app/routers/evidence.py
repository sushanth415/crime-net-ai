"""Evidence upload, integrity verification, custody chain, and authorized download routes."""

import sqlite3
from typing import Literal

from fastapi import APIRouter, Depends, File, Form, UploadFile, status
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field, field_validator

from app.database import get_db
from app.security import AuthenticatedUser, get_current_user, require_staff
from app.services.evidence_service import (
    add_custody_event,
    get_custody_history,
    get_evidence_detail,
    get_evidence_download_info,
    list_complaint_evidence,
    mark_evidence_verified,
    upload_evidence,
    verify_evidence_integrity,
)

router = APIRouter(tags=["evidence"])


class EvidenceVerifyReviewRequest(BaseModel):
    verified: bool
    purpose: str | None = Field(default=None, max_length=300)


class CustodyEventCreateRequest(BaseModel):
    event: Literal["TRANSFER", "EXAMINATION", "STORAGE", "RETURN", "VERIFICATION"]
    from_party: str = Field(min_length=2, max_length=120)
    to_party: str = Field(min_length=2, max_length=120)
    purpose: str = Field(min_length=3, max_length=300)

    @field_validator("from_party", "to_party", "purpose")
    @classmethod
    def require_non_blank(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 2:
            raise ValueError("Field cannot be blank.")
        return cleaned


@router.post(
    "/api/complaints/{complaint_id}/evidence",
    status_code=status.HTTP_201_CREATED,
)
async def create_complaint_evidence(
    complaint_id: str,
    file: UploadFile = File(...),
    note: str | None = Form(default=None, max_length=1000),
    current_user: AuthenticatedUser = Depends(get_current_user),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict:
    """Upload and hash an evidence file for an authorized complaint."""
    item = await upload_evidence(
        conn,
        complaint_id=complaint_id,
        uploader=current_user,
        file=file,
        note=note,
    )
    return {"evidence": item}


@router.get("/api/complaints/{complaint_id}/evidence")
def get_complaint_evidence(
    complaint_id: str,
    current_user: AuthenticatedUser = Depends(get_current_user),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict:
    """List all evidence items for a complaint (RBAC enforced)."""
    items = list_complaint_evidence(
        conn, complaint_id=complaint_id, user=current_user
    )
    return {"evidence": items, "count": len(items)}


@router.get("/api/evidence/{evidence_id}")
def read_evidence(
    evidence_id: str,
    current_user: AuthenticatedUser = Depends(get_current_user),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict:
    """Fetch evidence metadata and custody trail (RBAC enforced)."""
    item = get_evidence_detail(conn, evidence_id=evidence_id, user=current_user)
    return {"evidence": item}


@router.get("/api/evidence/{evidence_id}/download")
def download_evidence(
    evidence_id: str,
    current_user: AuthenticatedUser = Depends(get_current_user),
    conn: sqlite3.Connection = Depends(get_db),
) -> FileResponse:
    """Download an evidence file as an attachment after enforcing RBAC."""
    disk_path, original_name, mime_type = get_evidence_download_info(
        conn, evidence_id=evidence_id, user=current_user
    )
    return FileResponse(
        path=disk_path,
        filename=original_name,
        media_type=mime_type,
        headers={"X-Content-Type-Options": "nosniff"},
    )


@router.get("/api/evidence/{evidence_id}/verify")
def verify_evidence(
    evidence_id: str,
    current_user: AuthenticatedUser = Depends(get_current_user),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict:
    """Verify stored file SHA-256 hash against the SQLite record."""
    return verify_evidence_integrity(
        conn, evidence_id=evidence_id, user=current_user
    )


@router.patch("/api/evidence/{evidence_id}/verify")
def review_verify_evidence(
    evidence_id: str,
    payload: EvidenceVerifyReviewRequest,
    current_user: AuthenticatedUser = Depends(get_current_user),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict:
    """Allow assigned investigator to mark evidence verified/unverified and log custody."""
    item = mark_evidence_verified(
        conn,
        evidence_id=evidence_id,
        actor=current_user,
        verified=payload.verified,
        purpose=payload.purpose,
    )
    return {"evidence": item}


@router.get("/api/evidence/{evidence_id}/custody")
def list_custody(
    evidence_id: str,
    current_user: AuthenticatedUser = Depends(get_current_user),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict:
    """Return ordered chain-of-custody entries for an evidence item."""
    entries = get_custody_history(
        conn, evidence_id=evidence_id, user=current_user
    )
    return {"custody": entries, "count": len(entries)}


@router.post(
    "/api/evidence/{evidence_id}/custody",
    status_code=status.HTTP_201_CREATED,
)
def append_custody(
    evidence_id: str,
    payload: CustodyEventCreateRequest,
    current_user: AuthenticatedUser = Depends(require_staff),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict:
    """Append an immutable chain-of-custody transfer/examination entry."""
    entry = add_custody_event(
        conn,
        evidence_id=evidence_id,
        actor=current_user,
        event=payload.event,
        from_party=payload.from_party,
        to_party=payload.to_party,
        purpose=payload.purpose,
    )
    return {"custody_event": entry}
