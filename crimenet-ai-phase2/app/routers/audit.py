"""Audit log retrieval and SHA-256 hash-chain verification endpoints."""

import sqlite3

from fastapi import APIRouter, Depends, Query

from app.database import get_db
from app.security import AuthenticatedUser, require_staff
from app.services.audit_service import list_audit_logs, verify_audit_chain

router = APIRouter(prefix="/api/audit", tags=["audit"])


@router.get("")
def get_audit_logs(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    _current_user: AuthenticatedUser = Depends(require_staff),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict:
    """List server-side audit log entries (investigator and authorities only)."""
    entries = list_audit_logs(conn, limit=limit, offset=offset)
    return {"entries": entries, "count": len(entries)}


@router.get("/verify")
def verify_audit(
    _current_user: AuthenticatedUser = Depends(require_staff),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict:
    """Verify full SHA-256 hash-chain integrity across all audit entries."""
    return verify_audit_chain(conn)
