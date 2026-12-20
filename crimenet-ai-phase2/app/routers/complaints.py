"""Complaint registration, routing, assignment, status transitions, and station lookup routes."""

import sqlite3
from typing import Literal

from fastapi import APIRouter, Depends, Query, status
from pydantic import BaseModel, Field, field_validator

from app.database import get_db
from app.security import (
    AuthenticatedUser,
    get_current_user,
    require_authorities,
    require_citizen,
    require_staff,
)
from app.services.complaint_service import (
    assign_investigator,
    get_complaint_detail,
    list_complaints_for_user,
    register_complaint,
    transition_complaint_status,
)

router = APIRouter(prefix="/api/complaints", tags=["complaints"])
stations_router = APIRouter(prefix="/api/stations", tags=["stations"])


class ComplaintCreateRequest(BaseModel):
    text: str = Field(min_length=10, max_length=10000)
    city: str | None = Field(default=None, max_length=80)
    incident_at: int | None = Field(default=None, ge=0)

    @field_validator("text")
    @classmethod
    def validate_non_blank_text(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 10:
            raise ValueError("Complaint description must be at least 10 characters.")
        return cleaned


class StatusUpdateRequest(BaseModel):
    status: Literal["Filed", "Assigned", "Investigating", "Closed"]
    note: str | None = Field(default=None, max_length=500)


class AssignInvestigatorRequest(BaseModel):
    investigator_id: str = Field(min_length=2, max_length=64)
    note: str | None = Field(default=None, max_length=500)


@router.post("", status_code=status.HTTP_201_CREATED)
def submit_complaint(
    payload: ComplaintCreateRequest,
    current_user: AuthenticatedUser = Depends(require_citizen),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict:
    """Register a citizen complaint, classify it, route to a station, and assign an officer."""
    complaint = register_complaint(
        conn,
        citizen=current_user,
        text=payload.text,
        city=payload.city,
        incident_at=payload.incident_at,
    )
    return {"complaint": complaint}


@router.get("")
def list_complaints(
    status_filter: Literal["Filed", "Assigned", "Investigating", "Closed"] | None = Query(
        default=None, alias="status"
    ),
    priority: Literal["Low", "Medium", "High"] | None = Query(default=None),
    current_user: AuthenticatedUser = Depends(get_current_user),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict:
    """List complaints visible to the authenticated user based on their role."""
    items = list_complaints_for_user(
        conn,
        user=current_user,
        status_filter=status_filter,
        priority_filter=priority,
    )
    return {"complaints": items, "count": len(items)}


@router.get("/{complaint_id}")
def get_complaint(
    complaint_id: str,
    current_user: AuthenticatedUser = Depends(get_current_user),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict:
    """Fetch complaint details and full status history (RBAC enforced)."""
    complaint = get_complaint_detail(
        conn, user=current_user, complaint_id=complaint_id
    )
    return {"complaint": complaint}


@router.patch("/{complaint_id}/status")
def update_complaint_status(
    complaint_id: str,
    payload: StatusUpdateRequest,
    current_user: AuthenticatedUser = Depends(require_staff),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict:
    """Advance complaint status along valid workflow transitions."""
    complaint = transition_complaint_status(
        conn,
        actor=current_user,
        complaint_id=complaint_id,
        new_status=payload.status,
        note=payload.note,
    )
    return {"complaint": complaint}


@router.post("/{complaint_id}/assign")
def reassign_complaint(
    complaint_id: str,
    payload: AssignInvestigatorRequest,
    current_user: AuthenticatedUser = Depends(require_authorities),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict:
    """Assign or reassign a complaint to an investigator at its routed station."""
    complaint = assign_investigator(
        conn,
        actor=current_user,
        complaint_id=complaint_id,
        investigator_id=payload.investigator_id,
        note=payload.note,
    )
    return {"complaint": complaint}


@stations_router.get("")
def list_stations(
    _current_user: AuthenticatedUser = Depends(get_current_user),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict:
    """Return seeded police stations from SQLite."""
    rows = conn.execute(
        "SELECT id, name, city, lat, lng FROM stations ORDER BY id ASC"
    ).fetchall()
    return {"stations": [dict(r) for r in rows]}
