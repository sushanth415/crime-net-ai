"""Private investigator notes and per-complaint task checklist routes."""

import sqlite3
from typing import Literal

from fastapi import APIRouter, Depends, Query, status
from pydantic import BaseModel, Field, field_validator

from app.database import get_db
from app.security import AuthenticatedUser, require_investigator
from app.services.notes_service import (
    create_note,
    create_task,
    delete_note,
    delete_task,
    get_note,
    list_notes,
    list_tasks,
    update_note,
    update_task,
)

notes_router = APIRouter(prefix="/api/notes", tags=["notes"])
tasks_router = APIRouter(tags=["tasks"])


class NoteCreateRequest(BaseModel):
    title: str = Field(min_length=1, max_length=150)
    text: str = Field(min_length=1, max_length=10000)
    priority: Literal["Low", "Medium", "High"] = "Medium"
    tags: list[str] = Field(default_factory=list, max_length=15)
    case_id: str | None = Field(default=None, max_length=64)

    @field_validator("title", "text")
    @classmethod
    def require_non_blank(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Field cannot be blank.")
        return cleaned


class NoteUpdateRequest(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=150)
    text: str | None = Field(default=None, min_length=1, max_length=10000)
    priority: Literal["Low", "Medium", "High"] | None = None
    tags: list[str] | None = Field(default=None, max_length=15)
    case_id: str | None = Field(default=None, max_length=64)

    @field_validator("title", "text")
    @classmethod
    def require_non_blank_optional(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Field cannot be blank.")
        return cleaned


class TaskCreateRequest(BaseModel):
    text: str = Field(min_length=2, max_length=500)

    @field_validator("text")
    @classmethod
    def require_non_blank_task(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 2:
            raise ValueError("Task text must be at least 2 characters.")
        return cleaned


class TaskUpdateRequest(BaseModel):
    done: bool | None = None
    text: str | None = Field(default=None, min_length=2, max_length=500)

    @field_validator("text")
    @classmethod
    def require_non_blank_task_optional(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if len(cleaned) < 2:
            raise ValueError("Task text must be at least 2 characters.")
        return cleaned


@notes_router.post("", status_code=status.HTTP_201_CREATED)
def create_investigator_note(
    payload: NoteCreateRequest,
    current_user: AuthenticatedUser = Depends(require_investigator),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict:
    """Create a private note strictly owned by the authenticated investigator."""
    note = create_note(
        conn,
        investigator=current_user,
        title=payload.title,
        text=payload.text,
        priority=payload.priority,
        tags=payload.tags,
        case_id=payload.case_id,
    )
    return {"note": note}


@notes_router.get("")
def list_investigator_notes(
    case_id: str | None = Query(default=None),
    current_user: AuthenticatedUser = Depends(require_investigator),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict:
    """List private notes belonging only to the authenticated investigator."""
    notes = list_notes(conn, investigator=current_user, case_id=case_id)
    return {"notes": notes, "count": len(notes)}


@notes_router.get("/{note_id}")
def read_investigator_note(
    note_id: str,
    current_user: AuthenticatedUser = Depends(require_investigator),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict:
    """Fetch a single private note owned by the authenticated investigator."""
    return {"note": get_note(conn, note_id=note_id, investigator=current_user)}


@notes_router.patch("/{note_id}")
def patch_investigator_note(
    note_id: str,
    payload: NoteUpdateRequest,
    current_user: AuthenticatedUser = Depends(require_investigator),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict:
    """Update a private note owned by the authenticated investigator."""
    note = update_note(
        conn,
        note_id=note_id,
        investigator=current_user,
        title=payload.title,
        text=payload.text,
        priority=payload.priority,
        tags=payload.tags,
        case_id=payload.case_id,
        update_case_id="case_id" in payload.model_fields_set,
    )
    return {"note": note}


@notes_router.delete("/{note_id}")
def remove_investigator_note(
    note_id: str,
    current_user: AuthenticatedUser = Depends(require_investigator),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict:
    """Delete a private note owned by the authenticated investigator."""
    delete_note(conn, note_id=note_id, investigator=current_user)
    return {"status": "deleted", "id": note_id}


@tasks_router.post(
    "/api/complaints/{complaint_id}/tasks",
    status_code=status.HTTP_201_CREATED,
)
def create_complaint_task(
    complaint_id: str,
    payload: TaskCreateRequest,
    current_user: AuthenticatedUser = Depends(require_investigator),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict:
    """Add an investigation task to an assigned complaint."""
    task = create_task(
        conn, complaint_id=complaint_id, investigator=current_user, text=payload.text
    )
    return {"task": task}


@tasks_router.get("/api/complaints/{complaint_id}/tasks")
def list_complaint_tasks(
    complaint_id: str,
    current_user: AuthenticatedUser = Depends(require_investigator),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict:
    """List tasks for an assigned complaint."""
    tasks = list_tasks(conn, complaint_id=complaint_id, investigator=current_user)
    return {"tasks": tasks, "count": len(tasks)}


@tasks_router.patch("/api/tasks/{task_id}")
def patch_complaint_task(
    task_id: str,
    payload: TaskUpdateRequest,
    current_user: AuthenticatedUser = Depends(require_investigator),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict:
    """Update task completion status or text."""
    task = update_task(
        conn,
        task_id=task_id,
        investigator=current_user,
        done=payload.done,
        text=payload.text,
    )
    return {"task": task}


@tasks_router.delete("/api/tasks/{task_id}")
def remove_complaint_task(
    task_id: str,
    current_user: AuthenticatedUser = Depends(require_investigator),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict:
    """Delete an investigation task owned by the assigned investigator."""
    delete_task(conn, task_id=task_id, investigator=current_user)
    return {"status": "deleted", "id": task_id}
