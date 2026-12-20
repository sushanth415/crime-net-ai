"""User notification listing and read-state routes."""

import sqlite3

from fastapi import APIRouter, Depends, Query

from app.database import get_db
from app.security import AuthenticatedUser, get_current_user, mask_mobile
from app.services.notification_service import (
    list_user_notifications,
    mark_all_notifications_read,
    mark_notification_read,
)

router = APIRouter(prefix="/api/notifications", tags=["notifications"])


def _actor_label(user: AuthenticatedUser) -> str:
    ident = user.username or mask_mobile(user.mobile) or user.id
    return f"{user.role}:{ident}"


@router.get("")
def get_notifications(
    unread_only: bool = Query(default=False),
    current_user: AuthenticatedUser = Depends(get_current_user),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict:
    """Return notifications belonging solely to the authenticated user."""
    items = list_user_notifications(conn, current_user.id, unread_only=unread_only)
    unread_count = sum(1 for item in items if not item["is_read"]) if not unread_only else len(items)
    return {
        "notifications": items,
        "count": len(items),
        "unread_count": unread_count,
    }


@router.patch("/{notification_id}/read")
def read_notification(
    notification_id: int,
    current_user: AuthenticatedUser = Depends(get_current_user),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict:
    """Mark one of the current user's notifications as read (403 if owned by someone else)."""
    notification = mark_notification_read(
        conn,
        user_id=current_user.id,
        notification_id=notification_id,
        actor_label=_actor_label(current_user),
    )
    return {"notification": notification}


@router.post("/read-all")
def read_all_notifications(
    current_user: AuthenticatedUser = Depends(get_current_user),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict:
    """Mark all of the current user's unread notifications as read."""
    updated = mark_all_notifications_read(
        conn,
        user_id=current_user.id,
        actor_label=_actor_label(current_user),
    )
    return {"updated": updated}
