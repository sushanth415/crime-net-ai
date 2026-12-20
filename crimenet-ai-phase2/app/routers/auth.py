"""Authentication, user provisioning, and role-protected identity routes."""

import sqlite3
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import BaseModel, Field

from app.config import get_settings
from app.database import get_db
from app.security import (
    AuthenticatedUser,
    create_access_token,
    get_current_user,
    mask_mobile,
    require_authorities,
    require_citizen,
    require_investigator,
)
from app.services.audit_service import log_action
from app.services.auth_service import (
    authenticate_staff,
    create_user,
    request_citizen_otp,
    revoke_token,
    serialize_user,
    verify_citizen_otp,
)

router = APIRouter(prefix="/api/auth", tags=["auth"])


class StaffLoginRequest(BaseModel):
    username: str = Field(min_length=2, max_length=64)
    password: str = Field(min_length=1, max_length=128)
    role: Literal["investigator", "authorities"] | None = None


class CitizenOtpRequest(BaseModel):
    mobile: str = Field(pattern=r"^\d{10}$")


class CitizenOtpVerifyRequest(BaseModel):
    mobile: str = Field(pattern=r"^\d{10}$")
    otp: str = Field(pattern=r"^\d{6}$")
    name: str | None = Field(default=None, max_length=80)


class CreateUserRequest(BaseModel):
    role: Literal["citizen", "investigator", "authorities"]
    name: str = Field(min_length=2, max_length=80)
    username: str | None = Field(default=None, min_length=2, max_length=64)
    password: str | None = Field(default=None, min_length=6, max_length=128)
    mobile: str | None = Field(default=None, pattern=r"^\d{10}$")
    station_id: str | None = Field(default=None, max_length=32)


def _set_auth_cookie(response: Response, token: str) -> None:
    settings = get_settings()
    response.set_cookie(
        key=settings.cookie_name,
        value=token,
        httponly=True,
        samesite="lax",
        secure=settings.env.lower() == "production",
        max_age=settings.jwt_expire_minutes * 60,
        path="/",
    )


def _actor_label(user: dict | AuthenticatedUser) -> str:
    role = user["role"] if isinstance(user, dict) else user.role
    ident = (
        user.get("username") or mask_mobile(user.get("mobile")) or user["id"]
        if isinstance(user, dict)
        else user.username or mask_mobile(user.mobile) or user.id
    )
    return f"{role}:{ident}"


@router.post("/login")
def staff_login(
    payload: StaffLoginRequest,
    response: Response,
    conn: sqlite3.Connection = Depends(get_db),
) -> dict:
    """Authenticate an investigator or authority user and issue a JWT."""
    user = authenticate_staff(
        conn, payload.username, payload.password, expected_role=payload.role
    )
    token, _claims = create_access_token(user)
    _set_auth_cookie(response, token)
    log_action(conn, f"Staff login succeeded ({user['role']})", actor=_actor_label(user))
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": serialize_user(user),
    }


@router.post("/citizen/otp/request")
def citizen_request_otp(
    payload: CitizenOtpRequest,
    conn: sqlite3.Connection = Depends(get_db),
) -> dict:
    """Issue a time-limited, HMAC-hashed OTP challenge for a citizen mobile number."""
    return request_citizen_otp(conn, payload.mobile)


@router.post("/citizen/otp/verify")
def citizen_verify_otp(
    payload: CitizenOtpVerifyRequest,
    response: Response,
    conn: sqlite3.Connection = Depends(get_db),
) -> dict:
    """Verify citizen OTP and issue a citizen-scoped JWT."""
    user = verify_citizen_otp(conn, payload.mobile, payload.otp, name=payload.name)
    token, _claims = create_access_token(user)
    _set_auth_cookie(response, token)
    log_action(conn, "Citizen logged in via OTP", actor=_actor_label(user))
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": serialize_user(user),
    }


@router.post("/logout")
def logout(
    response: Response,
    current_user: AuthenticatedUser = Depends(get_current_user),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict:
    """Revoke the current JWT and clear the session cookie."""
    settings = get_settings()
    revoke_token(conn, current_user.jti, current_user.exp)
    response.delete_cookie(key=settings.cookie_name, path="/")
    log_action(conn, f"User logged out ({current_user.role})", actor=_actor_label(current_user))
    return {"status": "logged_out"}


@router.get("/me")
def read_current_user(
    current_user: AuthenticatedUser = Depends(get_current_user),
) -> dict:
    """Return the authenticated user's profile."""
    return {
        "id": current_user.id,
        "role": current_user.role,
        "name": current_user.name,
        "username": current_user.username,
        "mobile_masked": mask_mobile(current_user.mobile),
        "station_id": current_user.station_id,
    }


@router.post("/users", status_code=status.HTTP_201_CREATED)
def provision_user(
    payload: CreateUserRequest,
    current_user: AuthenticatedUser = Depends(require_authorities),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict:
    """Create a new user account (authorities role required)."""
    try:
        user = create_user(
            conn,
            role=payload.role,
            name=payload.name,
            username=payload.username,
            password=payload.password,
            mobile=payload.mobile,
            station_id=payload.station_id,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
        ) from exc

    log_action(
        conn,
        f"Provisioned {user['role']} user {user['id']}",
        actor=_actor_label(current_user),
        target_id=user["id"],
    )
    return {"user": serialize_user(user)}


@router.get("/citizen/profile")
def citizen_profile(
    current_user: AuthenticatedUser = Depends(require_citizen),
) -> dict:
    """Return citizen-only identity summary (403 for investigator/authorities)."""
    return {
        "id": current_user.id,
        "role": current_user.role,
        "name": current_user.name,
        "mobile_masked": mask_mobile(current_user.mobile),
        "verified": True,
    }


@router.get("/investigator/status")
def investigator_status(
    current_user: AuthenticatedUser = Depends(require_investigator),
) -> dict:
    """Return investigator-only identity summary (403 for citizen/authorities)."""
    return {
        "id": current_user.id,
        "role": current_user.role,
        "name": current_user.name,
        "station_id": current_user.station_id,
    }
