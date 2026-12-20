"""User management, password verification, citizen OTP challenges, and logout revocation."""

import sqlite3
import time
from typing import Any
import uuid

from fastapi import HTTPException, status

from app.config import Settings, get_settings
from app.security import (
    VALID_ROLES,
    generate_otp_code,
    hash_otp,
    hash_password,
    mask_mobile,
    verify_otp_digest,
    verify_password,
)
from app.services.audit_service import log_action


def _now_ms() -> int:
    return int(time.time() * 1000)


def _now_sec() -> int:
    return int(time.time())


def serialize_user(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    """Return safe public user fields (never including password_hash)."""
    return {
        "id": row["id"],
        "role": row["role"],
        "name": row["name"],
        "username": row["username"],
        "mobile_masked": mask_mobile(row["mobile"]),
        "station_id": row["station_id"],
    }


def create_user(
    conn: sqlite3.Connection,
    *,
    role: str,
    name: str,
    username: str | None = None,
    password: str | None = None,
    mobile: str | None = None,
    station_id: str | None = None,
    user_id: str | None = None,
) -> dict[str, Any]:
    """Create a user in SQLite with bcrypt-hashed credentials when applicable."""
    if role not in VALID_ROLES:
        raise ValueError(f"Unsupported role: {role}")

    if role in ("investigator", "authorities"):
        if not username or not password:
            raise ValueError("Staff accounts require both username and password.")
        pw_hash = hash_password(password)
    else:
        if not mobile:
            raise ValueError("Citizen accounts require a mobile number.")
        pw_hash = hash_password(password) if password else None

    if station_id:
        station = conn.execute(
            "SELECT id FROM stations WHERE id = ?", (station_id,)
        ).fetchone()
        if station is None:
            raise ValueError(f"Unknown station_id: {station_id}")

    uid = user_id or f"{role[:3].upper()}-{uuid.uuid4().hex[:8].upper()}"
    created_at = _now_ms()
    try:
        with conn:
            conn.execute(
                """
                INSERT INTO users (id, role, username, mobile, password_hash, name, station_id, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (uid, role, username, mobile, pw_hash, name, station_id, created_at),
            )
    except sqlite3.IntegrityError as exc:
        raise ValueError("A user with this username or mobile already exists.") from exc

    row = conn.execute(
        "SELECT id, role, username, mobile, name, station_id FROM users WHERE id = ?",
        (uid,),
    ).fetchone()
    return dict(row)


def authenticate_staff(
    conn: sqlite3.Connection, username: str, password: str, expected_role: str | None = None
) -> dict[str, Any]:
    """Authenticate an investigator or authority account using bcrypt."""
    row = conn.execute(
        """
        SELECT id, role, username, mobile, password_hash, name, station_id
        FROM users
        WHERE username = ?
        """,
        (username.strip(),),
    ).fetchone()

    if (
        row is None
        or row["role"] not in ("investigator", "authorities")
        or (expected_role is not None and row["role"] != expected_role)
        or not verify_password(password, row["password_hash"])
    ):
        log_action(
            conn,
            f"Failed staff login attempt for username '{username.strip()}'",
            actor=f"anonymous:{username.strip()}",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
        )

    user = dict(row)
    user.pop("password_hash", None)
    return user


def request_citizen_otp(
    conn: sqlite3.Connection, mobile: str, settings: Settings | None = None
) -> dict[str, Any]:
    """Create a hashed, time-limited OTP challenge for a 10-digit citizen mobile number."""
    cfg = settings or get_settings()
    otp_code = generate_otp_code()
    otp_hash = hash_otp(mobile, otp_code, cfg)
    now = _now_sec()
    expires_at = now + cfg.otp_expire_seconds
    challenge_id = f"OTP-{uuid.uuid4().hex[:10].upper()}"

    with conn:
        conn.execute(
            """
            INSERT INTO otp_challenges (id, mobile, otp_hash, expires_at, attempts, verified, created_at)
            VALUES (?, ?, ?, ?, 0, 0, ?)
            """,
            (challenge_id, mobile, otp_hash, expires_at, now),
        )

    log_action(
        conn,
        "Citizen OTP requested",
        actor=f"citizen:{mask_mobile(mobile)}",
        target_id=challenge_id,
    )

    response: dict[str, Any] = {
        "challenge_id": challenge_id,
        "expires_in_seconds": cfg.otp_expire_seconds,
        "message": "OTP challenge issued.",
    }
    if cfg.env.lower() == "development" and cfg.dev_show_otp:
        response["dev_otp"] = otp_code
    return response


def verify_citizen_otp(
    conn: sqlite3.Connection,
    mobile: str,
    otp: str,
    name: str | None = None,
    settings: Settings | None = None,
) -> dict[str, Any]:
    """Verify the latest active OTP challenge and load or create the citizen account."""
    cfg = settings or get_settings()
    challenge = conn.execute(
        """
        SELECT id, mobile, otp_hash, expires_at, attempts, verified
        FROM otp_challenges
        WHERE mobile = ? AND verified = 0
        ORDER BY created_at DESC, rowid DESC
        LIMIT 1
        """,
        (mobile,),
    ).fetchone()

    if challenge is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="No active OTP challenge found for this mobile number.",
        )

    if _now_sec() > challenge["expires_at"]:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="OTP has expired. Request a new code.",
        )

    if challenge["attempts"] >= cfg.otp_max_attempts:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Maximum OTP verification attempts exceeded. Request a new code.",
        )

    if not verify_otp_digest(mobile, otp, challenge["otp_hash"], cfg):
        with conn:
            conn.execute(
                "UPDATE otp_challenges SET attempts = attempts + 1 WHERE id = ?",
                (challenge["id"],),
            )
        log_action(
            conn,
            "Failed citizen OTP verification",
            actor=f"citizen:{mask_mobile(mobile)}",
            target_id=challenge["id"],
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect OTP.",
        )

    with conn:
        conn.execute(
            "UPDATE otp_challenges SET verified = 1 WHERE id = ?",
            (challenge["id"],),
        )

    user_row = conn.execute(
        "SELECT id, role, username, mobile, name, station_id FROM users WHERE mobile = ?",
        (mobile,),
    ).fetchone()
    if user_row is None:
        citizen_name = (name or "").strip() or f"Citizen {mobile[-4:]}"
        user = create_user(conn, role="citizen", name=citizen_name, mobile=mobile)
    else:
        user = dict(user_row)
    return user


def revoke_token(conn: sqlite3.Connection, jti: str, expires_at: int) -> None:
    """Persist a revoked JWT ID until its natural expiry."""
    now = _now_sec()
    with conn:
        conn.execute("DELETE FROM revoked_tokens WHERE expires_at < ?", (now,))
        conn.execute(
            "INSERT OR IGNORE INTO revoked_tokens (jti, expires_at) VALUES (?, ?)",
            (jti, expires_at),
        )
