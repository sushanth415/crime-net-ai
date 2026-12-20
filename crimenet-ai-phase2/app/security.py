"""Password hashing (bcrypt), JWT handling, and role-based access control."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hmac
import hashlib
import secrets
import sqlite3
from typing import Any
import uuid

import bcrypt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import jwt

from app.config import Settings, get_settings
from app.database import get_db

VALID_ROLES = ("citizen", "investigator", "authorities")
_bearer_scheme = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class AuthenticatedUser:
    """Authenticated principal extracted from a validated JWT and SQLite user row."""

    id: str
    role: str
    name: str
    username: str | None
    mobile: str | None
    station_id: str | None
    jti: str
    exp: int


def ensure_safe_secret(settings: Settings) -> None:
    """Reject placeholder or weak secrets when running in production mode."""
    if settings.env.lower() == "production":
        if (
            settings.secret_key == "change-me-to-a-long-random-secret"
            or len(settings.secret_key) < 32
        ):
            raise RuntimeError(
                "CRIMENET_SECRET_KEY must be set to a strong >=32-char secret in production."
            )


def hash_password(password: str) -> str:
    """Hash a plaintext password using bcrypt with a fresh random salt."""
    if not password or len(password) < 6:
        raise ValueError("Password must be at least 6 characters long.")
    hashed = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())
    return hashed.decode("utf-8")


def verify_password(password: str, password_hash: str | None) -> bool:
    """Verify a plaintext password against a stored bcrypt hash in constant time."""
    if not password or not password_hash:
        return False
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))
    except ValueError:
        return False


def generate_otp_code() -> str:
    """Generate a cryptographically random 6-digit numeric OTP."""
    return f"{secrets.randbelow(1_000_000):06d}"


def hash_otp(mobile: str, otp: str, settings: Settings | None = None) -> str:
    """Compute a keyed HMAC-SHA256 digest of an OTP bound to the mobile number."""
    cfg = settings or get_settings()
    message = f"{mobile}:{otp}".encode("utf-8")
    return hmac.new(cfg.secret_key.encode("utf-8"), message, hashlib.sha256).hexdigest()


def verify_otp_digest(
    mobile: str, otp: str, expected_hash: str, settings: Settings | None = None
) -> bool:
    """Compare a submitted OTP against its stored HMAC digest in constant time."""
    candidate = hash_otp(mobile, otp, settings)
    return hmac.compare_digest(candidate, expected_hash)


def mask_mobile(mobile: str | None) -> str | None:
    """Mask a 10-digit mobile number for safe display in API payloads and logs."""
    if not mobile:
        return None
    if len(mobile) <= 6:
        return "***"
    return f"{mobile[:3]}****{mobile[-3:]}"


def create_access_token(
    user: dict[str, Any], settings: Settings | None = None
) -> tuple[str, dict[str, Any]]:
    """Create a signed JWT for an authenticated user and return (token, claims)."""
    cfg = settings or get_settings()
    ensure_safe_secret(cfg)
    now = datetime.now(timezone.utc)
    exp_dt = now + timedelta(minutes=cfg.jwt_expire_minutes)
    jti = str(uuid.uuid4())
    claims: dict[str, Any] = {
        "sub": user["id"],
        "role": user["role"],
        "name": user["name"],
        "station_id": user.get("station_id"),
        "jti": jti,
        "iat": int(now.timestamp()),
        "exp": int(exp_dt.timestamp()),
    }
    token = jwt.encode(claims, cfg.secret_key, algorithm=cfg.jwt_algorithm)
    return token, claims


def decode_access_token(token: str, settings: Settings | None = None) -> dict[str, Any]:
    """Decode and validate a JWT signature, expiry, and required claims."""
    cfg = settings or get_settings()
    ensure_safe_secret(cfg)
    try:
        payload = jwt.decode(
            token,
            cfg.secret_key,
            algorithms=[cfg.jwt_algorithm],
            options={"require": ["sub", "role", "jti", "exp"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication token has expired.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc
    except jwt.InvalidTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication token.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    if payload.get("role") not in VALID_ROLES:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token role claim.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return payload


def extract_raw_token(
    request: Request,
    bearer: HTTPAuthorizationCredentials | None,
    settings: Settings | None = None,
) -> str | None:
    """Read JWT from Authorization Bearer header first, falling back to HttpOnly cookie."""
    if bearer and bearer.scheme.lower() == "bearer" and bearer.credentials:
        return bearer.credentials
    cfg = settings or get_settings()
    return request.cookies.get(cfg.cookie_name)


def get_current_user(
    request: Request,
    bearer: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
    conn: sqlite3.Connection = Depends(get_db),
) -> AuthenticatedUser:
    """Authenticate the current request via JWT and verify user/revocation state in SQLite."""
    settings = get_settings()
    raw_token = extract_raw_token(request, bearer, settings)
    if not raw_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials were not provided.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    payload = decode_access_token(raw_token, settings)
    jti = str(payload["jti"])
    revoked = conn.execute(
        "SELECT 1 FROM revoked_tokens WHERE jti = ?", (jti,)
    ).fetchone()
    if revoked is not None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication token has been revoked.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    row = conn.execute(
        "SELECT id, role, username, mobile, name, station_id FROM users WHERE id = ?",
        (payload["sub"],),
    ).fetchone()
    if row is None or row["role"] != payload["role"]:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account is no longer valid.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return AuthenticatedUser(
        id=row["id"],
        role=row["role"],
        name=row["name"],
        username=row["username"],
        mobile=row["mobile"],
        station_id=row["station_id"],
        jti=jti,
        exp=int(payload["exp"]),
    )


def require_roles(*allowed_roles: str) -> Callable[..., AuthenticatedUser]:
    """Build a FastAPI dependency that enforces one of the allowed RBAC roles (403 otherwise)."""
    invalid = set(allowed_roles) - set(VALID_ROLES)
    if invalid:
        raise ValueError(f"Unknown role(s) in require_roles: {sorted(invalid)}")

    def _dependency(
        current_user: AuthenticatedUser = Depends(get_current_user),
    ) -> AuthenticatedUser:
        if current_user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access forbidden: insufficient role privileges.",
            )
        return current_user

    return _dependency


require_citizen = require_roles("citizen")
require_investigator = require_roles("investigator")
require_authorities = require_roles("authorities")
require_staff = require_roles("investigator", "authorities")
