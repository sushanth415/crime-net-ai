"""FastAPI application entry point for CrimeNet AI Phase 2."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
import sqlite3
from typing import Any

from fastapi import FastAPI, status
from fastapi.responses import JSONResponse

from app.config import get_settings
from app.database import check_db_health, init_db
from app.routers import audit, auth, complaints, evidence, notes, notifications
from app.security import ensure_safe_secret


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Validate security configuration and initialize SQLite schema on startup."""
    ensure_safe_secret(get_settings())
    init_db()
    yield


def create_app() -> FastAPI:
    """Construct and configure the FastAPI application instance."""
    settings = get_settings()
    application = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        lifespan=lifespan,
    )
    application.include_router(auth.router)
    application.include_router(audit.router)
    application.include_router(complaints.router)
    application.include_router(complaints.stations_router)
    application.include_router(notifications.router)
    application.include_router(evidence.router)
    application.include_router(notes.notes_router)
    application.include_router(notes.tasks_router)

    @application.get("/health", tags=["system"])
    def health_check() -> JSONResponse:
        """Report service and SQLite database readiness."""
        current = get_settings()
        try:
            db_info: dict[str, Any] = check_db_health()
        except sqlite3.Error as exc:
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={
                    "status": "degraded",
                    "service": current.app_name,
                    "version": current.app_version,
                    "environment": current.env,
                    "database": {"status": "error", "detail": str(exc)},
                },
            )
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={
                "status": "ok",
                "service": current.app_name,
                "version": current.app_version,
                "environment": current.env,
                "database": db_info,
            },
        )

    return application


app = create_app()
