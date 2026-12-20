"""Environment and application configuration for CrimeNet AI Phase 2."""

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    """Application settings loaded from environment variables or `.env`."""

    app_name: str = "CrimeNet AI Phase 2"
    app_version: str = "2.0.0-alpha"
    env: str = "development"
    secret_key: str = "change-me-to-a-long-random-secret"
    db_path: str = "data/crimenet.db"
    upload_dir: str = "data/uploads"
    max_upload_mb: int = 25
    dev_show_otp: bool = True
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 480
    otp_expire_seconds: int = 300
    otp_max_attempts: int = 5
    cookie_name: str = "crimenet_access_token"

    model_config = SettingsConfigDict(
        env_prefix="CRIMENET_",
        env_file=str(BASE_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    def resolved_db_path(self) -> Path:
        """Return an absolute path for the SQLite database file."""
        path = Path(self.db_path)
        return path if path.is_absolute() else (BASE_DIR / path).resolve()

    def resolved_upload_dir(self) -> Path:
        """Return an absolute path for uploaded evidence storage."""
        path = Path(self.upload_dir)
        return path if path.is_absolute() else (BASE_DIR / path).resolve()


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached settings instance."""
    return Settings()
