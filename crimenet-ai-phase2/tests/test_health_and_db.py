"""Automated tests for environment configuration, SQLite init, and /health."""

import os
from pathlib import Path
import shutil
import tempfile
import unittest

from fastapi.testclient import TestClient

from app.config import get_settings
from app.database import SEED_STATIONS, get_connection, init_db
from app.main import create_app


class HealthAndDatabaseTests(unittest.TestCase):
    """Verify SQLite initialization, environment overrides, and FastAPI /health."""

    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp(prefix="crimenet_phase2_test_"))
        self.db_path = self.temp_dir / "test_crimenet.db"
        self.upload_dir = self.temp_dir / "uploads"
        self._prev_env = {
            k: os.environ.get(k)
            for k in ("CRIMENET_ENV", "CRIMENET_DB_PATH", "CRIMENET_UPLOAD_DIR")
        }
        os.environ["CRIMENET_ENV"] = "test"
        os.environ["CRIMENET_DB_PATH"] = str(self.db_path)
        os.environ["CRIMENET_UPLOAD_DIR"] = str(self.upload_dir)
        get_settings.cache_clear()

    def tearDown(self) -> None:
        for key, prev in self._prev_env.items():
            if prev is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = prev
        get_settings.cache_clear()
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_environment_configuration_overrides(self) -> None:
        settings = get_settings()
        self.assertEqual(settings.env, "test")
        self.assertEqual(settings.resolved_db_path(), self.db_path)
        self.assertEqual(settings.resolved_upload_dir(), self.upload_dir)

    def test_sqlite_init_is_idempotent_and_seeds_stations(self) -> None:
        tables_first = init_db()
        tables_second = init_db()

        self.assertTrue(self.db_path.exists())
        self.assertTrue(self.upload_dir.exists())
        self.assertEqual(tables_first, tables_second)

        expected_tables = {
            "audit_logs",
            "complaints",
            "entities",
            "entity_links",
            "evidence",
            "evidence_custody",
            "geocode_cache",
            "investigation_notes",
            "investigation_tasks",
            "notifications",
            "otp_challenges",
            "stations",
            "status_history",
            "users",
        }
        self.assertTrue(expected_tables.issubset(set(tables_first)))

        conn = get_connection()
        try:
            fk_enabled = conn.execute("PRAGMA foreign_keys").fetchone()[0]
            station_count = conn.execute("SELECT COUNT(*) FROM stations").fetchone()[0]
        finally:
            conn.close()

        self.assertEqual(fk_enabled, 1)
        self.assertEqual(station_count, len(SEED_STATIONS))

    def test_health_endpoint_initializes_db_and_returns_ok(self) -> None:
        app = create_app()
        with TestClient(app) as client:
            response = client.get("/health")

        self.assertEqual(response.status_code, 200)
        payload = response.json()
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["environment"], "test")
        self.assertEqual(payload["database"]["status"], "ok")
        self.assertEqual(payload["database"]["engine"], "sqlite")
        self.assertEqual(payload["database"]["station_count"], len(SEED_STATIONS))
        self.assertGreaterEqual(payload["database"]["table_count"], 14)


if __name__ == "__main__":
    unittest.main()
