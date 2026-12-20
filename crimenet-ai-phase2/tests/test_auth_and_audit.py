"""Automated tests for bcrypt auth, JWT sessions, RBAC (403), and SHA-256 audit chain."""

import os
from pathlib import Path
import shutil
import tempfile
import unittest

from fastapi.testclient import TestClient

from app.config import Settings, get_settings
from app.database import get_connection, init_db
from app.main import create_app
from app.security import ensure_safe_secret
from app.services.auth_service import create_user


class AuthRbacAndAuditTests(unittest.TestCase):
    """Verify Stage 2 authentication, role restrictions, and tamper-evident audit logging."""

    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp(prefix="crimenet_stage2_test_"))
        self.db_path = self.temp_dir / "stage2.db"
        self.upload_dir = self.temp_dir / "uploads"
        self._env_keys = (
            "CRIMENET_ENV",
            "CRIMENET_SECRET_KEY",
            "CRIMENET_DB_PATH",
            "CRIMENET_UPLOAD_DIR",
            "CRIMENET_DEV_SHOW_OTP",
            "CRIMENET_OTP_MAX_ATTEMPTS",
        )
        self._prev_env = {k: os.environ.get(k) for k in self._env_keys}

        os.environ["CRIMENET_ENV"] = "development"
        os.environ["CRIMENET_SECRET_KEY"] = "test-only-random-secret-key-at-least-32-chars"
        os.environ["CRIMENET_DB_PATH"] = str(self.db_path)
        os.environ["CRIMENET_UPLOAD_DIR"] = str(self.upload_dir)
        os.environ["CRIMENET_DEV_SHOW_OTP"] = "true"
        os.environ["CRIMENET_OTP_MAX_ATTEMPTS"] = "3"
        get_settings.cache_clear()

        init_db()
        conn = get_connection()
        try:
            self.inv_password = "InvSecret#2026"
            self.auth_password = "AuthSecret#2026"
            create_user(
                conn,
                user_id="INV-TEST-1",
                role="investigator",
                name="Insp. Test Menon",
                username="test.menon",
                password=self.inv_password,
                station_id="ST-MUM-01",
            )
            create_user(
                conn,
                user_id="AUTH-TEST-1",
                role="authorities",
                name="DCP Test Babu",
                username="test.babu",
                password=self.auth_password,
            )
        finally:
            conn.close()

        self.client_cm = TestClient(create_app())
        self.client = self.client_cm.__enter__()

    def tearDown(self) -> None:
        self.client_cm.__exit__(None, None, None)
        for key, prev in self._prev_env.items():
            if prev is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = prev
        get_settings.cache_clear()
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def _login_staff(self, username: str, password: str) -> str:
        res = self.client.post(
            "/api/auth/login", json={"username": username, "password": password}
        )
        self.assertEqual(res.status_code, 200)
        return res.json()["access_token"]

    def _login_citizen(self, mobile: str = "9876543210") -> str:
        req = self.client.post("/api/auth/citizen/otp/request", json={"mobile": mobile})
        self.assertEqual(req.status_code, 200)
        otp = req.json()["dev_otp"]
        ver = self.client.post(
            "/api/auth/citizen/otp/verify", json={"mobile": mobile, "otp": otp}
        )
        self.assertEqual(ver.status_code, 200)
        return ver.json()["access_token"]

    def test_passwords_are_bcrypt_hashed_and_secrets_never_exposed(self) -> None:
        conn = get_connection()
        try:
            row = conn.execute(
                "SELECT password_hash FROM users WHERE username = ?", ("test.menon",)
            ).fetchone()
        finally:
            conn.close()

        self.assertIsNotNone(row)
        pw_hash = row["password_hash"]
        self.assertNotEqual(pw_hash, self.inv_password)
        self.assertTrue(pw_hash.startswith("$2"))

        res = self.client.post(
            "/api/auth/login",
            json={"username": "test.menon", "password": self.inv_password},
        )
        self.assertEqual(res.status_code, 200)
        body_text = res.text
        self.assertNotIn("password_hash", body_text)
        self.assertNotIn(self.inv_password, body_text)
        self.assertNotIn(os.environ["CRIMENET_SECRET_KEY"], body_text)

    def test_invalid_credentials_and_unauthenticated_access(self) -> None:
        bad_pw = self.client.post(
            "/api/auth/login",
            json={"username": "test.menon", "password": "wrong-password"},
        )
        self.assertEqual(bad_pw.status_code, 401)

        wrong_role = self.client.post(
            "/api/auth/login",
            json={
                "username": "test.menon",
                "password": self.inv_password,
                "role": "authorities",
            },
        )
        self.assertEqual(wrong_role.status_code, 401)

        unauth_me = self.client.get("/api/auth/me")
        self.assertEqual(unauth_me.status_code, 401)

        unauth_audit = self.client.get("/api/audit")
        self.assertEqual(unauth_audit.status_code, 401)

    def test_citizen_otp_validation_and_attempt_limit(self) -> None:
        mobile = "9123456789"
        req = self.client.post("/api/auth/citizen/otp/request", json={"mobile": mobile})
        self.assertEqual(req.status_code, 200)
        correct_otp = req.json()["dev_otp"]
        wrong_otp = "000000" if correct_otp != "000000" else "111111"

        for _ in range(3):
            fail = self.client.post(
                "/api/auth/citizen/otp/verify", json={"mobile": mobile, "otp": wrong_otp}
            )
            self.assertEqual(fail.status_code, 401)

        locked = self.client.post(
            "/api/auth/citizen/otp/verify", json={"mobile": mobile, "otp": correct_otp}
        )
        self.assertEqual(locked.status_code, 429)

    def test_logout_revokes_jwt_token(self) -> None:
        token = self._login_staff("test.menon", self.inv_password)
        headers = {"Authorization": f"Bearer {token}"}

        me_before = self.client.get("/api/auth/me", headers=headers)
        self.assertEqual(me_before.status_code, 200)
        self.assertEqual(me_before.json()["role"], "investigator")

        out = self.client.post("/api/auth/logout", headers=headers)
        self.assertEqual(out.status_code, 200)

        me_after = self.client.get("/api/auth/me", headers=headers)
        self.assertEqual(me_after.status_code, 401)

    def test_role_based_authorization_returns_403_for_forbidden_roles(self) -> None:
        citizen_token = self._login_citizen()
        inv_token = self._login_staff("test.menon", self.inv_password)
        auth_token = self._login_staff("test.babu", self.auth_password)

        c_headers = {"Authorization": f"Bearer {citizen_token}"}
        i_headers = {"Authorization": f"Bearer {inv_token}"}
        a_headers = {"Authorization": f"Bearer {auth_token}"}

        # Citizen allowed on citizen profile, forbidden (403) on staff/authority routes
        self.assertEqual(
            self.client.get("/api/auth/citizen/profile", headers=c_headers).status_code,
            200,
        )
        self.assertEqual(
            self.client.get("/api/audit", headers=c_headers).status_code, 403
        )
        self.assertEqual(
            self.client.get("/api/audit/verify", headers=c_headers).status_code, 403
        )
        self.assertEqual(
            self.client.get("/api/auth/investigator/status", headers=c_headers).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(
                "/api/auth/users",
                headers=c_headers,
                json={"role": "citizen", "name": "X", "mobile": "9000000001"},
            ).status_code,
            403,
        )

        # Investigator allowed on audit & investigator route, forbidden (403) on citizen & user provisioning
        self.assertEqual(
            self.client.get("/api/auth/investigator/status", headers=i_headers).status_code,
            200,
        )
        self.assertEqual(
            self.client.get("/api/audit", headers=i_headers).status_code, 200
        )
        self.assertEqual(
            self.client.get("/api/auth/citizen/profile", headers=i_headers).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(
                "/api/auth/users",
                headers=i_headers,
                json={
                    "role": "investigator",
                    "name": "New Inv",
                    "username": "new.inv",
                    "password": "Password#123",
                    "station_id": "ST-PUN-01",
                },
            ).status_code,
            403,
        )

        # Authorities allowed on user provisioning & audit, forbidden (403) on citizen & investigator-only route
        self.assertEqual(
            self.client.get("/api/auth/citizen/profile", headers=a_headers).status_code,
            403,
        )
        self.assertEqual(
            self.client.get("/api/auth/investigator/status", headers=a_headers).status_code,
            403,
        )
        created = self.client.post(
            "/api/auth/users",
            headers=a_headers,
            json={
                "role": "investigator",
                "name": "Insp. Kavya Reddy",
                "username": "kavya.reddy",
                "password": "KavyaPass#2026",
                "station_id": "ST-PUN-01",
            },
        )
        self.assertEqual(created.status_code, 201)

    def test_audit_hash_chain_and_tamper_detection(self) -> None:
        self._login_citizen("9988776655")
        auth_token = self._login_staff("test.babu", self.auth_password)
        headers = {"Authorization": f"Bearer {auth_token}"}

        logs_res = self.client.get("/api/audit", headers=headers)
        self.assertEqual(logs_res.status_code, 200)
        entries = logs_res.json()["entries"]
        self.assertGreaterEqual(len(entries), 3)
        self.assertEqual(entries[-1]["prev_hash"], "GENESIS")

        verify_ok = self.client.get("/api/audit/verify", headers=headers)
        self.assertEqual(verify_ok.status_code, 200)
        self.assertTrue(verify_ok.json()["valid"])
        self.assertIsNone(verify_ok.json()["broken_at_seq"])

        # Simulate tampering with entry #2 directly in SQLite
        conn = get_connection()
        try:
            with conn:
                conn.execute(
                    "UPDATE audit_logs SET action = 'FORGED ACTION' WHERE seq = 2"
                )
        finally:
            conn.close()

        verify_bad = self.client.get("/api/audit/verify", headers=headers)
        self.assertEqual(verify_bad.status_code, 200)
        self.assertFalse(verify_bad.json()["valid"])
        self.assertEqual(verify_bad.json()["broken_at_seq"], 2)

    def test_production_mode_rejects_default_secret(self) -> None:
        prod_settings = Settings(
            env="production", secret_key="change-me-to-a-long-random-secret"
        )
        with self.assertRaises(RuntimeError):
            ensure_safe_secret(prod_settings)


if __name__ == "__main__":
    unittest.main()
