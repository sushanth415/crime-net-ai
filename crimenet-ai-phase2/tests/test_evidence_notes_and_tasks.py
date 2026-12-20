"""Automated tests for Stage 4: evidence upload, integrity, metadata, custody, notes, and tasks."""

import hashlib
from io import BytesIO
import os
from pathlib import Path
import shutil
import tempfile
import unittest

from fastapi.testclient import TestClient
from PIL import Image

from app.config import get_settings
from app.database import get_connection, init_db
from app.main import create_app
from app.services.auth_service import create_user


def _make_png_bytes(*, with_exif: bool = False) -> bytes:
    img = Image.new("RGB", (32, 24), color=(40, 80, 120))
    buf = BytesIO()
    if with_exif:
        exif = img.getexif()
        exif[0x010F] = "TestCam"      # Make
        exif[0x0131] = "UnitTestApp"  # Software
        img.save(buf, format="PNG", exif=exif)
    else:
        img.save(buf, format="PNG")
    return buf.getvalue()


class EvidenceNotesAndTasksTests(unittest.TestCase):
    """Verify Stage 4 evidence handling, integrity, custody, private notes, and tasks."""

    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp(prefix="crimenet_stage4_test_"))
        self.db_path = self.temp_dir / "stage4.db"
        self.upload_dir = self.temp_dir / "uploads"
        self._env_keys = (
            "CRIMENET_ENV",
            "CRIMENET_SECRET_KEY",
            "CRIMENET_DB_PATH",
            "CRIMENET_UPLOAD_DIR",
            "CRIMENET_MAX_UPLOAD_MB",
            "CRIMENET_DEV_SHOW_OTP",
        )
        self._prev_env = {k: os.environ.get(k) for k in self._env_keys}

        os.environ["CRIMENET_ENV"] = "development"
        os.environ["CRIMENET_SECRET_KEY"] = "stage4-test-secret-key-at-least-32-chars"
        os.environ["CRIMENET_DB_PATH"] = str(self.db_path)
        os.environ["CRIMENET_UPLOAD_DIR"] = str(self.upload_dir)
        os.environ["CRIMENET_MAX_UPLOAD_MB"] = "1"
        os.environ["CRIMENET_DEV_SHOW_OTP"] = "true"
        get_settings.cache_clear()

        init_db()
        conn = get_connection()
        try:
            self.staff_pw = "StaffPass#2026"
            create_user(
                conn,
                user_id="INV-MUM-1",
                role="investigator",
                name="Insp. Rajesh Menon",
                username="rajesh.menon",
                password=self.staff_pw,
                station_id="ST-MUM-01",
            )
            create_user(
                conn,
                user_id="INV-PUN-1",
                role="investigator",
                name="Insp. Kavya Reddy",
                username="kavya.reddy",
                password=self.staff_pw,
                station_id="ST-PUN-01",
            )
            create_user(
                conn,
                user_id="AUTH-1",
                role="authorities",
                name="DCP Suresh Babu",
                username="suresh.babu",
                password=self.staff_pw,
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

    def _auth_staff(self, username: str) -> dict[str, str]:
        res = self.client.post(
            "/api/auth/login", json={"username": username, "password": self.staff_pw}
        )
        self.assertEqual(res.status_code, 200)
        return {"Authorization": f"Bearer {res.json()['access_token']}"}

    def _auth_citizen(self, mobile: str) -> dict[str, str]:
        req = self.client.post("/api/auth/citizen/otp/request", json={"mobile": mobile})
        self.assertEqual(req.status_code, 200)
        ver = self.client.post(
            "/api/auth/citizen/otp/verify",
            json={"mobile": mobile, "otp": req.json()["dev_otp"]},
        )
        self.assertEqual(ver.status_code, 200)
        return {"Authorization": f"Bearer {ver.json()['access_token']}"}

    def _create_mumbai_case(self, headers: dict[str, str]) -> str:
        res = self.client.post(
            "/api/complaints",
            headers=headers,
            json={
                "text": "Robbery and assault reported near Mumbai Central station.",
                "city": "Mumbai",
            },
        )
        self.assertEqual(res.status_code, 201)
        return res.json()["complaint"]["id"]

    def test_valid_upload_metadata_sha256_integrity_and_download(self) -> None:
        cit_a = self._auth_citizen("9845123456")
        cit_b = self._auth_citizen("9012345678")
        inv_mum = self._auth_staff("rajesh.menon")
        inv_pun = self._auth_staff("kavya.reddy")
        cid = self._create_mumbai_case(cit_a)

        png_bytes = _make_png_bytes(with_exif=True)
        expected_sha = hashlib.sha256(png_bytes).hexdigest()

        up = self.client.post(
            f"/api/complaints/{cid}/evidence",
            headers=cit_a,
            files={"file": ("../../evil_scene.png", png_bytes, "image/png")},
            data={"note": "CCTV frame outside shop"},
        )
        self.assertEqual(up.status_code, 201)
        ev = up.json()["evidence"]
        eid = ev["id"]

        self.assertEqual(ev["original_filename"], "evil_scene.png")
        self.assertEqual(ev["sha256_hash"], expected_sha)
        self.assertEqual(ev["file_type"], "Image")
        self.assertEqual(ev["size_bytes"], len(png_bytes))

        # Verify file stored outside static/ using UUID filename
        stored_files = list(self.upload_dir.glob("*.png"))
        self.assertEqual(len(stored_files), 1)
        self.assertNotEqual(stored_files[0].name, "evil_scene.png")

        # Forensic metadata extracted without fabricating unknown timestamps
        meta = ev["forensic_metadata"]
        self.assertEqual(meta["dimensions"], {"width": 32, "height": 24})
        self.assertEqual(meta["image_format"], "PNG")
        self.assertEqual(meta["camera_make"], "TestCam")
        self.assertEqual(meta["software"], "UnitTestApp")
        self.assertEqual(meta["original_creation_time"], "Not established")
        self.assertEqual(meta["morph_edit_time"], "Not established")
        self.assertEqual(meta["access_open_time"], "Not established")
        self.assertEqual(meta["save_export_time"], "Not established")
        self.assertEqual(meta["camera_model"], "Not established")
        self.assertEqual(meta["exif_datetime_original"], "Not established")

        # Unauthorized access blocked (403)
        self.assertEqual(
            self.client.get(f"/api/evidence/{eid}", headers=cit_b).status_code, 403
        )
        self.assertEqual(
            self.client.get(f"/api/evidence/{eid}/download", headers=cit_b).status_code,
            403,
        )
        self.assertEqual(
            self.client.get(f"/api/evidence/{eid}/download", headers=inv_pun).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(
                f"/api/complaints/{cid}/evidence",
                headers=cit_b,
                files={"file": ("ok.png", png_bytes, "image/png")},
            ).status_code,
            403,
        )

        # Authorized download matches exact bytes
        dl = self.client.get(f"/api/evidence/{eid}/download", headers=inv_mum)
        self.assertEqual(dl.status_code, 200)
        self.assertEqual(dl.content, png_bytes)
        self.assertEqual(dl.headers.get("x-content-type-options"), "nosniff")

        # Integrity verification passes before tampering, fails if disk file altered
        ver_ok = self.client.get(f"/api/evidence/{eid}/verify", headers=inv_mum)
        self.assertEqual(ver_ok.status_code, 200)
        self.assertTrue(ver_ok.json()["integrity_valid"])
        self.assertEqual(ver_ok.json()["computed_hash"], expected_sha)

        stored_files[0].write_bytes(png_bytes + b"TAMPER")
        ver_bad = self.client.get(f"/api/evidence/{eid}/verify", headers=inv_mum)
        self.assertEqual(ver_bad.status_code, 200)
        self.assertFalse(ver_bad.json()["integrity_valid"])
        self.assertNotEqual(ver_bad.json()["computed_hash"], expected_sha)

    def test_invalid_uploads_and_file_size_limit(self) -> None:
        cit_a = self._auth_citizen("9845123456")
        cid = self._create_mumbai_case(cit_a)
        png_bytes = _make_png_bytes(with_exif=False)

        # Disallowed extension (.exe / .html)
        bad_ext = self.client.post(
            f"/api/complaints/{cid}/evidence",
            headers=cit_a,
            files={"file": ("malware.exe", b"MZ\x90\x00", "application/octet-stream")},
        )
        self.assertEqual(bad_ext.status_code, 400)

        # Magic signature mismatch (HTML masquerading as .jpg)
        bad_sig = self.client.post(
            f"/api/complaints/{cid}/evidence",
            headers=cit_a,
            files={"file": ("fake.jpg", b"<html>alert(1)</html>", "image/jpeg")},
        )
        self.assertEqual(bad_sig.status_code, 400)

        # Disallowed MIME type claimed for .png
        bad_mime = self.client.post(
            f"/api/complaints/{cid}/evidence",
            headers=cit_a,
            files={"file": ("scene.png", png_bytes, "text/html")},
        )
        self.assertEqual(bad_mime.status_code, 400)

        # Empty file rejected
        empty = self.client.post(
            f"/api/complaints/{cid}/evidence",
            headers=cit_a,
            files={"file": ("empty.txt", b"", "text/plain")},
        )
        self.assertEqual(empty.status_code, 400)

        # Oversized file (> 1 MB configured in setUp) rejected with 413
        oversized = b"A" * (1024 * 1024 + 512)
        too_big = self.client.post(
            f"/api/complaints/{cid}/evidence",
            headers=cit_a,
            files={"file": ("large.txt", oversized, "text/plain")},
        )
        self.assertEqual(too_big.status_code, 413)

    def test_chain_of_custody_and_verification_permissions(self) -> None:
        cit_a = self._auth_citizen("9845123456")
        inv_mum = self._auth_staff("rajesh.menon")
        inv_pun = self._auth_staff("kavya.reddy")
        auth = self._auth_staff("suresh.babu")
        cid = self._create_mumbai_case(cit_a)

        up = self.client.post(
            f"/api/complaints/{cid}/evidence",
            headers=cit_a,
            files={"file": ("receipt.txt", b"UPI Ref 1234567890", "text/plain")},
            data={"note": "Payment receipt log"},
        )
        eid = up.json()["evidence"]["id"]

        # Citizen and unassigned Pune investigator cannot verify or add custody events
        self.assertEqual(
            self.client.patch(
                f"/api/evidence/{eid}/verify",
                headers=cit_a,
                json={"verified": True},
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.patch(
                f"/api/evidence/{eid}/verify",
                headers=inv_pun,
                json={"verified": True},
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(
                f"/api/evidence/{eid}/custody",
                headers=cit_a,
                json={
                    "event": "TRANSFER",
                    "from_party": "A",
                    "to_party": "B",
                    "purpose": "Unauthorized test",
                },
            ).status_code,
            403,
        )

        # Assigned investigator marks evidence verified + records transfer
        ver = self.client.patch(
            f"/api/evidence/{eid}/verify",
            headers=inv_mum,
            json={"verified": True, "purpose": "Matched transaction reference"},
        )
        self.assertEqual(ver.status_code, 200)
        self.assertTrue(ver.json()["evidence"]["verified"])

        xfer = self.client.post(
            f"/api/evidence/{eid}/custody",
            headers=inv_mum,
            json={
                "event": "TRANSFER",
                "from_party": "Insp. Rajesh Menon",
                "to_party": "State Forensic Lab",
                "purpose": "Hash and metadata examination",
            },
        )
        self.assertEqual(xfer.status_code, 201)

        custody = self.client.get(f"/api/evidence/{eid}/custody", headers=auth)
        self.assertEqual(custody.status_code, 200)
        events = [e["event"] for e in custody.json()["custody"]]
        self.assertEqual(
            events,
            ["RECEIVED / LOGGED", "EXAMINATION ACCESS / VERIFICATION", "TRANSFER"],
        )

        # Custody history cannot be modified/deleted
        self.assertEqual(
            self.client.delete(f"/api/evidence/{eid}/custody", headers=auth).status_code,
            405,
        )

    def test_private_notes_and_tasks_permissions_and_audit(self) -> None:
        cit_a = self._auth_citizen("9845123456")
        inv_mum = self._auth_staff("rajesh.menon")
        inv_pun = self._auth_staff("kavya.reddy")
        auth = self._auth_staff("suresh.babu")
        cid = self._create_mumbai_case(cit_a)

        # Citizen & Authorities cannot access private investigator notes or tasks
        self.assertEqual(
            self.client.get("/api/notes", headers=cit_a).status_code, 403
        )
        self.assertEqual(
            self.client.get("/api/notes", headers=auth).status_code, 403
        )
        self.assertEqual(
            self.client.get(f"/api/complaints/{cid}/tasks", headers=cit_a).status_code,
            403,
        )

        # Pune investigator cannot attach a note to Mumbai investigator's case
        self.assertEqual(
            self.client.post(
                "/api/notes",
                headers=inv_pun,
                json={
                    "title": "Cross-station peek",
                    "text": "Should be blocked",
                    "case_id": cid,
                },
            ).status_code,
            403,
        )

        # Assigned Mumbai investigator creates, views, updates, and deletes a private note
        secret_note_body = "Confidential informant tip regarding suspect"
        note_res = self.client.post(
            "/api/notes",
            headers=inv_mum,
            json={
                "title": "CCTV & Informant Follow-up",
                "text": secret_note_body,
                "priority": "High",
                "tags": ["CCTV", "Suspect"],
                "case_id": cid,
            },
        )
        self.assertEqual(note_res.status_code, 201)
        nid = note_res.json()["note"]["id"]

        # Another investigator cannot read, update, or delete this private note
        self.assertEqual(
            self.client.get(f"/api/notes/{nid}", headers=inv_pun).status_code, 403
        )
        self.assertEqual(
            self.client.patch(
                f"/api/notes/{nid}", headers=inv_pun, json={"title": "Hijacked"}
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.delete(f"/api/notes/{nid}", headers=inv_pun).status_code, 403
        )

        # Owner updates note
        upd = self.client.patch(
            f"/api/notes/{nid}",
            headers=inv_mum,
            json={"priority": "Medium", "tags": ["CCTV", "Follow-up"]},
        )
        self.assertEqual(upd.status_code, 200)
        self.assertEqual(upd.json()["note"]["priority"], "Medium")
        self.assertEqual(
            self.client.get("/api/notes", headers=inv_mum).json()["count"], 1
        )

        # Task checklist CRUD + permissions
        self.assertEqual(
            self.client.post(
                f"/api/complaints/{cid}/tasks",
                headers=inv_pun,
                json={"text": "Unauthorized task"},
            ).status_code,
            403,
        )
        t_res = self.client.post(
            f"/api/complaints/{cid}/tasks",
            headers=inv_mum,
            json={"text": "Collect CCTV DVR from Mumbai Central"},
        )
        self.assertEqual(t_res.status_code, 201)
        tid = t_res.json()["task"]["id"]
        self.assertFalse(t_res.json()["task"]["done"])

        t_done = self.client.patch(
            f"/api/tasks/{tid}", headers=inv_mum, json={"done": True}
        )
        self.assertEqual(t_done.status_code, 200)
        self.assertTrue(t_done.json()["task"]["done"])
        self.assertIsNotNone(t_done.json()["task"]["done_at"])

        self.assertEqual(
            self.client.patch(
                f"/api/tasks/{tid}", headers=inv_pun, json={"done": False}
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.delete(f"/api/tasks/{tid}", headers=inv_mum).status_code, 200
        )
        self.assertEqual(
            self.client.delete(f"/api/notes/{nid}", headers=inv_mum).status_code, 200
        )

        # Audit log recorded actions without leaking private note content, and chain is intact
        audit = self.client.get("/api/audit", headers=auth).json()["entries"]
        combined_actions = " | ".join(e["action"] for e in audit)
        self.assertIn(f"Private investigation note {nid} created", combined_actions)
        self.assertIn(f"Investigation task {tid} completed", combined_actions)
        self.assertNotIn(secret_note_body, combined_actions)

        verify_chain = self.client.get("/api/audit/verify", headers=auth).json()
        self.assertTrue(verify_chain["valid"])


if __name__ == "__main__":
    unittest.main()
