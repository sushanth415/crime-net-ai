"""Automated tests for Stage 3: complaints, station routing, assignment, status, notifications, RBAC, and audit."""

import os
from pathlib import Path
import shutil
import tempfile
import unittest

from fastapi.testclient import TestClient

from app.config import get_settings
from app.database import get_connection, init_db
from app.main import create_app
from app.services.auth_service import create_user


class ComplaintsRoutingAndNotificationsTests(unittest.TestCase):
    """Verify complaint workflow, station routing, RBAC isolation, notifications, and audit chain."""

    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp(prefix="crimenet_stage3_test_"))
        self.db_path = self.temp_dir / "stage3.db"
        self.upload_dir = self.temp_dir / "uploads"
        self._env_keys = (
            "CRIMENET_ENV",
            "CRIMENET_SECRET_KEY",
            "CRIMENET_DB_PATH",
            "CRIMENET_UPLOAD_DIR",
            "CRIMENET_DEV_SHOW_OTP",
        )
        self._prev_env = {k: os.environ.get(k) for k in self._env_keys}

        os.environ["CRIMENET_ENV"] = "development"
        os.environ["CRIMENET_SECRET_KEY"] = "stage3-test-secret-key-at-least-32-chars"
        os.environ["CRIMENET_DB_PATH"] = str(self.db_path)
        os.environ["CRIMENET_UPLOAD_DIR"] = str(self.upload_dir)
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
                user_id="INV-MUM-2",
                role="investigator",
                name="Insp. Priya Nair",
                username="priya.nair",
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

    def _auth_header_staff(self, username: str) -> dict[str, str]:
        res = self.client.post(
            "/api/auth/login", json={"username": username, "password": self.staff_pw}
        )
        self.assertEqual(res.status_code, 200)
        return {"Authorization": f"Bearer {res.json()['access_token']}"}

    def _auth_header_citizen(self, mobile: str) -> dict[str, str]:
        req = self.client.post("/api/auth/citizen/otp/request", json={"mobile": mobile})
        self.assertEqual(req.status_code, 200)
        ver = self.client.post(
            "/api/auth/citizen/otp/verify",
            json={"mobile": mobile, "otp": req.json()["dev_otp"]},
        )
        self.assertEqual(ver.status_code, 200)
        return {"Authorization": f"Bearer {ver.json()['access_token']}"}

    def test_complaint_registration_validation_and_station_routing(self) -> None:
        cit_a = self._auth_header_citizen("9845123456")
        inv_mum = self._auth_header_staff("rajesh.menon")

        # Invalid short/blank complaint rejected
        bad = self.client.post(
            "/api/complaints", headers=cit_a, json={"text": "   too short "}
        )
        self.assertEqual(bad.status_code, 422)

        # Investigator cannot file citizen complaint (403)
        staff_post = self.client.post(
            "/api/complaints",
            headers=inv_mum,
            json={"text": "Attempted submission by investigator account."},
        )
        self.assertEqual(staff_post.status_code, 403)

        # Direct city routing + extortion high priority
        res_mum = self.client.post(
            "/api/complaints",
            headers=cit_a,
            json={
                "text": "Received extortion demand and blackmail threat on phone 9845123456.",
                "city": "Mumbai",
            },
        )
        self.assertEqual(res_mum.status_code, 201)
        c1 = res_mum.json()["complaint"]
        self.assertTrue(c1["id"].startswith("CMP-"))
        self.assertEqual(c1["station_id"], "ST-MUM-01")
        self.assertEqual(c1["priority"], "High")
        self.assertEqual(c1["primary_type"], "Extortion")
        self.assertEqual(c1["investigator_id"], "INV-MUM-1")
        self.assertEqual(c1["status"], "Assigned")
        self.assertEqual(len(c1["status_history"]), 2)

        # Second Mumbai case routes to INV-MUM-2 (balanced open-case load)
        res_thane = self.client.post(
            "/api/complaints",
            headers=cit_a,
            json={
                "text": "Bike theft reported near Thane railway station yesterday evening.",
                "city": "Thane",
            },
        )
        self.assertEqual(res_thane.status_code, 201)
        c2 = res_thane.json()["complaint"]
        self.assertEqual(c2["station_id"], "ST-MUM-01")
        self.assertEqual(c2["investigator_id"], "INV-MUM-2")

        # City detected from narrative text when city omitted
        res_pune = self.client.post(
            "/api/complaints",
            headers=cit_a,
            json={
                "text": "Sunrise Traders Pvt Ltd in Pune committed online payment fraud."
            },
        )
        self.assertEqual(res_pune.status_code, 201)
        c3 = res_pune.json()["complaint"]
        self.assertEqual(c3["station_id"], "ST-PUN-01")
        self.assertEqual(c3["investigator_id"], "INV-PUN-1")

        # Unknown city -> Central Complaint Cell (no officer registered -> Filed)
        res_gen = self.client.post(
            "/api/complaints",
            headers=cit_a,
            json={"text": "Suspicious phishing attempt reported with no clear city."},
        )
        self.assertEqual(res_gen.status_code, 201)
        c4 = res_gen.json()["complaint"]
        self.assertEqual(c4["station_id"], "ST-GEN-01")
        self.assertIsNone(c4["investigator_id"])
        self.assertEqual(c4["status"], "Filed")

    def test_ownership_and_station_isolation_enforced(self) -> None:
        cit_a = self._auth_header_citizen("9845123456")
        cit_b = self._auth_header_citizen("9012345678")
        inv_mum1 = self._auth_header_staff("rajesh.menon")
        inv_mum2 = self._auth_header_staff("priya.nair")
        inv_pun = self._auth_header_staff("kavya.reddy")
        auth = self._auth_header_staff("suresh.babu")

        created = self.client.post(
            "/api/complaints",
            headers=cit_a,
            json={
                "text": "Vehicle MH12AB1234 robbery reported near Mumbai dock area.",
                "city": "Mumbai",
            },
        )
        self.assertEqual(created.status_code, 201)
        cid = created.json()["complaint"]["id"]

        # Citizen A can view own complaint; Citizen B gets 403
        self.assertEqual(
            self.client.get(f"/api/complaints/{cid}", headers=cit_a).status_code, 200
        )
        self.assertEqual(
            self.client.get(f"/api/complaints/{cid}", headers=cit_b).status_code, 403
        )
        self.assertEqual(
            self.client.get("/api/complaints", headers=cit_b).json()["count"], 0
        )

        # Assigned Mumbai investigator (INV-MUM-1) can view; Pune investigator & unassigned Mumbai officer get 403
        self.assertEqual(
            self.client.get(f"/api/complaints/{cid}", headers=inv_mum1).status_code, 200
        )
        self.assertEqual(
            self.client.get(f"/api/complaints/{cid}", headers=inv_pun).status_code, 403
        )
        self.assertEqual(
            self.client.get(f"/api/complaints/{cid}", headers=inv_mum2).status_code, 403
        )
        self.assertEqual(
            self.client.patch(
                f"/api/complaints/{cid}/status",
                headers=inv_pun,
                json={"status": "Investigating"},
            ).status_code,
            403,
        )

        # Authorities can view all complaints across stations
        auth_list = self.client.get("/api/complaints", headers=auth)
        self.assertEqual(auth_list.status_code, 200)
        self.assertEqual(auth_list.json()["count"], 1)

    def test_status_workflow_reassignment_notifications_and_audit(self) -> None:
        cit_a = self._auth_header_citizen("9845123456")
        cit_b = self._auth_header_citizen("9012345678")
        inv_mum1 = self._auth_header_staff("rajesh.menon")
        inv_mum2 = self._auth_header_staff("priya.nair")
        auth = self._auth_header_staff("suresh.babu")

        # File complaint in Mumbai -> auto-assigned to INV-MUM-1
        created = self.client.post(
            "/api/complaints",
            headers=cit_a,
            json={
                "text": "Cybercrime phishing fraud stealing credentials in Mumbai.",
                "city": "Mumbai",
            },
        )
        cid = created.json()["complaint"]["id"]

        # Citizen cannot update status or reassign
        self.assertEqual(
            self.client.patch(
                f"/api/complaints/{cid}/status",
                headers=cit_a,
                json={"status": "Investigating"},
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(
                f"/api/complaints/{cid}/assign",
                headers=cit_a,
                json={"investigator_id": "INV-MUM-2"},
            ).status_code,
            403,
        )
        # Investigator cannot reassign
        self.assertEqual(
            self.client.post(
                f"/api/complaints/{cid}/assign",
                headers=inv_mum1,
                json={"investigator_id": "INV-MUM-2"},
            ).status_code,
            403,
        )

        # Authority cannot assign investigator from another station (Pune -> Mumbai)
        cross_station = self.client.post(
            f"/api/complaints/{cid}/assign",
            headers=auth,
            json={"investigator_id": "INV-PUN-1"},
        )
        self.assertEqual(cross_station.status_code, 400)

        # Authority reassigns to INV-MUM-2 (same station)
        reassigned = self.client.post(
            f"/api/complaints/{cid}/assign",
            headers=auth,
            json={"investigator_id": "INV-MUM-2", "note": "Workload rebalance"},
        )
        self.assertEqual(reassigned.status_code, 200)
        self.assertEqual(reassigned.json()["complaint"]["investigator_id"], "INV-MUM-2")

        # INV-MUM-2 transitions Assigned -> Investigating -> Closed
        s1 = self.client.patch(
            f"/api/complaints/{cid}/status",
            headers=inv_mum2,
            json={"status": "Investigating", "note": "Collecting bank logs"},
        )
        self.assertEqual(s1.status_code, 200)
        self.assertEqual(s1.json()["complaint"]["status"], "Investigating")

        # Backward transition Investigating -> Assigned rejected
        bad_back = self.client.patch(
            f"/api/complaints/{cid}/status",
            headers=inv_mum2,
            json={"status": "Assigned"},
        )
        self.assertEqual(bad_back.status_code, 400)

        s2 = self.client.patch(
            f"/api/complaints/{cid}/status",
            headers=inv_mum2,
            json={"status": "Closed", "note": "Chargesheet submitted"},
        )
        self.assertEqual(s2.status_code, 200)
        final_c = s2.json()["complaint"]
        self.assertEqual(final_c["status"], "Closed")
        self.assertEqual(
            [h["status"] for h in final_c["status_history"]],
            ["Filed", "Assigned", "Assigned", "Investigating", "Closed"],
        )

        # Transitioning out of Closed rejected
        reopen = self.client.patch(
            f"/api/complaints/{cid}/status",
            headers=inv_mum2,
            json={"status": "Investigating"},
        )
        self.assertEqual(reopen.status_code, 400)

        # Notifications: Citizen A has 4 notifications; Citizen B has 0 and gets 403 reading A's
        notifs_a = self.client.get("/api/notifications", headers=cit_a)
        self.assertEqual(notifs_a.status_code, 200)
        items_a = notifs_a.json()["notifications"]
        self.assertEqual(len(items_a), 4)
        self.assertEqual(notifs_a.json()["unread_count"], 4)

        notifs_b = self.client.get("/api/notifications", headers=cit_b)
        self.assertEqual(notifs_b.status_code, 200)
        self.assertEqual(notifs_b.json()["count"], 0)

        first_id = items_a[0]["id"]
        self.assertEqual(
            self.client.patch(
                f"/api/notifications/{first_id}/read", headers=cit_b
            ).status_code,
            403,
        )

        mark_one = self.client.patch(
            f"/api/notifications/{first_id}/read", headers=cit_a
        )
        self.assertEqual(mark_one.status_code, 200)
        self.assertTrue(mark_one.json()["notification"]["is_read"])

        mark_all = self.client.post("/api/notifications/read-all", headers=cit_a)
        self.assertEqual(mark_all.status_code, 200)
        self.assertEqual(mark_all.json()["updated"], 3)

        # Audit log records actions & SHA-256 chain remains valid
        audit_verify = self.client.get("/api/audit/verify", headers=auth)
        self.assertEqual(audit_verify.status_code, 200)
        self.assertTrue(audit_verify.json()["valid"])

        audit_entries = self.client.get("/api/audit", headers=auth).json()["entries"]
        actions_text = " | ".join(e["action"] for e in audit_entries)
        self.assertIn(f"Complaint {cid} filed", actions_text)
        self.assertIn(f"Complaint {cid} assigned", actions_text)
        self.assertIn(f"Complaint {cid} status changed from Investigating to Closed", actions_text)
        self.assertIn(f"Notification {first_id} marked as read", actions_text)

        # Seeded stations endpoint works
        stations_res = self.client.get("/api/stations", headers=cit_a)
        self.assertEqual(stations_res.status_code, 200)
        self.assertEqual(len(stations_res.json()["stations"]), 9)


if __name__ == "__main__":
    unittest.main()
