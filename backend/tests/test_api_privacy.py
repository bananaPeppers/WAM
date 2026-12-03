# ============================================================================
# Written by: Samip Kafle
# Date: Wed Dec 02 2026
# Description: Exercises Flask routes, payload validation, and anonymous counters in memory.
# ============================================================================

"""End-to-end tests for the /analyze gateway and its privacy allow-list.

These exercise exactly what the browser extension sends (raw, allow-listed
signals) through the Flask app, with an in-memory repository and a disabled
AI client -- so no database or network is required.
"""

from __future__ import annotations

import os
import sys
import unittest

BACKEND = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BACKEND not in sys.path:
    sys.path.insert(0, BACKEND)

from app import create_app  # noqa: E402
from repository import InMemoryThreatRepository  # noqa: E402

from test_analysis_service import DisabledAI, clean_login, make_service  # noqa: E402


class ApiContract(unittest.TestCase):
    # Create a fresh Flask test client and in-memory repository with AI disabled.
    def setUp(self):
        self.repo = InMemoryThreatRepository()
        app = create_app(service=make_service(DisabledAI()), repository=self.repo)
        app.testing = True
        self.client = app.test_client()

    # Check the health object and the number of default shared rules.
    def test_health_and_rules(self):
        self.assertEqual(self.client.get("/health").get_json(), {"status": "ok"})
        self.assertEqual(len(self.client.get("/rules").get_json()["rules"]), 4)

    # Send the extension's payload shape and check the expected fallback.
    def test_extension_payload_clean_login_is_unclear_local_only(self):
        # This is the exact shape extension/background.js now POSTs.
        res = self.client.post("/analyze", json=clean_login())
        self.assertEqual(res.status_code, 200)
        body = res.get_json()
        self.assertEqual(body["level"], "unclear")
        self.assertEqual(body["source"], "local-only")
        self.assertIsNone(body["explanation"])
        self.assertTrue(body["note"])

    # Confirm Flask returns the backend's local danger verdict for HTTP logins.
    def test_insecure_password_endpoint_is_danger(self):
        signals = clean_login(hostname="login.example.com")
        signals["is_https"] = False
        body = self.client.post("/analyze", json=signals).get_json()
        self.assertEqual(body["level"], "danger")
        self.assertEqual(body["source"], "local")

    # Ensure the gateway rejects server-derived fields sent by older clients.
    def test_old_summary_payload_is_rejected(self):
        # The pre-fix bug: sending the built summary (extra fields) -> 400.
        bad = clean_login()
        bad.pop("hostname")
        bad["host_category"] = "normal"
        bad["protected_mode"] = False
        res = self.client.post("/analyze", json=bad)
        self.assertEqual(res.status_code, 400)
        self.assertIn("host_category", res.get_json()["fields"])

    # Ensure a password field is rejected and its value is not echoed.
    def test_personal_fields_are_rejected(self):
        res = self.client.post("/analyze", json={"event_type": "login_form", "password": "hunter2"})
        self.assertEqual(res.status_code, 400)
        body = res.get_json()
        self.assertIn("password", body["fields"])
        self.assertNotIn("hunter2", str(body))  # value never echoed back

    # Expect a 400 response when the required event type is absent.
    def test_missing_event_type_is_rejected(self):
        res = self.client.post("/analyze", json={"is_https": True})
        self.assertEqual(res.status_code, 400)
        self.assertIn("event_type", res.get_json()["fields"])

    # Verify that a scan is counted under its result source.
    def test_stats_counts_increment_by_source(self):
        self.client.post("/analyze", json=clean_login())
        counts = self.client.get("/stats").get_json()["counts"]
        self.assertEqual(counts.get("local-only"), 1)

    # Confirm the repository totals contain no hostname.
    def test_hostname_never_appears_in_stored_counters(self):
        self.client.post("/analyze", json=clean_login("leaky.example.com"))
        # Counters are keyed by verdict source, never by hostname.
        self.assertNotIn("leaky.example.com", str(self.repo.get_counts()))


if __name__ == "__main__":
    unittest.main()
