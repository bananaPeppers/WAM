"""Exercise the Flask-to-Gemini integration without credentials or network."""

from __future__ import annotations

import json
import os
import unittest
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from types import SimpleNamespace
from unittest.mock import patch

try:
    from google.genai import errors
    _SDK_AVAILABLE = True
except ImportError:  # the google-genai SDK is only installed in the container image
    errors = None
    _SDK_AVAILABLE = False

from test_analysis_service import clean_login, make_service

from ai_client import GEMINI_TIMEOUT_MS, GeminiClient
from app import create_app
from privacy_guard import PrivacyGuard
from repository import InMemoryThreatRepository


@unittest.skipUnless(_SDK_AVAILABLE, "google-genai SDK not installed")
class GeminiIntegration(unittest.TestCase):
    def setUp(self):
        env = patch.dict(
            os.environ,
            {
                "WAM_GEMINI_API_KEY": "mock-credential",
                "WAM_GEMINI_MODEL": "",
                "WAM_AI_DAILY_LIMIT": "5",
            },
        )
        env.start()
        self.addCleanup(env.stop)
        client = patch("google.genai.Client")
        self.sdk_client = client.start()
        self.addCleanup(client.stop)
        sdk = self.sdk_client.return_value.__enter__.return_value
        self.generate = sdk.models.generate_content
        self.generate.return_value = SimpleNamespace(text=" Check the site address. ")
        self.client = self.make_app_client()

    def make_app_client(self):
        return create_app(repository=InMemoryThreatRepository()).test_client()

    def test_default_model_sends_only_the_safe_payload_and_caches(self):
        signals = clean_login()
        first = self.client.post("/analyze", json=signals).get_json()
        again = self.client.post("/analyze", json=signals).get_json()
        self.assertEqual((first["source"], first["level"]), ("ai", "unclear"))
        self.assertEqual(first["explanation"], "Check the site address.")
        self.assertEqual(again["source"], "ai-cached")
        self.generate.assert_called_once()
        request = self.generate.call_args.kwargs
        self.assertEqual(request["model"], "gemini-3.5-flash-lite")
        self.assertEqual(
            json.loads(request["contents"]),
            PrivacyGuard().build_safe_summary(signals).to_ai_payload(),
        )
        self.assertNotIn(signals["hostname"], request["contents"])
        self.assertNotIn("hostname", json.loads(request["contents"]))
        options = self.sdk_client.call_args.kwargs["http_options"]
        self.assertEqual(options.timeout, GEMINI_TIMEOUT_MS)
        self.assertEqual(options.timeout, 20_000)
        self.assertGreaterEqual(options.timeout, 10_000)  # API minimum deadline
        self.assertEqual(options.retry_options.attempts, 1)

    def test_environment_overrides_model(self):
        with patch.dict(os.environ, {"WAM_GEMINI_MODEL": "gemini-test-model"}):
            body = self.make_app_client().post("/analyze", json=clean_login()).get_json()
        self.assertEqual(body["source"], "ai")
        self.assertEqual(self.generate.call_args.kwargs["model"], "gemini-test-model")

    def test_different_safe_flags_use_a_fresh_explanation(self):
        self.client.post("/analyze", json=clean_login())
        changed = dict(clean_login(), has_download_link=True)
        body = self.client.post("/analyze", json=changed).get_json()
        self.assertEqual(body["source"], "ai")
        self.assertEqual(self.generate.call_count, 2)

    def test_empty_response_falls_back_and_is_not_cached(self):
        self.generate.side_effect = [
            SimpleNamespace(text="  "), SimpleNamespace(text="Check the site address.")
        ]
        with self.assertLogs("ai_client", level="WARNING"):
            first = self.client.post("/analyze", json=clean_login()).get_json()
        again = self.client.post("/analyze", json=clean_login()).get_json()
        self.assertEqual((first["source"], first["level"]), ("local-only", "unclear"))
        self.assertIsNone(first["explanation"])
        self.assertEqual(again["source"], "ai")
        self.assertEqual(self.generate.call_count, 2)

    def test_provider_errors_fall_back_and_spend_the_daily_budget(self):
        private_message = "private provider diagnostics"
        self.generate.side_effect = [
            errors.ClientError(code, {"error": {"message": private_message}})
            for code in (400, 401, 403, 404, 429)
        ]
        with self.assertLogs("ai_client", level="WARNING") as logs:
            for _ in range(5):
                response = self.client.post("/analyze", json=clean_login())
                self.assertEqual(response.status_code, 200)
                body = response.get_json()
                self.assertEqual((body["source"], body["level"]), ("local-only", "unclear"))
                self.assertIsNone(body["explanation"])
                self.assertNotIn(private_message, response.get_data(as_text=True))
        self.assertNotIn(private_message, "\n".join(logs.output))
        self.assertIn("HTTP 404", "\n".join(logs.output))
        self.assertIn("HTTP 429", "\n".join(logs.output))
        body = self.client.post("/analyze", json=clean_login()).get_json()
        self.assertIn("daily limit", body["note"])
        self.assertEqual(self.generate.call_count, 5)

    def test_timeout_falls_back_without_exposing_details(self):
        self.generate.side_effect = TimeoutError("private transport diagnostics")
        with self.assertLogs("ai_client", level="WARNING") as logs:
            response = self.client.post("/analyze", json=clean_login())
        self.assertEqual(response.status_code, 200)
        body = response.get_json()
        self.assertEqual((body["source"], body["level"]), ("local-only", "unclear"))
        self.assertIsNone(body["explanation"])
        self.assertNotIn("private transport diagnostics", "\n".join(logs.output))

    def test_concurrent_requests_cannot_exceed_five_calls(self):
        waiting = Barrier(6)
        release = Barrier(6)

        def generate(**_kwargs):
            waiting.wait(timeout=5)
            release.wait(timeout=5)
            return SimpleNamespace(text="Check the site address.")

        self.generate.side_effect = generate
        service = make_service(GeminiClient(api_key="mock-credential"))
        with ThreadPoolExecutor(max_workers=5) as pool:
            requests = [pool.submit(service.analyze_raw, clean_login()) for _ in range(5)]
            waiting.wait(timeout=5)
            try:
                extra = service.analyze_raw(clean_login())
                self.assertEqual(extra.source, "local-only")
                self.assertIn("daily limit", extra.note)
            finally:
                release.wait(timeout=5)
            for request in requests:
                self.assertEqual(request.result().source, "ai")
        self.assertEqual(self.generate.call_count, 5)
