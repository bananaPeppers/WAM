"""Regression tests for the optional-AI verdict logic.

Focus: an unclear login page must STAY "unclear" (never silently become
"safe" or "warning") when Gemini is unavailable, disabled, or over budget;
real threat findings must be preserved; and the response must distinguish a
genuine AI result from a local/backend-only one. No real Gemini is used --
the AI client is faked so tests are deterministic and offline.
"""

from __future__ import annotations

import json
import os
import sys
import unittest

BACKEND = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BACKEND not in sys.path:
    sys.path.insert(0, BACKEND)

from ai_budget import AIBudgetManager  # noqa: E402
from ai_client import AIUnavailableError  # noqa: E402
from analysis_service import AnalysisService  # noqa: E402
from privacy_guard import PrivacyGuard  # noqa: E402
from threat_rules import ThreatAnalyzer  # noqa: E402


# --- Fake AI clients --------------------------------------------------------

class DisabledAI:
    """Mimics GeminiClient with no API key: disabled, must never be called."""

    enabled = False

    def explain(self, payload):  # pragma: no cover - should not run
        raise AssertionError("explain() must not be called when AI is disabled")


class FailingAI:
    """Enabled, but every call fails (network/quota/auth)."""

    enabled = True

    def __init__(self):
        self.calls = []

    def explain(self, payload):
        self.calls.append(payload)
        raise AIUnavailableError("simulated failure")


class RecordingAI:
    """Enabled and returns a canned explanation; records payloads it received."""

    enabled = True

    def __init__(self, text="This looks like a normal login page."):
        self.text = text
        self.payloads = []

    def explain(self, payload):
        self.payloads.append(payload)
        return self.text


# --- Helpers ----------------------------------------------------------------

def make_service(ai_client, daily_limit=5):
    return AnalysisService(
        guard=PrivacyGuard(),
        analyzer=ThreatAnalyzer(),
        budget=AIBudgetManager(daily_limit=daily_limit),
        ai_client=ai_client,
    )


def clean_login(hostname="accounts.example.com"):
    """A clean HTTPS login that passes every local rule -> 'unclear'."""
    return {
        "event_type": "login_form",
        "is_https": True,
        "has_password_field": True,
        "form_posts_cross_origin": False,
        "link_count": 10,
        "hostname": hostname,
    }


# --- Tests ------------------------------------------------------------------

class UnclearStaysUnclear(unittest.TestCase):
    def test_disabled_ai_keeps_unclear_local_only(self):
        result = make_service(DisabledAI()).analyze_raw(clean_login())
        self.assertEqual(result.level, "unclear")
        self.assertEqual(result.source, "local-only")
        self.assertIsNone(result.explanation)
        self.assertTrue(result.note and "unavailable" in result.note.lower())
        self.assertTrue(any(f.code == "login_form_detected" for f in result.findings))

    def test_budget_exhausted_keeps_unclear_without_calling_ai(self):
        ai = RecordingAI()
        svc = make_service(ai, daily_limit=1)
        self.assertTrue(svc.budget.reserve_call())  # use up the only slot
        result = svc.analyze_raw(clean_login())
        self.assertEqual(result.level, "unclear")
        self.assertEqual(result.source, "local-only")
        self.assertIsNone(result.explanation)
        self.assertIn("limit", result.note.lower())
        self.assertEqual(ai.payloads, [])  # never called when over budget

    def test_ai_failure_keeps_unclear(self):
        ai = FailingAI()
        result = make_service(ai).analyze_raw(clean_login())
        self.assertEqual(result.level, "unclear")
        self.assertEqual(result.source, "local-only")
        self.assertIsNone(result.explanation)
        self.assertEqual(len(ai.calls), 1)  # it tried, then fell back

    def test_unclear_never_becomes_safe(self):
        # Disabled, failing, and working AI must all keep the login "unclear".
        for ai in (DisabledAI(), FailingAI(), RecordingAI()):
            result = make_service(ai).analyze_raw(clean_login())
            self.assertNotEqual(result.level, "safe")
            self.assertEqual(result.level, "unclear")


class RealAiIsDistinct(unittest.TestCase):
    def test_real_ai_sets_source_ai_and_explanation(self):
        ai = RecordingAI("A standard sign-in page.")
        result = make_service(ai).analyze_raw(clean_login())
        self.assertEqual(result.source, "ai")
        self.assertEqual(result.explanation, "A standard sign-in page.")
        self.assertEqual(result.level, "unclear")  # AI adds context, not severity
        self.assertEqual(len(ai.payloads), 1)

    def test_ai_result_is_cached_as_ai_cached(self):
        ai = RecordingAI("explained once")
        svc = make_service(ai)
        first = svc.analyze_raw(clean_login("a.example.com"))
        second = svc.analyze_raw(clean_login("a.example.com"))
        self.assertEqual(first.source, "ai")
        self.assertEqual(second.source, "ai-cached")
        self.assertEqual(second.explanation, "explained once")
        self.assertEqual(len(ai.payloads), 1)  # second served from cache

    def test_local_only_has_no_explanation(self):
        # The UI relies on: local/backend-only results carry no AI explanation.
        for ai in (DisabledAI(), FailingAI()):
            result = make_service(ai).analyze_raw(clean_login())
            self.assertNotIn(result.source, ("ai", "ai-cached"))
            self.assertIsNone(result.explanation)


class ThreatsArePreserved(unittest.TestCase):
    def test_insecure_password_is_danger_and_skips_ai(self):
        ai = RecordingAI()
        signals = clean_login()
        signals.update(is_https=False, hostname="login.example.com")
        result = make_service(ai).analyze_raw(signals)
        self.assertEqual(result.level, "danger")
        self.assertEqual(result.source, "local")
        self.assertTrue(any(f.code == "insecure_password_field" for f in result.findings))
        self.assertEqual(ai.payloads, [])  # a clear local verdict needs no AI

    def test_cross_origin_login_form_is_danger(self):
        ai = RecordingAI()
        signals = clean_login()
        signals.update(form_posts_cross_origin=True)
        result = make_service(ai).analyze_raw(signals)
        self.assertEqual(result.level, "danger")
        self.assertTrue(any(f.code == "cross_origin_login_form" for f in result.findings))
        self.assertEqual(ai.payloads, [])

    def test_lookalike_hostname_is_danger(self):
        ai = RecordingAI()
        signals = clean_login(hostname="accounts-example.com.secure-login.ru")
        result = make_service(ai).analyze_raw(signals)
        self.assertEqual(result.level, "danger")
        codes = {f.code for f in result.findings}
        self.assertTrue(codes & {"lookalike_hostname", "suspicious_hostname_nesting"})
        self.assertEqual(ai.payloads, [])

    def test_protected_webmail_is_local_only_no_ai(self):
        ai = RecordingAI()
        result = make_service(ai).analyze_raw(clean_login(hostname="mail.google.com"))
        self.assertEqual(result.source, "local-protected")
        self.assertEqual(result.level, "limited")
        self.assertEqual(ai.payloads, [])


class HostnameStaysPrivate(unittest.TestCase):
    def test_hostname_not_forwarded_to_ai(self):
        ai = RecordingAI()
        secret = "very-secret-internal-host.example.com"
        make_service(ai).analyze_raw(clean_login(secret))
        payload = ai.payloads[0]
        self.assertNotIn("hostname", payload)
        self.assertFalse(
            any(secret in str(v) for v in payload.values()),
            "hostname leaked into the AI payload",
        )
        # Only a generic, non-identifying category may be present.
        self.assertIn(payload.get("host_category"), ("normal", "protected_email"))

    def test_hostname_not_in_summary_payload_or_cache_key(self):
        secret = "sensitive.example.com"
        summary = PrivacyGuard().build_safe_summary(clean_login(secret))
        self.assertNotIn("hostname", summary.to_ai_payload())
        self.assertNotIn(secret, summary.cache_key())

    def test_hostname_not_in_serialized_result(self):
        secret = "another-secret.example.com"
        result = make_service(DisabledAI()).analyze_raw(clean_login(secret))
        self.assertNotIn(secret, json.dumps(result.to_dict()))


if __name__ == "__main__":
    unittest.main()
