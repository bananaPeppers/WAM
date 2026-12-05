# ============================================================================
# Written by: Samip Kafle
# Date: Fri Dec 04 2026
# Description: Assignment 5 component tests -- six backend components, three
#              cases each (normal / edge / error), every case exercising the
#              real sub-parts of the component working together.
# ============================================================================

"""Component tests for the final WAM report (Assignment 5).

Each ``TestCase`` class below is one component. Its three tests cover a
normal case, an edge case, and an error case, and every test drives the
real collaborating parts *inside* the component (for example the Privacy
Guard together with the hostname canonicaliser and the look-alike / nesting
detectors). Only true external boundaries are replaced: the Gemini SDK
(network) and the MariaDB server.

Test IDs (CT-xx-nn) match the tables in the final report.
"""

from __future__ import annotations

import json
import os
import sys
import types
import unittest
from datetime import date

BACKEND = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BACKEND not in sys.path:
    sys.path.insert(0, BACKEND)

from ai_budget import AIBudgetManager  # noqa: E402
from ai_client import AIUnavailableError, GEMINI_TIMEOUT_MS, GeminiClient  # noqa: E402
from analysis_service import AnalysisService  # noqa: E402
from app import create_app  # noqa: E402
from privacy_guard import PrivacyGuard  # noqa: E402
from repository import (  # noqa: E402
    DEFAULT_RULES,
    InMemoryThreatRepository,
    build_repository,
)
from threat_rules import ThreatAnalyzer  # noqa: E402


# --------------------------------------------------------------------------
# Shared helpers
# --------------------------------------------------------------------------

def raw(**overrides):
    """Raw browser signals for a clean HTTPS login (the 'unclear' case)."""
    signals = {
        "event_type": "login_form",
        "is_https": True,
        "has_password_field": True,
        "form_posts_cross_origin": False,
        "link_count": 7,
        "hostname": "accounts.example.com",
    }
    signals.update(overrides)
    return signals


class StubAI:
    """AI client stand-in at the network boundary (records what it receives)."""

    def __init__(self, enabled=True, text="Check the address bar first.", fail=False):
        self.enabled = enabled
        self.text = text
        self.fail = fail
        self.payloads: list[dict] = []

    def explain(self, payload):
        self.payloads.append(payload)
        if self.fail:
            raise AIUnavailableError("simulated outage")
        return self.text


def service(ai, limit=0, clock=None):
    return AnalysisService(
        guard=PrivacyGuard(),
        analyzer=ThreatAnalyzer(),
        budget=AIBudgetManager(daily_limit=limit, clock=clock),
        ai_client=ai,
    )


# --------------------------------------------------------------------------
# A controllable fake of the google-genai SDK (network boundary only)
# --------------------------------------------------------------------------

class _SdkState:
    behaviour = "ok"  # ok | empty | api_error | crash
    text = "  Confirm the address before signing in.  "
    captured: dict = {}


class _FakeAPIError(Exception):
    def __init__(self, code):
        super().__init__("secret upstream body: api_key=abc123")
        self.code = code


class _Obj:
    def __init__(self, **kw):
        self.__dict__.update(kw)


class _FakeModels:
    def generate_content(self, model=None, contents=None, config=None):
        _SdkState.captured.update(model=model, contents=contents, config=config)
        if _SdkState.behaviour == "api_error":
            raise _FakeAPIError(429)
        if _SdkState.behaviour == "crash":
            raise RuntimeError("socket closed")
        text = "" if _SdkState.behaviour == "empty" else _SdkState.text
        return _Obj(text=text)


class _FakeClient:
    def __init__(self, api_key=None, vertexai=False, http_options=None):
        _SdkState.captured["http_options"] = http_options
        self.models = _FakeModels()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _install_fake_sdk():
    names = ["google", "google.genai", "google.genai.errors", "google.genai.types"]
    saved = {n: sys.modules.get(n) for n in names}
    genai = types.ModuleType("google.genai")
    errors = types.ModuleType("google.genai.errors")
    typ = types.ModuleType("google.genai.types")
    genai.Client = _FakeClient
    errors.APIError = _FakeAPIError
    typ.HttpOptions = lambda **kw: _Obj(**kw)
    typ.HttpRetryOptions = lambda **kw: _Obj(**kw)
    typ.GenerateContentConfig = lambda **kw: _Obj(**kw)
    genai.errors, genai.types = errors, typ
    google = types.ModuleType("google")
    google.genai = genai
    sys.modules.update(
        {"google": google, "google.genai": genai,
         "google.genai.errors": errors, "google.genai.types": typ}
    )

    def restore():
        for n, m in saved.items():
            if m is None:
                sys.modules.pop(n, None)
            else:
                sys.modules[n] = m

    return restore


# ==========================================================================
# Component 1 -- Privacy Guard
# (PrivacyGuard + allow-list + hostname canonicaliser + protected-host match
#  + look-alike and nesting detectors in url_utils)
# ==========================================================================

class CT1_PrivacyGuardComponent(unittest.TestCase):
    def test_CT_PG_01_normal_clean_login_becomes_safe_summary(self):
        """Normal: raw signals -> approved summary; hostname used then dropped."""
        summary = PrivacyGuard().build_safe_summary(raw())
        payload = summary.to_ai_payload()
        self.assertEqual(summary.event_type, "login_form")
        self.assertTrue(summary.is_https and summary.has_password_field)
        self.assertEqual(summary.host_category, "normal")
        self.assertFalse(summary.protected_mode)
        self.assertFalse(summary.hostname_looks_suspicious)
        self.assertNotIn("hostname", payload)
        self.assertNotIn("accounts.example.com", json.dumps(payload))

    def test_CT_PG_02_edge_unicode_webmail_vs_nested_lookalike(self):
        """Edge: Unicode-dot spelling of Gmail is protected; a nested
        look-alike is NOT protected and is flagged instead."""
        guard = PrivacyGuard()
        real = guard.build_safe_summary(raw(hostname="MAIL。GOOGLE.COM."))
        fake = guard.build_safe_summary(raw(hostname="mail.google.com.evil.example"))
        self.assertTrue(real.protected_mode)
        self.assertEqual(real.host_category, "protected_email")
        self.assertFalse(fake.protected_mode)
        self.assertTrue(fake.hostname_nesting_suspicious)
        homoglyph = guard.build_safe_summary(raw(hostname="gοogle.com"))  # Greek omicron
        self.assertTrue(homoglyph.hostname_looks_suspicious)

    def test_CT_PG_03_error_personal_fields_dropped_and_bad_input_refused(self):
        """Error: personal / unknown keys never reach the summary; a non-dict
        input raises ValueError instead of producing a summary."""
        tainted = raw(password="hunter2", page_text="Dear Bob", weird="x")
        payload = PrivacyGuard().build_safe_summary(tainted).to_ai_payload()
        dumped = json.dumps(payload)
        for value in ("hunter2", "Dear Bob"):
            self.assertNotIn(value, dumped)
        for key in ("password", "page_text", "weird", "hostname"):
            self.assertNotIn(key, payload)
        with self.assertRaises(ValueError):
            PrivacyGuard().build_safe_summary(["not", "a", "dict"])


# ==========================================================================
# Component 2 -- Threat Analyzer
# (PrivacyGuard summary -> rule set -> finding list -> severity aggregation
#  -> AI-eligibility decision)
# ==========================================================================

class CT2_ThreatAnalyzerComponent(unittest.TestCase):
    def analyze(self, **signals):
        return ThreatAnalyzer().analyze(PrivacyGuard().build_safe_summary(raw(**signals)))

    def test_CT_TA_01_normal_plain_http_page_is_warning(self):
        """Normal: HTTP page without a password -> one 'insecure_page' warning."""
        result = self.analyze(event_type="page_load", is_https=False,
                              has_password_field=False)
        self.assertEqual(result.level, "warning")
        self.assertEqual([f.code for f in result.findings], ["insecure_page"])
        self.assertFalse(result.needs_ai)

    def test_CT_TA_02_edge_many_findings_take_the_highest_severity(self):
        """Edge: several rules fire at once; overall level is the maximum
        (danger) and every individual reason is kept for the UI."""
        result = self.analyze(is_https=False, form_posts_cross_origin=True,
                              has_risky_download_link=True, has_qr_landing_signal=True)
        codes = {f.code for f in result.findings}
        self.assertEqual(result.level, "danger")
        self.assertEqual(codes, {"insecure_password_field", "cross_origin_login_form",
                                 "risky_download_link", "qr_landing_login"})
        qr_only = self.analyze(event_type="page_load", has_password_field=False,
                               has_qr_landing_signal=True)
        self.assertEqual(qr_only.level, "info")

    def test_CT_TA_03_error_protected_mode_overrides_risky_signals(self):
        """Error/guard case: on exact protected webmail the analyzer refuses to
        inspect further -- even contradictory risky flags give 'limited', no AI."""
        result = self.analyze(hostname="outlook.office.com", is_https=False,
                              form_posts_cross_origin=True, has_risky_download_link=True)
        self.assertEqual(result.level, "limited")
        self.assertEqual([f.code for f in result.findings], ["protected_mode_active"])
        self.assertFalse(result.needs_ai)


# ==========================================================================
# Component 3 -- Analysis Service
# (PrivacyGuard + ThreatAnalyzer + AIBudgetManager quota/cache + AI client)
# ==========================================================================

class CT3_AnalysisServiceComponent(unittest.TestCase):
    def test_CT_AS_01_normal_unclear_login_gets_ai_explanation(self):
        """Normal: unclear login -> one AI call with the sanitised payload."""
        ai = StubAI()
        result = service(ai).analyze_raw(raw(hostname="private-intranet.example"))
        self.assertEqual((result.level, result.source), ("unclear", "ai"))
        self.assertEqual(result.explanation, "Check the address bar first.")
        self.assertEqual(len(ai.payloads), 1)
        self.assertNotIn("private-intranet.example", json.dumps(ai.payloads[0]))

    def test_CT_AS_02_edge_cache_hit_and_quota_boundary(self):
        """Edge: a repeat of the same case is served from cache (no 2nd call);
        with a limit of 1 a *new* case after the slot is used is local-only;
        the next calendar day the quota resets."""
        today = [date(2026, 12, 4)]
        ai = StubAI()
        svc = service(ai, limit=1, clock=lambda: today[0])
        first = svc.analyze_raw(raw())
        repeat = svc.analyze_raw(raw())
        other = svc.analyze_raw(raw(link_count=99))
        self.assertEqual([first.source, repeat.source, other.source],
                         ["ai", "ai-cached", "local-only"])
        self.assertIn("limit", other.note.lower())
        self.assertEqual(len(ai.payloads), 1)
        today[0] = date(2026, 12, 5)
        self.assertEqual(svc.analyze_raw(raw(link_count=99)).source, "ai")

    def test_CT_AS_03_error_ai_outage_keeps_unclear_and_is_not_cached(self):
        """Error: provider failure -> 'unclear' kept, local-only, no
        explanation, and the failure is not cached (next call retries)."""
        ai = StubAI(fail=True)
        svc = service(ai)
        result = svc.analyze_raw(raw())
        self.assertEqual((result.level, result.source), ("unclear", "local-only"))
        self.assertIsNone(result.explanation)
        svc.analyze_raw(raw())
        self.assertEqual(len(ai.payloads), 2)


# ==========================================================================
# Component 4 -- Gemini AI client adapter
# (GeminiClient + SDK configuration: timeout, single attempt, system prompt,
#  response normalisation and error translation). SDK network is faked.
# ==========================================================================

class CT4_GeminiAdapterComponent(unittest.TestCase):
    def setUp(self):
        self.addCleanup(_install_fake_sdk())
        _SdkState.behaviour = "ok"
        _SdkState.captured = {}

    def test_CT_AI_01_normal_explanation_and_request_configuration(self):
        """Normal: text is trimmed; request uses 20 s timeout, 1 attempt, the
        configured model and only the safe JSON payload."""
        payload = PrivacyGuard().build_safe_summary(raw()).to_ai_payload()
        text = GeminiClient(api_key="k", model="gemini-test").explain(payload)
        cap = _SdkState.captured
        self.assertEqual(text, "Confirm the address before signing in.")
        self.assertEqual(cap["model"], "gemini-test")
        self.assertEqual(cap["http_options"].timeout, GEMINI_TIMEOUT_MS)
        self.assertEqual(cap["http_options"].retry_options.attempts, 1)
        self.assertEqual(json.loads(cap["contents"]), payload)
        self.assertIn("Do not assign a threat level", cap["config"].system_instruction)

    def test_CT_AI_02_edge_blank_reply_is_treated_as_unavailable(self):
        """Edge: an empty / whitespace reply is not shown as AI output."""
        _SdkState.behaviour = "empty"
        with self.assertRaises(AIUnavailableError):
            GeminiClient(api_key="k").explain({"event_type": "login_form"})

    def test_CT_AI_03_error_provider_failures_are_translated_without_leaks(self):
        """Error: HTTP 429 / transport crash / missing key all become
        AIUnavailableError, and the upstream message is not propagated."""
        for behaviour in ("api_error", "crash"):
            _SdkState.behaviour = behaviour
            with self.assertRaises(AIUnavailableError) as ctx:
                GeminiClient(api_key="k").explain({"event_type": "login_form"})
            self.assertNotIn("abc123", str(ctx.exception))
            self.assertNotIn("socket", str(ctx.exception))
        with self.assertRaises(AIUnavailableError):
            GeminiClient(api_key=None).explain({"event_type": "login_form"})


# ==========================================================================
# Component 5 -- Flask API Gateway
# (HTTP routing + JSON parsing + privacy/allow-list validation +
#  AnalysisService + repository counters)
# ==========================================================================

class CT5_FlaskGatewayComponent(unittest.TestCase):
    def setUp(self):
        self.repo = InMemoryThreatRepository()
        self.ai = StubAI()
        app = create_app(service=service(self.ai), repository=self.repo)
        app.testing = True
        self.http = app.test_client()

    def test_CT_GW_01_normal_valid_request_returns_verdict_and_counts_it(self):
        """Normal: a valid extension payload -> 200, AI verdict, counter +1."""
        res = self.http.post("/analyze", json=raw())
        body = res.get_json()
        self.assertEqual(res.status_code, 200)
        self.assertEqual((body["level"], body["source"]), ("unclear", "ai"))
        self.assertEqual(self.http.get("/stats").get_json()["counts"], {"ai": 1})

    def test_CT_GW_02_edge_server_derived_and_unknown_fields_rejected(self):
        """Edge: fields the server derives itself (protected_mode) or does not
        know are refused with 400 and nothing is counted or sent to AI."""
        res = self.http.post("/analyze", json=raw(protected_mode=True, extra_flag=1))
        self.assertEqual(res.status_code, 400)
        self.assertEqual(res.get_json()["fields"], ["extra_flag", "protected_mode"])
        self.assertEqual(self.repo.get_counts(), {})
        self.assertEqual(self.ai.payloads, [])

    def test_CT_GW_03_error_malformed_and_personal_requests(self):
        """Error: non-JSON body, JSON array, missing event_type and a personal
        field all return 400; the personal value is never echoed back."""
        cases = [
            self.http.post("/analyze", data="not json", content_type="text/plain"),
            self.http.post("/analyze", json=[1, 2, 3]),
            self.http.post("/analyze", json={"is_https": True}),
            self.http.post("/analyze", json={"event_type": "login_form",
                                              "email": "alice@example.com"}),
        ]
        self.assertEqual([r.status_code for r in cases], [400, 400, 400, 400])
        self.assertNotIn("alice@example.com", cases[3].get_data(as_text=True))
        self.assertEqual(self.repo.get_counts(), {})


# ==========================================================================
# Component 6 -- Shared-data repository
# (build_repository selection + InMemory store + MariaDB store with
#  graceful fallback + /rules and /stats routes reading it)
# ==========================================================================

class CT6_RepositoryComponent(unittest.TestCase):
    def test_CT_RP_01_normal_default_store_serves_rules_and_counts(self):
        """Normal: no DB configured -> in-memory store; /rules returns the 4
        shared rules and /stats reflects counted verdicts."""
        repo = build_repository(None)
        self.assertIsInstance(repo, InMemoryThreatRepository)
        http = create_app(service=service(StubAI(enabled=False)), repository=repo).test_client()
        http.post("/analyze", json=raw(is_https=False))
        self.assertEqual(http.get("/rules").get_json()["rules"], DEFAULT_RULES)
        self.assertEqual(http.get("/stats").get_json()["counts"], {"local": 1})

    def test_CT_RP_02_edge_counters_are_per_source_and_rules_are_copies(self):
        """Edge: counters are kept separately per verdict source, and callers
        cannot mutate the stored rule list through a returned copy."""
        repo = InMemoryThreatRepository()
        for name in ("local", "local", "ai", "local-protected"):
            repo.increment_counter(name)
        self.assertEqual(repo.get_counts(), {"local": 2, "ai": 1, "local-protected": 1})
        repo.get_rules().clear()
        self.assertEqual(len(repo.get_rules()), 4)

    def test_CT_RP_03_error_unreachable_mariadb_falls_back_to_memory(self):
        """Error: a configured but unreachable MariaDB (or missing driver)
        must not crash start-up -- the gateway still serves from memory."""
        bad = {"host": "127.0.0.1", "port": 1, "user": "u",
               "password": "p", "database": "wam"}
        repo = build_repository(bad)
        self.assertIsInstance(repo, InMemoryThreatRepository)
        http = create_app(service=service(StubAI(enabled=False)), repository=repo).test_client()
        self.assertEqual(http.get("/health").get_json(), {"status": "ok"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
