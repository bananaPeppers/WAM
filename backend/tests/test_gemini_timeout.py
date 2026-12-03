# ============================================================================
# Written by: Samip Kafle
# Date: Wed Dec 02 2026
# Description: Checks timeout settings, budget behavior, and the default model without network access.
# ============================================================================

"""Regression tests for the Gemini request timeout and related invariants.

Background: the Google GenAI API rejected an 8s deadline with
"Manually set deadline 8s is too short. Minimum allowed deadline is 10s."
These tests pin the timeout above that minimum, prove the value actually
reaches the SDK call, and guard the companion constants (extension timeout,
daily limits, model) without needing the real SDK, a network, or a key.
"""

from __future__ import annotations

import os
import re
import sys
import types
import unittest

BACKEND = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BACKEND not in sys.path:
    sys.path.insert(0, BACKEND)
REPO = os.path.dirname(BACKEND)

from ai_budget import AIBudgetManager  # noqa: E402
import ai_client  # noqa: E402
from ai_client import DEFAULT_GEMINI_MODEL, GEMINI_TIMEOUT_MS, GeminiClient  # noqa: E402

# The Google GenAI API's documented minimum request deadline.
MIN_ALLOWED_DEADLINE_MS = 10_000


# Read a named integer setting directly from the extension's background script.
def _ext_int_const(name: str) -> int:
    """Read an integer `var NAME = <int>` from extension/background.js."""
    path = os.path.join(REPO, "extension", "background.js")
    with open(path, "r", encoding="utf-8") as handle:
        text = handle.read()
    match = re.search(r"var\s+" + re.escape(name) + r"\s*=\s*(\d+)", text)
    assert match, name + " not found in background.js"
    return int(match.group(1))


# --- A minimal fake of the google-genai SDK --------------------------------

_CAPTURED: dict = {}


# ====================== In-process SDK stand-ins ============================
class _FakeHttpOptions:
    # Keep the supplied timeout and retry policy available for assertions.
    def __init__(self, timeout=None, retry_options=None):
        self.timeout = timeout
        self.retry_options = retry_options


# Stand in for the SDK's retry options.
class _FakeHttpRetryOptions:
    # Record the number of attempts requested by the application.
    def __init__(self, attempts=1):
        self.attempts = attempts


# Stand in for the options passed to text generation.
class _FakeGenerateContentConfig:
    # Store the system instruction and output token limit.
    def __init__(self, system_instruction=None, max_output_tokens=None):
        self.system_instruction = system_instruction
        self.max_output_tokens = max_output_tokens


# Provide a fixed nonempty explanation in place of a model response.
class _FakeResponse:
    text = "Confirm the web address matches the service you expect."


class _FakeModels:
    # Record the model and payload, then return the fixed response.
    def generate_content(self, model=None, contents=None, config=None):
        _CAPTURED["model"] = model
        _CAPTURED["contents"] = contents
        return _FakeResponse()


# Stand in for the SDK's context-managed client.
class _FakeClient:
    # Capture HTTP options and attach the fake model interface.
    def __init__(self, api_key=None, vertexai=False, http_options=None):
        _CAPTURED["http_options"] = http_options
        self.models = _FakeModels()

    # Return the test client when the production context manager opens.
    def __enter__(self):
        return self

    # Let any exception inside the context propagate.
    def __exit__(self, *exc):
        return False


class _FakeAPIError(Exception):
    # Provide a numeric status code on the test API exception.
    def __init__(self, code=0):
        super().__init__("fake")
        self.code = code


# Temporarily register fake Google modules so lazy imports resolve offline.
def _install_fake_sdk():
    """Register a fake `google.genai` tree; returns a restore() callable."""
    names = ["google", "google.genai", "google.genai.errors", "google.genai.types"]
    saved = {name: sys.modules.get(name) for name in names}

    genai_mod = types.ModuleType("google.genai")
    genai_mod.Client = _FakeClient
    errors_mod = types.ModuleType("google.genai.errors")
    errors_mod.APIError = _FakeAPIError
    types_mod = types.ModuleType("google.genai.types")
    types_mod.HttpOptions = _FakeHttpOptions
    types_mod.HttpRetryOptions = _FakeHttpRetryOptions
    types_mod.GenerateContentConfig = _FakeGenerateContentConfig
    genai_mod.errors = errors_mod
    genai_mod.types = types_mod
    google_mod = types.ModuleType("google")
    google_mod.genai = genai_mod

    sys.modules["google"] = google_mod
    sys.modules["google.genai"] = genai_mod
    sys.modules["google.genai.errors"] = errors_mod
    sys.modules["google.genai.types"] = types_mod

    # Restore original imports or remove names that existed only for this test.
    def restore():
        for name, module in saved.items():
            if module is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = module

    return restore


class GeminiTimeoutFlowsToSdk(unittest.TestCase):
    # Clear old request captures and register cleanup for the stand-ins.
    def setUp(self):
        _CAPTURED.clear()
        self._restore = _install_fake_sdk()
        self.addCleanup(self._restore)

    # Confirm the normal explain call passes the 20-second timeout to the SDK.
    def test_configured_timeout_reaches_the_sdk(self):
        text = GeminiClient(api_key="test-key").explain(
            {"event_type": "login_form", "host_category": "normal", "is_https": True}
        )
        self.assertTrue(text)  # fallback not triggered
        http_options = _CAPTURED.get("http_options")
        self.assertIsNotNone(http_options, "SDK client was not constructed")
        self.assertEqual(http_options.timeout, GEMINI_TIMEOUT_MS)
        self.assertEqual(http_options.timeout, 20_000)

    # Verify that the SDK receives the default model when none is supplied.
    def test_uses_the_preserved_model(self):
        GeminiClient(api_key="test-key").explain({"event_type": "login_form"})
        self.assertEqual(_CAPTURED.get("model"), DEFAULT_GEMINI_MODEL)

    # Check that the generated content has no hostname field.
    def test_only_the_safe_payload_is_sent(self):
        # Mirrors SafeFeatureSummary.to_ai_payload(): no hostname is ever present.
        GeminiClient(api_key="test-key").explain(
            {"event_type": "login_form", "host_category": "normal"}
        )
        self.assertNotIn("hostname", _CAPTURED.get("contents", ""))

    # Expect the unavailable signal immediately when no server key is set.
    def test_missing_key_still_falls_back(self):
        # Local fallback behavior must be unchanged.
        with self.assertRaises(ai_client.AIUnavailableError):
            GeminiClient(api_key=None).explain({"event_type": "login_form"})


class TimeoutAndBudgetInvariants(unittest.TestCase):
    # Check the configured backend deadline against the provider minimum.
    def test_backend_timeout_above_api_minimum(self):
        self.assertEqual(GEMINI_TIMEOUT_MS, 20_000)
        self.assertGreaterEqual(GEMINI_TIMEOUT_MS, MIN_ALLOWED_DEADLINE_MS)

    # Keep enough browser wait time for a slow backend reply.
    def test_extension_timeout_outlasts_backend(self):
        backend_timeout = _ext_int_const("BACKEND_TIMEOUT_MS")
        self.assertEqual(backend_timeout, 25_000)
        # The extension must wait longer than the backend's own Gemini deadline,
        # or it would abort before a slow AI call could return.
        self.assertGreater(backend_timeout, GEMINI_TIMEOUT_MS)

    # Verify both shipped configs default to unlimited.
    def test_daily_limits_disabled_by_default(self):
        # Both budgets now default to "no limit" (0 or less).
        self.assertLessEqual(AIBudgetManager().daily_limit, 0)  # backend budget
        self.assertLessEqual(_ext_int_const("DEFAULT_BUDGET_LIMIT"), 0)  # extension budget

    # Reserve repeatedly and confirm the remaining-count sentinel is -1.
    def test_unlimited_budget_never_blocks(self):
        budget = AIBudgetManager()  # default: no limit
        for _ in range(50):
            self.assertTrue(budget.reserve_call())
        self.assertEqual(budget.remaining(), -1)  # -1 signals unlimited

    # Verify that a positive limit blocks attempts after the configured count.
    def test_positive_limit_still_enforced(self):
        # The mechanism stays intact, so a cap can be restored via config.
        budget = AIBudgetManager(daily_limit=2)
        self.assertTrue(budget.reserve_call())
        self.assertTrue(budget.reserve_call())
        self.assertFalse(budget.reserve_call())

    # Pin the default model identifier expected by the deployment.
    def test_model_preserved(self):
        self.assertEqual(DEFAULT_GEMINI_MODEL, "gemini-3.5-flash-lite")


if __name__ == "__main__":
    unittest.main()
