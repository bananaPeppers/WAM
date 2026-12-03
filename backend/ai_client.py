# ============================================================================
# Written by: Samip Kafle
# Date: Wed Dec 02 2026
# Description: Calls the Gemini SDK for an explanation and turns provider failures into local fallback.
# ============================================================================

"""Optional connection to Google Gemini.

Disabled unless an API key is configured, so the rest of the app works fine
without any key or network access. Only the approved, non-personal
``SafeFeatureSummary`` fields are ever passed in here -- no password, page
text, or full URL.
"""

from __future__ import annotations

import json
import logging


# ====================== Model, timeout, and prompt =========================
DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"
# The Google GenAI API rejects deadlines under 10s ("Minimum allowed deadline
# is 10s"). Keep comfortably above that minimum.
GEMINI_TIMEOUT_MS = 20_000
_LOGGER = logging.getLogger(__name__)
_SYSTEM_INSTRUCTION = (
    "You are a browser safety helper. In one or two plain sentences, suggest "
    "what the user can check before signing in. Base your advice only on the "
    "provided security flags. The flags cannot verify a site's identity or "
    "safety. Do not assign a threat level, claim to have inspected the page, "
    "or invent evidence."
)


class AIUnavailableError(Exception):
    """Raised when AI help cannot be provided (no key, quota, or network)."""


class GeminiClient:
    """Thin wrapper around Google Gemini. Disabled without an API key."""

    # Keep the server-side configuration until a request actually needs Gemini.
    def __init__(
        self, api_key: str | None = None, model: str = DEFAULT_GEMINI_MODEL
    ) -> None:
        self.api_key = api_key
        self.model = model

    # The presence of a configured key determines whether the client is enabled.
    @property
    def enabled(self) -> bool:
        return bool(self.api_key)

    # Send the approved summary as JSON and return a short explanation.
    def explain(self, safe_payload: dict) -> str:
        """Return a short, plain-language note about the safe feature flags.

        Raises :class:`AIUnavailableError` if no key is configured or the call
        fails, so the caller can fall back to local-only warnings.
        """
        if not self.api_key:
            raise AIUnavailableError("No Gemini API key configured.")

        try:
            from google import genai
            from google.genai import errors, types
        except ImportError:
            _LOGGER.warning("Gemini SDK is unavailable.")
            raise AIUnavailableError("Gemini SDK is unavailable.") from None

        try:
            # Use a single SDK attempt and a shorter timeout than the extension's wait.
            with genai.Client(
                api_key=self.api_key,
                vertexai=False,
                http_options=types.HttpOptions(
                    timeout=GEMINI_TIMEOUT_MS,
                    retry_options=types.HttpRetryOptions(attempts=1),
                ),
            ) as client:
                response = client.models.generate_content(
                    model=self.model,
                    contents=json.dumps(safe_payload),
                    config=types.GenerateContentConfig(
                        system_instruction=_SYSTEM_INSTRUCTION,
                        max_output_tokens=512,
                    ),
                )
                text = (response.text or "").strip()
        except errors.APIError as error:
            # The status code is useful for troubleshooting. The exception
            # message, response body, and request details must stay private.
            _LOGGER.warning("Gemini API request failed (HTTP %d).", error.code)
            raise AIUnavailableError("Gemini request failed.") from None
        except Exception:
            _LOGGER.warning("Gemini request or response processing failed.")
            raise AIUnavailableError("Gemini request failed.") from None

        # A blank reply is treated as unavailable so the caller can fall back.
        if not text:
            _LOGGER.warning("Gemini returned no explanation.")
            raise AIUnavailableError("Gemini returned an empty response.")
        return text
