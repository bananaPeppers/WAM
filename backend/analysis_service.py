# ============================================================================
# Written by: Samip Kafle
# Date: Wed Dec 02 2026
# Description: Runs local rules first, then adds optional Gemini advice for an unclear result.
# ============================================================================

"""The warning pipeline: ties the Privacy Guard, Threat Analyzer, and AI
budget together with an (injectable) AI client.

For one page event, decides whether the local verdict is enough or whether
a single optional AI call is worth making -- and makes sure protected
webmail pages never reach the AI.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

from ai_client import AIUnavailableError
from ai_budget import AIBudgetManager
from privacy_guard import PrivacyGuard, SafeFeatureSummary
from threat_rules import ThreatAnalyzer, ThreatFinding

# Notes shown when the optional AI step did not run. They make clear that
# ONLY local/backend rules were applied -- no AI analysis occurred.
_LOCAL_ONLY_NOTE = "Additional AI analysis was unavailable; showing local checks only."
_BUDGET_NOTE = (
    "Additional AI analysis was unavailable (daily limit reached); "
    "showing local checks only."
)


@dataclass(frozen=True)
class AnalysisResult:
    """Final verdict returned to the gateway / UI."""

    level: str
    source: str  # local | ai | ai-cached | local-protected | local-only
    findings: list[ThreatFinding] = field(default_factory=list)
    explanation: str | None = None
    note: str | None = None

    # Convert the verdict and its findings to plain data for the Flask JSON response.
    def to_dict(self) -> dict:
        return {
            "level": self.level,
            "source": self.source,
            "findings": [asdict(f) for f in self.findings],
            "explanation": self.explanation,
            "note": self.note,
        }


# =========================== Analysis workflow =============================
class AnalysisService:
    # Keep the guard, rules, budget, and AI client injectable for offline tests.
    def __init__(
        self,
        guard: PrivacyGuard,
        analyzer: ThreatAnalyzer,
        budget: AIBudgetManager,
        ai_client,
    ) -> None:
        self.guard = guard
        self.analyzer = analyzer
        self.budget = budget
        self.ai_client = ai_client

    # Hand the incoming signals to the privacy guard before analysis.
    def analyze_raw(self, raw_signals: dict) -> AnalysisResult:
        """Build a safe summary from raw signals, then analyze it."""
        summary = self.guard.build_safe_summary(raw_signals)
        return self.analyze_summary(summary)

    # Choose the result source after applying local rules and checking AI eligibility.
    def analyze_summary(self, summary: SafeFeatureSummary) -> AnalysisResult:
        # Step 1: Compute severity and findings using deterministic rules.
        verdict = self.analyzer.analyze(summary)

        # Protected webmail: local only, never any AI call.
        if summary.protected_mode:
            return AnalysisResult(
                level=verdict.level,
                source="local-protected",
                findings=verdict.findings,
                note="Protected mode: email content not scanned.",
            )

        # A clear local verdict needs no AI.
        if not verdict.needs_ai:
            return AnalysisResult(
                level=verdict.level,
                source="local",
                findings=verdict.findings,
            )

        # Unclear case: a login form that passed local checks. AI help is
        # OPTIONAL. When it is unavailable, disabled, or over budget we KEEP
        # the "unclear" verdict (never downgrade it to "safe") and say so
        # plainly -- the response must not look like AI analysis happened.

        # Reuse a real, cached AI result if we have one for this (non-personal)
        # feature set.
        # Step 2: Check for a cached explanation before reserving a provider attempt.
        key = summary.cache_key()
        cached = self.budget.cache_get(key)
        if cached is not None:
            return AnalysisResult(
                level=cached.level,
                source="ai-cached",
                findings=cached.findings,
                explanation=cached.explanation,
            )

        # No AI configured / disabled: stay unclear, local-only. Don't even
        # touch the budget -- nothing was called.
        if not getattr(self.ai_client, "enabled", False):
            return self._local_only(verdict)

        # Shared daily budget spent: stay unclear, local-only.
        if not self.budget.reserve_call():
            return self._local_only(verdict, _BUDGET_NOTE)

        try:
            # Step 3: Send only the sanitized flag dictionary to Gemini.
            explanation = self.ai_client.explain(summary.to_ai_payload())
        except AIUnavailableError:
            # Network / quota / auth failure: stay unclear, local-only.
            return self._local_only(verdict)

        # A genuine AI explanation. Keep the local severity ("unclear") -- the
        # AI adds context, not a threat level -- and mark source="ai" so the UI
        # can show that real AI analysis occurred.
        result = AnalysisResult(
            level=verdict.level,
            source="ai",
            findings=verdict.findings,
            explanation=explanation,
        )
        self.budget.cache_put(key, result)
        return result

    # Return the same local severity and findings with a fallback note.
    def _local_only(self, verdict, note: str = _LOCAL_ONLY_NOTE) -> AnalysisResult:
        """Verdict for an unclear page when no AI result is available.

        Preserves the local level (e.g. "unclear") and findings, flags the
        source as ``local-only``, and carries NO explanation -- so nothing can
        be mistaken for AI output.
        """
        return AnalysisResult(
            level=verdict.level,
            source="local-only",
            findings=verdict.findings,
            explanation=None,
            note=note,
        )
