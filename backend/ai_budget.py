# ============================================================================
# Written by: Samip Kafle
# Date: Wed Dec 02 2026
# Description: Tracks optional Gemini attempts and caches explanations in the Flask worker.
# ============================================================================

"""Keeps optional AI usage cheap and predictable.

Enforces a shared daily call limit and caches results so an identical
warning doesn't spend budget twice. ``clock`` is injectable so the current
day doesn't have to come from the real system clock.

A ``daily_limit`` of 0 (or less) means **no limit** -- every call is allowed.
"""

from __future__ import annotations

from datetime import date
from threading import Lock
from typing import Callable


# ====================== Daily reservations and cache ========================
class AIBudgetManager:
    # Set up the limit, injectable clock, lock, and process-local storage.
    def __init__(
        self,
        daily_limit: int = 0,  # 0 or less = no limit
        clock: Callable[[], date] | None = None,
    ) -> None:
        self.daily_limit = daily_limit
        self._clock = clock or date.today
        self._lock = Lock()
        self._count_by_day: dict[str, int] = {}
        self._cache: dict[str, object] = {}

    # Use the backend clock's calendar date as the counter key.
    def _today(self) -> str:
        return self._clock().isoformat()

    # Report the number of available slots. A result of -1 means unlimited.
    def remaining(self) -> int:
        """Calls still allowed today (never negative). ``-1`` means unlimited."""
        with self._lock:
            if self.daily_limit <= 0:
                return -1  # no limit
            used = self._count_by_day.get(self._today(), 0)
            return max(0, self.daily_limit - used)

    # Check and increment in one locked step so concurrent requests respect a configured cap.
    def reserve_call(self) -> bool:
        """Spend one slot before an attempt, even if the provider fails.

        Always succeeds when there is no limit (``daily_limit <= 0``).
        """
        with self._lock:
            today = self._today()
            used = self._count_by_day.get(today, 0)
            if self.daily_limit > 0 and used >= self.daily_limit:
                return False
            self._count_by_day[today] = used + 1
            return True

    # Look up a previous result for an identical sanitized feature set.
    def cache_get(self, key: str):
        """Return a cached result for ``key`` or ``None`` on a miss."""
        return self._cache.get(key)

    # Store a successful analysis for reuse by a later request.
    def cache_put(self, key: str, value) -> None:
        """Remember a result so an identical case need not call AI again."""
        self._cache[key] = value
