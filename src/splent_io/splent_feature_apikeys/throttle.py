"""Throttle for failed credential attempts.

POST /api/v1/auth/tokens is the only endpoint in the whole product that accepts
a password over the API, so it is the one worth slowing down. Successful calls
are never counted, only failures, and a success clears the bucket.

The counters live in the process, which is deliberate: the marketplace has no
shared counter store, and an in process sliding window needs no dependency and
no configuration to be useful. With several web workers the effective allowance
is multiplied by the number of workers, which still bounds a brute force attempt
to a small multiple of the configured budget.
"""

from __future__ import annotations

import threading
import time


class CredentialThrottle:
    """Sliding window counter of recent failures, keyed by caller."""

    def __init__(self, max_attempts: int = 5, window_seconds: int = 300):
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._failures: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def _recent(self, key: str, now: float) -> list[float]:
        cutoff = now - self.window_seconds
        recent = [at for at in self._failures.get(key, []) if at > cutoff]
        if recent:
            self._failures[key] = recent
        else:
            self._failures.pop(key, None)
        return recent

    def retry_after(self, key: str, now: float | None = None) -> int:
        """Seconds the caller must wait, or 0 when the call is allowed."""
        now = time.monotonic() if now is None else now
        with self._lock:
            recent = self._recent(key, now)
            if len(recent) < self.max_attempts:
                return 0
            # The window frees a slot when the oldest failure falls out of it.
            return max(1, int(recent[0] + self.window_seconds - now) + 1)

    def record_failure(self, key: str, now: float | None = None) -> None:
        now = time.monotonic() if now is None else now
        with self._lock:
            recent = self._recent(key, now)
            recent.append(now)
            self._failures[key] = recent

    def clear(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)

    def reset(self) -> None:
        """Forget every counter. Used by tests."""
        with self._lock:
            self._failures.clear()


# One shared instance per process. Configured from app.config on first use so
# the module stays importable without an application context.
credential_throttle = CredentialThrottle()


def configure_from_app(app) -> None:
    credential_throttle.max_attempts = app.config.get("APIKEYS_MAX_LOGIN_ATTEMPTS", 5)
    credential_throttle.window_seconds = app.config.get(
        "APIKEYS_LOGIN_WINDOW_SECONDS", 300
    )
