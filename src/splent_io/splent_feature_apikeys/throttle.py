"""Throttle for failed credential attempts.

POST /api/v1/auth/tokens is the only endpoint in the whole product that accepts
a password over the API, so it is the one worth slowing down. Successful calls
are never counted, only failures, and a success clears the bucket.

The counters live in the process, which is deliberate: the marketplace has no
shared counter store, and an in process sliding window needs no dependency and
no configuration to be useful. With several web workers the effective allowance
is multiplied by the number of workers, which still bounds a brute force attempt
to a small multiple of the configured budget.

Two properties matter more than the counting, because without them the throttle
is a better denial of service than the one it prevents.

BOUNDED MEMORY. Every bucket key is a fixed length digest, never the caller's
own text, and the store has a hard ceiling on how many keys it holds. An
earlier version keyed on ``f"{remote_addr}|{email.lower()}"`` with the address
taken straight from the request body, and only ever evicted a key when that
exact key was looked up again. A caller sending a different ten kilobyte
address on every request planted a permanent entry each time and nothing would
ever visit it again, so the process grew until the OOM reaper took it. Keys are
digests now, expired entries are swept on every write, and when the ceiling is
reached the coldest entries go first.

NEVER A LOCKOUT. A bucket only ever refuses a caller who has not proved the
password. See ``routes.api_create_token``: the address bucket is consulted
before the password check because that is the work worth avoiding, and the
account bucket only after it, so somebody who types their own password
correctly is let in no matter how much noise a stranger has made against their
address.
"""

from __future__ import annotations

import hashlib
import threading
import time
from collections import OrderedDict

#: Hard ceiling on how many buckets one process keeps. Reached only under an
#: attack, since a real deployment has orders of magnitude fewer callers than
#: this. Each entry is a 32 character key and a short list of floats, so the
#: whole store is bounded to a few megabytes whatever arrives.
DEFAULT_MAX_KEYS = 10_000

#: Length of a bucket key. A truncated sha256, so the key is the same size for
#: every caller and none of it is text the caller chose.
_KEY_LENGTH = 32


def bucket_key(*parts: str) -> str:
    """A fixed length bucket key built from caller supplied values.

    The parts are never stored, only their digest, so the memory one caller can
    make this module allocate does not depend on what they send. Values are
    joined with a separator that cannot appear in the digest of another
    combination, so (a, bc) and (ab, c) are different buckets.
    """
    joined = "\x00".join(str(part or "") for part in parts)
    return hashlib.sha256(joined.encode("utf-8", "replace")).hexdigest()[:_KEY_LENGTH]


class SlidingWindowThrottle:
    """Sliding window counter of recent failures, keyed by caller.

    The store is an ``OrderedDict`` used as an LRU: every touch moves a key to
    the end, so evicting from the front drops the coldest bucket, which is the
    one whose failures are closest to falling out of the window anyway.
    """

    def __init__(
        self,
        max_attempts: int = 5,
        window_seconds: int = 300,
        max_keys: int = DEFAULT_MAX_KEYS,
    ):
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self.max_keys = max_keys
        self._failures: OrderedDict[str, list[float]] = OrderedDict()
        self._lock = threading.Lock()

    # ── Internals, all called with the lock held ──────────────────────

    def _recent(self, key: str, now: float) -> list[float]:
        cutoff = now - self.window_seconds
        recent = [at for at in self._failures.get(key, []) if at > cutoff]
        if recent:
            self._failures[key] = recent
            self._failures.move_to_end(key)
        else:
            self._failures.pop(key, None)
        return recent

    def _sweep(self, now: float) -> None:
        """Drop every bucket whose failures have all fallen out of the window.

        Runs on each recorded failure rather than on a timer, because a timer
        is a thread this feature does not need: the only thing that grows the
        store is a failure, so the only moment it can need shrinking is when
        one is recorded.
        """
        cutoff = now - self.window_seconds
        dead = [
            key
            for key, stamps in self._failures.items()
            if not stamps or stamps[-1] <= cutoff
        ]
        for key in dead:
            del self._failures[key]

    def _evict_to_ceiling(self) -> None:
        """Keep the store under its ceiling, coldest bucket first.

        Reached only when more distinct callers fail inside one window than the
        ceiling allows, which is an attack rather than a deployment. Dropping a
        bucket costs an attacker at most a full budget of extra attempts and
        costs the process nothing, which is the right way round.
        """
        while len(self._failures) > self.max_keys:
            self._failures.popitem(last=False)

    # ── The three operations routes use ───────────────────────────────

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
            self._sweep(now)
            recent = self._recent(key, now)
            recent.append(now)
            self._failures[key] = recent
            self._failures.move_to_end(key)
            self._evict_to_ceiling()

    def clear(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)

    def reset(self) -> None:
        """Forget every counter. Used by tests."""
        with self._lock:
            self._failures.clear()

    def size(self) -> int:
        """How many buckets are held. Read by the tests that bound this."""
        with self._lock:
            return len(self._failures)


#: Kept under its old name so nothing that imported it has to change.
CredentialThrottle = SlidingWindowThrottle

#: Failures from one source address against one account. Checked BEFORE the
#: password is verified, because verifying one is the expensive work and this
#: is a budget the caller spends on themselves.
credential_throttle = SlidingWindowThrottle()

#: Failures against one account from anywhere at all. Its ceiling is higher on
#: purpose: it aggregates every address in the world, so it must not fire
#: before the per address budget that is meant to catch a single attacker
#: first. It exists for the distributed case, where a pool of addresses gives
#: five free guesses each and no account level ceiling at all.
#:
#: It is checked only AFTER the credentials have been read and only when they
#: were wrong, which is what keeps it from becoming a lockout: whoever knows
#: the password is let in however much noise a stranger has made.
account_throttle = SlidingWindowThrottle(max_attempts=20)


def configure_from_app(app) -> None:
    window = app.config.get("APIKEYS_LOGIN_WINDOW_SECONDS", 300)
    max_keys = app.config.get("APIKEYS_THROTTLE_MAX_KEYS", DEFAULT_MAX_KEYS)

    credential_throttle.max_attempts = app.config.get("APIKEYS_MAX_LOGIN_ATTEMPTS", 5)
    credential_throttle.window_seconds = window
    credential_throttle.max_keys = max_keys

    account_throttle.max_attempts = app.config.get("APIKEYS_MAX_ACCOUNT_ATTEMPTS", 20)
    account_throttle.window_seconds = window
    account_throttle.max_keys = max_keys
