"""
Unit tests for the failed credential throttle.

Time is passed in explicitly so the sliding window can be exercised without
any waiting.
"""

from splent_io.splent_feature_apikeys.throttle import (
    CredentialThrottle,
    SlidingWindowThrottle,
    bucket_key,
)

KEY = "10.0.0.1|developer@example.com"


def spent(throttle, key, times, now):
    for _ in range(times):
        throttle.record_failure(key, now=now)


def test_a_caller_with_no_history_is_allowed():
    assert CredentialThrottle(3, 60).retry_after(KEY, now=100.0) == 0


def test_failures_below_the_budget_do_not_block():
    throttle = CredentialThrottle(3, 60)
    spent(throttle, KEY, 2, now=100.0)
    assert throttle.retry_after(KEY, now=100.0) == 0


def test_spending_the_budget_blocks_the_caller():
    throttle = CredentialThrottle(3, 60)
    spent(throttle, KEY, 3, now=100.0)
    assert throttle.retry_after(KEY, now=100.0) > 0


def test_the_block_names_how_long_to_wait():
    throttle = CredentialThrottle(3, 60)
    spent(throttle, KEY, 3, now=100.0)
    # The oldest failure leaves the window at t=160.
    assert throttle.retry_after(KEY, now=130.0) <= 31
    assert throttle.retry_after(KEY, now=130.0) >= 30


def test_the_window_slides_and_frees_the_caller():
    throttle = CredentialThrottle(3, 60)
    spent(throttle, KEY, 3, now=100.0)
    assert throttle.retry_after(KEY, now=161.0) == 0


def test_a_success_clears_the_history():
    throttle = CredentialThrottle(3, 60)
    spent(throttle, KEY, 3, now=100.0)
    throttle.clear(KEY)
    assert throttle.retry_after(KEY, now=100.0) == 0


def test_callers_are_counted_apart():
    throttle = CredentialThrottle(3, 60)
    spent(throttle, KEY, 3, now=100.0)
    assert throttle.retry_after("10.0.0.2|other@example.com", now=100.0) == 0


def test_reset_forgets_every_caller():
    throttle = CredentialThrottle(3, 60)
    spent(throttle, KEY, 3, now=100.0)
    throttle.reset()
    assert throttle.retry_after(KEY, now=100.0) == 0


# ── Bounded memory ───────────────────────────────────────────────────
#
# The throttle is the only thing an unauthenticated caller can make this
# process allocate, so what it holds has to be bounded by configuration rather
# than by what arrives.


def test_a_bucket_key_is_the_same_size_whatever_it_is_built_from():
    """Keys used to be f"{remote_addr}|{email.lower()}", verbatim.

    ``email`` came straight out of the JSON body with no length check, so a
    caller sending a different ten kilobyte address on every request planted a
    ten kilobyte key each time, and nothing ever visited it again to evict it.
    A million cheap requests left about ten gigabytes resident in every worker.
    """
    short = bucket_key("10.0.0.1", "a@x")
    enormous = bucket_key("10.0.0.1", "b" * 100_000 + "@x")

    assert len(short) == len(enormous) == 32
    assert short != enormous


def test_bucket_keys_do_not_collide_across_the_separator():
    assert bucket_key("a", "bc") != bucket_key("ab", "c")


def test_the_store_never_grows_past_its_ceiling():
    throttle = SlidingWindowThrottle(max_attempts=3, window_seconds=60, max_keys=50)
    for index in range(5_000):
        throttle.record_failure(bucket_key("10.0.0.1", f"{index}@x"), now=100.0)

    assert throttle.size() <= 50


def test_buckets_that_have_fallen_out_of_the_window_are_swept():
    """Eviction used to happen only when that exact key was looked up again.

    A key nobody ever looks up again is exactly what an attacker generates, so
    the one path that freed memory was the one path they never took.
    """
    throttle = SlidingWindowThrottle(max_attempts=3, window_seconds=60)
    for index in range(100):
        throttle.record_failure(bucket_key("10.0.0.1", f"{index}@x"), now=100.0)
    assert throttle.size() == 100

    # One failure long after the window, and every stale bucket goes with it.
    throttle.record_failure(bucket_key("10.0.0.1", "late@x"), now=1000.0)

    assert throttle.size() == 1


def test_sweeping_keeps_a_bucket_that_is_still_inside_the_window():
    throttle = SlidingWindowThrottle(max_attempts=3, window_seconds=60)
    throttle.record_failure(bucket_key("10.0.0.1", "recent@x"), now=100.0)

    throttle.record_failure(bucket_key("10.0.0.2", "other@x"), now=130.0)

    assert throttle.size() == 2


# ── One count for every worker ───────────────────────────────────────
#
# The counters used to live in each process, so seventeen gunicorn workers
# gave a guesser seventeen budgets: forty failures met two refusals in the
# production rehearsal. The token endpoint now counts in auth's shared store.


class _App:
    def __init__(self, **config):
        self.config = config


def test_the_token_endpoint_counts_in_the_shared_store():
    from splent_io.splent_feature_apikeys.throttle import (
        account_throttle,
        credential_throttle,
    )
    from splent_io.splent_feature_auth.throttle import SharedThrottle

    assert isinstance(credential_throttle, SharedThrottle)
    assert isinstance(account_throttle, SharedThrottle)


def test_its_buckets_are_apart_from_the_login_form_s():
    """The token endpoint keeps its own budget, so its buckets are its own."""
    from splent_io.splent_feature_apikeys.throttle import (
        account_throttle,
        credential_throttle,
    )
    from splent_io.splent_feature_auth.throttle import (
        login_account_throttle,
        login_address_throttle,
    )

    namespaces = {
        credential_throttle.namespace,
        account_throttle.namespace,
        login_address_throttle.namespace,
        login_account_throttle.namespace,
    }
    assert len(namespaces) == 4


def test_it_keeps_its_own_settings():
    from splent_io.splent_feature_apikeys.throttle import (
        account_throttle,
        configure_from_app,
        credential_throttle,
    )

    saved = [
        (t, t.max_attempts, t.window_seconds, t.max_keys)
        for t in (credential_throttle, account_throttle)
    ]
    try:
        configure_from_app(
            _App(
                APIKEYS_MAX_LOGIN_ATTEMPTS=7,
                APIKEYS_MAX_ACCOUNT_ATTEMPTS=33,
                APIKEYS_LOGIN_WINDOW_SECONDS=120,
                APIKEYS_THROTTLE_MAX_KEYS=99,
            )
        )
        assert credential_throttle.max_attempts == 7
        assert account_throttle.max_attempts == 33
        assert credential_throttle.window_seconds == 120
        assert account_throttle.window_seconds == 120
        assert credential_throttle.max_keys == 99
    finally:
        for throttle, attempts, window, keys in saved:
            throttle.max_attempts = attempts
            throttle.window_seconds = window
            throttle.max_keys = keys
