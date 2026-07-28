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
