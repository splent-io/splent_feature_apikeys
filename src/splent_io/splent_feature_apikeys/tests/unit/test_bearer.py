"""How API v2 answers a token it does not take (bearer.py): RFC 6750's
challenge, and the codes of v1's refusals."""

from splent_io.splent_feature_apikeys.bearer import challenge, problem_of
from splent_io.splent_feature_apikeys.decorators import Refusal


def _refusal(status, code, retry_after=None):
    return Refusal(status, {"error": "Words", "code": code}, retry_after)


def test_the_challenge_names_the_realm_the_error_and_the_scope():
    assert challenge() == 'Bearer realm="api"'
    assert challenge("insufficient_scope", "datasets:write") == (
        'Bearer realm="api", error="insufficient_scope", scope="datasets:write"'
    )


def test_a_token_that_is_not_valid_is_a_401():
    for code in ("invalid_token", "token_revoked", "token_expired"):
        problem = problem_of(_refusal(403, code))
        assert problem.status == 401
        assert problem.code == code
        assert 'error="invalid_token"' in problem.headers["WWW-Authenticate"]


def test_a_missing_scope_is_a_403_that_names_it():
    problem = problem_of(_refusal(403, "insufficient_scope"), "datasets:read")

    assert problem.status == 403
    assert 'scope="datasets:read"' in problem.headers["WWW-Authenticate"]


def test_an_inactive_account_and_a_spent_budget_keep_their_status():
    inactive = problem_of(_refusal(403, "account_inactive"))
    limited = problem_of(_refusal(429, "rate_limited", retry_after=30))

    assert (inactive.status, inactive.headers) == (403, {})
    assert limited.status == 429
    assert limited.headers == {"Retry-After": "30"}
