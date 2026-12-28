"""require_token(..., public=True): a caller without a token gets through as
nobody, a number of calls a minute per address, and one with a token is
checked as anywhere else (AP-4)."""

import pytest
from flask import g

from splent_io.splent_feature_apikeys.decorators import require_token
from splent_io.splent_feature_apikeys.throttle import public_throttle


@pytest.fixture(autouse=True)
def _a_fresh_budget():
    public_throttle.reset()
    yield
    public_throttle.reset()


@require_token("read_spl", public=True)
def _public_view():
    return {"user": getattr(g.api_user, "email", None)}


def _call(test_app, headers=None, address="127.0.0.1"):
    with test_app.test_request_context(
        "/api/v1/public", headers=headers or {}, environ_base={"REMOTE_ADDR": address}
    ):
        answer = _public_view()
    if isinstance(answer, tuple):
        response, status = answer
        return status, response.get_json(), response.headers
    return 200, answer, {}


def test_a_caller_without_a_token_is_nobody(test_app):
    assert _call(test_app) == (200, {"user": None}, {})


def test_a_caller_with_a_token_is_its_owner(test_app, developer, developer_token):
    status, body, _headers = _call(
        test_app, {"Authorization": f"Bearer {developer_token}"}
    )

    assert (status, body) == (200, {"user": developer.email})


def test_a_token_that_is_not_valid_is_refused(test_app):
    status, body, _headers = _call(test_app, {"Authorization": "Bearer splent_nope"})

    assert (status, body["code"]) == (403, "invalid_token")


def test_past_the_budget_the_address_waits(test_app, monkeypatch):
    monkeypatch.setitem(test_app.config, "APIKEYS_PUBLIC_READS_PER_MINUTE", 2)

    answers = [_call(test_app) for _ in range(3)]

    assert [status for status, _body, _headers in answers] == [200, 200, 429]
    _status, body, headers = answers[-1]
    assert body["code"] == "rate_limited"
    assert 0 < int(headers["Retry-After"]) <= 60


def test_a_budget_of_nothing_asks_for_a_token(test_app, monkeypatch):
    monkeypatch.setitem(test_app.config, "APIKEYS_PUBLIC_READS_PER_MINUTE", 0)

    status, body, _headers = _call(test_app)

    assert (status, body["code"]) == (401, "unauthenticated")


def test_a_route_that_is_not_public_asks_for_a_token(test_app):
    @require_token("read_spl")
    def private():
        return {}

    with test_app.test_request_context("/api/v1/private"):
        response, status = private()

    assert (status, response.get_json()["code"]) == (401, "unauthenticated")


def test_calls_at_once_do_not_pass_the_budget(test_app, monkeypatch):
    """Every call saw room before any of them counted."""
    from splent_framework.ratelimit import SharedThrottle

    monkeypatch.setitem(test_app.config, "APIKEYS_PUBLIC_READS_PER_MINUTE", 2)
    monkeypatch.setattr(SharedThrottle, "retry_after", lambda *a, **kw: 0)

    # An address of its own: the calls of the other tests are still counted.
    answers = [_call(test_app, address="10.0.0.9")[0] for _ in range(4)]

    assert answers == [200, 200, 429, 429]
