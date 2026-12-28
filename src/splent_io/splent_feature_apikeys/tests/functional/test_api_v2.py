"""API v2 of the account and its tokens (api_v2.py, bearer.py): /me,
/tokens and /tokens/{id}, problem+json with RFC 6750's challenge for a
token it does not take, and v1's answers left as they were."""

import pytest

from splent_io.splent_feature_apikeys.models import ApiToken
from splent_io.splent_feature_apikeys.services import ApiTokenService
from splent_framework.db import db

PROBLEM = "application/problem+json"


def auth_header(token):
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def manager_token(test_client, test_app, developer, monkeypatch):
    """A token of the developer that may manage the account's others."""
    monkeypatch.setitem(
        test_app.config, "APIKEYS_SCOPES", ["read_spl", "write_spl", "tokens:manage"]
    )
    with test_client.application.app_context():
        _row, plain = ApiTokenService().mint(
            developer, "manager", ["tokens:manage"], 30
        )
    return plain


# ── The challenge ────────────────────────────────────────────────────


def test_no_token_is_a_401_problem_with_the_bearer_challenge(test_client):
    response = test_client.get("/api/v2/me")

    assert response.status_code == 401
    assert response.mimetype == PROBLEM
    assert response.headers["WWW-Authenticate"] == 'Bearer realm="api"'
    body = response.get_json()
    assert body["code"] == "unauthenticated"
    assert body["instance"] == "/api/v2/me"


def test_an_unknown_token_is_a_401_invalid_token(test_client):
    response = test_client.get("/api/v2/me", headers=auth_header("splent_unknown"))

    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == (
        'Bearer realm="api", error="invalid_token"'
    )
    assert response.get_json()["code"] == "invalid_token"


def test_a_revoked_token_says_so_in_its_code(test_client, developer, developer_token):
    with test_client.application.app_context():
        row = db.session.query(ApiToken).one()
        ApiTokenService().revoke(row.id, developer)

    response = test_client.get("/api/v2/me", headers=auth_header(developer_token))

    assert response.status_code == 401
    assert response.get_json()["code"] == "token_revoked"
    assert 'error="invalid_token"' in response.headers["WWW-Authenticate"]


def test_v1_still_answers_a_bad_token_as_it_did(test_client):
    """The refusal of v1 is untouched: 403 with error and code."""
    response = test_client.get(
        "/api/v1/auth/whoami", headers=auth_header("splent_unknown")
    )

    assert response.status_code == 403
    assert response.mimetype == "application/json"
    assert response.get_json() == {
        "error": "Invalid API token",
        "code": "invalid_token",
    }


# ── /me ──────────────────────────────────────────────────────────────


def test_me_is_the_account_and_its_token(test_client, developer, developer_token):
    response = test_client.get("/api/v2/me", headers=auth_header(developer_token))

    assert response.status_code == 200
    body = response.get_json()
    assert body["id"] == str(developer.id)
    assert body["email"] == developer.email
    assert body["token"]["state"] == "active"
    assert body["token"]["created_at"].endswith("Z")
    assert "token_hash" not in body["token"]
    assert response.headers["ETag"]
    assert "private" in response.headers["Cache-Control"]


# ── /tokens ──────────────────────────────────────────────────────────


def test_credentials_are_exchanged_for_a_token_shown_once(
    test_client, developer, password
):
    response = test_client.post(
        "/api/v2/tokens",
        json={"email": developer.email, "password": password, "name": "ci"},
    )

    assert response.status_code == 201
    body = response.get_json()
    assert body["token"].startswith("splent_")
    assert body["name"] == "ci"
    assert response.headers["Location"] == body["links"]["self"]
    assert response.headers["Cache-Control"] == "no-store"


def test_wrong_credentials_are_a_401_problem(test_client, developer):
    response = test_client.post(
        "/api/v2/tokens", json={"email": developer.email, "password": "nope"}
    )

    assert response.status_code == 401
    assert response.mimetype == PROBLEM
    assert response.get_json()["code"] == "invalid_credentials"
    assert response.headers["WWW-Authenticate"].startswith("Bearer")


def test_a_body_that_is_no_object_is_a_400_problem(test_client):
    response = test_client.post("/api/v2/tokens", data="nope")

    assert response.status_code == 400
    assert response.get_json()["code"] == "invalid_request"


def test_the_tokens_are_listed_a_page_at_a_time(test_client, developer, manager_token):
    with test_client.application.app_context():
        for name in ("second", "third"):
            ApiTokenService().mint(developer, name, ["read_spl"], 30)

    first = test_client.get(
        "/api/v2/tokens?limit=2", headers=auth_header(manager_token)
    )
    body = first.get_json()

    assert first.status_code == 200
    assert body["page"] == {"limit": 2, "total": 3}
    assert len(body["data"]) == 2
    rest = test_client.get(
        body["links"]["next"], headers=auth_header(manager_token)
    ).get_json()
    names = {t["name"] for t in body["data"] + rest["data"]}
    assert names == {"manager", "second", "third"}


def test_a_token_is_revoked_by_its_id_and_the_state_says_so(
    test_client, developer, manager_token
):
    with test_client.application.app_context():
        other, _plain = ApiTokenService().mint(developer, "old", ["read_spl"], 30)
        other_id = other.id

    gone = test_client.delete(
        f"/api/v2/tokens/{other_id}", headers=auth_header(manager_token)
    )
    again = test_client.delete(
        f"/api/v2/tokens/{other_id}", headers=auth_header(manager_token)
    )
    revoked = test_client.get(
        "/api/v2/tokens?state=revoked", headers=auth_header(manager_token)
    ).get_json()

    assert gone.status_code == again.status_code == 204
    assert [t["id"] for t in revoked["data"]] == [str(other_id)]
    assert revoked["data"][0]["revoked_reason"] == "owner"


def test_another_accounts_token_is_not_there(test_client, developer, manager_token):
    from splent_io.splent_feature_auth.models import User

    with test_client.application.app_context():
        stranger = User(email="stranger@example.com", password="x" * 12, active=True)
        db.session.add(stranger)
        db.session.commit()
        theirs, _plain = ApiTokenService().mint(stranger, "theirs", ["read_spl"], 30)
        theirs_id = theirs.id

    response = test_client.delete(
        f"/api/v2/tokens/{theirs_id}", headers=auth_header(manager_token)
    )

    assert response.status_code == 404
    assert response.mimetype == PROBLEM


def test_an_unknown_state_is_named(test_client, manager_token):
    response = test_client.get(
        "/api/v2/tokens?state=lost", headers=auth_header(manager_token)
    )

    assert response.status_code == 400
    assert "state" in response.get_json()["errors"]


@pytest.fixture
def two_tokens(test_client, developer, developer_token):
    """The ids of the developer's token and of another of the account."""
    with test_client.application.app_context():
        mine = db.session.query(ApiToken).one().id
        other, _plain = ApiTokenService().mint(developer, "other", ["read_spl"], 30)
        return mine, other.id


def test_a_token_without_the_scope_does_not_reach_the_others(
    test_client, developer_token, two_tokens
):
    _mine, other = two_tokens
    calls = [
        ("GET", "/api/v2/tokens"),
        ("GET", f"/api/v2/tokens/{other}"),
        ("DELETE", f"/api/v2/tokens/{other}"),
        # An id that is not there answers the same, so none can be guessed.
        ("DELETE", "/api/v2/tokens/999999"),
    ]
    for method, address in calls:
        response = test_client.open(
            address, method=method, headers=auth_header(developer_token)
        )
        assert response.status_code == 403, address
        assert response.get_json()["code"] == "insufficient_scope"
        assert 'scope="tokens:manage"' in response.headers["WWW-Authenticate"]

    with test_client.application.app_context():
        assert not db.session.get(ApiToken, other).is_revoked


def test_a_token_sees_and_revokes_itself_without_the_scope(
    test_client, developer_token, two_tokens
):
    mine, _other = two_tokens
    address = f"/api/v2/tokens/{mine}"

    assert test_client.get(address, headers=auth_header(developer_token)).json[
        "id"
    ] == str(mine)
    gone = test_client.delete(address, headers=auth_header(developer_token))
    after = test_client.get(address, headers=auth_header(developer_token))

    assert gone.status_code == 204
    assert after.status_code == 401
    assert after.get_json()["code"] == "token_revoked"


def test_nobody_gets_the_scope_without_asking_for_it(test_app, monkeypatch):
    from splent_io.splent_feature_apikeys.scopes import (
        default_scopes,
        offered_scopes,
        scope_writes,
    )

    monkeypatch.setitem(test_app.config, "APIKEYS_SCOPES", [])
    with test_app.app_context():
        assert "tokens:manage" in offered_scopes()
        assert "tokens:manage" not in default_scopes()
    assert scope_writes("tokens:manage")
