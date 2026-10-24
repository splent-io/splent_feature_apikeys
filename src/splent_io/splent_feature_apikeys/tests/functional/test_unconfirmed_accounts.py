"""Tokens for an account that has to confirm its address first.

An account carried over from an older site signs in with its address
unconfirmed (auth's legacy_v2), and is granted no scope that writes until
it confirms it, on the page or through the API. Scopes that only read are
granted meanwhile, and the tokens it already holds keep working, whatever
they may do: the API checks a token's scopes, not its owner's address.
"""

import re

import pytest

from splent_framework.db import db
from splent_io.splent_feature_apikeys.decorators import resolve_token
from splent_io.splent_feature_apikeys.models import PREFIX_LENGTH, ApiToken
from splent_io.splent_feature_apikeys.services import hash_token
from splent_io.splent_feature_auth.models import User

TOKENS_URL = "/api/v1/auth/tokens"
EMAIL = "carried@example.com"
PASSWORD = "carried over 1"


@pytest.fixture
def carried(test_client):
    """An account carried over, whose address nobody confirmed."""
    with test_client.application.app_context():
        user = User(
            email=EMAIL,
            password=PASSWORD,
            account_origin="legacy_v2",
            email_verified_at=None,
        )
        db.session.add(user)
        db.session.commit()
        return user.id


def _tokens(test_client):
    with test_client.application.app_context():
        return db.session.query(ApiToken).count()


def _checkbox(page, scope):
    return re.search(rf'<input[^>]*value="{scope}"[^>]*>', page).group(0)


def _sign_in(test_client):
    test_client.post("/login", data={"email": EMAIL, "password": PASSWORD})


# ── The API ──────────────────────────────────────────────────────────────────


def test_the_api_grants_no_scope_that_writes(test_client, carried):
    response = test_client.post(TOKENS_URL, json={"email": EMAIL, "password": PASSWORD})

    assert response.status_code == 403
    body = response.get_json()
    assert body["code"] == "email_unconfirmed"
    assert body["scopes"] == ["write_spl"]
    assert "/account/confirm-email" in body["confirm_url"]
    assert _tokens(test_client) == 0


def test_the_api_grants_a_scope_that_only_reads(test_client, carried):
    response = test_client.post(
        TOKENS_URL,
        json={"email": EMAIL, "password": PASSWORD, "scopes": ["read_spl"]},
    )

    assert response.status_code == 201
    assert response.get_json()["scopes"] == ["read_spl"]


def test_a_token_it_already_holds_keeps_writing(test_client, carried):
    """Brought over with the account, as the migration writes it."""
    plaintext = "splent_" + "ab" * 32
    with test_client.application.app_context():
        db.session.add(
            ApiToken(
                user_id=carried,
                name="carried over",
                token_hash=hash_token(plaintext),
                prefix=plaintext[:PREFIX_LENGTH],
                scopes="read_spl,write_spl",
            )
        )
        db.session.commit()

    with test_client.application.test_request_context(
        headers={"Authorization": f"Bearer {plaintext}"}
    ):
        token, error = resolve_token("write_spl")

        assert error is None
        assert token.user_id == carried


# ── The page ─────────────────────────────────────────────────────────────────


def test_the_form_starts_from_the_scopes_that_read(test_client, carried):
    _sign_in(test_client)

    page = test_client.get("/developer/tokens/new").get_data(as_text=True)

    assert "data-waits-for-confirmation" in page
    assert "checked" not in _checkbox(page, "write_spl")
    assert "checked" in _checkbox(page, "read_spl")


def test_asking_for_a_scope_that_writes_sends_it_to_confirm(test_client, carried):
    _sign_in(test_client)

    response = test_client.post(
        "/developer/tokens/new",
        data={"name": "laptop", "scopes": ["read_spl", "write_spl"], "ttl_days": 30},
    )

    assert response.status_code == 303
    assert "/account/confirm-email" in response.location
    assert _tokens(test_client) == 0


def test_a_token_that_reads_is_created(test_client, carried):
    _sign_in(test_client)

    response = test_client.post(
        "/developer/tokens/new",
        data={"name": "laptop", "scopes": ["read_spl"], "ttl_days": 30},
    )

    assert response.status_code == 200
    assert _tokens(test_client) == 1


def test_a_confirmed_account_is_told_nothing(test_client, developer, password):
    test_client.post("/login", data={"email": developer.email, "password": password})

    page = test_client.get("/developer/tokens/new").get_data(as_text=True)

    assert "data-waits-for-confirmation" not in page


# ── The page that shows a new token ─────────────────────────────────────────


def test_the_new_token_goes_nowhere_else(test_client, developer, password):
    test_client.post("/login", data={"email": developer.email, "password": password})

    created = test_client.post(
        "/developer/tokens/new",
        data={"name": "laptop", "scopes": ["read_spl"], "ttl_days": 30},
    )

    assert created.headers["Referrer-Policy"] == "no-referrer"
    assert "no-store" in created.headers["Cache-Control"]
    assert "script-src 'self'" in created.headers.getlist("Content-Security-Policy")[-1]
