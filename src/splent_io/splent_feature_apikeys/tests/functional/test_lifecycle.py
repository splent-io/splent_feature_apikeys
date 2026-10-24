"""The life of a token, over HTTP: how long the form and the API let it
live, how many an account may hold, and revoking them all, by their owner
and by an administrator."""

import re

import pytest

from splent_io.splent_feature_apikeys.models import ApiToken
from splent_io.splent_feature_apikeys.services import ApiTokenService
from splent_io.splent_feature_auth.models import User
from splent_framework.db import db

TOKENS_URL = "/api/v1/auth/tokens"
NEW_URL = "/developer/tokens/new"
LIST_URL = "/developer/tokens"
REVOKE_ALL_URL = "/developer/tokens/revoke-all"
ADMIN_URL = "/admin/tokens"
BOSS_EMAIL = "boss@example.com"
BOSS_PASSWORD = "boss12345"


def _sign_in(test_client, email, password):
    test_client.post(
        "/login", data={"email": email, "password": password}, follow_redirects=True
    )


def _mint(app, user, name="laptop", ttl_days=30):
    with app.app_context():
        return ApiTokenService().mint(user, name, ["read_spl"], ttl_days)[1]


def _usable(app, plaintext) -> bool:
    with app.app_context():
        return ApiTokenService().verify(plaintext) is not None


@pytest.fixture
def boss(test_client):
    with test_client.application.app_context():
        user = User(email=BOSS_EMAIL, password=BOSS_PASSWORD, role="admin")
        db.session.add(user)
        db.session.commit()
        return user.id


# ── how long a token lives, on the form ──────────────────────────────


def test_the_form_asks_for_a_life_up_to_the_longest(
    test_client, developer, password, monkeypatch
):
    monkeypatch.setitem(test_client.application.config, "APIKEYS_MAX_TTL_DAYS", 60)
    monkeypatch.setitem(test_client.application.config, "APIKEYS_DEFAULT_TTL_DAYS", 30)
    _sign_in(test_client, developer.email, password)

    page = test_client.get(NEW_URL).get_data(as_text=True)
    field = re.search(r"<input[^>]*name=\"ttl_days\"[^>]*>", page).group(0)
    assert 'max="60"' in field and 'min="1"' in field
    assert "required" in field
    # The default is offered.
    assert 'value="30"' in field
    assert "At most 60 days." in page
    assert "never expires" not in page


def test_the_form_refuses_a_token_without_a_life(test_client, developer, password):
    _sign_in(test_client, developer.email, password)

    response = test_client.post(
        NEW_URL, data={"name": "laptop", "scopes": ["read_spl"], "ttl_days": ""}
    )

    assert response.status_code == 200
    assert "Say in how many days the token expires" in response.get_data(as_text=True)
    with test_client.application.app_context():
        assert db.session.query(ApiToken).count() == 0


def test_the_form_refuses_a_life_longer_than_the_longest(
    test_client, developer, password, monkeypatch
):
    monkeypatch.setitem(test_client.application.config, "APIKEYS_MAX_TTL_DAYS", 60)
    _sign_in(test_client, developer.email, password)

    test_client.post(
        NEW_URL, data={"name": "laptop", "scopes": ["read_spl"], "ttl_days": 61}
    )

    with test_client.application.app_context():
        assert db.session.query(ApiToken).count() == 0


def test_where_the_product_allows_it_an_empty_life_never_expires(
    test_client, developer, password, monkeypatch
):
    monkeypatch.setitem(test_client.application.config, "APIKEYS_ALLOW_NO_EXPIRY", True)
    _sign_in(test_client, developer.email, password)

    page = test_client.get(NEW_URL).get_data(as_text=True)
    assert "Leave it empty for a token that never expires." in page
    response = test_client.post(
        NEW_URL, data={"name": "laptop", "scopes": ["read_spl"], "ttl_days": ""}
    )

    assert response.status_code == 200
    with test_client.application.app_context():
        assert db.session.query(ApiToken).one().expires_at is None


# ── how many tokens an account may hold ──────────────────────────────


def test_the_api_refuses_a_token_past_the_cap_with_a_code(
    test_client, developer, password, monkeypatch
):
    app = test_client.application
    monkeypatch.setitem(app.config, "APIKEYS_MAX_ACTIVE_TOKENS", 2)
    _mint(app, developer, "one")
    _mint(app, developer, "two")

    response = test_client.post(
        TOKENS_URL, json={"email": developer.email, "password": password}
    )

    assert response.status_code == 409
    body = response.get_json()
    assert body["code"] == "too_many_tokens"
    assert body["limit"] == 2
    assert body["tokens_url"].endswith(LIST_URL)


def test_a_revoked_or_expired_token_leaves_room_under_the_cap(
    test_client, developer, password, monkeypatch
):
    from datetime import timedelta

    from splent_io.splent_feature_apikeys.models import utcnow

    app = test_client.application
    monkeypatch.setitem(app.config, "APIKEYS_MAX_ACTIVE_TOKENS", 2)
    with app.app_context():
        service = ApiTokenService()
        revoked, _plaintext = service.mint(developer, "old", ["read_spl"], 30)
        service.revoke(revoked.id, developer)
        expired, _plaintext = service.mint(developer, "older", ["read_spl"], 30)
        expired.expires_at = (utcnow() - timedelta(days=1)).replace(tzinfo=None)
        db.session.commit()
    _mint(app, developer, "live")

    response = test_client.post(
        TOKENS_URL, json={"email": developer.email, "password": password}
    )
    assert response.status_code == 201


def test_the_form_says_the_cap_is_reached(
    test_client, developer, password, monkeypatch
):
    app = test_client.application
    monkeypatch.setitem(app.config, "APIKEYS_MAX_ACTIVE_TOKENS", 1)
    _mint(app, developer)
    _sign_in(test_client, developer.email, password)

    response = test_client.post(
        NEW_URL, data={"name": "second", "scopes": ["read_spl"], "ttl_days": 30}
    )

    assert "already holds 1 active tokens" in response.get_data(as_text=True)
    with app.app_context():
        assert db.session.query(ApiToken).count() == 1


# ── revoking them all, by their owner ────────────────────────────────


def test_the_owner_revokes_every_token_at_once(
    test_client, developer, pending_developer, password
):
    app = test_client.application
    mine = [_mint(app, developer, name) for name in ("laptop", "ci")]
    theirs = _mint(app, pending_developer, "theirs")
    _sign_in(test_client, developer.email, password)

    listing = test_client.get(LIST_URL).get_data(as_text=True)
    assert 'action="/developer/tokens/revoke-all"' in listing
    assert "Revoke every token of your account?" in listing

    response = test_client.post(REVOKE_ALL_URL, follow_redirects=True)

    assert response.status_code == 200
    assert "2 token(s) revoked." in response.get_data(as_text=True)
    assert not any(_usable(app, plaintext) for plaintext in mine)
    assert _usable(app, theirs)
    with app.app_context():
        reasons = {
            t.revoked_reason for t in ApiToken.query.filter_by(user_id=developer.id)
        }
    assert reasons == {"owner"}


def test_revoking_them_all_needs_the_form_s_csrf_token(
    test_client, developer, password, monkeypatch
):
    app = test_client.application
    plaintext = _mint(app, developer)
    _sign_in(test_client, developer.email, password)
    monkeypatch.setitem(app.config, "WTF_CSRF_ENABLED", True)

    response = test_client.post(REVOKE_ALL_URL, follow_redirects=True)

    assert "could not be verified" in response.get_data(as_text=True)
    assert _usable(app, plaintext)


def test_revoking_them_all_is_private(test_client, developer):
    plaintext = _mint(test_client.application, developer)
    assert test_client.post(REVOKE_ALL_URL).status_code == 302
    assert _usable(test_client.application, plaintext)


def test_the_list_offers_no_revoke_all_when_nothing_is_left(
    test_client, developer, password
):
    _sign_in(test_client, developer.email, password)
    assert "revoke-all" not in test_client.get(LIST_URL).get_data(as_text=True)


def test_the_list_says_why_a_token_was_revoked(test_client, developer, password):
    _mint(test_client.application, developer)
    _sign_in(test_client, developer.email, password)
    test_client.post(REVOKE_ALL_URL)

    assert "by its owner" in test_client.get(LIST_URL).get_data(as_text=True)


# ── revoking them all, by an administrator ───────────────────────────


def test_the_administrators_page_is_theirs_alone(test_client, developer, password):
    _sign_in(test_client, developer.email, password)
    assert test_client.get(ADMIN_URL).status_code == 403
    assert test_client.post(f"{ADMIN_URL}/{developer.id}/revoke-all").status_code == 403


def test_an_administrator_finds_an_account_and_revokes_its_tokens(
    test_client, developer, pending_developer, boss
):
    app = test_client.application
    plaintext = _mint(app, developer)
    theirs = _mint(app, pending_developer, "theirs")
    _sign_in(test_client, BOSS_EMAIL, BOSS_PASSWORD)

    page = test_client.get(ADMIN_URL, query_string={"email": developer.email})
    text = page.get_data(as_text=True)
    assert page.status_code == 200
    assert plaintext[:15] in text and plaintext not in text
    assert f'action="{ADMIN_URL}/{developer.id}/revoke-all"' in text

    response = test_client.post(
        f"{ADMIN_URL}/{developer.id}/revoke-all", follow_redirects=True
    )

    assert f"1 token(s) of {developer.email} revoked." in response.get_data(
        as_text=True
    )
    assert "by an administrator" in response.get_data(as_text=True)
    assert not _usable(app, plaintext)
    assert _usable(app, theirs)


def test_an_address_nobody_has_is_said_so(test_client, boss):
    _sign_in(test_client, BOSS_EMAIL, BOSS_PASSWORD)
    page = test_client.get(ADMIN_URL, query_string={"email": "nobody@example.com"})
    assert "No account has that address." in page.get_data(as_text=True)


def test_revoking_the_tokens_of_an_account_that_does_not_exist_is_404(
    test_client, boss
):
    _sign_in(test_client, BOSS_EMAIL, BOSS_PASSWORD)
    assert test_client.post(f"{ADMIN_URL}/999999/revoke-all").status_code == 404
