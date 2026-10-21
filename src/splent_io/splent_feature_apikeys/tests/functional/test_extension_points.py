"""
Functional tests for what other features and products plug into apikeys.

Three seams, each tested through real requests:

- the scope registry and its settings, as the token form and the JSON
  endpoint see them (APIKEYS_SCOPES, APIKEYS_DEFAULT_SCOPES),
- the extra headers a product names in APIKEYS_HEADER_ALIASES,
- the apikeys.sidebar.developer slot right after the tokens link.
"""

import re

import pytest
from flask import render_template

from splent_io.splent_feature_apikeys.models import ApiToken
from splent_io.splent_feature_apikeys.scopes import register_api_scope
from splent_io.splent_feature_apikeys.services import ApiTokenService
from splent_framework.db import db
from splent_framework.hooks import template_hooks
from splent_framework.hooks.template_hooks import (
    register_template_hook,
    remove_template_hook,
)

TOKENS_URL = "/api/v1/auth/tokens"
WHOAMI_URL = "/api/v1/auth/whoami"
NEW_TOKEN_PAGE = "/developer/tokens/new"


def _mint(app, user, name="test suite", scopes=("read_spl",)):
    with app.app_context():
        _row, plaintext = ApiTokenService().mint(user, name, list(scopes), 30)
        return plaintext


def _sign_in(test_client, developer, password):
    test_client.post(
        "/login",
        data={"email": developer.email, "password": password},
        follow_redirects=True,
    )


@pytest.fixture
def reports_scopes(isolated_scopes):
    """Two scopes a hypothetical reports feature registers."""
    register_api_scope("read_reports", "Read the published reports")
    register_api_scope("write_reports", "Publish and withdraw reports")


@pytest.fixture
def x_api_key(test_client, monkeypatch):
    """A product whose clients send the token raw in X-API-Key."""
    monkeypatch.setitem(
        test_client.application.config, "APIKEYS_HEADER_ALIASES", ["X-API-Key"]
    )


# ── the scopes a product offers, at request time ─────────────────────


def test_the_form_offers_a_scope_registered_by_another_feature(
    test_client, monkeypatch, developer, password, reports_scopes
):
    monkeypatch.setitem(test_client.application.config, "APIKEYS_SCOPES", [])
    _sign_in(test_client, developer, password)

    page = test_client.get(NEW_TOKEN_PAGE).get_data(as_text=True)

    assert "Read the published reports" in page
    assert "read_reports</code>" in page
    assert "write_spl</code>" in page


def test_the_form_offers_only_what_the_product_lists(
    test_client, monkeypatch, developer, password, reports_scopes
):
    monkeypatch.setitem(
        test_client.application.config, "APIKEYS_SCOPES", ["read_reports"]
    )
    _sign_in(test_client, developer, password)

    page = test_client.get(NEW_TOKEN_PAGE).get_data(as_text=True)

    assert page.count('name="scopes"') == 1
    assert "read_reports</code>" in page
    assert "read_spl</code>" not in page


def test_the_form_ticks_the_configured_defaults(
    test_client, monkeypatch, developer, password
):
    monkeypatch.setitem(
        test_client.application.config, "APIKEYS_DEFAULT_SCOPES", ["read_spl"]
    )
    _sign_in(test_client, developer, password)

    page = test_client.get(NEW_TOKEN_PAGE).get_data(as_text=True)
    boxes = {
        value: "checked" in tag
        for tag in re.findall(r'<input[^>]*name="scopes"[^>]*>', page)
        for value in re.findall(r'value="([^"]+)"', tag)
    }

    assert boxes == {"read_spl": True, "write_spl": False}


def test_the_form_leaves_a_scope_registered_without_default_unticked(
    test_client, monkeypatch, developer, password, isolated_scopes
):
    register_api_scope("read_reports", "Read the published reports")
    register_api_scope("write_reports", "Publish and withdraw reports", default=False)
    monkeypatch.setitem(
        test_client.application.config,
        "APIKEYS_SCOPES",
        ["read_reports", "write_reports"],
    )
    _sign_in(test_client, developer, password)

    page = test_client.get(NEW_TOKEN_PAGE).get_data(as_text=True)
    boxes = {
        value: "checked" in tag
        for tag in re.findall(r'<input[^>]*name="scopes"[^>]*>', page)
        for value in re.findall(r'value="([^"]+)"', tag)
    }

    assert boxes == {"read_reports": True, "write_reports": False}


def test_the_endpoint_leaves_out_a_scope_registered_without_default(
    test_client, monkeypatch, developer, password, isolated_scopes
):
    register_api_scope("read_reports", "Read the published reports")
    register_api_scope("write_reports", "Publish and withdraw reports", default=False)
    monkeypatch.setitem(
        test_client.application.config,
        "APIKEYS_SCOPES",
        ["read_reports", "write_reports"],
    )

    response = test_client.post(
        TOKENS_URL, json={"email": developer.email, "password": password}
    )

    assert response.status_code == 201
    assert response.get_json()["scopes"] == ["read_reports"]


def test_the_endpoint_asks_for_scopes_when_none_is_a_default(
    test_client, monkeypatch, developer, password, isolated_scopes
):
    register_api_scope("write_reports", "Publish and withdraw reports", default=False)
    monkeypatch.setitem(
        test_client.application.config, "APIKEYS_SCOPES", ["write_reports"]
    )

    response = test_client.post(
        TOKENS_URL, json={"email": developer.email, "password": password}
    )

    assert response.status_code == 400
    assert response.get_json()["code"] == "invalid_request"
    with test_client.application.app_context():
        assert db.session.query(ApiToken).count() == 0


def test_a_token_created_from_the_page_gets_a_registered_scope(
    test_client, monkeypatch, developer, password, reports_scopes
):
    monkeypatch.setitem(
        test_client.application.config,
        "APIKEYS_SCOPES",
        ["read_reports", "write_reports"],
    )
    _sign_in(test_client, developer, password)

    created = test_client.post(
        NEW_TOKEN_PAGE,
        data={"name": "reports", "scopes": ["write_reports"], "ttl_days": 30},
    )

    assert created.status_code == 200
    with test_client.application.app_context():
        assert db.session.query(ApiToken).one().scope_list == ["write_reports"]


def test_the_form_refuses_a_scope_the_product_does_not_offer(
    test_client, developer, password, reports_scopes
):
    _sign_in(test_client, developer, password)

    test_client.post(
        NEW_TOKEN_PAGE,
        data={"name": "sneaky", "scopes": ["write_reports"], "ttl_days": 30},
    )

    with test_client.application.app_context():
        assert db.session.query(ApiToken).count() == 0


def test_the_endpoint_grants_the_configured_default(
    test_client, monkeypatch, developer, password
):
    monkeypatch.setitem(
        test_client.application.config, "APIKEYS_DEFAULT_SCOPES", ["read_spl"]
    )

    response = test_client.post(
        TOKENS_URL, json={"email": developer.email, "password": password}
    )

    assert response.status_code == 201
    assert response.get_json()["scopes"] == ["read_spl"]


def test_the_endpoint_refuses_a_scope_the_product_does_not_offer(
    test_client, monkeypatch, developer, password, reports_scopes
):
    monkeypatch.setitem(
        test_client.application.config, "APIKEYS_SCOPES", ["read_reports"]
    )

    response = test_client.post(
        TOKENS_URL,
        json={
            "email": developer.email,
            "password": password,
            "scopes": ["write_spl"],
        },
    )

    assert response.status_code == 400
    assert response.get_json()["code"] == "invalid_request"


def test_a_token_keeps_working_after_its_scope_stops_being_offered(
    test_client, monkeypatch, developer
):
    token = _mint(test_client.application, developer, scopes=["read_spl"])
    monkeypatch.setitem(test_client.application.config, "APIKEYS_SCOPES", ["x"])

    with test_client.application.test_request_context(
        "/", headers={"Authorization": f"Bearer {token}"}
    ):
        from splent_io.splent_feature_apikeys.decorators import resolve_token

        granted, error = resolve_token("read_spl")

    assert granted is not None and error is None


# ── the headers a token travels in ───────────────────────────────────


def test_an_alias_header_carries_the_token(test_client, developer, x_api_key):
    token = _mint(test_client.application, developer)

    response = test_client.get(WHOAMI_URL, headers={"X-API-Key": token})

    assert response.status_code == 200
    assert response.get_json()["user"]["email"] == developer.email


def test_an_alias_header_is_ignored_unless_the_product_names_it(test_client, developer):
    token = _mint(test_client.application, developer)

    response = test_client.get(WHOAMI_URL, headers={"X-API-Key": token})

    assert response.status_code == 401
    assert response.get_json()["code"] == "unauthenticated"


def test_an_alias_header_with_a_bad_token_is_refused_like_a_bearer(
    test_client, developer, x_api_key
):
    response = test_client.get(WHOAMI_URL, headers={"X-API-Key": "splent_nope"})

    assert response.status_code == 403
    assert response.get_json()["code"] == "invalid_token"


def test_the_bearer_header_wins_over_an_alias(test_client, developer, x_api_key):
    bearer = _mint(test_client.application, developer, name="bearer")
    alias = _mint(test_client.application, developer, name="alias")

    response = test_client.get(
        WHOAMI_URL,
        headers={"Authorization": f"Bearer {bearer}", "X-API-Key": alias},
    )

    assert response.get_json()["token"]["name"] == "bearer"


def test_an_alias_is_read_when_authorization_is_another_scheme(
    test_client, developer, x_api_key
):
    """A proxy in front of the API may answer Basic authentication itself."""
    token = _mint(test_client.application, developer)

    response = test_client.get(
        WHOAMI_URL,
        headers={"Authorization": "Basic dXNlcjpwYXNz", "X-API-Key": token},
    )

    assert response.status_code == 200


def test_authorization_never_becomes_a_raw_token_header(
    test_client, monkeypatch, developer
):
    monkeypatch.setitem(
        test_client.application.config, "APIKEYS_HEADER_ALIASES", ["Authorization"]
    )
    token = _mint(test_client.application, developer)

    response = test_client.get(WHOAMI_URL, headers={"Authorization": token})

    assert response.status_code == 401


def test_the_service_names_the_alias_headers(test_client, monkeypatch):
    monkeypatch.setitem(
        test_client.application.config,
        "APIKEYS_HEADER_ALIASES",
        ["X-API-Key", "Authorization", "X-API-Key", "X-Token"],
    )

    with test_client.application.app_context():
        assert ApiTokenService().header_aliases() == ["X-API-Key", "X-Token"]


# ── the developer slot of the sidebar ────────────────────────────────


@pytest.fixture
def developer_link():
    """A link another feature puts in the developer slot."""

    def link():
        return '<li class="sidebar-item" id="developer-link">Docs</li>'

    register_template_hook("apikeys.sidebar.developer", link)
    yield link
    remove_template_hook("apikeys.sidebar.developer", link)


def test_developer_links_follow_the_tokens_entry(test_client, developer_link):
    with test_client.application.test_request_context("/developer/tokens"):
        html = render_template("hooks/sidebar_tokens.html")

    tokens_at = html.index("/developer/tokens")
    link_at = html.index('id="developer-link"')
    assert tokens_at < link_at


def test_an_empty_developer_slot_renders_nothing_more(test_client, monkeypatch):
    # Whatever the product's own features put there, for this one render.
    monkeypatch.setitem(template_hooks._hooks, "apikeys.sidebar.developer", [])

    with test_client.application.test_request_context("/developer/tokens"):
        html = render_template("hooks/sidebar_tokens.html")

    assert html.count("<li") == 1
