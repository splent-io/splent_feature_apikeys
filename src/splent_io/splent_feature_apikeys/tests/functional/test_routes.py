"""
Functional tests for splent_feature_apikeys.

Full HTTP request and response cycles: the JSON API the splent command line
talks to, and the pages a developer uses to look after their own tokens.
"""

import pytest
import sqlalchemy as sa

from splent_io.splent_feature_apikeys.decorators import resolve_token
from splent_io.splent_feature_apikeys.models import ApiToken
from splent_io.splent_feature_apikeys.services import ApiTokenService
from splent_framework.db import db
from splent_io.splent_feature_auth.models import User

TOKENS_URL = "/api/v1/auth/tokens"
WHOAMI_URL = "/api/v1/auth/whoami"
CURRENT_TOKEN_URL = "/api/v1/auth/tokens/current"


def auth_header(token):
    return {"Authorization": f"Bearer {token}"}


# ── POST /api/v1/auth/tokens ─────────────────────────────────────────


def test_credentials_are_exchanged_for_a_token(test_client, developer, password):
    response = test_client.post(
        TOKENS_URL, json={"email": developer.email, "password": password}
    )

    assert response.status_code == 201
    body = response.get_json()
    assert body["token"].startswith("splent_")
    assert body["scopes"] == ["read_spl", "write_spl"]
    assert body["prefix"] == body["token"][: len(body["prefix"])]


def test_the_exchanged_token_is_stored_only_as_a_digest(
    test_client, developer, password
):
    response = test_client.post(
        TOKENS_URL, json={"email": developer.email, "password": password}
    )
    plaintext = response.get_json()["token"]

    with test_client.application.app_context():
        rows = db.session.query(ApiToken).all()
        assert len(rows) == 1
        assert plaintext not in (rows[0].token_hash + rows[0].name)
        assert ApiTokenService().verify(plaintext) is not None


def test_the_caller_can_name_the_token_and_choose_its_scopes(
    test_client, developer, password
):
    response = test_client.post(
        TOKENS_URL,
        json={
            "email": developer.email,
            "password": password,
            "name": "release runner",
            "scopes": ["write_spl"],
            "ttl_days": 7,
        },
    )

    body = response.get_json()
    assert body["name"] == "release runner"
    assert body["scopes"] == ["write_spl"]
    assert body["expires_at"] is not None


def test_an_explicit_null_time_to_live_is_refused_where_every_token_expires(
    test_client, developer, password
):
    response = test_client.post(
        TOKENS_URL,
        json={"email": developer.email, "password": password, "ttl_days": None},
    )
    assert response.status_code == 400
    assert response.get_json()["code"] == "invalid_request"
    with test_client.application.app_context():
        assert db.session.query(ApiToken).count() == 0


def test_an_explicit_null_time_to_live_means_no_expiry_where_the_product_allows_it(
    test_client, developer, password, monkeypatch
):
    monkeypatch.setitem(test_client.application.config, "APIKEYS_ALLOW_NO_EXPIRY", True)
    response = test_client.post(
        TOKENS_URL,
        json={"email": developer.email, "password": password, "ttl_days": None},
    )
    assert response.status_code == 201
    assert response.get_json()["expires_at"] is None


def test_a_token_asked_for_without_a_life_gets_the_product_default(
    test_client, developer, password
):
    from datetime import datetime, timedelta

    response = test_client.post(
        TOKENS_URL, json={"email": developer.email, "password": password}
    )
    expires_at = datetime.fromisoformat(response.get_json()["expires_at"])
    created_at = datetime.fromisoformat(response.get_json()["created_at"])
    assert timedelta(days=89) < expires_at - created_at <= timedelta(days=90, seconds=5)


def test_a_life_longer_than_the_longest_is_a_bad_request(
    test_client, developer, password, monkeypatch
):
    monkeypatch.setitem(test_client.application.config, "APIKEYS_MAX_TTL_DAYS", 30)
    response = test_client.post(
        TOKENS_URL,
        json={"email": developer.email, "password": password, "ttl_days": 31},
    )
    assert response.status_code == 400
    assert "between 1 and 30 days" in response.get_json()["error"]


def test_an_unknown_scope_is_a_bad_request(test_client, developer, password):
    response = test_client.post(
        TOKENS_URL,
        json={
            "email": developer.email,
            "password": password,
            "scopes": ["delete_everything"],
        },
    )
    assert response.status_code == 400


def test_a_malformed_time_to_live_is_a_bad_request(test_client, developer, password):
    response = test_client.post(
        TOKENS_URL,
        json={
            "email": developer.email,
            "password": password,
            "ttl_days": "whenever",
        },
    )
    assert response.status_code == 400


def test_a_body_that_is_not_an_object_is_a_bad_request(test_client, developer):
    assert test_client.post(TOKENS_URL, json=["nope"]).status_code == 400


def test_a_body_that_is_not_json_at_all_is_refused(test_client, developer):
    response = test_client.post(TOKENS_URL, data="email=x&password=y")
    assert response.status_code == 400


def test_the_new_token_is_never_cached(test_client, developer, password):
    """RFC 6749 section 5.1: a response that carries a token is no-store, so
    no cache between the CLI and the marketplace keeps it."""
    response = test_client.post(
        TOKENS_URL, json={"email": developer.email, "password": password}
    )
    assert response.status_code == 201
    assert "no-store" in response.headers["Cache-Control"]
    assert response.headers["Pragma"] == "no-cache"


def test_the_token_list_heading_is_one_translatable_phrase():
    from pathlib import Path

    page = (
        Path(__file__).resolve().parents[2] / "templates" / "apikeys" / "index.html"
    ).read_text()
    assert "_('API tokens')" in page
    assert "_('tokens')" not in page


def test_a_wrong_password_earns_no_token(test_client, developer):
    response = test_client.post(
        TOKENS_URL, json={"email": developer.email, "password": "not it"}
    )
    assert response.status_code == 401
    assert "token" not in response.get_json()


def test_an_empty_body_earns_no_token(test_client, developer):
    assert test_client.post(TOKENS_URL, json={}).status_code == 401


def test_an_account_awaiting_activation_is_told_why(
    test_client, pending_developer, password
):
    response = test_client.post(
        TOKENS_URL, json={"email": pending_developer.email, "password": password}
    )

    assert response.status_code == 403
    error = response.get_json()["error"]
    assert "not active" in error
    assert "administrator" in error


def test_repeated_wrong_passwords_are_throttled(test_client, developer):
    attempt = {"email": developer.email, "password": "not it"}
    for _ in range(5):
        assert test_client.post(TOKENS_URL, json=attempt).status_code == 401

    blocked = test_client.post(TOKENS_URL, json=attempt)
    assert blocked.status_code == 429
    assert int(blocked.headers["Retry-After"]) > 0


def test_the_throttle_also_holds_back_the_right_password(
    test_client, developer, password
):
    """Guessing right on the seventh try must not be rewarded."""
    for _ in range(5):
        test_client.post(TOKENS_URL, json={"email": developer.email, "password": "no"})

    blocked = test_client.post(
        TOKENS_URL, json={"email": developer.email, "password": password}
    )
    assert blocked.status_code == 429


def test_a_success_clears_the_failure_history(test_client, developer, password):
    for _ in range(4):
        test_client.post(TOKENS_URL, json={"email": developer.email, "password": "no"})
    assert (
        test_client.post(
            TOKENS_URL, json={"email": developer.email, "password": password}
        ).status_code
        == 201
    )

    for _ in range(5):
        assert (
            test_client.post(
                TOKENS_URL, json={"email": developer.email, "password": "no"}
            ).status_code
            == 401
        )


def _resolves(app, typed):
    """Whether the spelling reaches the account, the way auth's login looks
    it up: by the canonical address from auth 1.22, under the column's
    collation before it (which took accents for the plain letter)."""
    from splent_io.splent_feature_auth.repositories import UserRepository

    with app.app_context():
        repo = UserRepository()
        if hasattr(repo, "find_by_email"):
            return repo.find_by_email(typed) is not None
        return User.query.filter_by(email=typed).first() is not None


@pytest.mark.parametrize(
    "variant", ("d\u00e9veloper@example.com", "\uff44eveloper@example.com")
)
def test_another_spelling_of_the_address_meets_the_same_budget(
    test_client, developer, password, variant
):
    """A spelling that reaches the same account (full width; accents too
    while auth compared under MariaDB's collation) must not bring a fresh
    budget with it."""
    if not _resolves(test_client.application, variant):
        pytest.skip("this database compares addresses exactly")
    for _ in range(5):
        test_client.post(TOKENS_URL, json={"email": developer.email, "password": "no"})

    guess = test_client.post(TOKENS_URL, json={"email": variant, "password": "no"})
    right = test_client.post(TOKENS_URL, json={"email": variant, "password": password})

    for response in (guess, right):
        assert response.status_code == 429
        assert response.get_json()["code"] == "rate_limited"
        assert "token" not in response.get_json()
        assert int(response.headers["Retry-After"]) > 0
    with test_client.application.app_context():
        assert ApiToken.query.filter_by(user_id=developer.id).count() == 0


def test_another_account_is_not_caught_by_the_throttle(
    test_client, developer, pending_developer
):
    for _ in range(5):
        test_client.post(TOKENS_URL, json={"email": developer.email, "password": "no"})

    other = test_client.post(
        TOKENS_URL, json={"email": pending_developer.email, "password": "no"}
    )
    assert other.status_code == 401


@pytest.fixture
def small_source_budget():
    """The budget of one address on its own, shrunk so a test reaches it."""
    from splent_io.splent_feature_apikeys.throttle import source_throttle

    saved = source_throttle.max_attempts
    source_throttle.max_attempts = 5
    yield 5
    source_throttle.max_attempts = saved


def test_one_address_spraying_many_accounts_is_refused(
    test_client, developer, small_source_budget
):
    """One password tried against many accounts never reaches the per
    account budgets, so the address on its own has a budget too."""
    for index in range(small_source_budget):
        response = test_client.post(
            TOKENS_URL, json={"email": f"person{index}@example.com", "password": "x"}
        )
        assert response.status_code == 401

    refused = test_client.post(
        TOKENS_URL, json={"email": "person99@example.com", "password": "x"}
    )
    assert refused.status_code == 429
    assert refused.get_json()["code"] == "rate_limited"
    assert int(refused.headers["Retry-After"]) > 0


def test_the_spraying_budget_belongs_to_that_address_alone(
    test_client, developer, password, small_source_budget
):
    for index in range(small_source_budget):
        test_client.post(
            TOKENS_URL, json={"email": f"person{index}@example.com", "password": "x"}
        )

    elsewhere = test_client.post(
        TOKENS_URL,
        json={"email": developer.email, "password": password},
        environ_base={"REMOTE_ADDR": "198.51.100.11"},
    )
    assert elsewhere.status_code == 201


def test_a_token_does_not_clear_the_spraying_budget(
    test_client, developer, password, small_source_budget
):
    """A sprayer holding one account of their own must not reset it."""
    for index in range(small_source_budget - 1):
        test_client.post(
            TOKENS_URL, json={"email": f"person{index}@example.com", "password": "x"}
        )
    ok = test_client.post(
        TOKENS_URL, json={"email": developer.email, "password": password}
    )
    assert ok.status_code == 201

    test_client.post(
        TOKENS_URL, json={"email": "person98@example.com", "password": "x"}
    )
    refused = test_client.post(
        TOKENS_URL, json={"email": "person99@example.com", "password": "x"}
    )
    assert refused.status_code == 429


# ── GET /api/v1/auth/whoami ──────────────────────────────────────────


def test_whoami_names_the_developer_behind_the_token(
    test_client, developer, developer_token
):
    response = test_client.get(WHOAMI_URL, headers=auth_header(developer_token))

    assert response.status_code == 200
    body = response.get_json()
    assert body["user"]["email"] == developer.email
    assert body["token"]["name"] == "test suite"
    assert body["token"]["scopes"] == ["read_spl", "write_spl"]
    assert body["token"]["expires_at"] is not None


def test_whoami_never_echoes_the_token(test_client, developer_token):
    response = test_client.get(WHOAMI_URL, headers=auth_header(developer_token))
    assert developer_token not in response.get_data(as_text=True)


def test_whoami_without_a_header_is_unauthorized(test_client, developer):
    response = test_client.get(WHOAMI_URL)
    assert response.status_code == 401
    assert "Missing" in response.get_json()["error"]


def test_whoami_ignores_a_header_that_is_not_a_bearer(test_client, developer_token):
    response = test_client.get(WHOAMI_URL, headers={"Authorization": developer_token})
    assert response.status_code == 401


def test_whoami_refuses_an_invented_token(test_client, developer):
    response = test_client.get(WHOAMI_URL, headers=auth_header("splent_" + "0" * 64))
    assert response.status_code == 403
    assert "Invalid" in response.get_json()["error"]


def test_whoami_records_the_use(test_client, developer_token):
    test_client.get(WHOAMI_URL, headers=auth_header(developer_token))
    with test_client.application.app_context():
        assert ApiTokenService().find(developer_token).last_used_at is not None


def test_a_deactivated_owner_can_no_longer_use_their_token(
    test_client, developer, developer_token
):
    """Switching the account off revokes its tokens (APIKEYS_REVOKE_ON), and
    the refusal says what revoked them."""
    with test_client.application.app_context():
        from splent_io.splent_feature_auth.models import User

        db.session.get(User, developer.id).active = False
        db.session.commit()

    response = test_client.get(WHOAMI_URL, headers=auth_header(developer_token))
    assert response.status_code == 403
    assert response.get_json()["code"] == "token_revoked"
    assert response.get_json()["reason"] == "account_disabled"


def test_a_product_that_keeps_the_tokens_of_a_switched_off_account_refuses_them(
    test_client, developer, developer_token, monkeypatch
):
    monkeypatch.setitem(
        test_client.application.config, "APIKEYS_REVOKE_ON", ["password_changed"]
    )
    with test_client.application.app_context():
        from splent_io.splent_feature_auth.models import User

        db.session.get(User, developer.id).active = False
        db.session.commit()

    response = test_client.get(WHOAMI_URL, headers=auth_header(developer_token))
    assert response.status_code == 403
    assert "not active" in response.get_json()["error"]


# ── DELETE /api/v1/auth/tokens/current ───────────────────────────────


def test_a_token_can_revoke_itself(test_client, developer_token):
    response = test_client.delete(
        CURRENT_TOKEN_URL, headers=auth_header(developer_token)
    )

    assert response.status_code == 200
    assert response.get_json()["revoked"] is True


def test_a_revoked_token_stops_working_and_says_so(test_client, developer_token):
    test_client.delete(CURRENT_TOKEN_URL, headers=auth_header(developer_token))

    response = test_client.get(WHOAMI_URL, headers=auth_header(developer_token))
    assert response.status_code == 403
    assert "revoked" in response.get_json()["error"].lower()


# ── scopes ───────────────────────────────────────────────────────────


def test_a_token_is_refused_a_scope_it_was_not_granted(test_client, developer):
    with test_client.application.app_context():
        _row, plaintext = ApiTokenService().mint(
            developer, "read only", ["read_spl"], 30
        )

    with test_client.application.test_request_context(
        "/", headers=auth_header(plaintext)
    ):
        granted, error = resolve_token("read_spl")
        assert granted is not None and error is None

        refused, error = resolve_token("write_spl")
        assert refused is None
        assert error[1] == 403
        assert "Scope" in error[0].get_json()["error"]


# ── pages ────────────────────────────────────────────────────────────


def test_the_token_page_is_private(test_client):
    response = test_client.get("/developer/tokens")
    assert response.status_code == 302


def test_a_developer_sees_their_tokens_by_prefix_only(
    test_client, developer, developer_token, password
):
    test_client.post(
        "/login",
        data={"email": developer.email, "password": password},
        follow_redirects=True,
    )

    page = test_client.get("/developer/tokens").get_data(as_text=True)
    assert "test suite" in page
    assert developer_token[:15] in page
    assert developer_token not in page


def test_creating_a_token_from_the_page_shows_it_once(test_client, developer, password):
    test_client.post(
        "/login",
        data={"email": developer.email, "password": password},
        follow_redirects=True,
    )

    created = test_client.post(
        "/developer/tokens/new",
        data={"name": "laptop", "scopes": ["read_spl"], "ttl_days": 30},
    )
    assert created.status_code == 200

    with test_client.application.app_context():
        row = db.session.query(ApiToken).one()
    assert row.name == "laptop"
    assert row.prefix in created.get_data(as_text=True)

    # The list page that follows shows the prefix, never the token again.
    listing = test_client.get("/developer/tokens").get_data(as_text=True)
    assert row.prefix in listing


def _sign_in(test_client, developer, password):
    test_client.post(
        "/login",
        data={"email": developer.email, "password": password},
        follow_redirects=True,
    )


def test_each_scope_says_what_it_allows(test_client, developer, password):
    """The form offered raw checkboxes named read_spl and write_spl."""
    _sign_in(test_client, developer, password)

    page = test_client.get("/developer/tokens/new").get_data(as_text=True)

    assert page.count('class="form-check-input"') == 2
    assert "Publish product lines and their releases" in page
    assert "Read product lines from the command line" in page
    assert "<code" in page and "write_spl</code>" in page


def test_the_new_token_can_be_copied_in_one_click(test_client, developer, password):
    _sign_in(test_client, developer, password)

    created = test_client.post(
        "/developer/tokens/new",
        data={"name": "laptop", "scopes": ["read_spl"], "ttl_days": 30},
    ).get_data(as_text=True)

    # The framework's data-copy-target copies it; the page has no script.
    assert 'id="apikeys-copy"' in created
    assert 'data-copy-target="apikeys-plaintext"' in created
    assert "onfocus=" not in created


def test_revoking_asks_first_and_no_name_can_break_out(
    test_client, developer, password
):
    """The token's name is the developer's own text: it reaches the
    framework's data-confirm as an escaped attribute, and no handler of the
    page runs it."""
    import html as html_module
    import re

    _sign_in(test_client, developer, password)
    hostile = "x\"'+alert`1`+'<b>"
    test_client.post(
        "/developer/tokens/new",
        data={"name": hostile, "scopes": ["read_spl"], "ttl_days": 30},
    )

    page = test_client.get("/developer/tokens").get_data(as_text=True)
    assert "onsubmit=" not in page
    questions = [
        html_module.unescape(q) for q in re.findall(r'data-confirm="([^"]*)"', page)
    ]
    # One per token, besides the one of "Revoke all", which names none.
    questions = [q for q in questions if "every token" not in q]
    assert len(questions) == 1
    assert hostile in questions[0]


def test_the_create_form_refuses_a_token_with_no_scope(
    test_client, developer, password
):
    test_client.post(
        "/login",
        data={"email": developer.email, "password": password},
        follow_redirects=True,
    )

    response = test_client.post(
        "/developer/tokens/new", data={"name": "laptop", "ttl_days": 30}
    )
    assert response.status_code == 200
    with test_client.application.app_context():
        assert db.session.query(ApiToken).count() == 0


def test_a_developer_can_revoke_a_token_from_the_page(
    test_client, developer, developer_token, password
):
    test_client.post(
        "/login",
        data={"email": developer.email, "password": password},
        follow_redirects=True,
    )
    with test_client.application.app_context():
        token_id = ApiTokenService().find(developer_token).id

    response = test_client.post(
        f"/developer/tokens/{token_id}/revoke", follow_redirects=True
    )
    assert response.status_code == 200

    with test_client.application.app_context():
        assert ApiTokenService().verify(developer_token) is None


def test_a_developer_cannot_revoke_someone_else_s_token(
    test_client, developer, pending_developer, password
):
    with test_client.application.app_context():
        service = ApiTokenService()
        row, plaintext = service.mint(pending_developer, "theirs", ["read_spl"], 30)
        token_id = row.id

    test_client.post(
        "/login",
        data={"email": developer.email, "password": password},
        follow_redirects=True,
    )
    test_client.post(f"/developer/tokens/{token_id}/revoke", follow_redirects=True)

    with test_client.application.app_context():
        assert ApiTokenService().verify(plaintext) is not None


# ── Every refusal carries a machine readable code ────────────────────
#
# The prose beside them goes through gettext and is negotiated by
# Accept-Language, so a client that decides "was this token revoked" by looking
# for the English word "revoked" is a client that breaks on the first
# translation. These codes are the contract.


def test_a_revoked_token_is_refused_with_a_code_that_says_so(
    test_client, developer_token
):
    test_client.delete(CURRENT_TOKEN_URL, headers=auth_header(developer_token))

    response = test_client.get(WHOAMI_URL, headers=auth_header(developer_token))

    assert response.status_code == 403
    assert response.get_json()["code"] == "token_revoked"
    assert response.get_json()["reason"] == "owner"


def test_an_expired_token_is_refused_with_a_code_that_says_so(
    test_client, developer, developer_token
):
    from datetime import timedelta

    from splent_io.splent_feature_apikeys.models import utcnow

    with test_client.application.app_context():
        row = db.session.query(ApiToken).one()
        row.expires_at = (utcnow() - timedelta(days=1)).replace(tzinfo=None)
        db.session.commit()

    response = test_client.get(WHOAMI_URL, headers=auth_header(developer_token))

    assert response.status_code == 403
    assert response.get_json()["code"] == "token_expired"


def test_a_token_nobody_ever_issued_is_refused_with_a_code(test_client):
    response = test_client.get(WHOAMI_URL, headers=auth_header("splent_nope"))

    assert response.status_code == 403
    assert response.get_json()["code"] == "invalid_token"


def test_a_missing_token_is_refused_with_a_code(test_client):
    response = test_client.get(WHOAMI_URL)

    assert response.status_code == 401
    assert response.get_json()["code"] == "unauthenticated"


def test_a_scope_refusal_is_told_apart_from_a_dead_token(test_client, developer):
    """The distinction the whole contract turns on.

    A dead credential has to be dropped by the client; a missing scope must
    not be, because that token is otherwise perfectly good.
    """
    with test_client.application.app_context():
        _row, read_only = ApiTokenService().mint(
            developer, "read only", ["read_spl"], 30
        )

    # Asked through resolve_token rather than through a route of another
    # feature: the refusal is this feature's, whatever the product installs.
    with test_client.application.test_request_context(
        "/", headers=auth_header(read_only)
    ):
        _token, (response, status) = resolve_token("write_spl")

    assert status == 403
    assert response.get_json()["code"] == "insufficient_scope"


def test_an_inactive_account_is_named_by_code_not_by_english(
    test_client, pending_developer, password
):
    response = test_client.post(
        TOKENS_URL, json={"email": pending_developer.email, "password": password}
    )

    assert response.status_code == 403
    assert response.get_json()["code"] == "account_inactive"


def test_wrong_credentials_are_named_by_code(test_client, developer):
    response = test_client.post(
        TOKENS_URL, json={"email": developer.email, "password": "not it"}
    )

    assert response.status_code == 401
    assert response.get_json()["code"] == "invalid_credentials"


# ── What an unauthenticated caller can make this process allocate ────


def test_an_oversized_body_is_refused_on_its_length_alone(test_client):
    """Refused from the Content-Length header, before the body is parsed.

    Nothing in the framework or the product sets MAX_CONTENT_LENGTH, so without
    this the endpoint read whatever arrived and decided about it afterwards,
    which is the caller choosing how much this process allocates.
    """
    response = test_client.post(
        TOKENS_URL,
        data=b'{"email": "' + b"x" * 20_000 + b'@x", "password": "x"}',
        content_type="application/json",
    )

    assert response.status_code == 413
    assert response.get_json()["code"] == "body_too_large"


def test_an_absurdly_long_address_is_refused_before_it_is_counted(test_client):
    response = test_client.post(
        TOKENS_URL, json={"email": "b" * 300 + "@x", "password": "x"}
    )

    assert response.status_code == 400
    assert response.get_json()["code"] == "invalid_request"


def test_a_flood_of_distinct_addresses_takes_no_memory_in_the_worker(test_client):
    """The flood goes to the shared table as digests, never into the process."""
    from splent_io.splent_feature_apikeys.throttle import (
        account_throttle,
        credential_throttle,
    )

    for index in range(200):
        test_client.post(
            TOKENS_URL, json={"email": f"{index}@example.com", "password": "x"}
        )

    assert credential_throttle.size() == 0
    assert account_throttle.size() == 0
    # Three rows a failure, one each for the source, address and account
    # buckets. Two hundred is exactly the source budget, so none is refused.
    assert _throttle_rows(test_client.application) == 600


def test_a_flood_without_the_table_does_not_grow_the_worker_without_bound(
    test_client, without_the_throttle_table
):
    """The per process fallback keeps its ceiling, APIKEYS_THROTTLE_MAX_KEYS."""
    from splent_io.splent_feature_apikeys.throttle import credential_throttle

    credential_throttle.max_keys = 20
    try:
        for index in range(200):
            test_client.post(
                TOKENS_URL, json={"email": f"{index}@example.com", "password": "x"}
            )
        assert credential_throttle.size() <= 20
    finally:
        credential_throttle.max_keys = 10_000


# ── The throttle must never become a lockout ─────────────────────────


def test_the_right_password_still_wins_after_an_account_wide_flood(
    test_client, developer, password
):
    """The production case the address bucket could not answer.

    remote_addr is the proxy for every caller unless the app is told how many
    proxies it sits behind, so a per address bucket collapses into one global
    per account bucket that any stranger can hold. An attacker who knew an
    address could keep that developer from ever getting a token again.

    The account bucket is consulted only after the credentials have been read,
    and only when they were wrong, so somebody who types their own password
    correctly is let in however much noise there has been.
    """
    for index in range(30):
        test_client.post(
            TOKENS_URL,
            json={"email": developer.email, "password": f"guess {index}"},
            environ_overrides={"REMOTE_ADDR": f"10.0.0.{index}"},
        )

    allowed = test_client.post(
        TOKENS_URL,
        json={"email": developer.email, "password": password},
        environ_overrides={"REMOTE_ADDR": "10.9.9.9"},
    )

    assert allowed.status_code == 201


def test_guessing_from_a_pool_of_addresses_is_still_stopped(test_client, developer):
    """Rotating the source address used to restore unlimited guessing.

    Five attempts per address and no account level ceiling at all meant a /64
    of IPv6, or any proxy pool, was as good as no throttle.
    """
    statuses = [
        test_client.post(
            TOKENS_URL,
            json={"email": developer.email, "password": f"guess {index}"},
            environ_overrides={"REMOTE_ADDR": f"10.0.0.{index}"},
        ).status_code
        for index in range(25)
    ]

    assert 429 in statuses
    assert statuses[-1] == 429


# ── One count for every worker ───────────────────────────────────────
#
# The production rehearsal sent forty wrong passwords to this endpoint behind
# seventeen gunicorn workers and met two refusals: each worker kept its own
# count. The count now lives in auth's shared table.


def _throttle_rows(app):
    from splent_io.splent_feature_auth.models import ThrottleFailure

    with app.app_context():
        with db.engine.connect() as connection:
            return connection.execute(
                sa.select(sa.func.count()).select_from(ThrottleFailure.__table__)
            ).scalar_one()


def _nothing_counted_in_the_process():
    from splent_io.splent_feature_apikeys.throttle import (
        account_throttle,
        credential_throttle,
    )

    assert credential_throttle.size() == 0
    assert account_throttle.size() == 0


@pytest.fixture
def second_worker(test_client):
    """Another application instance on the same database, as another
    gunicorn worker would be."""
    from splent_framework.nav.nav_registry import (
        clear_nav_items,
        get_nav_items,
        register_nav_item,
    )
    from splent_framework.utils.app_loader import get_create_app_in_testing_mode

    nav_snapshot = get_nav_items()
    app = get_create_app_in_testing_mode()
    # A new app reads the product's settings, not what the conftest set on the first.
    app.config["APIKEYS_REQUIRED_IDENTITY"] = ""
    try:
        yield app
    finally:
        with app.app_context():
            db.engine.dispose()
        clear_nav_items()
        for item in nav_snapshot:
            register_nav_item(**item)


@pytest.fixture
def without_the_throttle_table(test_client):
    """The image is deployed, db:upgrade has not created auth's table yet."""
    from splent_io.splent_feature_apikeys.throttle import (
        account_throttle,
        credential_throttle,
    )
    from splent_io.splent_feature_auth.models import ThrottleFailure

    app = test_client.application
    with app.app_context():
        ThrottleFailure.__table__.drop(db.engine)
    yield
    credential_throttle.reset()
    account_throttle.reset()
    with app.app_context():
        ThrottleFailure.__table__.create(db.engine, checkfirst=True)


def test_failures_are_counted_in_the_shared_table(test_client, developer):
    from splent_io.splent_feature_apikeys.throttle import (
        account_throttle,
        credential_throttle,
    )

    for _ in range(3):
        test_client.post(TOKENS_URL, json={"email": developer.email, "password": "no"})

    # One row each for the source, address and account buckets each time.
    assert _throttle_rows(test_client.application) == 9
    assert credential_throttle.size() == 0
    assert account_throttle.size() == 0


def test_guessing_across_workers_is_refused_after_one_budget(
    test_client, second_worker, developer
):
    clients = (test_client, second_worker.test_client())
    statuses = [
        clients[index % 2]
        .post(TOKENS_URL, json={"email": developer.email, "password": f"g{index}"})
        .status_code
        for index in range(7)
    ]

    assert statuses == [401] * 5 + [429, 429]
    # Both instances live in this one test process and would share a per
    # process counter, so the count must be found in the table, not there.
    _nothing_counted_in_the_process()
    assert _throttle_rows(test_client.application) > 0


def test_the_refusal_across_workers_is_still_json_with_retry_after(
    test_client, second_worker, developer
):
    for _ in range(5):
        test_client.post(TOKENS_URL, json={"email": developer.email, "password": "no"})

    refused = second_worker.test_client().post(
        TOKENS_URL, json={"email": developer.email, "password": "no"}
    )

    assert refused.status_code == 429
    assert refused.get_json()["code"] == "rate_limited"
    assert int(refused.headers["Retry-After"]) > 0
    _nothing_counted_in_the_process()


def test_a_success_on_one_worker_clears_the_count_on_the_other(
    test_client, second_worker, developer, password
):
    for _ in range(4):
        test_client.post(TOKENS_URL, json={"email": developer.email, "password": "no"})
    other = second_worker.test_client()
    assert (
        other.post(
            TOKENS_URL, json={"email": developer.email, "password": password}
        ).status_code
        == 201
    )

    for _ in range(5):
        assert (
            test_client.post(
                TOKENS_URL, json={"email": developer.email, "password": "no"}
            ).status_code
            == 401
        )


def test_without_the_table_the_endpoint_still_throttles(
    test_client, developer, password, without_the_throttle_table
):
    attempt = {"email": developer.email, "password": "not it"}
    for _ in range(5):
        assert test_client.post(TOKENS_URL, json=attempt).status_code == 401

    refused = test_client.post(TOKENS_URL, json=attempt)
    assert refused.status_code == 429
    assert refused.get_json()["code"] == "rate_limited"

    allowed = test_client.post(
        TOKENS_URL,
        json={"email": developer.email, "password": password},
        environ_overrides={"REMOTE_ADDR": "10.9.9.9"},
    )
    assert allowed.status_code == 201


# ── Deleting an account that owns tokens ─────────────────────────────


def test_the_accounts_screen_deletes_an_account_with_tokens(
    test_client, developer, password
):
    """It answered 500 (IntegrityError on api_token.user_id)."""
    app = test_client.application
    with app.app_context():
        ApiTokenService().mint(developer, "laptop", ["read_spl"], 30)
        db.session.add(
            User(email="boss@example.com", password="boss12345", role="admin")
        )
        db.session.commit()

    test_client.post(
        "/login", data={"email": "boss@example.com", "password": "boss12345"}
    )
    response = test_client.post(f"/admin/users/{developer.id}/delete")

    assert response.status_code == 302
    with app.app_context():
        assert db.session.get(User, developer.id) is None
        assert ApiToken.query.filter_by(user_id=developer.id).count() == 0


def test_the_panel_generic_delete_takes_an_account_with_tokens(test_client, developer):
    """The admin panel's generic CRUD deletes with the session directly, and
    auth announces that deletion too, so the tokens go with the account."""
    app = test_client.application
    if "admin.delete" not in app.view_functions:
        pytest.skip("the admin panel is not installed in this product")
    with app.app_context():
        ApiTokenService().mint(developer, "laptop", ["read_spl"], 30)
        db.session.add(
            User(email="boss@example.com", password="boss12345", role="admin")
        )
        db.session.commit()

    test_client.post(
        "/login", data={"email": "boss@example.com", "password": "boss12345"}
    )
    response = test_client.post(
        f"/admin/User/{developer.id}/delete", follow_redirects=True
    )

    assert response.status_code == 200
    assert b"alert-danger" not in response.data
    with app.app_context():
        assert db.session.get(User, developer.id) is None
        assert ApiToken.query.filter_by(user_id=developer.id).count() == 0
