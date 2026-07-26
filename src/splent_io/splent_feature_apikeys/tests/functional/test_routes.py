"""
Functional tests for splent_feature_apikeys.

Full HTTP request and response cycles: the JSON API the splent command line
talks to, and the pages a developer uses to look after their own tokens.
"""

from splent_io.splent_feature_apikeys.decorators import resolve_token
from splent_io.splent_feature_apikeys.models import ApiToken
from splent_io.splent_feature_apikeys.services import ApiTokenService
from splent_framework.db import db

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


def test_an_explicit_null_time_to_live_means_no_expiry(
    test_client, developer, password
):
    response = test_client.post(
        TOKENS_URL,
        json={"email": developer.email, "password": password, "ttl_days": None},
    )
    assert response.get_json()["expires_at"] is None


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


def test_another_account_is_not_caught_by_the_throttle(
    test_client, developer, pending_developer
):
    for _ in range(5):
        test_client.post(TOKENS_URL, json={"email": developer.email, "password": "no"})

    other = test_client.post(
        TOKENS_URL, json={"email": pending_developer.email, "password": "no"}
    )
    assert other.status_code == 401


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
