"""
Integration tests for splent_feature_apikeys.

These run the service and its repository against the real test database, and
against the auth feature's real User rows, without going through HTTP.
"""

from datetime import timedelta

from splent_io.splent_feature_apikeys.models import ApiToken, utcnow
from splent_io.splent_feature_apikeys.services import (
    ACCOUNT_INACTIVE,
    CREDENTIALS_INVALID,
    ApiTokenService,
)
from splent_framework.db import db


def test_a_minted_token_verifies(test_client, developer):
    with test_client.application.app_context():
        service = ApiTokenService()
        row, plaintext = service.mint(developer, "laptop", ["read_spl"], 30)
        assert service.verify(plaintext).id == row.id


def test_the_plaintext_is_nowhere_in_the_row(test_client, developer):
    with test_client.application.app_context():
        service = ApiTokenService()
        row, plaintext = service.mint(developer, "laptop", ["read_spl"], 30)

        stored = db.session.get(ApiToken, row.id)
        assert stored.token_hash != plaintext
        assert plaintext not in (stored.token_hash + stored.prefix + stored.name)
        assert plaintext.startswith(stored.prefix)


def test_an_unknown_token_verifies_to_nothing(test_client, developer):
    with test_client.application.app_context():
        service = ApiTokenService()
        service.mint(developer, "laptop", ["read_spl"], 30)
        assert service.verify("splent_" + "0" * 64) is None


def test_two_tokens_of_the_same_user_do_not_shadow_each_other(test_client, developer):
    with test_client.application.app_context():
        service = ApiTokenService()
        first_row, first = service.mint(developer, "one", ["read_spl"], 30)
        second_row, second = service.mint(developer, "two", ["write_spl"], 30)

        assert service.verify(first).id == first_row.id
        assert service.verify(second).id == second_row.id


def test_list_for_user_only_returns_that_user_s_tokens(
    test_client, developer, pending_developer
):
    with test_client.application.app_context():
        service = ApiTokenService()
        service.mint(developer, "mine", ["read_spl"], 30)
        service.mint(pending_developer, "theirs", ["read_spl"], 30)

        names = [row.name for row in service.list_for_user(developer)]
        assert names == ["mine"]


def test_revoking_stops_verification(test_client, developer):
    with test_client.application.app_context():
        service = ApiTokenService()
        row, plaintext = service.mint(developer, "laptop", ["read_spl"], 30)

        assert service.revoke(row.id, developer) is True
        assert service.verify(plaintext) is None
        # The row survives, so the API can say "revoked" rather than "unknown".
        assert service.find(plaintext).id == row.id


def test_a_user_cannot_revoke_a_token_that_is_not_theirs(
    test_client, developer, pending_developer
):
    with test_client.application.app_context():
        service = ApiTokenService()
        row, plaintext = service.mint(developer, "laptop", ["read_spl"], 30)

        assert service.revoke(row.id, pending_developer) is False
        assert service.verify(plaintext) is not None


def test_an_expired_token_stops_verifying(test_client, developer):
    with test_client.application.app_context():
        service = ApiTokenService()
        row, plaintext = service.mint(developer, "laptop", ["read_spl"], 1)
        service.repository.update(row.id, expires_at=utcnow() - timedelta(seconds=1))
        assert service.verify(plaintext) is None


def test_the_first_use_is_recorded(test_client, developer):
    with test_client.application.app_context():
        service = ApiTokenService()
        row, _plaintext = service.mint(developer, "laptop", ["read_spl"], 30)
        assert row.last_used_at is None

        service.touch(row)
        assert db.session.get(ApiToken, row.id).last_used_at is not None


def test_a_second_use_inside_the_window_is_not_written(test_client, developer):
    with test_client.application.app_context():
        service = ApiTokenService()
        row, _plaintext = service.mint(developer, "laptop", ["read_spl"], 30)

        service.touch(row)
        first = db.session.get(ApiToken, row.id).last_used_at
        service.touch(row)
        assert db.session.get(ApiToken, row.id).last_used_at == first


def test_credentials_resolve_to_the_user(test_client, developer, password):
    with test_client.application.app_context():
        user, reason = ApiTokenService().authenticate(developer.email, password)
        assert reason is None
        assert user.id == developer.id


def test_a_wrong_password_is_refused(test_client, developer):
    with test_client.application.app_context():
        user, reason = ApiTokenService().authenticate(developer.email, "not it")
        assert user is None
        assert reason == CREDENTIALS_INVALID


def test_an_unknown_address_is_refused(test_client, developer, password):
    with test_client.application.app_context():
        user, reason = ApiTokenService().authenticate("nobody@example.com", password)
        assert user is None
        assert reason == CREDENTIALS_INVALID


def test_an_account_awaiting_activation_is_told_so(
    test_client, pending_developer, password
):
    with test_client.application.app_context():
        user, reason = ApiTokenService().authenticate(pending_developer.email, password)
        assert user is None
        assert reason == ACCOUNT_INACTIVE


def test_a_wrong_password_on_a_pending_account_reveals_nothing(
    test_client, pending_developer
):
    with test_client.application.app_context():
        user, reason = ApiTokenService().authenticate(pending_developer.email, "not it")
        assert user is None
        assert reason == CREDENTIALS_INVALID
