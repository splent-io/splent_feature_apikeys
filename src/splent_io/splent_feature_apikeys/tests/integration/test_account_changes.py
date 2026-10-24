"""A new password and an account switched off revoke its tokens.

Whoever changes the password (a reset link, My account, the accounts
screen, the terminal) and whoever switches the account off, in the same
transaction, with the reason, and only the tokens of that account.
"""

import pytest

from splent_io.splent_feature_apikeys.services import ApiTokenService
from splent_io.splent_feature_auth.models import User
from splent_io.splent_feature_auth.services import AuthenticationService
from splent_io.splent_feature_auth.tokens import PASSWORD_RESET, OneTimeTokenService
from splent_framework.db import db

NEW_PASSWORD = "a brand new passphrase"


@pytest.fixture
def tokens(test_client, developer, pending_developer):
    """Two tokens of the developer and one of someone else, as plaintexts."""
    with test_client.application.app_context():
        service = ApiTokenService()
        mine = [service.mint(developer, n, ["read_spl"], 30)[1] for n in ("a", "b")]
        theirs = service.mint(pending_developer, "theirs", ["read_spl"], 30)[1]
    return mine, theirs


def _state(app, plaintext):
    with app.app_context():
        row = ApiTokenService().find(plaintext)
        return row.is_revoked, row.revoked_reason


def _account(user_id):
    return db.session.get(User, user_id)


def test_a_new_password_revokes_the_tokens(test_client, developer, tokens):
    app = test_client.application
    mine, theirs = tokens
    with app.app_context():
        _account(developer.id).set_password(NEW_PASSWORD)
        db.session.commit()

    assert [_state(app, t) for t in mine] == [(True, "password_changed")] * 2
    assert _state(app, theirs) == (False, None)


def test_my_account_changing_the_password_revokes_them(
    test_client, developer, tokens, password
):
    app = test_client.application
    with app.app_context():
        AuthenticationService().change_own_account(
            _account(developer.id),
            email=developer.email,
            current_password=password,
            new_password=NEW_PASSWORD,
        )

    assert _state(app, tokens[0][0]) == (True, "password_changed")


def test_a_reset_link_revokes_them(test_client, developer, tokens):
    app = test_client.application
    with app.app_context():
        raw = OneTimeTokenService().issue(
            _account(developer.id), PASSWORD_RESET, 3600, target=developer.email
        )
        assert AuthenticationService().reset_password_with_token(raw, NEW_PASSWORD)

    assert _state(app, tokens[0][0]) == (True, "password_changed")


def test_the_same_password_written_again_revokes_nothing(
    test_client, developer, tokens
):
    """The accounts screen and the panel's generic CRUD post the hash back
    as it was."""
    app = test_client.application
    with app.app_context():
        db.session.expire_all()
        user = _account(developer.id)
        stored = user.password
        db.session.expire(user)
        user.password = stored
        user.role = "staff"
        db.session.commit()

    assert _state(app, tokens[0][0]) == (False, None)


def test_a_first_password_of_its_own_revokes_nothing(test_client):
    """An account a provider opened has a password nobody knows, and setting
    one is no sign that one leaked."""
    app = test_client.application
    with app.app_context():
        user = User(email="orcid@example.com", has_usable_password=False)
        db.session.add(user)
        db.session.commit()
        user_id = user.id
        plaintext = ApiTokenService().mint(user, "ide", ["read_spl"], 30)[1]
    with app.app_context():
        _account(user_id).set_password(NEW_PASSWORD)
        db.session.commit()
        assert _account(user_id).has_usable_password

    assert _state(app, plaintext) == (False, None)


def test_switching_the_account_off_revokes_them_for_good(
    test_client, developer, tokens
):
    app = test_client.application
    with app.app_context():
        _account(developer.id).disable()
        db.session.commit()
    with app.app_context():
        _account(developer.id).enable()
        db.session.commit()

    assert _state(app, tokens[0][0]) == (True, "account_disabled")
    with app.app_context():
        assert ApiTokenService().verify(tokens[0][0]) is None


def test_the_accounts_screen_switching_it_off_revokes_them(
    test_client, developer, tokens
):
    app = test_client.application
    with app.app_context():
        AuthenticationService().update_account(
            _account(developer.id), email=developer.email, role="user", active=False
        )

    assert _state(app, tokens[0][0]) == (True, "account_disabled")


def test_an_account_already_off_revokes_nothing_more(test_client, developer, tokens):
    """Written again while off (the accounts screen saves every field), the
    switch is not switched off a second time."""
    app = test_client.application
    with app.app_context():
        _account(developer.id).disable()
        db.session.commit()
        later = ApiTokenService().mint(developer, "later", ["read_spl"], 30)[1]
    with app.app_context():
        AuthenticationService().update_account(
            _account(developer.id), email=developer.email, role="staff", active=False
        )

    assert _state(app, later) == (False, None)


def test_a_token_already_revoked_keeps_its_reason(test_client, developer, tokens):
    app = test_client.application
    with app.app_context():
        service = ApiTokenService()
        service.revoke(service.find(tokens[0][0]).id, developer)
        _account(developer.id).set_password(NEW_PASSWORD)
        db.session.commit()

    assert _state(app, tokens[0][0]) == (True, "owner")
    assert _state(app, tokens[0][1]) == (True, "password_changed")


@pytest.mark.parametrize(
    "revoke_on, fact",
    [
        (["account_disabled"], "password"),
        (["password_changed"], "disable"),
        ([], "both"),
    ],
)
def test_a_product_chooses_what_revokes_them(
    test_client, developer, tokens, monkeypatch, revoke_on, fact
):
    app = test_client.application
    monkeypatch.setitem(app.config, "APIKEYS_REVOKE_ON", revoke_on)
    with app.app_context():
        user = _account(developer.id)
        if fact in ("password", "both"):
            user.set_password(NEW_PASSWORD)
        if fact in ("disable", "both"):
            user.disable()
        db.session.commit()

    assert _state(app, tokens[0][0]) == (False, None)


def test_a_change_rolled_back_revokes_nothing(test_client, developer, tokens):
    app = test_client.application
    with app.app_context():
        _account(developer.id).set_password(NEW_PASSWORD)
        db.session.flush()
        db.session.rollback()

    assert _state(app, tokens[0][0]) == (False, None)


@pytest.mark.parametrize("fact", ["password", "disable"])
def test_a_service_account_keeps_its_tokens(test_client, developer, tokens, fact):
    """A program signs in with them: resetting the account's password or
    switching it off for a moment must not cut it off (CO-1)."""
    app = test_client.application
    with app.app_context():
        _account(developer.id).is_service_account = True
        db.session.commit()
        user = _account(developer.id)
        if fact == "password":
            user.set_password(NEW_PASSWORD)
        else:
            user.disable()
        db.session.commit()

    assert [_state(app, t) for t in tokens[0]] == [(False, None)] * 2
