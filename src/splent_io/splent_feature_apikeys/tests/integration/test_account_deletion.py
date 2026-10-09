"""Tokens go with the account they belong to.

Deleting an account that had minted a token answered 500: the token rows
still pointed at it and the database refused. auth announces the deletion
(user-deleting) and this feature removes the account's tokens in the same
transaction, whoever deletes the account.
"""

import pytest
from sqlalchemy import text

from splent_io.splent_feature_apikeys.models import ApiToken
from splent_io.splent_feature_apikeys.services import ApiTokenService
from splent_io.splent_feature_auth.models import User
from splent_io.splent_feature_auth.services import (
    AccountInUseError,
    AuthenticationService,
)
from splent_framework.db import db


def test_deleting_an_account_takes_its_tokens_with_it(
    test_client, developer, pending_developer
):
    with test_client.application.app_context():
        service = ApiTokenService()
        service.mint(developer, "laptop", ["read_spl"], 30)
        service.mint(developer, "ci", ["write_spl"], 30)
        kept, _plaintext = service.mint(pending_developer, "theirs", ["read_spl"], 30)

        db.session.delete(db.session.get(User, developer.id))
        db.session.commit()

        assert db.session.get(User, developer.id) is None
        assert ApiToken.query.filter_by(user_id=developer.id).count() == 0
        # Nobody else's tokens go with it.
        assert db.session.get(ApiToken, kept.id) is not None


def test_an_account_without_tokens_deletes_as_before(test_client, developer):
    with test_client.application.app_context():
        db.session.delete(db.session.get(User, developer.id))
        db.session.commit()
        assert db.session.get(User, developer.id) is None


# ── A deletion the database refuses ──────────────────────────────────────────
#
# The tokens are deleted in the account's own transaction, so when something
# else still holds on to the account and the database says no, they must come
# back with it. A handler that committed on its own, or a bulk delete that
# bypasses the session, would leave a live account with its tokens gone.


@pytest.fixture
def ledger(test_client, developer):
    """A row in a table no feature clears, pointing at the developer."""
    app = test_client.application
    with app.app_context():
        with db.engine.begin() as conn:
            conn.execute(text("DROP TABLE IF EXISTS widget_ledger"))
            conn.execute(
                text(
                    "CREATE TABLE widget_ledger ("
                    " id INTEGER PRIMARY KEY,"
                    " owner_id INTEGER NOT NULL,"
                    " CONSTRAINT widget_ledger_owner FOREIGN KEY (owner_id)"
                    " REFERENCES `user` (id))"
                )
            )
            conn.execute(
                text("INSERT INTO widget_ledger (id, owner_id) VALUES (1, :o)"),
                {"o": developer.id},
            )
    yield developer
    with app.app_context():
        db.session.remove()
        with db.engine.begin() as conn:
            conn.execute(text("DROP TABLE IF EXISTS widget_ledger"))


def test_a_refused_deletion_keeps_the_tokens(test_client, ledger):
    developer = ledger
    with test_client.application.app_context():
        service = ApiTokenService()
        minted = {
            service.mint(developer, name, ["read_spl"], 30)[0].id
            for name in ("laptop", "ci")
        }

        with pytest.raises(AccountInUseError) as refused:
            AuthenticationService().delete_account(db.session.get(User, developer.id))
        assert refused.value.table == "widget_ledger"

    # Read back from a fresh session, not from what the failed one remembers.
    with test_client.application.app_context():
        db.session.remove()
        assert db.session.get(User, developer.id) is not None
        kept = {t.id for t in ApiToken.query.filter_by(user_id=developer.id)}
        assert kept == minted
