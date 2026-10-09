from splent_framework.fixtures.fixtures import *  # noqa: F401,F403

import pytest

from splent_io.splent_feature_apikeys.services import ApiTokenService
from splent_io.splent_feature_apikeys.throttle import (
    account_throttle,
    credential_throttle,
    source_throttle,
)
from splent_io.splent_feature_auth.models import User
from splent_framework.db import db

DEVELOPER_EMAIL = "developer@example.com"
DEVELOPER_PASSWORD = "correct horse battery"
PENDING_EMAIL = "pending@example.com"


@pytest.fixture(autouse=True)
def clean_throttle():
    """What the throttles count in the process (their fallback while auth's
    table is missing) outlives a database reset. The rows in the shared table
    go with the database."""
    credential_throttle.reset()
    account_throttle.reset()
    source_throttle.reset()
    yield
    credential_throttle.reset()
    account_throttle.reset()
    source_throttle.reset()


def _create_user(app, email, password, active):
    with app.app_context():
        user = User(email=email, password=password, active=active)
        db.session.add(user)
        db.session.commit()
        # commit expires every attribute; reload them before detaching so the
        # test can still read user.id and user.email outside this context.
        db.session.refresh(user)
        db.session.expunge(user)
        return user


# These depend on test_client, not test_app, so the row survives the per test
# database reset whatever order the fixtures are requested in.
@pytest.fixture(scope="function")
def developer(test_client):
    """A registered developer an administrator has already activated."""
    return _create_user(
        test_client.application, DEVELOPER_EMAIL, DEVELOPER_PASSWORD, True
    )


@pytest.fixture(scope="function")
def pending_developer(test_client):
    """Signed up, still waiting for an administrator to activate the account."""
    return _create_user(
        test_client.application, PENDING_EMAIL, DEVELOPER_PASSWORD, False
    )


@pytest.fixture(scope="function")
def developer_token(test_client, developer):
    """A usable token for `developer`, as its plaintext."""
    with test_client.application.app_context():
        _row, plaintext = ApiTokenService().mint(
            developer, "test suite", ["read_spl", "write_spl"], 30
        )
        return plaintext


@pytest.fixture(scope="function")
def password():
    """The cleartext password behind `developer` and `pending_developer`.

    A fixture rather than an import: tests/ is not a package, so the module
    level constants above are not reachable from the test modules.
    """
    return DEVELOPER_PASSWORD
