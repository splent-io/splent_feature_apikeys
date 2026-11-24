from splent_framework.fixtures.fixtures import *  # noqa: F401,F403

import pytest

from splent_io.splent_feature_apikeys import scopes as scope_registry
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
def apikeys_settings(test_app, monkeypatch):
    """This feature's own defaults, whatever product runs the suite.

    The product may offer other scopes (its features register them) or read
    tokens from extra headers. These tests are about this feature, so they
    see the two scopes it registers itself and the Bearer header alone, and
    the tests of the settings change them on purpose.
    """
    # They read the messages in English, the language they are written in,
    # whatever language the product under test serves by default.
    supported = test_app.config.get("BABEL_SUPPORTED_LOCALES") or ["en"]
    if isinstance(supported, str):
        supported = [code.strip() for code in supported.split(",") if code.strip()]
    if "en" not in supported:
        supported = [*supported, "en"]
    monkeypatch.setitem(test_app.config, "BABEL_SUPPORTED_LOCALES", list(supported))
    monkeypatch.setitem(test_app.config, "BABEL_DEFAULT_LOCALE", "en")
    monkeypatch.setitem(test_app.config, "APIKEYS_SCOPES", ["read_spl", "write_spl"])
    monkeypatch.setitem(test_app.config, "APIKEYS_DEFAULT_SCOPES", [])
    monkeypatch.setitem(test_app.config, "APIKEYS_REQUIRED_IDENTITY", "")
    monkeypatch.setitem(test_app.config, "APIKEYS_HEADER_ALIASES", [])
    # The lifecycle as this feature ships it: every token expires, within a
    # year, and a password change or a switch off revokes them.
    for key, value in {
        "APIKEYS_DEFAULT_TTL_DAYS": 90,
        "APIKEYS_MAX_TTL_DAYS": 365,
        "APIKEYS_ALLOW_NO_EXPIRY": False,
        "APIKEYS_EXPIRY_NOTICE_DAYS": [30, 7],
        "APIKEYS_MAX_ACTIVE_TOKENS": 50,
        "APIKEYS_PURGE_AFTER_DAYS": 90,
        "APIKEYS_REVOKE_ON": ["password_changed", "account_disabled"],
    }.items():
        monkeypatch.setitem(test_app.config, key, value)


@pytest.fixture
def app_ctx(test_app):
    """An application context, for code that reads the app's settings."""
    with test_app.app_context():
        yield test_app


@pytest.fixture
def isolated_scopes():
    """The scope registry as the product left it, restored afterwards, so a
    test can register scopes of its own."""
    saved = dict(scope_registry._scopes)
    yield scope_registry
    scope_registry._scopes.clear()
    scope_registry._scopes.update(saved)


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
