"""Keys carried over from version 2 (decision D12) keep working.

Version 2 kept each key in clear, 64 hexadecimal characters with no label.
The migration stores what this feature stores for any token, the sha256 of
the key and its first 15 characters, and a client that sends the key it
always sent is answered as before, Bearer or X-API-Key. The keys the
migration carries over revoked (no scope, never used, unused for a year)
are refused with the code that says so.
"""

import hashlib
from datetime import timedelta

import pytest
from sqlalchemy import text

from splent_io.splent_feature_apikeys.models import ApiToken, utcnow
from splent_io.splent_feature_apikeys.services import ApiTokenService
from splent_framework.db import db

WHOAMI_URL = "/api/v1/auth/whoami"
# What version 2's apikeys service generated: secrets.token_hex(32).
LEGACY_KEY = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
T0 = utcnow().replace(microsecond=0)


@pytest.fixture(autouse=True)
def x_api_key(test_app, monkeypatch):
    """The header version 2's clients send the key in."""
    monkeypatch.setitem(test_app.config, "APIKEYS_HEADER_ALIASES", ["X-API-Key"])


def _import(app, user, key=LEGACY_KEY, **fields):
    fields.setdefault("scopes", ["read_spl"])
    with app.app_context():
        row = ApiTokenService().import_token(
            user.id,
            key,
            name="version 2 key",
            now=T0,
            never_used_grace_days=30,
            unused_days=365,
            **fields,
        )
        return row.id


def test_a_carried_over_key_authenticates_as_it_always_did(test_client, developer):
    app = test_client.application
    token_id = _import(
        app,
        developer,
        token_id=4242,
        created_at=T0 - timedelta(days=100),
        last_used_at=T0 - timedelta(days=2),
        ttl_days=365,
    )
    assert token_id == 4242

    for headers in (
        {"X-API-Key": LEGACY_KEY},
        {"Authorization": f"Bearer {LEGACY_KEY}"},
    ):
        response = test_client.get(WHOAMI_URL, headers=headers)
        assert response.status_code == 200, response.get_json()
        body = response.get_json()
        assert body["user"]["id"] == developer.id
        assert body["token"]["id"] == 4242
        assert body["token"]["prefix"] == LEGACY_KEY[:15]

    with app.app_context():
        row = db.session.get(ApiToken, 4242)
        assert row.token_hash == hashlib.sha256(LEGACY_KEY.encode()).hexdigest()
        assert LEGACY_KEY not in (row.token_hash + row.prefix + row.name)


@pytest.mark.parametrize(
    "fields, reason",
    [
        ({"scopes": []}, "import_no_scopes"),
        ({"created_at": T0 - timedelta(days=60)}, "import_never_used"),
        (
            {
                "created_at": T0 - timedelta(days=900),
                "last_used_at": T0 - timedelta(days=400),
            },
            "import_unused",
        ),
    ],
)
def test_a_key_carried_over_revoked_is_refused_with_its_reason(
    test_client, developer, fields, reason
):
    _import(test_client.application, developer, **fields)

    response = test_client.get(WHOAMI_URL, headers={"X-API-Key": LEGACY_KEY})

    assert response.status_code == 403
    assert response.get_json()["code"] == "token_revoked"
    assert response.get_json()["reason"] == reason


def test_a_key_made_a_moment_before_the_cut_survives_unused(test_client, developer):
    _import(test_client.application, developer, created_at=T0 - timedelta(days=3))
    assert (
        test_client.get(WHOAMI_URL, headers={"X-API-Key": LEGACY_KEY}).status_code
        == 200
    )


def test_a_carried_over_key_counts_under_the_cap_but_is_never_refused_by_it(
    test_client, developer, password, monkeypatch
):
    app = test_client.application
    monkeypatch.setitem(app.config, "APIKEYS_MAX_ACTIVE_TOKENS", 1)
    _import(app, developer, key="a" * 64)
    _import(app, developer, key="b" * 64)

    response = test_client.post(
        "/api/v1/auth/tokens", json={"email": developer.email, "password": password}
    )
    assert response.status_code == 409


def test_the_key_of_a_password_changed_after_the_cut_is_revoked(test_client, developer):
    """A reset forced on an account suspected of being taken over (P-26)
    takes its carried over keys with it."""
    from splent_io.splent_feature_auth.models import User

    app = test_client.application
    _import(app, developer, last_used_at=T0 - timedelta(days=1))
    with app.app_context():
        db.session.get(User, developer.id).set_password("a brand new passphrase")
        db.session.commit()

    response = test_client.get(WHOAMI_URL, headers={"X-API-Key": LEGACY_KEY})
    assert response.get_json()["reason"] == "password_changed"


def test_the_row_the_migration_plan_writes_in_sql_authenticates(test_client, developer):
    """06-plan-migracion §5.5 loads the keys with one INSERT ... SELECT,
    SHA2(key, 256) and LEFT(key, 15) in the database. A row written that
    way, past the service, is found like any other."""
    app = test_client.application
    with app.app_context():
        expires = (T0 + timedelta(days=90)).replace(tzinfo=None)
        db.session.execute(
            text(
                "INSERT INTO api_token (id, user_id, name, token_hash, prefix, "
                "scopes, created_at, expires_at, revoked_at, last_used_at) "
                "VALUES (77, :user, 'version 2 key', SHA2(:key, 256), "
                "LEFT(:key, 15), 'read_spl,write_spl', :created, :expires, "
                "NULL, NULL)"
            ),
            {
                "user": developer.id,
                "key": LEGACY_KEY,
                "created": T0.replace(tzinfo=None),
                "expires": expires,
            },
        )
        db.session.commit()

    response = test_client.get(WHOAMI_URL, headers={"X-API-Key": LEGACY_KEY})
    assert response.status_code == 200, response.get_json()
    assert response.get_json()["token"]["scopes"] == ["read_spl", "write_spl"]
