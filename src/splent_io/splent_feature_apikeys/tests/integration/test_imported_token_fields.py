"""A key a migration writes with SQLAlchemy Core, from imported_token_fields,
is the row import_token writes, and works the same.

uvlhub's migrator loads uvlhub 2's api_keys with Core, never the ORM, so no
listener of a feature fires during the load. It reproduced import_token's
rules by hand; it calls imported_token_fields now, and these tests check,
row by row on the test database, that the two agree.
"""

import hashlib
from datetime import datetime, timedelta

import pytest
import sqlalchemy as sa

from splent_framework.db import db
from splent_io.splent_feature_apikeys.models import ApiToken
from splent_io.splent_feature_apikeys.services import (
    ApiTokenService,
    imported_token_fields,
)

# uvlhub 2's keys, 64 hexadecimal characters, and its dates: UTC, no zone.
T0 = datetime(2026, 11, 20, 0, 0, 0)
D12 = {"never_used_grace_days": 30, "unused_days": 365}

# (v2.12 row, the life D12 gives it): a key used last week, one never used
# made long ago, one made a moment ago, one unused for over a year, one
# with no scope left and no creation date, one with a write scope.
ROWS = [
    (
        {
            "key": "a" * 64,
            "scopes": ["read_dataset"],
            "created_at": datetime(2024, 3, 1, 10, 0, 0),
            "last_used_at": T0 - timedelta(days=7),
        },
        365,
    ),
    (
        {
            "key": "b" * 64,
            "scopes": ["read_dataset"],
            "created_at": datetime(2023, 1, 1),
            "last_used_at": None,
        },
        365,
    ),
    (
        {
            "key": "c" * 64,
            "scopes": ["read_dataset"],
            "created_at": T0 - timedelta(days=2),
            "last_used_at": None,
        },
        365,
    ),
    (
        {
            "key": "d" * 64,
            "scopes": ["read_dataset"],
            "created_at": datetime(2022, 5, 5),
            "last_used_at": T0 - timedelta(days=500),
        },
        365,
    ),
    (
        {
            "key": "e" * 64,
            "scopes": [],
            "created_at": None,
            "last_used_at": T0 - timedelta(days=1),
        },
        365,
    ),
    (
        {
            "key": "f" * 64,
            "scopes": ["write_dataset", "read_dataset"],
            "created_at": None,
            "last_used_at": None,
        },
        90,
    ),
]


def _arguments(row, ttl, token_id):
    return {
        "name": "uvlhub 2 key",
        "scopes": row["scopes"],
        "now": T0,
        "created_at": row["created_at"],
        "last_used_at": row["last_used_at"],
        "ttl_days": ttl,
        "token_id": token_id,
        **D12,
    }


def _stored(token_id):
    with db.engine.connect() as connection:
        row = connection.execute(
            sa.text("SELECT * FROM api_token WHERE id = :id"), {"id": token_id}
        ).one()
    return {
        key: value for key, value in row._mapping.items() if key != "expiry_notice_days"
    }


def _as_stored(fields):
    """What a DATETIME column gives back: the same moment, without the zone."""
    return {
        key: value.replace(tzinfo=None) if isinstance(value, datetime) else value
        for key, value in fields.items()
    }


@pytest.mark.parametrize("index", range(len(ROWS)))
def test_core_and_import_token_write_the_same_row(test_client, developer, index):
    row, ttl = ROWS[index]
    app = test_client.application
    with app.app_context():
        through_the_service = 100 + index
        ApiTokenService().import_token(
            developer.id, row["key"], **_arguments(row, ttl, through_the_service)
        )
        by_the_service = _stored(through_the_service)
        db.session.execute(sa.delete(ApiToken.__table__))
        db.session.commit()

        fields = imported_token_fields(
            developer.id, row["key"], **_arguments(row, ttl, 200 + index)
        )
        with db.engine.begin() as connection:
            connection.execute(sa.insert(ApiToken.__table__), [fields])
        by_core = _stored(200 + index)

    assert by_core == {**by_the_service, "id": 200 + index}
    assert by_core == _as_stored(fields)


def test_a_key_written_with_core_authenticates(test_client, developer):
    row, ttl = ROWS[0]
    fields = imported_token_fields(developer.id, row["key"], **_arguments(row, ttl, 5))
    with test_client.application.app_context():
        with db.engine.begin() as connection:
            connection.execute(sa.insert(ApiToken.__table__), [fields])
        found = ApiTokenService().verify(row["key"])
        assert found is not None and found.id == 5
        assert found.token_hash == hashlib.sha256(row["key"].encode()).hexdigest()
