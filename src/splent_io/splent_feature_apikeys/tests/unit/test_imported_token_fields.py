"""imported_token_fields: the row import_token writes, from its arguments.

uvlhub's migrator writes with SQLAlchemy Core and no session (§3.4 of its
plan), so it could not call import_token and reproduced its rules: the
digest, the prefix, the date a key without one gets, its expiry, and when
it is carried over revoked, and why. The rules live in one pure function
now, which import_token stores as it returns it.
"""

import hashlib
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import pytest
from flask import has_app_context

from splent_io.splent_feature_apikeys.models import (
    PREFIX_LENGTH,
    REVOKED_IMPORT_NEVER_USED,
    REVOKED_IMPORT_NO_SCOPES,
    REVOKED_IMPORT_UNUSED,
)
from splent_io.splent_feature_apikeys.services import (
    MAX_TTL_DAYS,
    ApiTokenService,
    imported_token_fields,
)

KEY = "0123456789abcdef" * 4  # uvlhub 2: 64 hexadecimal characters
# What a dump of uvlhub 2 holds: UTC, without the zone.
T0 = datetime(2026, 11, 20, 0, 0, 0)
UTC_T0 = T0.replace(tzinfo=timezone.utc)
D12 = {"never_used_grace_days": 30, "unused_days": 365}


def _fields(**given):
    given = {"name": "uvlhub 2 key", "scopes": ["read_dataset"], "now": T0, **given}
    return imported_token_fields(7, KEY, **given)


def test_it_needs_no_app():
    assert not has_app_context()
    fields = _fields(token_id=41, ttl_days=365, **D12)
    assert fields == {
        "id": 41,
        "user_id": 7,
        "name": "uvlhub 2 key",
        "token_hash": hashlib.sha256(KEY.encode()).hexdigest(),
        "prefix": KEY[:PREFIX_LENGTH],
        "scopes": "read_dataset",
        "created_at": UTC_T0,
        "expires_at": UTC_T0 + timedelta(days=365),
        "last_used_at": None,
        "revoked_at": None,
        "revoked_reason": None,
    }


def test_a_naive_date_is_read_as_utc():
    used = T0 - timedelta(days=3)
    fields = _fields(last_used_at=used)
    assert fields["last_used_at"] == used.replace(tzinfo=timezone.utc)
    # No creation date: the last use, then T0.
    assert fields["created_at"] == used.replace(tzinfo=timezone.utc)
    assert _fields()["created_at"] == UTC_T0


@pytest.mark.parametrize(
    "given, reason",
    [
        ({"scopes": []}, REVOKED_IMPORT_NO_SCOPES),
        ({"created_at": T0 - timedelta(days=31)}, REVOKED_IMPORT_NEVER_USED),
        (
            {
                "created_at": T0 - timedelta(days=800),
                "last_used_at": T0 - timedelta(days=366),
            },
            REVOKED_IMPORT_UNUSED,
        ),
    ],
)
def test_the_d12_rules_carry_it_over_revoked(given, reason):
    fields = _fields(**{**D12, **given})
    assert fields["revoked_at"] == UTC_T0
    assert fields["revoked_reason"] == reason


def test_no_life_and_no_expiry_is_a_key_that_never_expires():
    assert _fields()["expires_at"] is None
    expires = T0 + timedelta(days=10)
    assert _fields(expires_at=expires)["expires_at"] == expires.replace(
        tzinfo=timezone.utc
    )


@pytest.mark.parametrize("ttl", [0, -1, MAX_TTL_DAYS + 1])
def test_a_life_out_of_range_is_refused(ttl):
    with pytest.raises(ValueError, match="Time to live"):
        _fields(ttl_days=ttl)


@pytest.mark.parametrize(
    "given",
    [
        {"scopes": ["two words"]},
        {"scopes": ["a,b"]},
        {"scopes": ["x" * 300]},
        {"name": "n" * 200},
        {"now": None},
    ],
)
def test_what_a_token_cannot_store_is_refused(given):
    with pytest.raises(ValueError):
        _fields(**given)


def test_an_empty_key_is_refused():
    with pytest.raises(ValueError):
        imported_token_fields(7, "", name="k", scopes=["a"], now=T0)


@pytest.mark.parametrize(
    "given",
    [
        {"ttl_days": 90, "scopes": ["write_dataset", "read_dataset", "write_dataset"]},
        {"ttl_days": 365, "created_at": T0 - timedelta(days=31), **D12},
        {"ttl_days": 365, "last_used_at": T0 - timedelta(days=400), **D12},
        {"expires_at": T0 + timedelta(days=5), "token_id": 9},
        {"ttl_days": 30, "scopes": [], "name": "  "},
    ],
)
def test_import_token_stores_exactly_what_it_returns(app_ctx, given):
    service = ApiTokenService()
    service.repository = MagicMock()
    given = {"name": "uvlhub 2 key", "scopes": ["read_dataset"], "now": T0, **given}
    service.import_token(7, KEY, **given)
    stored = service.repository.create.call_args.kwargs
    stored.pop("commit")
    assert stored == _fields(**given)
