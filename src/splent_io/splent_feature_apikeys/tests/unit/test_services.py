"""
Unit tests for splent_feature_apikeys.

The repository is mocked throughout: these check the token algebra (hashing,
prefixing, scope filtering, expiry) with no database and no HTTP.
"""

import hashlib
from datetime import timedelta
from unittest.mock import MagicMock

import pytest

from splent_io.splent_feature_apikeys.models import (
    PREFIX_LENGTH,
    TOKEN_LABEL,
    ApiToken,
    utcnow,
)
from splent_io.splent_feature_apikeys.services import (
    LAST_USED_THROTTLE_SECONDS,
    MAX_NAME_LENGTH,
    MAX_TTL_DAYS,
    ApiTokenService,
    clean_scopes,
    hash_token,
)


# mint and clean_scopes read the product's settings of the app answering.
pytestmark = pytest.mark.usefixtures("app_ctx")


def make_service():
    service = ApiTokenService()
    service.repository = MagicMock()
    return service


def make_token(**overrides):
    row = ApiToken(
        user_id=1,
        name="a token",
        token_hash=hash_token("whatever"),
        prefix=f"{TOKEN_LABEL}_00000000",
        scopes="read_spl",
    )
    row.id = overrides.pop("id", 1)
    for key, value in overrides.items():
        setattr(row, key, value)
    return row


# ── hashing and scopes ───────────────────────────────────────────────


def test_hash_token_is_the_hex_sha256_of_the_plaintext():
    assert hash_token("abc") == hashlib.sha256(b"abc").hexdigest()


def test_clean_scopes_drops_unknown_names():
    assert clean_scopes(["read_spl", "delete_everything"]) == ["read_spl"]


def test_clean_scopes_deduplicates_and_uses_the_canonical_order():
    assert clean_scopes(["write_spl", "read_spl", "write_spl"]) == [
        "read_spl",
        "write_spl",
    ]


# ── minting ──────────────────────────────────────────────────────────


def test_mint_stores_the_digest_and_never_the_plaintext():
    service = make_service()
    _row, plaintext = service.mint(MagicMock(id=7), "laptop", ["read_spl"], 30)

    stored = service.repository.create.call_args.kwargs
    assert stored["token_hash"] == hash_token(plaintext)
    assert plaintext not in str(stored)


def test_mint_labels_the_token_and_indexes_its_prefix():
    service = make_service()
    _row, plaintext = service.mint(MagicMock(id=7), "laptop", ["read_spl"], 30)

    stored = service.repository.create.call_args.kwargs
    assert plaintext.startswith(f"{TOKEN_LABEL}_")
    assert stored["prefix"] == plaintext[:PREFIX_LENGTH]
    assert len(stored["prefix"]) == PREFIX_LENGTH


def test_mint_returns_a_different_token_every_time():
    service = make_service()
    user = MagicMock(id=7)
    first = service.mint(user, "one", ["read_spl"], 30)[1]
    second = service.mint(user, "two", ["read_spl"], 30)[1]
    assert first != second


def test_mint_without_scopes_grants_the_defaults():
    service = make_service()
    service.mint(MagicMock(id=7), "laptop", None, 30)
    assert service.repository.create.call_args.kwargs["scopes"] == "read_spl,write_spl"


def test_mint_falls_back_to_a_placeholder_name_when_none_is_given():
    service = make_service()
    service.mint(MagicMock(id=7), "   ", ["read_spl"], 30)
    assert service.repository.create.call_args.kwargs["name"] == "token"


def test_mint_refuses_a_request_with_no_known_scope():
    service = make_service()
    with pytest.raises(ValueError):
        service.mint(MagicMock(id=7), "laptop", ["delete_everything"], 30)
    service.repository.create.assert_not_called()


@pytest.mark.parametrize("ttl_days", [0, -1, MAX_TTL_DAYS + 1])
def test_mint_refuses_a_time_to_live_outside_the_allowed_range(ttl_days):
    service = make_service()
    with pytest.raises(ValueError):
        service.mint(MagicMock(id=7), "laptop", ["read_spl"], ttl_days)
    service.repository.create.assert_not_called()


def test_mint_without_a_time_to_live_makes_a_token_that_never_expires():
    service = make_service()
    service.mint(MagicMock(id=7), "laptop", ["read_spl"], None)
    assert service.repository.create.call_args.kwargs["expires_at"] is None


def test_mint_refuses_a_name_longer_than_the_column():
    service = make_service()
    with pytest.raises(ValueError):
        service.mint(MagicMock(id=7), "x" * (MAX_NAME_LENGTH + 1), ["read_spl"], 30)
    service.repository.create.assert_not_called()


# ── verification ─────────────────────────────────────────────────────


def test_find_picks_the_candidate_whose_digest_matches():
    service = make_service()
    plaintext = f"{TOKEN_LABEL}_" + "a" * 64
    wanted = make_token(id=2, token_hash=hash_token(plaintext))
    service.repository.list_by_prefix.return_value = [make_token(id=1), wanted]

    assert service.find(plaintext) is wanted
    service.repository.list_by_prefix.assert_called_once_with(plaintext[:PREFIX_LENGTH])


def test_find_returns_nothing_when_the_prefix_matches_but_the_digest_does_not():
    service = make_service()
    service.repository.list_by_prefix.return_value = [make_token()]
    assert service.find(f"{TOKEN_LABEL}_" + "b" * 64) is None


def test_find_returns_nothing_for_an_empty_token():
    service = make_service()
    assert service.find("") is None
    service.repository.list_by_prefix.assert_not_called()


def test_verify_accepts_a_live_token():
    service = make_service()
    plaintext = f"{TOKEN_LABEL}_" + "c" * 64
    row = make_token(token_hash=hash_token(plaintext))
    service.repository.list_by_prefix.return_value = [row]
    assert service.verify(plaintext) is row


def test_verify_rejects_a_revoked_token():
    service = make_service()
    plaintext = f"{TOKEN_LABEL}_" + "d" * 64
    row = make_token(token_hash=hash_token(plaintext), revoked_at=utcnow())
    service.repository.list_by_prefix.return_value = [row]

    assert service.verify(plaintext) is None
    # find() still locates it, which is how the API explains the refusal.
    assert service.find(plaintext) is row


def test_verify_rejects_an_expired_token():
    service = make_service()
    plaintext = f"{TOKEN_LABEL}_" + "e" * 64
    row = make_token(
        token_hash=hash_token(plaintext), expires_at=utcnow() - timedelta(seconds=1)
    )
    service.repository.list_by_prefix.return_value = [row]

    assert service.verify(plaintext) is None
    assert service.find(plaintext) is row


def test_a_token_with_no_expiry_never_expires():
    assert make_token(expires_at=None).is_expired is False


def test_a_naive_expiry_read_back_from_the_database_is_read_as_utc():
    """MySQL DATETIME drops the offset, so the value comes back naive."""
    past = (utcnow() - timedelta(days=1)).replace(tzinfo=None)
    future = (utcnow() + timedelta(days=1)).replace(tzinfo=None)
    assert make_token(expires_at=past).is_expired is True
    assert make_token(expires_at=future).is_expired is False


# ── use and revocation ───────────────────────────────────────────────


def test_touch_skips_the_write_inside_the_throttle_window():
    service = make_service()
    row = make_token(
        last_used_at=utcnow() - timedelta(seconds=LAST_USED_THROTTLE_SECONDS - 10)
    )
    assert service.touch(row) is row
    service.repository.update.assert_not_called()


def test_touch_records_the_use_once_the_window_has_passed():
    service = make_service()
    row = make_token(
        last_used_at=utcnow() - timedelta(seconds=LAST_USED_THROTTLE_SECONDS + 10)
    )
    service.touch(row)
    assert "last_used_at" in service.repository.update.call_args.kwargs


def test_touch_records_the_first_ever_use():
    service = make_service()
    service.touch(make_token(last_used_at=None))
    assert "last_used_at" in service.repository.update.call_args.kwargs


def test_revoke_refuses_a_token_that_belongs_to_someone_else():
    service = make_service()
    service.repository.get_for_user.return_value = None
    assert service.revoke(1, MagicMock(id=99)) is False
    service.repository.update.assert_not_called()


def test_revoke_refuses_an_identifier_that_is_not_a_number():
    service = make_service()
    assert service.revoke("not-a-number", MagicMock(id=1)) is False
    service.repository.get_for_user.assert_not_called()


def test_revoke_is_not_repeatable():
    service = make_service()
    service.repository.get_for_user.return_value = make_token(revoked_at=utcnow())
    assert service.revoke(1, MagicMock(id=1)) is False
    service.repository.update.assert_not_called()


def test_revoke_stamps_the_row():
    service = make_service()
    service.repository.get_for_user.return_value = make_token(id=5)
    assert service.revoke(5, MagicMock(id=1)) is True
    assert service.repository.update.call_args.args[0] == 5
    assert service.repository.update.call_args.kwargs["revoked_at"] is not None


# ── An account that has to confirm its address first ─────────────────────────


def test_mint_grants_no_scope_that_writes_to_an_unconfirmed_account():
    from splent_io.splent_feature_apikeys.services import EmailUnconfirmed

    service = make_service()
    user = MagicMock(id=7)
    user.may_act_sensitively.return_value = False

    with pytest.raises(EmailUnconfirmed) as refused:
        service.mint(user, "laptop", ["read_spl", "write_spl"], 30)

    assert refused.value.scopes == ["write_spl"]
    service.repository.create.assert_not_called()
    service.mint(user, "laptop", ["read_spl"], 30)
    service.repository.create.assert_called_once()
