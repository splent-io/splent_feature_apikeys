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


def make_service(usable=0):
    """A service whose account holds ``usable`` tokens already."""
    service = ApiTokenService()
    service.repository = MagicMock()
    service.repository.count_usable_for_user.return_value = usable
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


def test_mint_without_a_life_gives_the_product_default(app_ctx, monkeypatch):
    monkeypatch.setitem(app_ctx.config, "APIKEYS_DEFAULT_TTL_DAYS", 12)
    service = make_service()
    service.mint(MagicMock(id=7), "laptop", ["read_spl"])

    expires_at = service.repository.create.call_args.kwargs["expires_at"]
    assert timedelta(days=11) < expires_at - utcnow() <= timedelta(days=12)


def test_mint_refuses_a_token_that_never_expires_unless_the_product_allows_it(
    app_ctx, monkeypatch
):
    service = make_service()
    with pytest.raises(ValueError, match="Every token here expires"):
        service.mint(MagicMock(id=7), "laptop", ["read_spl"], None)
    service.repository.create.assert_not_called()

    monkeypatch.setitem(app_ctx.config, "APIKEYS_ALLOW_NO_EXPIRY", True)
    service.mint(MagicMock(id=7), "laptop", ["read_spl"], None)
    assert service.repository.create.call_args.kwargs["expires_at"] is None


def test_the_product_can_lower_the_longest_life(app_ctx, monkeypatch):
    monkeypatch.setitem(app_ctx.config, "APIKEYS_MAX_TTL_DAYS", 30)
    service = make_service()
    with pytest.raises(ValueError, match="between 1 and 30 days"):
        service.mint(MagicMock(id=7), "laptop", ["read_spl"], 31)
    service.mint(MagicMock(id=7), "laptop", ["read_spl"], 30)
    service.repository.create.assert_called_once()


def test_the_product_cannot_raise_the_longest_life_past_a_year(app_ctx, monkeypatch):
    monkeypatch.setitem(app_ctx.config, "APIKEYS_MAX_TTL_DAYS", 5000)
    with pytest.raises(ValueError):
        make_service().mint(MagicMock(id=7), "laptop", ["read_spl"], MAX_TTL_DAYS + 1)


def test_a_default_life_longer_than_the_longest_stops_the_start(app_ctx, monkeypatch):
    from splent_io.splent_feature_apikeys.services import check_token_lives

    check_token_lives(app_ctx)
    monkeypatch.setitem(app_ctx.config, "APIKEYS_MAX_TTL_DAYS", 30)
    with pytest.raises(RuntimeError, match="APIKEYS_DEFAULT_TTL_DAYS is 90"):
        check_token_lives(app_ctx)


# ── the cap on usable tokens ─────────────────────────────────────────


def test_mint_refuses_a_token_past_the_cap(app_ctx, monkeypatch):
    from splent_io.splent_feature_apikeys.services import TooManyTokens

    monkeypatch.setitem(app_ctx.config, "APIKEYS_MAX_ACTIVE_TOKENS", 3)
    with pytest.raises(TooManyTokens) as refused:
        make_service(usable=3).mint(MagicMock(id=7), "laptop", ["read_spl"], 30)
    assert refused.value.limit == 3
    assert isinstance(refused.value, ValueError)

    service = make_service(usable=2)
    service.mint(MagicMock(id=7), "laptop", ["read_spl"], 30)
    service.repository.create.assert_called_once()


def test_a_cap_of_zero_is_no_cap(app_ctx, monkeypatch):
    monkeypatch.setitem(app_ctx.config, "APIKEYS_MAX_ACTIVE_TOKENS", 0)
    service = make_service(usable=10_000)
    service.mint(MagicMock(id=7), "laptop", ["read_spl"], 30)
    service.repository.create.assert_called_once()
    service.repository.count_usable_for_user.assert_not_called()


def test_a_request_wrong_in_itself_is_told_so_before_the_cap():
    with pytest.raises(ValueError, match="between 1 and"):
        make_service(usable=10_000).mint(MagicMock(id=7), "laptop", ["read_spl"], 0)


# ── the notice thresholds ────────────────────────────────────────────


@pytest.mark.parametrize(
    "setting, expected",
    [
        ([30, 7], [7, 30]),
        ("30,7", [7, 30]),
        ([7, 7, 0, -3, "x"], [7]),
        ([], []),
    ],
)
def test_the_thresholds_are_positive_days_most_urgent_first(
    app_ctx, monkeypatch, setting, expected
):
    from splent_io.splent_feature_apikeys.services import notice_thresholds

    monkeypatch.setitem(app_ctx.config, "APIKEYS_EXPIRY_NOTICE_DAYS", setting)
    assert notice_thresholds() == expected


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
    assert service.repository.update.call_args.kwargs["revoked_reason"] == "owner"


def test_revoke_all_revokes_every_token_not_revoked_yet_with_its_reason():
    service = make_service()
    rows = [make_token(id=1), make_token(id=2, expires_at=utcnow())]
    service.repository.list_unrevoked_for_user.return_value = rows

    assert service.revoke_all(MagicMock(id=1), reason="admin") == 2
    assert all(row.revoked_at is not None for row in rows)
    assert {row.revoked_reason for row in rows} == {"admin"}
    service.repository.session.commit.assert_called_once()


# ── keys carried over from another system (D12) ──────────────────────

LEGACY_KEY = "0123456789abcdef" * 4  # version 2: 64 hexadecimal characters
T0 = utcnow().replace(microsecond=0)


def _imported(**fields):
    service = make_service()
    service.import_token(1, LEGACY_KEY, name="version 2 key", **fields)
    return service.repository.create.call_args.kwargs


def test_an_imported_key_keeps_only_its_digest_and_prefix():
    stored = _imported(scopes=["read_dataset"], now=T0)
    assert stored["token_hash"] == hashlib.sha256(LEGACY_KEY.encode()).hexdigest()
    assert stored["prefix"] == LEGACY_KEY[:15]
    assert LEGACY_KEY not in str(stored)


def test_an_imported_key_keeps_its_scopes_as_given():
    stored = _imported(scopes=["datasets:read", "datasets:write"], now=T0)
    assert stored["scopes"] == "datasets:read,datasets:write"


def test_an_imported_key_without_a_creation_date_takes_its_last_use_then_t0():
    last_use = T0 - timedelta(days=3)
    assert _imported(scopes=["a"], last_used_at=last_use, now=T0)["created_at"] == (
        last_use
    )
    assert _imported(scopes=["a"], now=T0)["created_at"] == T0


def test_an_imported_key_expires_by_its_scope_after_t0():
    stored = _imported(scopes=["datasets:write"], ttl_days=90, now=T0)
    assert stored["expires_at"] == T0 + timedelta(days=90)
    assert stored["revoked_at"] is None


@pytest.mark.parametrize(
    "fields, reason",
    [
        ({"scopes": []}, "import_no_scopes"),
        (
            {"scopes": ["a"], "created_at": T0 - timedelta(days=31)},
            "import_never_used",
        ),
        (
            {
                "scopes": ["a"],
                "created_at": T0 - timedelta(days=800),
                "last_used_at": T0 - timedelta(days=366),
            },
            "import_unused",
        ),
    ],
)
def test_the_migration_rules_carry_a_key_over_revoked(fields, reason):
    stored = _imported(now=T0, never_used_grace_days=30, unused_days=365, **fields)
    assert stored["revoked_at"] == T0
    assert stored["revoked_reason"] == reason


@pytest.mark.parametrize(
    "fields",
    [
        # Made a moment ago and not used yet: it survives.
        {"created_at": T0 - timedelta(days=2)},
        {
            "created_at": T0 - timedelta(days=800),
            "last_used_at": T0 - timedelta(days=364),
        },
    ],
)
def test_a_key_in_use_is_carried_over_alive(fields):
    stored = _imported(
        scopes=["a"], now=T0, never_used_grace_days=30, unused_days=365, **fields
    )
    assert stored["revoked_at"] is None
    assert stored["revoked_reason"] is None


def test_a_rule_left_out_does_not_apply():
    stored = _imported(scopes=["a"], created_at=T0 - timedelta(days=800), now=T0)
    assert stored["revoked_at"] is None


def test_an_imported_key_keeps_its_id():
    assert _imported(scopes=["a"], token_id=41, now=T0)["id"] == 41


@pytest.mark.parametrize(
    "fields", [{"scopes": ["two words"]}, {"scopes": ["a,b"]}, {"scopes": ["x" * 300]}]
)
def test_an_import_refuses_what_a_token_cannot_store(fields):
    service = make_service()
    with pytest.raises(ValueError):
        service.import_token(1, LEGACY_KEY, name="k", now=T0, **fields)
    service.repository.create.assert_not_called()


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
