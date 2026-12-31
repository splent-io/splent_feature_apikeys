from __future__ import annotations

import hashlib
import hmac
import logging
import os
import secrets
from datetime import timedelta
from typing import NamedTuple

from flask import current_app
from flask_babel import gettext as _

from splent_io.splent_feature_apikeys.models import (
    PREFIX_LENGTH,
    REVOKED_BY_OWNER,
    REVOKED_IMPORT_NEVER_USED,
    REVOKED_IMPORT_NO_SCOPES,
    REVOKED_IMPORT_UNUSED,
    TOKEN_BYTES,
    TOKEN_LABEL,
    ApiToken,
    ApiTokenResource,
    as_utc,
    expiry_from_ttl,
    utcnow,
)
from splent_io.splent_feature_apikeys.decorators import header_aliases
from splent_io.splent_feature_apikeys.repositories import ApiTokenRepository
from splent_io.splent_feature_apikeys.resources import clean_resources
from splent_io.splent_feature_apikeys.scopes import (
    clean_scopes,
    default_scopes,
    writing_scopes,
)
from splent_framework.services.BaseService import BaseService
from splent_framework.services.service_locator import get_all_services, service_proxy
from splent_framework.urls import external_url_for

logger = logging.getLogger(__name__)

# What a token can be granted lives in scopes.py. The features that guard
# routes register their scopes there and the product narrows them with
# APIKEYS_SCOPES and APIKEYS_DEFAULT_SCOPES. A caller that does not choose
# gets the defaults, and anything it asks for that is not offered is dropped.

# Matches the width of ApiToken.scopes, so a product that offers more scopes
# than one row can hold gets a clear refusal instead of a database error.
MAX_SCOPES_LENGTH = 256

# Longest life a token may be given, in days, whatever the product says:
# APIKEYS_MAX_TTL_DAYS can only lower it.
MAX_TTL_DAYS = 365

# What a token issued without a life of its own gets, when nothing in the
# app's settings says (APIKEYS_DEFAULT_TTL_DAYS).
DEFAULT_TTL_DAYS = 90

# Matches the width of ApiToken.name, so an over long label is a clear 400
# instead of a database error.
MAX_NAME_LENGTH = 128

# A token used on every request would turn each read into a write. Record the
# use at most once per window instead.
LAST_USED_THROTTLE_SECONDS = 300

# Reasons authenticate() can refuse, so callers phrase the error themselves.
CREDENTIALS_INVALID = "invalid_credentials"
ACCOUNT_INACTIVE = "inactive_account"

# auth is a shared feature and is never modified: credentials are checked
# through the service it already registers.
authentication_service = service_proxy("AuthenticationService")


class EmailUnconfirmed(ValueError):
    """A token that writes was asked for by an account that has to confirm
    its address first (auth's User.may_act_sensitively), such as one carried
    over from an older site. ``scopes`` names the ones that write."""

    def __init__(self, scopes):
        self.scopes = list(scopes)
        super().__init__(
            "Confirm your email address before creating a token that can "
            "write: " + ", ".join(self.scopes)
        )


class TooManyTokens(ValueError):
    """The account already holds as many usable tokens as the product
    allows (APIKEYS_MAX_ACTIVE_TOKENS), which ``limit`` says."""

    def __init__(self, limit: int):
        self.limit = int(limit)
        super().__init__(
            f"This account already holds {self.limit} active tokens, the most "
            "it may. Revoke one it no longer uses and ask again."
        )


class _ProductDefault:
    def __repr__(self):
        return "PRODUCT_DEFAULT"


#: The life mint() and import_token() give a token when the caller names
#: none: the product's APIKEYS_DEFAULT_TTL_DAYS. None, said explicitly, is a
#: token that never expires, which only a product that allows it issues.
PRODUCT_DEFAULT = _ProductDefault()


# ── How long a token lives, and what ends it ─────────────────────────
#
# Read on every call, like the scopes, so the token form, the JSON endpoint
# and mint() always agree with the configuration of the app answering.


def _setting(key: str, default):
    return current_app.config.get(key, default)


def default_ttl_days() -> int:
    """The life of a token whose caller names none (APIKEYS_DEFAULT_TTL_DAYS)."""
    return int(_setting("APIKEYS_DEFAULT_TTL_DAYS", DEFAULT_TTL_DAYS))


def max_ttl_days() -> int:
    """The longest life a token may be given: APIKEYS_MAX_TTL_DAYS, which
    can lower MAX_TTL_DAYS but never raise it."""
    return max(
        1, min(int(_setting("APIKEYS_MAX_TTL_DAYS", MAX_TTL_DAYS)), MAX_TTL_DAYS)
    )


def no_expiry_allowed() -> bool:
    """Whether this product issues tokens that never expire
    (APIKEYS_ALLOW_NO_EXPIRY). Off unless it says so."""
    value = _setting("APIKEYS_ALLOW_NO_EXPIRY", False)
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return bool(value)


def token_life(ttl_days=PRODUCT_DEFAULT) -> int | None:
    """The life in days a token asked for with ``ttl_days`` gets, or None
    for one that never expires. Raises ValueError, with a message for the
    developer who asked, for a life this product does not give."""
    if ttl_days is PRODUCT_DEFAULT:
        ttl_days = default_ttl_days()
    longest = max_ttl_days()
    if ttl_days is None:
        if no_expiry_allowed():
            return None
        raise ValueError(
            f"Every token here expires. Ask for a life of 1 to {longest} days."
        )
    ttl_days = int(ttl_days)
    if ttl_days < 1 or ttl_days > longest:
        raise ValueError(f"Time to live must be between 1 and {longest} days")
    return ttl_days


def check_token_lives(app) -> None:
    """Stop the start when the default life is longer than the longest one:
    every token asked for without a life would be refused."""
    with app.app_context():
        default, longest = default_ttl_days(), max_ttl_days()
    if default > longest:
        raise RuntimeError(
            f"APIKEYS_DEFAULT_TTL_DAYS is {default}, longer than "
            f"APIKEYS_MAX_TTL_DAYS ({longest}). Lower the first or raise the "
            "second."
        )


def required_identity() -> str:
    """The provider an account has to have linked to create a token
    (APIKEYS_REQUIRED_IDENTITY), "" when any account may."""
    return str(_setting("APIKEYS_REQUIRED_IDENTITY", "") or "").strip().lower()


def identity_missing(user) -> str | None:
    """The provider ``user`` has to link before creating a token, or None.

    Only creating one asks: the tokens an account holds go on working. A
    product that asks for an identity without the feature that keeps them
    gets nobody through, rather than everybody.
    """
    provider = required_identity()
    if not provider:
        return None
    try:
        linked = service_proxy("IdentitiesService").identity_of(user.id, provider)
    except KeyError:
        linked = None
    return None if linked else provider


def max_active_tokens() -> int:
    """Usable tokens one account may hold (APIKEYS_MAX_ACTIVE_TOKENS), 0
    for no cap."""
    return max(0, int(_setting("APIKEYS_MAX_ACTIVE_TOKENS", 50)))


def notice_thresholds() -> list[int]:
    """The days before an expiry its owner is told about, most urgent
    first (APIKEYS_EXPIRY_NOTICE_DAYS). Anything that is not a positive
    whole number is left out."""
    value = _setting("APIKEYS_EXPIRY_NOTICE_DAYS", [30, 7]) or []
    if isinstance(value, str):
        value = value.split(",")
    days = set()
    for item in value:
        try:
            item = int(str(item).strip())
        except ValueError:
            continue
        if item > 0:
            days.add(item)
    return sorted(days)


def purge_after_days() -> int:
    """Days a revoked or expired token is kept (APIKEYS_PURGE_AFTER_DAYS)."""
    return max(1, int(_setting("APIKEYS_PURGE_AFTER_DAYS", 90)))


class ExpiryNotices(NamedTuple):
    """What one run of notify_expiring sent: mails, and the tokens in them."""

    mails: int
    tokens: int


def may_write(user) -> bool:
    """Whether ``user`` may be granted a scope that writes. An auth older
    than may_act_sensitively has no account that may not."""
    check = getattr(user, "may_act_sensitively", None)
    return True if check is None else bool(check())


def hash_token(token: str) -> str:
    """The only representation of a token that is ever persisted."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def imported_token_fields(
    user_id: int,
    key: str,
    *,
    name: str,
    scopes,
    now,
    created_at=None,
    last_used_at=None,
    expires_at=None,
    ttl_days: int | None = None,
    token_id: int | None = None,
    never_used_grace_days: int | None = None,
    unused_days: int | None = None,
) -> dict:
    """The api_token row ApiTokenService.import_token writes for a key
    another system issued, from nothing but these arguments: no app, no
    session, no setting. A migration that writes with SQLAlchemy Core
    (version 2's ``api_keys``, decision D12) inserts it as it is, and
    import_token stores exactly this.

    Only the digest and the first PREFIX_LENGTH characters of ``key`` are
    kept. ``scopes`` are kept as given, already translated, once each.
    ``created_at`` falls back to ``last_used_at``, then to ``now`` (the
    migration's T0). The key expires at ``expires_at``, or ``ttl_days``
    after ``now``; neither is a key that never expires. ``ttl_days`` is a
    life already chosen, from 1 to MAX_TTL_DAYS: the product's default and
    its own longest life are settings, which import_token reads
    (token_life) and this does not. ``token_id`` keeps the key's id.

    It is revoked at ``now``, with its reason, when it has no scope
    (REVOKED_IMPORT_NO_SCOPES); when it was never used and was created
    more than ``never_used_grace_days`` before ``now``
    (REVOKED_IMPORT_NEVER_USED); and when it was last used more than
    ``unused_days`` before ``now`` (REVOKED_IMPORT_UNUSED). A rule whose
    number is left out does not apply.

    Dates are aware, in UTC, as the model stores them; a naive one is read
    as UTC, and a DATETIME column keeps them without the zone. Raises
    ValueError for an empty key, a scope name a token cannot store, a name
    or a list of scopes longer than its column, or a life out of range.
    """
    if not key:
        raise ValueError("A key to import is required")
    names = []
    for scope in scopes or ():
        scope = str(scope)
        if not scope or "," in scope or any(c.isspace() for c in scope):
            raise ValueError(f"A scope name is one word with no comma: {scope!r}")
        if scope not in names:
            names.append(scope)
    if len(",".join(names)) > MAX_SCOPES_LENGTH:
        raise ValueError(f"The scopes take more than {MAX_SCOPES_LENGTH} characters")
    name = str(name or "").strip() or "token"
    if len(name) > MAX_NAME_LENGTH:
        raise ValueError(f"Name must be at most {MAX_NAME_LENGTH} characters")

    now = as_utc(now)
    if now is None:
        raise ValueError("An import needs the moment it is made (now)")
    last_used_at = as_utc(last_used_at)
    created_at = as_utc(created_at) or last_used_at or now
    if expires_at is None and ttl_days is not None:
        ttl_days = int(ttl_days)
        if ttl_days < 1 or ttl_days > MAX_TTL_DAYS:
            raise ValueError(f"Time to live must be between 1 and {MAX_TTL_DAYS} days")
        expires_at = now + timedelta(days=ttl_days)

    reason = None
    if not names:
        reason = REVOKED_IMPORT_NO_SCOPES
    elif (
        never_used_grace_days is not None
        and last_used_at is None
        and created_at < now - timedelta(days=never_used_grace_days)
    ):
        reason = REVOKED_IMPORT_NEVER_USED
    elif (
        unused_days is not None
        and last_used_at is not None
        and last_used_at < now - timedelta(days=unused_days)
    ):
        reason = REVOKED_IMPORT_UNUSED

    fields = {
        "user_id": user_id,
        "name": name,
        "token_hash": hash_token(key),
        "prefix": key[:PREFIX_LENGTH],
        "scopes": ",".join(names),
        "created_at": created_at,
        "expires_at": as_utc(expires_at),
        "last_used_at": last_used_at,
        "revoked_at": now if reason else None,
        "revoked_reason": reason,
    }
    if token_id is not None:
        fields["id"] = int(token_id)
    return fields


class ApiTokenService(BaseService):
    def __init__(self):
        super().__init__(ApiTokenRepository())

    # ── Minting ──────────────────────────────────────────────────────

    def mint(
        self,
        user,
        name: str,
        scopes=None,
        ttl_days=PRODUCT_DEFAULT,
        resources=None,
    ) -> tuple[ApiToken, str]:
        """Create a token and return the row plus its plaintext.

        The plaintext is returned here and nowhere else, ever. Losing it means
        minting a new token.

        ``scopes`` of None grants the product's defaults. Otherwise only the
        scopes the product offers are kept, so what a token can do is decided
        by the configuration of the app answering, never by the caller alone.
        A product may have no default at all (every scope it offers was
        registered with ``default=False``), and then the caller has to ask.

        A scope that writes (scopes.scope_writes) is only granted to an
        account that may act sensitively: anyone else gets EmailUnconfirmed,
        a ValueError, and no token. The tokens an account already holds keep
        working whatever its address, since the API checks a token's scopes,
        not its owner.

        ``ttl_days`` left out gives the product's default life, and a life
        is at most APIKEYS_MAX_TTL_DAYS days. None, said explicitly, is a
        token that never expires, and only a product that allows those
        (APIKEYS_ALLOW_NO_EXPIRY) issues one: anywhere else it is a
        ValueError. An account that already holds APIKEYS_MAX_ACTIVE_TOKENS
        usable tokens gets TooManyTokens, a ValueError too.

        ``resources`` limits the token to some resources of the kinds the
        product's features register (resources.py): ``{"dataset": [4, 9]}``,
        or the form's ``["dataset:4", "dataset:9"]``. Each must be one the
        account may limit a token to, or it is a ValueError. Left out, the
        token reaches whatever its owner does.
        """
        if scopes is None:
            granted = default_scopes()
            if not granted:
                raise ValueError(
                    "No scope was requested and this product grants none by "
                    "default. Ask for the scopes the token needs."
                )
        else:
            granted = clean_scopes(scopes)
        if not granted:
            raise ValueError("No known scope was requested")
        writing = writing_scopes(granted)
        if writing and not may_write(user):
            raise EmailUnconfirmed(writing)
        if len(",".join(granted)) > MAX_SCOPES_LENGTH:
            raise ValueError(
                f"The scopes requested take more than {MAX_SCOPES_LENGTH} "
                "characters together. Ask for fewer of them."
            )

        name = str(name or "").strip() or "token"
        if len(name) > MAX_NAME_LENGTH:
            raise ValueError(f"Name must be at most {MAX_NAME_LENGTH} characters")

        ttl_days = token_life(ttl_days)
        restriction = clean_resources(user, resources)

        # Last, so a request that is wrong in itself hears about that first.
        limit = max_active_tokens()
        if limit and self.repository.count_usable_for_user(user.id, utcnow()) >= limit:
            raise TooManyTokens(limit)

        token = f"{TOKEN_LABEL}_{secrets.token_hex(TOKEN_BYTES)}"
        api_token = self.repository.create(
            commit=not restriction,
            user_id=user.id,
            name=name,
            token_hash=hash_token(token),
            prefix=token[:PREFIX_LENGTH],
            scopes=",".join(granted),
            expires_at=expiry_from_ttl(ttl_days),
        )
        if restriction:
            # In the same transaction as the token: one that cannot keep its
            # restriction must not exist without it.
            api_token.resources = [
                ApiTokenResource(kind=kind, resource_id=resource_id)
                for kind, ids in restriction.items()
                for resource_id in ids
            ]
            self.repository.session.commit()
        return api_token, token

    def import_token(
        self,
        user_id: int,
        key: str,
        *,
        name: str,
        scopes,
        created_at=None,
        last_used_at=None,
        expires_at=None,
        ttl_days=PRODUCT_DEFAULT,
        token_id: int | None = None,
        now=None,
        never_used_grace_days: int | None = None,
        unused_days: int | None = None,
        commit: bool = True,
    ) -> ApiToken:
        """Carry over a key another system issued, so it keeps working here.

        For a migration (version 2's ``api_keys``, decision D12). Only the
        digest and the first PREFIX_LENGTH characters are stored, as for a
        token minted here, whatever the key looks like: a 64 hexadecimal
        key with no ``splent_`` label is found by its prefix all the same.

        ``scopes`` are kept as given, already translated by the caller, and
        not narrowed to what the product offers: a token keeps the scopes it
        was issued with. ``created_at`` falls back to ``last_used_at``, then
        to ``now`` (the migration's T0, the present when left out). The key
        expires at ``expires_at``, or ``ttl_days`` after ``now`` (the
        product's default when left out, and never longer than the longest
        life a token may be given here). ``token_id`` keeps the key's id.

        It is stored already revoked, at ``now`` and with its reason, when
        it has no scope (REVOKED_IMPORT_NO_SCOPES); when it was never used
        and was created more than ``never_used_grace_days`` before ``now``
        (REVOKED_IMPORT_NEVER_USED), so a key made a moment ago survives;
        and when it was last used more than ``unused_days`` before ``now``
        (REVOKED_IMPORT_UNUSED). A rule whose number is left out does not
        apply. A key carried over revoked is still found, so its holder is
        told it was revoked rather than that it never existed, until the
        purge removes it.

        The account is not asked anything: no cap, no confirmed address. The
        caller vouches for what it carries over. Raises ValueError for an
        empty key, a scope name a token cannot store, or a name or a list of
        scopes longer than its column.

        The row is imported_token_fields'; this only resolves what it does
        not read, the moment and the product's life for the key, and stores
        it.
        """
        if not key:
            raise ValueError("A key to import is required")
        if expires_at is None:
            ttl_days = token_life(ttl_days)
        fields = imported_token_fields(
            user_id,
            key,
            name=name,
            scopes=scopes,
            now=as_utc(now) or utcnow(),
            created_at=created_at,
            last_used_at=last_used_at,
            expires_at=expires_at,
            ttl_days=None if expires_at is not None else ttl_days,
            token_id=token_id,
            never_used_grace_days=never_used_grace_days,
            unused_days=unused_days,
        )
        return self.repository.create(commit=commit, **fields)

    # ── Verification ─────────────────────────────────────────────────

    def find(self, token: str) -> ApiToken | None:
        """The row a plaintext token belongs to, whatever state it is in.

        Callers that need to explain a refusal (revoked, expired) use this;
        callers that only need a yes or no use verify().
        """
        if not token:
            return None
        digest = hash_token(token)
        match = None
        for candidate in self.repository.list_by_prefix(token[:PREFIX_LENGTH]):
            # Every candidate is compared, with no early exit, so the time taken
            # does not depend on which digest matched.
            if hmac.compare_digest(candidate.token_hash, digest):
                match = candidate
        return match

    def verify(self, token: str) -> ApiToken | None:
        """The row for a usable token, or None if unknown, revoked or expired."""
        api_token = self.find(token)
        if api_token is None or not api_token.is_usable:
            return None
        return api_token

    # ── Ownership and lifecycle ──────────────────────────────────────

    def list_for_user(self, user) -> list[ApiToken]:
        return self.repository.list_for_user(user.id)

    def get_for_user(self, token_id: int, user) -> ApiToken | None:
        """One of the user's own tokens. None if it is not theirs."""
        return self.repository.get_for_user(token_id, user.id)

    def in_state(self, user, state: str):
        """The query of the user's tokens now "active", "expired" or
        "revoked", or of all of them for ""."""
        return self.repository.in_state(user.id, state, utcnow())

    def revoke(self, token_id, user, reason: str = REVOKED_BY_OWNER) -> bool:
        """Revoke one of the user's own tokens. False if it is not theirs."""
        try:
            token_id = int(token_id)
        except (TypeError, ValueError):
            return False
        api_token = self.repository.get_for_user(token_id, user.id)
        if api_token is None or api_token.is_revoked:
            return False
        self.repository.update(api_token.id, revoked_at=utcnow(), revoked_reason=reason)
        return True

    def revoke_all(self, user, reason: str = REVOKED_BY_OWNER) -> int:
        """Revoke every token of ``user`` that is not revoked yet, the
        expired ones too, and say how many. ``reason`` is REVOKED_BY_OWNER,
        or REVOKED_BY_ADMIN when an administrator does it."""
        now = utcnow()
        tokens = self.repository.list_unrevoked_for_user(user.id)
        for api_token in tokens:
            api_token.revoked_at = now
            api_token.revoked_reason = reason
        self.repository.session.commit()
        return len(tokens)

    def count_usable(self, user) -> int:
        """Tokens of ``user`` that are neither revoked nor expired."""
        return self.repository.count_usable_for_user(user.id, utcnow())

    def touch(self, api_token: ApiToken) -> ApiToken:
        """Record that the token was used, at most once per throttle window."""
        now = utcnow()
        last_used_at = as_utc(api_token.last_used_at)
        if (
            last_used_at is not None
            and (now - last_used_at).total_seconds() < LAST_USED_THROTTLE_SECONDS
        ):
            return api_token
        return self.repository.update(api_token.id, last_used_at=now) or api_token

    # ── Expiry notices and the purge ─────────────────────────────────
    #
    # Both run from the terminal (commands.py), on the schedule the product
    # gives them, never from a request.

    def notify_expiring(self, now=None) -> ExpiryNotices:
        """Mail each owner whose tokens reach a threshold of
        APIKEYS_EXPIRY_NOTICE_DAYS, one mail per owner listing them.

        A token is told about once per threshold, and only about the most
        urgent one it has reached: a run missed for a week tells a token
        that is now five days from its expiry about seven days, not thirty
        as well. Each notice is claimed in the database before the mail
        goes, so two runs at once never send it twice, and given back when
        the mail could not go, for the next run. An account that is not
        active is not told: its tokens are refused anyway.
        """
        thresholds = notice_thresholds()
        if not thresholds:
            return ExpiryNotices(0, 0)
        if "MailService" not in get_all_services(current_app):
            logger.warning("apikeys: no MailService, so no expiry notice was sent")
            return ExpiryNotices(0, 0)
        now = as_utc(now) or utcnow()

        due: dict[int, list] = {}
        horizon = now + timedelta(days=thresholds[-1])
        for api_token in self.repository.list_expiring(now, horizon):
            left = as_utc(api_token.expires_at) - now
            threshold = next(t for t in thresholds if left <= timedelta(days=t))
            told = api_token.expiry_notice_days
            if told is not None and told <= threshold:
                continue
            owner = api_token.user
            if owner is None or not owner.active or not owner.email:
                continue
            due.setdefault(owner.id, []).append((api_token, threshold, told))

        mails = tokens = 0
        session = self.repository.session
        for entries in due.values():
            claimed = [
                entry
                for entry in entries
                if self.repository.claim_notice(entry[0].id, entry[1])
            ]
            session.commit()
            if not claimed:
                continue
            owner = claimed[0][0].user
            if _mail(owner.email, *_expiry_notice([entry[0] for entry in claimed])):
                mails += 1
                tokens += len(claimed)
                continue
            for api_token, threshold, told in claimed:
                self.repository.release_notice(api_token.id, threshold, told)
            session.commit()
        return ExpiryNotices(mails, tokens)

    def purge(self, now=None) -> int:
        """Delete the tokens revoked, or expired, more than
        APIKEYS_PURGE_AFTER_DAYS ago, and say how many. Until then a client
        that presents one is told it was revoked or expired; afterwards it
        is an unknown token."""
        before = (as_utc(now) or utcnow()) - timedelta(days=purge_after_days())
        removed = self.repository.delete_dead_before(before)
        self.repository.session.commit()
        return removed

    # ── How a token is presented ─────────────────────────────────────

    def header_aliases(self) -> list[str]:
        """The headers besides ``Authorization: Bearer`` that this product
        reads a raw token from (APIKEYS_HEADER_ALIASES).

        For features that describe the API to its clients, such as generated
        API documentation, so they announce exactly what is accepted.
        """
        return header_aliases()

    # ── Credentials ──────────────────────────────────────────────────

    def authenticate(self, email: str, password: str):
        """Resolve an email and password to a user.

        Returns ``(user, None)`` on success, or ``(None, reason)`` where reason
        is CREDENTIALS_INVALID or ACCOUNT_INACTIVE. Inactive accounts are
        reported apart because a new user stays inactive until an admin
        activates it, and answering "wrong password" there would be a lie.
        """
        if not email or not password:
            return None, CREDENTIALS_INVALID

        user = authentication_service.get_by_email(email, active=True)
        if user is not None:
            if user.check_password(password):
                return user, None
            return None, CREDENTIALS_INVALID

        # No active account with that address. It may still exist, waiting for
        # an admin, and only a correct password earns that explanation.
        pending = authentication_service.get_by_email(email, active=False)
        if pending is not None and pending.check_password(password):
            return None, ACCOUNT_INACTIVE
        return None, CREDENTIALS_INVALID


# ── The expiry notice ────────────────────────────────────────────────


def _mail(to: str, subject: str, body: str) -> bool:
    """Send through the product's MailService. A mail that cannot go is
    logged and answered False, never raised."""
    try:
        return bool(service_proxy("MailService").send(to, subject, body))
    except Exception:
        logger.exception("apikeys: could not send an expiry notice")
        return False


def _tokens_page_url() -> str:
    """The token page, absolute. The command that mails runs outside any
    request, so without SERVER_NAME in the app's settings the host comes
    from the environment, as the deployment names it, and Flask's routing
    is never bound to it."""
    try:
        return external_url_for("apikeys.index")
    except RuntimeError:
        config = current_app.config
        scheme = (
            os.getenv("PREFERRED_URL_SCHEME")
            or config.get("PREFERRED_URL_SCHEME")
            or "http"
        )
        server = os.getenv("SERVER_NAME") or "localhost"
        adapter = current_app.url_map.bind(
            server,
            url_scheme=scheme,
            script_name=config.get("APPLICATION_ROOT") or "/",
        )
        return adapter.build("apikeys.index", force_external=True)


def _expiry_notice(tokens) -> tuple[str, str]:
    """Subject and body of the mail that lists ``tokens`` about to expire."""
    lines = [
        _(
            "These API tokens of your account expire soon. Whatever uses them "
            "stops working then:"
        ),
        "",
    ]
    for api_token in tokens:
        when = as_utc(api_token.expires_at).strftime("%Y-%m-%d %H:%M UTC")
        lines.append(
            _(
                "- %(name)s (%(prefix)s...), on %(when)s",
                name=api_token.name,
                prefix=api_token.prefix,
                when=when,
            )
        )
    lines += [
        "",
        _(
            "A token cannot be renewed. Create a new one before then and put "
            "it where the old one is used:"
        ),
        _tokens_page_url(),
    ]
    return _("Your API tokens expire soon"), "\n".join(lines)
