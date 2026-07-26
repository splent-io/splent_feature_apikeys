from __future__ import annotations

import hashlib
import hmac
import secrets

from splent_io.splent_feature_apikeys.models import (
    PREFIX_LENGTH,
    TOKEN_BYTES,
    TOKEN_LABEL,
    ApiToken,
    as_utc,
    expiry_from_ttl,
    utcnow,
)
from splent_io.splent_feature_apikeys.repositories import ApiTokenRepository
from splent_framework.services.BaseService import BaseService
from splent_framework.services.service_locator import service_proxy

# Canonical list of scopes a token can be granted. Anything else sent in the
# generation form is dropped, exactly as UVLHub does with its API keys.
AVAILABLE_SCOPES = ("read_spl", "write_spl")
# A caller that does not choose gets everything it could have chosen. Narrowing
# is the caller's job, and the page offers it a checkbox per scope.
DEFAULT_SCOPES = AVAILABLE_SCOPES

# Longest life a token may be given, in days.
MAX_TTL_DAYS = 365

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


def hash_token(token: str) -> str:
    """The only representation of a token that is ever persisted."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def clean_scopes(scopes) -> list[str]:
    """Keep the known scopes, in the canonical order, without repeats."""
    requested = set(scopes or ())
    return [scope for scope in AVAILABLE_SCOPES if scope in requested]


class ApiTokenService(BaseService):
    def __init__(self):
        super().__init__(ApiTokenRepository())

    # ── Minting ──────────────────────────────────────────────────────

    def mint(
        self,
        user,
        name: str,
        scopes=None,
        ttl_days: int | None = None,
    ) -> tuple[ApiToken, str]:
        """Create a token and return the row plus its plaintext.

        The plaintext is returned here and nowhere else, ever. Losing it means
        minting a new token.
        """
        granted = DEFAULT_SCOPES if scopes is None else clean_scopes(scopes)
        if not granted:
            raise ValueError("No known scope was requested")

        name = str(name or "").strip() or "token"
        if len(name) > MAX_NAME_LENGTH:
            raise ValueError(f"Name must be at most {MAX_NAME_LENGTH} characters")

        if ttl_days is not None:
            ttl_days = int(ttl_days)
            if ttl_days < 1 or ttl_days > MAX_TTL_DAYS:
                raise ValueError(
                    f"Time to live must be between 1 and {MAX_TTL_DAYS} days"
                )

        token = f"{TOKEN_LABEL}_{secrets.token_hex(TOKEN_BYTES)}"
        api_token = self.repository.create(
            user_id=user.id,
            name=name,
            token_hash=hash_token(token),
            prefix=token[:PREFIX_LENGTH],
            scopes=",".join(granted),
            expires_at=expiry_from_ttl(ttl_days),
        )
        return api_token, token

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

    def revoke(self, token_id, user) -> bool:
        """Revoke one of the user's own tokens. False if it is not theirs."""
        try:
            token_id = int(token_id)
        except (TypeError, ValueError):
            return False
        api_token = self.repository.get_for_user(token_id, user.id)
        if api_token is None or api_token.is_revoked:
            return False
        self.repository.update(api_token.id, revoked_at=utcnow())
        return True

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
