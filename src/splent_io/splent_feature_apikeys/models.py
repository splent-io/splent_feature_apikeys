"""Developer API tokens.

The plaintext token is shown to its owner exactly once, at mint time, and is
never stored: the row keeps only a sha256 digest plus a short, indexed prefix
that narrows the lookup to a handful of candidates before the digest is
compared in constant time.
"""

from datetime import datetime, timedelta

import pytz

from splent_framework.db import db

# Marks a leaked token as ours so it can be grepped for and revoked.
TOKEN_LABEL = "splent"
# 32 bytes rendered as 64 hexadecimal characters.
TOKEN_BYTES = 32
# "splent_" plus eight hexadecimal characters. Long enough to make the prefix
# lookup selective, short enough to be safe to store and display in clear.
PREFIX_LENGTH = 15

# Why a token was revoked (ApiToken.revoked_reason). Never translated: the
# token page and the refusal a client gets name the reason by these.
REVOKED_BY_OWNER = "owner"
REVOKED_BY_ADMIN = "admin"
REVOKED_PASSWORD_CHANGED = "password_changed"
REVOKED_ACCOUNT_DISABLED = "account_disabled"
# Carried over from another system already revoked (ApiTokenService.import_token).
REVOKED_IMPORT_NO_SCOPES = "import_no_scopes"
REVOKED_IMPORT_NEVER_USED = "import_never_used"
REVOKED_IMPORT_UNUSED = "import_unused"


def utcnow() -> datetime:
    """Timezone aware now, so every comparison in this feature is in UTC."""
    return datetime.now(pytz.utc)


def as_utc(value: datetime | None) -> datetime | None:
    """Reattach UTC to a value read back from the database.

    MySQL DATETIME columns carry no offset, so a timestamp written as aware
    comes back naive. Comparing that naive value against an aware now() raises
    TypeError, which is why every read goes through here first.
    """
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=pytz.utc)
    return value.astimezone(pytz.utc)


def expiry_from_ttl(ttl_days: int | None) -> datetime | None:
    """Absolute expiry for a time to live in days. None means it never expires."""
    if ttl_days is None:
        return None
    return utcnow() + timedelta(days=int(ttl_days))


class ApiToken(db.Model):
    """A personal access token belonging to one user."""

    __tablename__ = "api_token"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer, db.ForeignKey("user.id"), nullable=False, index=True
    )

    # Human label chosen by the owner, so several tokens stay distinguishable.
    name = db.Column(db.String(128), nullable=False)

    # sha256 of the plaintext, hex encoded. The plaintext itself is never stored.
    token_hash = db.Column(db.String(64), nullable=False, unique=True)

    # First PREFIX_LENGTH characters of the plaintext. Safe to display, and the
    # only thing verify() can search on.
    prefix = db.Column(db.String(16), nullable=False, index=True)

    # Comma separated scope names, the ones registered in scopes.py.
    scopes = db.Column(db.String(256), nullable=False, default="")

    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    expires_at = db.Column(db.DateTime)
    revoked_at = db.Column(db.DateTime)
    last_used_at = db.Column(db.DateTime)

    # One of the REVOKED_* codes above, or None for a token revoked before
    # the column existed (and for one that is not revoked).
    revoked_reason = db.Column(db.String(32))

    # The notice threshold (APIKEYS_EXPIRY_NOTICE_DAYS) the owner was last
    # told about, in days before the expiry, so each one is mailed once.
    expiry_notice_days = db.Column(db.Integer)

    # One directional on purpose: adding a backref would mean editing the auth
    # feature's User model, and shared features are never modified.
    user = db.relationship("User", foreign_keys=[user_id])

    @property
    def scope_list(self) -> list[str]:
        return [scope for scope in self.scopes.split(",") if scope]

    @property
    def is_revoked(self) -> bool:
        return self.revoked_at is not None

    @property
    def is_expired(self) -> bool:
        expires_at = as_utc(self.expires_at)
        return expires_at is not None and expires_at <= utcnow()

    @property
    def is_usable(self) -> bool:
        return not self.is_revoked and not self.is_expired

    def has_scope(self, scope: str) -> bool:
        return scope in self.scope_list

    def __repr__(self) -> str:
        return f"ApiToken<{self.id} user={self.user_id} prefix={self.prefix}>"
