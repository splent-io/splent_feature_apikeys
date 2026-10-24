"""What this feature does when auth announces something.

An account's tokens act as that account, so they go when it goes. auth sends
user-deleting from the database session just before an account is deleted,
whoever deletes it (the accounts screen, the admin panel, the terminal), and
the tokens are deleted through that same session, in the same transaction.
Without this the database refused the deletion, since every token row points
at its owner, and the accounts screen answered 500.

A token also outlives neither the password it was issued under nor the
account being switched off. auth 1.25 announces both from the same session,
user-password-changed and user-disabled, whichever way the change came (a
reset link, My account, the accounts screen, the admin panel's generic CRUD,
the terminal), and the tokens are revoked in that flush, so in the same
transaction, with the reason. auth already leaves out what is no sign of a
leak: a first password on an account a provider opened, the same hash
written again, an account created switched off. Switching the account on
again does not bring the tokens back, as it does not bring back its
sessions. A new address does not revoke them, nor does "sign out
everywhere": a token is a credential of its own, which its page revokes.
APIKEYS_REVOKE_ON says which of the two facts a product acts on.

A service account (auth's is_service_account, which only administrators and
the terminal set) keeps its tokens on both: a program signs in with them, and
cutting it off because someone reset the account's password or switched it
off for a moment is what contract CO-1 forbids for the marketplace.
"""

import logging

from flask import current_app, has_app_context

from splent_framework.signals.registry import get_signal
from splent_framework.signals.signal_utils import connect_signal

from splent_io.splent_feature_apikeys.models import (
    REVOKED_ACCOUNT_DISABLED,
    REVOKED_PASSWORD_CHANGED,
    ApiToken,
    utcnow,
)

logger = logging.getLogger(__name__)

# Revoke on both unless the product says otherwise (APIKEYS_REVOKE_ON).
REVOKE_ON_DEFAULT = (REVOKED_PASSWORD_CHANGED, REVOKED_ACCOUNT_DISABLED)

# The signals of auth this feature revokes on, defined since auth 1.25.0.
ACCOUNT_SIGNALS = ("user-password-changed", "user-disabled")


@connect_signal("user-deleting", "splent_feature_apikeys")
def delete_tokens_of_deleted_account(sender, user, session, **kwargs):
    for token in session.query(ApiToken).filter_by(user_id=user.id).all():
        session.delete(token)


@connect_signal("user-password-changed", "splent_feature_apikeys")
def revoke_on_new_password(sender, user, session, **kwargs):
    _revoke(user, session, REVOKED_PASSWORD_CHANGED)


@connect_signal("user-disabled", "splent_feature_apikeys")
def revoke_on_disable(sender, user, session, **kwargs):
    _revoke(user, session, REVOKED_ACCOUNT_DISABLED)


def _revoke_on() -> set[str]:
    if not has_app_context():
        return set(REVOKE_ON_DEFAULT)
    value = current_app.config.get("APIKEYS_REVOKE_ON", REVOKE_ON_DEFAULT)
    if isinstance(value, str):
        value = value.split(",")
    return {str(item).strip() for item in value or () if str(item).strip()}


def _revoke(user, session, reason: str) -> None:
    """Revoke the live tokens of ``user`` through the session auth is
    flushing, unless it is a service account or the product leaves
    ``reason`` out."""
    if getattr(user, "is_service_account", False) or reason not in _revoke_on():
        return
    now = utcnow()
    # The lookup must not flush the session that is in the middle of
    # flushing.
    with session.no_autoflush:
        tokens = (
            session.query(ApiToken)
            .filter(ApiToken.user_id == user.id, ApiToken.revoked_at.is_(None))
            .all()
        )
    for token in tokens:
        token.revoked_at = now
        token.revoked_reason = reason


def install() -> None:
    """Say so at start when auth announces neither fact: against an auth
    older than 1.25.0 the receivers wait and no token is ever revoked."""
    missing = [name for name in ACCOUNT_SIGNALS if get_signal(name) is None]
    if missing:
        logger.error(
            "auth defines no %s signal, so a new password or an account "
            "switched off revokes no API token; apikeys needs auth 1.25.0 "
            "or later.",
            " or ".join(missing),
        )
