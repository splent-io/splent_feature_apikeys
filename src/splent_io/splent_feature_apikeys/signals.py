"""What this feature does when auth announces something.

An account's tokens act as that account, so they go when it goes. auth sends
user-deleting from the database session just before an account is deleted,
whoever deletes it (the accounts screen, the admin panel, the terminal), and
the tokens are deleted through that same session, in the same transaction.
Without this the database refused the deletion, since every token row points
at its owner, and the accounts screen answered 500.

A token also outlives neither the password it was issued under nor the
account being switched off. auth announces neither with a signal, so this
listens on the database session for the two facts as auth's User records
them, the way auth itself announces deletions (lifecycle.py): a password
hash replaced on an account that had one of its own, and ``disabled_at``
going from nothing to a time. Every way in is covered that way: a reset
link, My account, the accounts screen, the admin panel's generic CRUD, the
terminal. The tokens are revoked in the same flush, so in the same
transaction, with the reason. Switching the account on again does not bring
them back, as it does not bring back its sessions. A new address does not
revoke them, nor does "sign out everywhere": a token is a credential of its
own, which its page revokes. APIKEYS_REVOKE_ON says which of the two facts
a product acts on. A bulk UPDATE bypasses the session and is not seen.
"""

from flask import current_app, has_app_context
from sqlalchemy import event, inspect

from splent_framework.db import db
from splent_framework.signals.signal_utils import connect_signal

from splent_io.splent_feature_apikeys.models import (
    REVOKED_ACCOUNT_DISABLED,
    REVOKED_PASSWORD_CHANGED,
    ApiToken,
    utcnow,
)

# Revoke on both unless the product says otherwise (APIKEYS_REVOKE_ON).
REVOKE_ON_DEFAULT = (REVOKED_PASSWORD_CHANGED, REVOKED_ACCOUNT_DISABLED)


@connect_signal("user-deleting", "splent_feature_apikeys")
def delete_tokens_of_deleted_account(sender, user, session, **kwargs):
    for token in session.query(ApiToken).filter_by(user_id=user.id).all():
        session.delete(token)


def _revoke_on() -> set[str]:
    if not has_app_context():
        return set(REVOKE_ON_DEFAULT)
    value = current_app.config.get("APIKEYS_REVOKE_ON", REVOKE_ON_DEFAULT)
    if isinstance(value, str):
        value = value.split(",")
    return {str(item).strip() for item in value or () if str(item).strip()}


def _before(user, key: str):
    """What ``key`` held when the account was loaded, before this flush."""
    history = inspect(user).attrs[key].history
    return history.deleted[0] if history.deleted else getattr(user, key)


def _why_revoke(user, wanted: set[str]) -> str | None:
    """Which of the facts in ``wanted`` this flush records about ``user``."""
    if REVOKED_ACCOUNT_DISABLED in wanted:
        history = inspect(user).attrs.disabled_at.history
        # auth loads the old value of disabled_at on every write
        # (_switching_off_ends_sessions), so "was on" is never a guess.
        if (
            history.added
            and history.added[0] is not None
            and list(history.deleted) == [None]
        ):
            return REVOKED_ACCOUNT_DISABLED
    if REVOKED_PASSWORD_CHANGED in wanted:
        history = inspect(user).attrs.password.history
        # A first password of its own, on an account a provider opened
        # (has_usable_password was False), is no sign the old one leaked.
        if (
            history.added
            and history.deleted
            and history.deleted[0]
            and _before(user, "has_usable_password")
        ):
            return REVOKED_PASSWORD_CHANGED
    return None


def revoke_tokens_of_changed_accounts(session, flush_context, instances):
    """Revoke the tokens of every account this flush gives a new password or
    switches off, through the session that is flushing."""
    from splent_io.splent_feature_auth.models import User

    changed = [obj for obj in session.dirty if isinstance(obj, User)]
    if not changed:
        return
    wanted = _revoke_on()
    if not wanted:
        return
    reasons = {}
    for user in changed:
        reason = _why_revoke(user, wanted) if user.id is not None else None
        if reason:
            reasons[user.id] = reason
    if not reasons:
        return
    now = utcnow()
    # The lookup must not flush the session that is in the middle of
    # flushing.
    with session.no_autoflush:
        tokens = (
            session.query(ApiToken)
            .filter(ApiToken.user_id.in_(reasons), ApiToken.revoked_at.is_(None))
            .all()
        )
    for token in tokens:
        token.revoked_at = now
        token.revoked_reason = reasons[token.user_id]


def _keep_the_old_value(target, value, oldvalue, initiator):
    """Nothing to do: registered with active_history, so the value a
    password replaces is loaded even when it had expired, and the flush can
    tell a new password from the same one written again."""


def install() -> None:
    """Listen on the shared session and on auth's User, once however many
    apps are created."""
    from splent_io.splent_feature_auth.models import User

    for attribute in (User.password, User.has_usable_password):
        if not event.contains(attribute, "set", _keep_the_old_value):
            event.listen(attribute, "set", _keep_the_old_value, active_history=True)
    if not event.contains(
        db.session, "before_flush", revoke_tokens_of_changed_accounts
    ):
        event.listen(db.session, "before_flush", revoke_tokens_of_changed_accounts)
