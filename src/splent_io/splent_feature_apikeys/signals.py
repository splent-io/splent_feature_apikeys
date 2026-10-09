"""What this feature does when auth announces something.

An account's tokens act as that account, so they go when it goes. auth sends
user-deleting from the database session just before an account is deleted,
whoever deletes it (the accounts screen, the admin panel, the terminal), and
the tokens are deleted through that same session, in the same transaction.
Without this the database refused the deletion, since every token row points
at its owner, and the accounts screen answered 500.
"""

from splent_framework.signals.signal_utils import connect_signal

from splent_io.splent_feature_apikeys.models import ApiToken


@connect_signal("user-deleting", "splent_feature_apikeys")
def delete_tokens_of_deleted_account(sender, user, session, **kwargs):
    for token in session.query(ApiToken).filter_by(user_id=user.id).all():
        session.delete(token)
