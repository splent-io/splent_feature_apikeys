"""CLI commands contributed by the apikeys feature.

Exposed under the ``feature:apikeys`` group::

    splent feature:apikeys notify-expiring
    splent feature:apikeys purge
    splent feature:apikeys revoke-all user@example.com

The first two are meant for a schedule (README, Lifecycle), the third for
an operator. They run inside the active product's Flask app context, so
they reach the product database directly through SQLAlchemy.
"""

import click

from splent_io.splent_feature_apikeys.models import REVOKED_BY_ADMIN
from splent_io.splent_feature_apikeys.services import (
    ApiTokenService,
    notice_thresholds,
    purge_after_days,
)


@click.command("notify-expiring")
def notify_expiring():
    """Mail the owners of tokens about to expire (APIKEYS_EXPIRY_NOTICE_DAYS)."""
    if not notice_thresholds():
        click.echo("  APIKEYS_EXPIRY_NOTICE_DAYS is empty: nothing to notify.")
        return
    sent = ApiTokenService().notify_expiring()
    click.secho(
        f"  Sent {sent.mails} notice(s) about {sent.tokens} token(s).", fg="green"
    )


@click.command("purge")
def purge():
    """Remove the tokens revoked or expired more than APIKEYS_PURGE_AFTER_DAYS ago."""
    removed = ApiTokenService().purge()
    click.secho(
        f"  Removed {removed} token(s) dead for more than {purge_after_days()} day(s).",
        fg="green",
    )


@click.command("revoke-all")
@click.argument("email")
def revoke_all(email):
    """Revoke every token of ANY account, by email."""
    from splent_io.splent_feature_auth.repositories import UserRepository

    user = UserRepository().find_by_email(email)
    if user is None:
        raise click.ClickException(f"No user with email '{email}'.")
    revoked = ApiTokenService().revoke_all(user, reason=REVOKED_BY_ADMIN)
    click.secho(f"  Revoked {revoked} token(s) of {user.email}.", fg="green")


cli_commands = [notify_expiring, purge, revoke_all]
