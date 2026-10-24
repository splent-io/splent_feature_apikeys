"""The owner is told before a token expires, once per threshold, and the
dead tokens go after the retention period."""

from datetime import timedelta

import pytest
from click.testing import CliRunner

from splent_io.splent_feature_apikeys.commands import notify_expiring, purge, revoke_all
from splent_io.splent_feature_apikeys.models import ApiToken, utcnow
from splent_io.splent_feature_apikeys.services import ApiTokenService
from splent_io.splent_feature_auth.models import User
from splent_framework.db import db


class _Mail:
    """Stands in for mail's MailService and keeps what it is asked to send.
    ``works`` False answers as a mail server that is down."""

    sent = []
    works = True

    def send(self, to, subject, body, reply_to=None):
        if not _Mail.works:
            return False
        _Mail.sent.append((to, subject, body))
        return True


@pytest.fixture
def mail(test_client, monkeypatch):
    _Mail.sent = []
    _Mail.works = True
    monkeypatch.setitem(test_client.application.splent_services, "MailService", _Mail)
    return _Mail


def _token(app, user, name, expires_in=None, revoked_ago=None, expired_ago=None):
    """A token of ``user`` expiring ``expires_in`` from now, or revoked or
    expired that long ago. Returns its id."""
    with app.app_context():
        row, _plaintext = ApiTokenService().mint(user, name, ["read_spl"], 30)
        now = utcnow()
        if expires_in is not None:
            row.expires_at = (now + expires_in).replace(tzinfo=None)
        if expired_ago is not None:
            row.expires_at = (now - expired_ago).replace(tzinfo=None)
        if revoked_ago is not None:
            row.revoked_at = (now - revoked_ago).replace(tzinfo=None)
        db.session.commit()
        return row.id


def _notify(app, now=None):
    with app.app_context():
        return ApiTokenService().notify_expiring(now)


def _told(app, token_id):
    with app.app_context():
        return db.session.get(ApiToken, token_id).expiry_notice_days


# ── the notice ───────────────────────────────────────────────────────


def test_an_owner_is_told_once_about_each_threshold(test_client, developer, mail):
    app = test_client.application
    token_id = _token(app, developer, "laptop", expires_in=timedelta(days=20))

    assert _notify(app) == (1, 1)
    to, subject, body = mail.sent[0]
    assert to == developer.email
    assert subject == "Your API tokens expire soon"
    assert "laptop (splent_" in body and "/developer/tokens" in body
    assert _told(app, token_id) == 30

    # The next day, nothing new to say.
    assert _notify(app) == (0, 0)
    assert len(mail.sent) == 1

    # A week before, the second threshold.
    assert _notify(app, utcnow() + timedelta(days=14)) == (1, 1)
    assert _told(app, token_id) == 7
    assert _notify(app, utcnow() + timedelta(days=15)) == (0, 0)


def test_a_run_missed_tells_only_the_most_urgent_threshold(
    test_client, developer, mail
):
    app = test_client.application
    token_id = _token(app, developer, "laptop", expires_in=timedelta(days=5))

    assert _notify(app) == (1, 1)
    assert _told(app, token_id) == 7
    assert _notify(app) == (0, 0)


def test_one_mail_lists_every_token_of_the_owner(
    test_client, developer, pending_developer, mail
):
    app = test_client.application
    _token(app, developer, "laptop", expires_in=timedelta(days=20))
    _token(app, developer, "ci", expires_in=timedelta(days=3))
    _token(app, developer, "far", expires_in=timedelta(days=200))

    assert _notify(app) == (1, 2)
    body = mail.sent[0][2]
    assert "laptop" in body and "ci" in body and "far" not in body


def test_nobody_is_told_about_a_dead_token_or_an_inactive_account(
    test_client, developer, pending_developer, mail
):
    app = test_client.application
    _token(
        app,
        developer,
        "revoked",
        expires_in=timedelta(days=3),
        revoked_ago=timedelta(0),
    )
    _token(app, developer, "expired", expired_ago=timedelta(hours=1))
    _token(app, pending_developer, "waiting", expires_in=timedelta(days=3))

    assert _notify(app) == (0, 0)
    assert mail.sent == []


def test_a_mail_that_cannot_go_is_tried_again_on_the_next_run(
    test_client, developer, mail
):
    app = test_client.application
    token_id = _token(app, developer, "laptop", expires_in=timedelta(days=20))
    mail.works = False

    assert _notify(app) == (0, 0)
    assert _told(app, token_id) is None

    mail.works = True
    assert _notify(app) == (1, 1)
    assert _told(app, token_id) == 30


def test_without_a_mail_service_nothing_is_claimed(test_client, developer, monkeypatch):
    app = test_client.application
    monkeypatch.delitem(app.splent_services, "MailService", raising=False)
    token_id = _token(app, developer, "laptop", expires_in=timedelta(days=20))

    assert _notify(app) == (0, 0)
    assert _told(app, token_id) is None


def test_a_notice_another_run_claimed_is_not_sent_twice(test_client, developer, mail):
    app = test_client.application
    token_id = _token(app, developer, "laptop", expires_in=timedelta(days=20))
    with app.app_context():
        assert ApiTokenService().repository.claim_notice(token_id, 30)
        db.session.commit()
        assert not ApiTokenService().repository.claim_notice(token_id, 30)

    assert _notify(app) == (0, 0)


def test_no_thresholds_no_notice(test_client, developer, mail, monkeypatch):
    app = test_client.application
    monkeypatch.setitem(app.config, "APIKEYS_EXPIRY_NOTICE_DAYS", [])
    _token(app, developer, "laptop", expires_in=timedelta(days=2))

    assert _notify(app) == (0, 0)
    with app.app_context():
        result = CliRunner().invoke(notify_expiring)
    assert "nothing to notify" in result.output


def test_the_command_says_what_it_sent(test_client, developer, mail):
    app = test_client.application
    _token(app, developer, "laptop", expires_in=timedelta(days=2))
    with app.app_context():
        result = CliRunner().invoke(notify_expiring)

    assert result.exit_code == 0, result.output
    assert "Sent 1 notice(s) about 1 token(s)." in result.output


# ── the purge ────────────────────────────────────────────────────────


def test_the_purge_removes_what_is_dead_for_longer_than_the_retention(
    test_client, developer, monkeypatch
):
    app = test_client.application
    monkeypatch.setitem(app.config, "APIKEYS_PURGE_AFTER_DAYS", 30)
    gone = [
        _token(app, developer, "revoked long ago", revoked_ago=timedelta(days=31)),
        _token(app, developer, "expired long ago", expired_ago=timedelta(days=31)),
    ]
    kept = [
        _token(app, developer, "revoked lately", revoked_ago=timedelta(days=29)),
        _token(app, developer, "expired lately", expired_ago=timedelta(days=29)),
        _token(app, developer, "alive", expires_in=timedelta(days=10)),
    ]
    with app.app_context():
        result = CliRunner().invoke(purge)

    assert result.exit_code == 0, result.output
    assert "Removed 2 token(s) dead for more than 30 day(s)." in result.output
    with app.app_context():
        remaining = {row.id for row in ApiToken.query.all()}
    assert remaining == set(kept)
    assert not remaining & set(gone)


# ── revoking them all from the terminal ──────────────────────────────


def test_an_operator_revokes_every_token_of_an_account(
    test_client, developer, pending_developer
):
    app = test_client.application
    mine = _token(app, developer, "laptop")
    theirs = _token(app, pending_developer, "theirs")
    with app.app_context():
        result = CliRunner().invoke(revoke_all, [developer.email.upper()])

    assert result.exit_code == 0, result.output
    assert f"Revoked 1 token(s) of {developer.email}." in result.output
    with app.app_context():
        assert db.session.get(ApiToken, mine).revoked_reason == "admin"
        assert db.session.get(ApiToken, theirs).revoked_at is None


def test_the_operator_is_told_when_nobody_has_the_address(test_client):
    with test_client.application.app_context():
        result = CliRunner().invoke(revoke_all, ["nobody@example.com"])
    assert result.exit_code != 0
    assert "No user with email" in result.output


def test_an_account_is_never_carried_away_with_its_tokens(test_client, developer):
    """The purge deletes tokens, never the account."""
    app = test_client.application
    _token(app, developer, "old", revoked_ago=timedelta(days=400))
    with app.app_context():
        ApiTokenService().purge()
        assert db.session.get(User, developer.id) is not None
