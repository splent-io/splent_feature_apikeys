from __future__ import annotations

from datetime import datetime

from sqlalchemy import and_, or_

from splent_io.splent_feature_apikeys.models import ApiToken, as_utc
from splent_framework.repositories.BaseRepository import BaseRepository


def _stored(value: datetime) -> datetime:
    """A moment as the DATETIME columns hold it: UTC, with no offset."""
    return as_utc(value).replace(tzinfo=None)


def _usable_at(now: datetime):
    """Not revoked, and not expired at ``now``."""
    return and_(
        ApiToken.revoked_at.is_(None),
        or_(ApiToken.expires_at.is_(None), ApiToken.expires_at > _stored(now)),
    )


class ApiTokenRepository(BaseRepository):
    def __init__(self):
        super().__init__(ApiToken)

    def list_by_prefix(self, prefix: str) -> list[ApiToken]:
        """Candidates for a presented token.

        The prefix is not unique by construction, so this narrows the search
        and the caller settles it with a constant time digest comparison.
        """
        return ApiToken.query.filter_by(prefix=prefix).all()

    def list_for_user(self, user_id: int) -> list[ApiToken]:
        return (
            ApiToken.query.filter_by(user_id=user_id)
            .order_by(ApiToken.created_at.desc(), ApiToken.id.desc())
            .all()
        )

    def in_state(self, user_id: int, state: str, now: datetime):
        """The query of the account's tokens that are active, expired or
        revoked at ``now``, or of all of them for an empty ``state``."""
        query = ApiToken.query.filter(ApiToken.user_id == user_id)
        alive = or_(ApiToken.expires_at.is_(None), ApiToken.expires_at > _stored(now))
        if state == "active":
            return query.filter(ApiToken.revoked_at.is_(None), alive)
        if state == "expired":
            return query.filter(ApiToken.revoked_at.is_(None), ~alive)
        if state == "revoked":
            return query.filter(ApiToken.revoked_at.isnot(None))
        return query

    def get_for_user(self, token_id: int, user_id: int) -> ApiToken | None:
        return ApiToken.query.filter_by(id=token_id, user_id=user_id).first()

    def count_usable_for_user(self, user_id: int, now: datetime) -> int:
        return ApiToken.query.filter(
            ApiToken.user_id == user_id, _usable_at(now)
        ).count()

    def list_unrevoked_for_user(self, user_id: int) -> list[ApiToken]:
        return ApiToken.query.filter(
            ApiToken.user_id == user_id, ApiToken.revoked_at.is_(None)
        ).all()

    def list_expiring(self, now: datetime, until: datetime) -> list[ApiToken]:
        """The tokens still usable at ``now`` that expire by ``until``,
        grouped by owner, soonest first."""
        return (
            ApiToken.query.filter(
                _usable_at(now),
                ApiToken.expires_at.isnot(None),
                ApiToken.expires_at <= _stored(until),
            )
            .order_by(ApiToken.user_id, ApiToken.expires_at, ApiToken.id)
            .all()
        )

    def claim_notice(self, token_id: int, threshold: int) -> bool:
        """Record that the owner is being told about ``threshold``, unless a
        run did so already: a conditional UPDATE, so two runs at once never
        both claim the same notice. Committed by the caller."""
        claimed = ApiToken.query.filter(
            ApiToken.id == token_id,
            or_(
                ApiToken.expiry_notice_days.is_(None),
                ApiToken.expiry_notice_days > threshold,
            ),
        ).update({"expiry_notice_days": threshold}, synchronize_session=False)
        return claimed == 1

    def release_notice(self, token_id: int, threshold: int, previous) -> None:
        """Give a claimed notice back, for the next run to send."""
        ApiToken.query.filter(
            ApiToken.id == token_id, ApiToken.expiry_notice_days == threshold
        ).update({"expiry_notice_days": previous}, synchronize_session=False)

    def delete_dead_before(self, before: datetime) -> int:
        """Delete the tokens revoked, or expired, before ``before``."""
        moment = _stored(before)
        return ApiToken.query.filter(
            or_(
                and_(ApiToken.revoked_at.isnot(None), ApiToken.revoked_at < moment),
                and_(ApiToken.expires_at.isnot(None), ApiToken.expires_at < moment),
            )
        ).delete(synchronize_session=False)
