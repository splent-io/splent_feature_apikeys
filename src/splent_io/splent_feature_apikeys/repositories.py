from __future__ import annotations

from splent_io.splent_feature_apikeys.models import ApiToken
from splent_framework.repositories.BaseRepository import BaseRepository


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

    def get_for_user(self, token_id: int, user_id: int) -> ApiToken | None:
        return ApiToken.query.filter_by(id=token_id, user_id=user_id).first()
