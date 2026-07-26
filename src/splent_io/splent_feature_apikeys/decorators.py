"""Bearer token authentication for the API.

Mirrors UVLHub's ``require_api_key`` so the two codebases read alike. The only
deliberate differences are the header (``Authorization: Bearer <token>`` rather
than ``X-API-Key``) and the fact that a scope of None accepts any usable token,
which is what identity endpoints such as whoami need.
"""

from functools import wraps

from flask import g, jsonify, request
from flask_babel import gettext as _

from splent_framework.services.service_locator import service_proxy

api_token_service = service_proxy("ApiTokenService")


def bearer_token() -> str | None:
    """The token carried by the Authorization header, or None."""
    header = request.headers.get("Authorization", "")
    scheme, _sep, value = header.partition(" ")
    if scheme.lower() != "bearer":
        return None
    return value.strip() or None


def _refusal(token: str) -> str:
    """Why a token that failed verification failed.

    The caller is holding the token, so naming the reason leaks nothing and
    saves them guessing whether to revoke, renew or re authenticate.
    """
    known = api_token_service.find(token)
    if known is None:
        return _("Invalid API token")
    if known.is_revoked:
        return _("This API token has been revoked")
    return _("This API token has expired")


def resolve_token(required_scope=None):
    """Validate the Authorization Bearer header for the given scope.

    On success returns (api_token, None) and leaves the token and its owner in
    flask.g (g.api_token / g.api_user) for the request handler. On failure
    returns (None, (response, status_code)) ready to be returned by the route.
    Useful for routes where the token is one of several auth mechanisms.
    """
    token = bearer_token()
    if not token:
        return None, (jsonify({"error": _("Missing API token")}), 401)

    api_token = api_token_service.verify(token)
    if api_token is None:
        return None, (jsonify({"error": _refusal(token)}), 403)

    owner = api_token.user
    if owner is None or not owner.active:
        return None, (
            jsonify(
                {
                    "error": _(
                        "This account is not active yet. "
                        "An administrator has to activate it."
                    )
                }
            ),
            403,
        )

    if required_scope is not None and not api_token.has_scope(required_scope):
        return None, (jsonify({"error": _("Scope not allowed for this token")}), 403)

    api_token_service.touch(api_token)
    g.api_token = api_token
    g.api_user = owner
    return api_token, None


def require_token(required_scope=None):
    """Guard a route with a Bearer token carrying ``required_scope``."""

    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            _token, error = resolve_token(required_scope)
            if error:
                return error
            return f(*args, **kwargs)

        return wrapper

    return decorator
