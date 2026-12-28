"""How API v2 takes a token, and says why it does not (RFC 6750).

v1 answers a refusal as it always did (decorators.resolve_token). v2
answers it as every error under /api is answered, problem+json
(splent_framework.api), with the challenge RFC 6750 asks for:

- no token: 401, ``WWW-Authenticate: Bearer realm="api"``;
- a token that is unknown, revoked or expired: 401, the same challenge with
  ``error="invalid_token"``, and the code that says which (invalid_token,
  token_revoked, token_expired);
- a token without the scope: 403, ``error="insufficient_scope"`` and the
  scope it needs;
- the token of an account that is not active: 403 account_inactive;
- a caller without a token past the public reads of its address: 429
  rate_limited, with Retry-After.

The codes are decorators.py's, the ones a client already switches on. A
view of v2 asks for a token with ``authenticate`` (it raises the Problem),
or is guarded whole by ``bearer_required``::

    @apikeys_bp.route("/api/v2/me")
    @bearer_required()
    def me():
        ...
"""

from functools import wraps

from flask import g
from splent_framework.api import Problem
from splent_framework.managers.csrf_manager import exempt

from splent_io.splent_feature_apikeys.decorators import (
    CODE_INSUFFICIENT_SCOPE,
    CODE_INVALID_TOKEN,
    CODE_TOKEN_EXPIRED,
    CODE_TOKEN_REVOKED,
    Refusal,
    check_token,
    scope_refusal,
)

#: The realm every challenge of the API names.
REALM = "api"

#: The codes of a token that is not valid: a 401, which a new token cures.
INVALID = (CODE_INVALID_TOKEN, CODE_TOKEN_REVOKED, CODE_TOKEN_EXPIRED)


def challenge(error: str | None = None, scope: str | None = None) -> str:
    """The value of WWW-Authenticate: the scheme and realm, and the error
    and scope when there are."""
    parts = [f'Bearer realm="{REALM}"']
    if error:
        parts.append(f'error="{error}"')
    if scope:
        parts.append(f'scope="{scope}"')
    return ", ".join(parts)


def problem_of(refusal: Refusal, scope: str | None = None) -> Problem:
    """The Problem v2 answers for ``refusal`` of a call that needs
    ``scope``."""
    code = refusal.code
    if refusal.status == 401:
        return Problem(
            401, code, refusal.message, headers={"WWW-Authenticate": challenge()}
        )
    if code in INVALID:
        return Problem(
            401,
            code,
            refusal.message,
            headers={"WWW-Authenticate": challenge("invalid_token")},
        )
    if code == CODE_INSUFFICIENT_SCOPE:
        return Problem(
            403,
            code,
            refusal.message,
            headers={"WWW-Authenticate": challenge("insufficient_scope", scope)},
        )
    headers = {"Retry-After": str(refusal.retry_after)} if refusal.retry_after else {}
    return Problem(refusal.status, code, refusal.message, headers=headers)


def authenticate(scope: str | None = None, *, public: bool = False):
    """The token of the call, checked for ``scope`` (any usable token for
    None), and left in flask.g as check_token leaves it; or the Problem of
    why it is not taken, raised. ``public``: a caller without a token is
    let through as nobody, and None answered."""
    api_token, refusal = check_token(scope, public=public)
    if refusal is not None:
        raise problem_of(refusal, scope)
    return api_token


def require_scope(scope: str) -> None:
    """Ask the token already admitted for one more ``scope``: the Problem
    ``authenticate`` would answer, for a view where only some calls need it."""
    if not g.api_token.has_scope(scope):
        raise problem_of(scope_refusal(), scope)


def bearer_required(scope: str | None = None, *, public: bool = False):
    """Guard a view of API v2 with ``authenticate``. The view is out of
    CSRF: a token admits the caller, never a browser's cookies."""

    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            authenticate(scope, public=public)
            return view(*args, **kwargs)

        return exempt(wrapper)

    return decorator
