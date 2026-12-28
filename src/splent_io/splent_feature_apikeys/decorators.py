"""Bearer token authentication for the API.

A token travels in ``Authorization: Bearer <token>``. A product whose clients
were written against another convention names the extra headers that carry
the raw token in ``APIKEYS_HEADER_ALIASES`` (``["X-API-Key"]``, say), and every
route guarded here accepts them too. A scope of None accepts any usable token,
which is what identity endpoints such as whoami need.

A route that serves what anyone may read (an API's published data) takes
``public=True``: a caller without a token gets through as nobody
(``g.api_user`` is None, and the route answers what a visitor may see),
counted per address against APIKEYS_PUBLIC_READS_PER_MINUTE and refused 429
``rate_limited`` past it. A product that sets it to 0 asks every caller for
a token. A caller that presents one is checked as anywhere else: a token
that is not valid is refused, never taken for nobody.

A token carries the scopes it was minted with, and an alias among them
(scopes.py) carries the scopes it stands for.

EVERY refusal carries a ``code`` as well as a message, and the code is what the
splent CLI reads. The message exists for a person and goes through gettext, so
it changes with the caller's Accept-Language; deciding "was this token revoked"
by looking for the English word "revoked" in it worked exactly until the first
translation landed. The codes below are the contract, they are never
translated, and they are the same strings the CLI's own alias table already
knew: a client told ``token_revoked`` deletes the dead credential instead of
advising the developer to ask for a scope they already have.

The check itself is ``check_token``, which says why it refuses (a Refusal)
without answering: ``resolve_token`` answers it as v1 always did, and API
v2 as problem+json with its challenge (bearer.py).
"""

from functools import wraps
from typing import NamedTuple

from flask import current_app, g, jsonify, request
from flask_babel import gettext as _

from splent_framework.services.service_locator import service_proxy

api_token_service = service_proxy("ApiTokenService")

# ── The refusal contract ──────────────────────────────────────────────
# Never translated, never reworded. A client switches on these.

CODE_MISSING_TOKEN = "unauthenticated"
CODE_INVALID_TOKEN = "invalid_token"
CODE_TOKEN_REVOKED = "token_revoked"
CODE_TOKEN_EXPIRED = "token_expired"
CODE_ACCOUNT_INACTIVE = "account_inactive"
CODE_INSUFFICIENT_SCOPE = "insufficient_scope"
CODE_RATE_LIMITED = "rate_limited"


def error_payload(code: str, message: str) -> dict:
    """The one shape every refusal in this feature answers with."""
    return {"error": message, "code": code}


class Refusal(NamedTuple):
    """Why a call's token was not taken: the status v1 answers it with, the
    body it answers (``error``, ``code``, and the ``reason`` of a revoked
    token) and, for a caller over its budget, the seconds to wait."""

    status: int
    body: dict
    retry_after: int | None = None

    @property
    def code(self) -> str:
        return self.body["code"]

    @property
    def message(self) -> str:
        return str(self.body["error"])

    def answer(self):
        """v1's answer: ``(response, status)``."""
        response = jsonify(self.body)
        if self.retry_after:
            response.headers["Retry-After"] = str(self.retry_after)
        return response, self.status


def header_aliases() -> list[str]:
    """The headers besides Authorization that carry a raw token, in the
    order they are tried. APIKEYS_HEADER_ALIASES, read at request time."""
    value = current_app.config.get("APIKEYS_HEADER_ALIASES") or []
    if isinstance(value, str):
        value = value.split(",")
    names = []
    for name in value:
        name = str(name).strip()
        # Authorization is read as a Bearer header already. Taking it as an
        # alias too would accept "Authorization: <token>", a shape the
        # refusal for a non Bearer scheme exists to turn away.
        if name and name.lower() != "authorization" and name not in names:
            names.append(name)
    return names


def bearer_token() -> str | None:
    """The token the request presents, or None.

    ``Authorization: Bearer`` first, so an explicit bearer always wins, then
    each header named in APIKEYS_HEADER_ALIASES, which carries the token as
    is, with no scheme in front.
    """
    header = request.headers.get("Authorization", "")
    scheme, _sep, value = header.partition(" ")
    if scheme.lower() == "bearer" and value.strip():
        return value.strip()
    for name in header_aliases():
        value = request.headers.get(name, "").strip()
        if value:
            return value
    return None


def _refusal(token: str) -> dict:
    """Why a token that failed verification failed, as the refusal's body.

    The caller is holding the token, so naming the reason leaks nothing and
    saves them guessing whether to revoke, renew or re authenticate. A
    revoked token also says what revoked it (``reason``, one of the
    models.REVOKED_* codes, or None when nobody recorded it): a client that
    stops working because its owner changed the password is told so.
    """
    known = api_token_service.find(token)
    if known is None:
        return error_payload(CODE_INVALID_TOKEN, _("Invalid API token"))
    if known.is_revoked:
        return {
            **error_payload(CODE_TOKEN_REVOKED, _("This API token has been revoked")),
            "reason": known.revoked_reason,
        }
    return error_payload(CODE_TOKEN_EXPIRED, _("This API token has expired"))


def public_reads_per_minute() -> int:
    """The calls a client without a token may make each minute from one
    address to a public route (APIKEYS_PUBLIC_READS_PER_MINUTE); 0 when the
    product answers none."""
    try:
        return max(
            0, int(current_app.config.get("APIKEYS_PUBLIC_READS_PER_MINUTE", 60))
        )
    except (TypeError, ValueError):
        return 0


def _public_call(budget: int) -> Refusal | None:
    """Let a caller without a token through to a public route, as nobody:
    None, or the refusal of an address past ``budget`` calls this minute.
    The budget is the app's setting now, like every other setting here."""
    from splent_io.splent_feature_apikeys.throttle import bucket_key, public_throttle

    public_throttle.max_attempts = budget
    key = bucket_key("public", request.remote_addr or "unknown")
    retry_after = public_throttle.retry_after(key)
    if retry_after:
        return Refusal(
            429,
            error_payload(
                CODE_RATE_LIMITED,
                _(
                    "Too many calls without an API token. Wait a minute, or "
                    "send a token."
                ),
            ),
            retry_after,
        )
    public_throttle.record_failure(key)
    g.api_token = None
    g.api_user = None
    return None


def scope_refusal() -> Refusal:
    """The refusal of a token that is good, without the scope of the call."""
    return Refusal(
        403,
        error_payload(CODE_INSUFFICIENT_SCOPE, _("Scope not allowed for this token")),
    )


def check_token(required_scope=None, public=False):
    """Check the token the request presents for ``required_scope``.

    The token is read by :func:`bearer_token`. Answers ``(api_token,
    None)`` and leaves the token and its owner in flask.g (g.api_token /
    g.api_user), or ``(None, Refusal)`` saying why it was not taken.
    ``public``: a request without a token is let through as nobody, (None,
    None) with g.api_token and g.api_user None, while its address has calls
    left this minute (see the module doc).
    """
    token = bearer_token()
    if not token:
        budget = public_reads_per_minute() if public else 0
        if budget:
            return None, _public_call(budget)
        return None, Refusal(
            401, error_payload(CODE_MISSING_TOKEN, _("Missing API token"))
        )

    api_token = api_token_service.verify(token)
    if api_token is None:
        return None, Refusal(403, _refusal(token))

    owner = api_token.user
    if owner is None or not owner.active:
        return None, Refusal(
            403,
            error_payload(
                CODE_ACCOUNT_INACTIVE,
                _(
                    "This account is not active yet. "
                    "An administrator has to activate it."
                ),
            ),
        )

    if required_scope is not None and not api_token.has_scope(required_scope):
        return None, scope_refusal()

    api_token_service.touch(api_token)
    g.api_token = api_token
    g.api_user = owner
    return api_token, None


def resolve_token(required_scope=None, public=False):
    """Validate the token the request presents for the given scope.

    The token is read by :func:`bearer_token`: the Authorization Bearer header,
    or one of the product's APIKEYS_HEADER_ALIASES.

    On success returns (api_token, None) and leaves the token and its owner in
    flask.g (g.api_token / g.api_user) for the request handler. On failure
    returns (None, (response, status_code)) ready to be returned by the route.
    Useful for routes where the token is one of several auth mechanisms.

    ``public``: a request without a token is let through as nobody, (None,
    None) with g.api_token and g.api_user None, while its address has calls
    left this minute (see the module doc).
    """
    api_token, refusal = check_token(required_scope, public=public)
    if refusal is not None:
        return None, refusal.answer()
    return api_token, None


def require_token(required_scope=None, *, public=False):
    """Guard a route with a token carrying ``required_scope``, presented as a
    Bearer or in one of the product's APIKEYS_HEADER_ALIASES. ``public``
    also lets a caller without one through, as nobody (see the module doc)."""

    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            _token, error = resolve_token(required_scope, public=public)
            if error:
                return error
            return f(*args, **kwargs)

        return wrapper

    return decorator
