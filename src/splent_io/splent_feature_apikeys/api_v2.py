"""API v2 of the account and its tokens: /api/v2/me and /api/v2/tokens.

- ``GET /me``: the account the token belongs to, and the token.
- ``GET /tokens``: the account's tokens, newest first, a page at a time;
  ``state`` narrows them to the active, expired or revoked ones.
- ``POST /tokens``: an email and a password exchanged for a token, shown
  once, as v1's POST /api/v1/auth/tokens does, with its throttles
  (routes.exchange_credentials). It takes no Idempotency-Key: keeping the
  answer to give it back would keep the token, which is stored nowhere.
- ``GET`` and ``DELETE /tokens/{id}``: one of them, and its revocation.

A token reads and revokes itself, whatever its scopes, as v1's whoami and
logout take any token. The account's other tokens take ``tokens:manage``: a
token that leaks from a script must not list the rest nor switch them off.
Errors are problem+json, and a
token is the caller's Bearer (bearer.py). A token is named by its id, as
text; what it is limited to, by the ids API v2 names those resources by
(resources.public_restriction: a dataset's public id).
"""

from flask import g, jsonify, request, url_for
from splent_framework.api import (
    DEFAULT_LIMIT,
    MAX_LIMIT,
    PROBLEM,
    Problem,
    conditional,
    page_answer,
    paginate,
    read_limit,
)
from splent_framework.managers.csrf_manager import exempt
from sqlalchemy import and_, or_

from splent_io.splent_feature_apikeys import apikeys_bp
from splent_io.splent_feature_apikeys.bearer import (
    bearer_required,
    challenge,
    require_scope,
)
from splent_io.splent_feature_apikeys.models import ApiToken, as_utc, utcnow
from splent_io.splent_feature_apikeys.resources import (
    private_ids,
    public_restriction,
)
from splent_io.splent_feature_apikeys.routes import (
    TokenRefused,
    exchange_credentials,
    keep_out_of_caches,
)

PREFIX = "/api/v2"
TOKENS_TAG = ["Tokens"]
STATES = ("active", "expired", "revoked")

#: What a token needs to see and revoke the other tokens of its account.
MANAGE_TOKENS = "tokens:manage"


def utc(value) -> str | None:
    value = as_utc(value)
    return value.strftime("%Y-%m-%dT%H:%M:%SZ") if value is not None else None


def state_of(api_token) -> str:
    if api_token.is_revoked:
        return "revoked"
    return "expired" if api_token.is_expired else "active"


def token_v2(api_token) -> dict:
    """A token as v2 shows it. Never its plaintext."""
    return {
        "id": str(api_token.id),
        "name": api_token.name,
        "prefix": api_token.prefix,
        "scopes": api_token.scope_list,
        "resources": public_restriction(api_token),
        "state": state_of(api_token),
        "created_at": utc(api_token.created_at),
        "expires_at": utc(api_token.expires_at),
        "last_used_at": utc(api_token.last_used_at),
        "revoked_at": utc(api_token.revoked_at),
        "revoked_reason": api_token.revoked_reason,
        "links": {
            "self": url_for("apikeys.v2_token", token_id=api_token.id, _external=True)
        },
    }


def _private(response):
    response.vary.add("Authorization")
    return conditional(response, private=True)


# ── What apidocs shows ───────────────────────────────────────────────────────

_TEXT = {"type": "string"}
_WHEN = {"type": ["string", "null"], "format": "date-time"}

ProblemV2 = {
    "title": "ProblemV2",
    "type": "object",
    "required": ["type", "title", "status", "code"],
    "properties": {
        "type": _TEXT,
        "title": _TEXT,
        "status": {"type": "integer"},
        "code": {**_TEXT, "description": "What went wrong, for a program"},
        "detail": _TEXT,
        "instance": _TEXT,
        "errors": {"type": "object", "additionalProperties": _TEXT},
    },
}

TokenV2 = {
    "title": "TokenV2",
    "type": "object",
    "properties": {
        "id": {**_TEXT, "description": "Its id, as text"},
        "name": _TEXT,
        "prefix": {**_TEXT, "description": "Its first characters, safe to show"},
        "scopes": {"type": "array", "items": _TEXT},
        "resources": {
            "type": "object",
            "description": "What it is limited to, by kind, as API v2 names each "
            "(a dataset by its public id); empty for a token that reaches "
            "whatever its account does",
            "additionalProperties": {"type": "array", "items": _TEXT},
        },
        "state": {**_TEXT, "enum": list(STATES)},
        "created_at": {**_TEXT, "format": "date-time"},
        "expires_at": _WHEN,
        "last_used_at": _WHEN,
        "revoked_at": _WHEN,
        "revoked_reason": {
            "type": ["string", "null"],
            "description": "owner, admin, password_changed, account_disabled...",
        },
        "links": {"type": "object", "properties": {"self": _TEXT}},
    },
}

_REFUSED = {
    "401": "No token, or one that is unknown, revoked or expired (invalid_token, "
    "token_revoked, token_expired), with WWW-Authenticate",
    "403": "Its account is not active (account_inactive)",
}

_MANAGED = {
    "403": "Its account is not active (account_inactive), or another token is "
    "asked for without the scope tokens:manage (insufficient_scope)",
}


def _operation(summary: str, responses: dict, *, token=True, **more) -> dict:
    declared = {"tags": TOKENS_TAG, "summary": summary, **more}
    if token:
        declared["security"] = [{"ApiKeyAuth": []}]
        responses = {**_REFUSED, **responses}
    answers = {}
    for status, answer in responses.items():
        if isinstance(answer, tuple):
            description, schema = answer
            answers[str(status)] = {
                "description": description,
                "content": {"application/json": {"schema": schema}},
            }
        elif int(status) >= 400:
            answers[str(status)] = {
                "description": answer,
                "content": {PROBLEM: {"schema": ProblemV2}},
            }
        else:
            answers[str(status)] = {"description": answer}
    declared["responses"] = answers
    return declared


_TOKEN_ID = {
    "name": "token_id",
    "in": "path",
    "required": True,
    "description": "The token",
    "schema": {"type": "integer"},
}


# ── /me ──────────────────────────────────────────────────────────────────────


@apikeys_bp.route(f"{PREFIX}/me", methods=["GET"])
@bearer_required()
def v2_me():
    """The account of the token, and the token."""
    user = g.api_user
    return _private(
        jsonify(
            {
                "id": str(user.id),
                "email": user.email,
                "token": token_v2(g.api_token),
                "links": {
                    "self": url_for("apikeys.v2_me", _external=True),
                    "tokens": url_for("apikeys.v2_tokens", _external=True),
                },
            }
        )
    )


v2_me.openapi = _operation(
    "The account of the token, and the token",
    {
        "200": (
            "The account",
            {
                "title": "MeV2",
                "type": "object",
                "properties": {
                    "id": _TEXT,
                    "email": _TEXT,
                    "token": TokenV2,
                    "links": {"type": "object"},
                },
            },
        ),
        "304": "It has not changed since the ETag in If-None-Match",
    },
)


# ── /tokens ──────────────────────────────────────────────────────────────────


@apikeys_bp.route(f"{PREFIX}/tokens", methods=["GET"])
@bearer_required(MANAGE_TOKENS)
def v2_tokens():
    """List the account's tokens."""
    query = ApiToken.query.filter(ApiToken.user_id == g.api_user.id)
    state = (request.args.get("state") or "").strip()
    now = as_utc(utcnow()).replace(tzinfo=None)
    alive = or_(ApiToken.expires_at.is_(None), ApiToken.expires_at > now)
    if state == "active":
        query = query.filter(ApiToken.revoked_at.is_(None), alive)
    elif state == "expired":
        query = query.filter(ApiToken.revoked_at.is_(None), ~alive)
    elif state == "revoked":
        query = query.filter(ApiToken.revoked_at.isnot(None))
    elif state:
        message = "One of: " + ", ".join(STATES)
        raise Problem(400, "invalid_parameter", message, errors={"state": message})
    page = paginate(
        query,
        [(ApiToken.created_at, "desc"), (ApiToken.id, "desc")],
        read_limit(),
        request.args.get("cursor"),
        total=True,
    )
    return _private(page_answer([token_v2(token) for token in page.items], page))


v2_tokens.openapi = _operation(
    "List the account's tokens",
    {
        "200": (
            "A page of tokens",
            {
                "title": "TokenPageV2",
                "type": "object",
                "properties": {
                    "data": {"type": "array", "items": TokenV2},
                    "page": {"type": "object"},
                    "links": {"type": "object"},
                },
            },
        ),
        "403": "Its account is not active (account_inactive), or it lacks the "
        "scope tokens:manage (insufficient_scope)",
        "304": "The page has not changed since the ETag in If-None-Match",
        "400": "An unknown state, a limit out of range or a cursor this list did "
        "not give",
    },
    description="Newest first. It takes the scope tokens:manage.",
    parameters=[
        {
            "name": "state",
            "in": "query",
            "required": False,
            "description": "active, expired or revoked",
            "schema": {"type": "string", "enum": list(STATES)},
        },
        {
            "name": "limit",
            "in": "query",
            "required": False,
            "schema": {
                "type": "integer",
                "minimum": 1,
                "maximum": MAX_LIMIT,
                "default": DEFAULT_LIMIT,
            },
        },
        {"name": "cursor", "in": "query", "required": False, "schema": _TEXT},
    ],
)


def _problem_of(refused: TokenRefused) -> Problem:
    headers = {}
    if refused.retry_after:
        headers["Retry-After"] = str(refused.retry_after)
    if refused.status == 401:
        headers["WWW-Authenticate"] = challenge()
    return Problem(refused.status, refused.code, refused.message, headers=headers)


def _resources(payload):
    """What the token is to be limited to, by the ids API v2 names them by:
    ``{"dataset": ["01JBX..."]}``."""
    return private_ids(payload.get("resources"))


@apikeys_bp.route(f"{PREFIX}/tokens", methods=["POST"])
@exempt
def v2_create_token():
    """Exchange an email and password for a token, shown once."""
    try:
        api_token, plaintext = exchange_credentials(resources=_resources)
    except TokenRefused as refused:
        raise _problem_of(refused) from None
    body = token_v2(api_token)
    body["token"] = plaintext
    response = keep_out_of_caches(jsonify(body))
    response.status_code = 201
    response.headers["Location"] = body["links"]["self"]
    return response


v2_create_token.openapi = _operation(
    "Exchange an email and password for a token, shown once",
    {
        "201": (
            "The token, its plaintext in token, shown this once",
            {
                **TokenV2,
                "title": "NewTokenV2",
                "properties": {**TokenV2["properties"], "token": _TEXT},
            },
        ),
        "400": "Not a JSON object, or a field that does not fit (invalid_request)",
        "401": "Invalid email or password (invalid_credentials)",
        "403": "An account not active yet (account_inactive), or one whose "
        "address is to be confirmed before it gets a scope that writes "
        "(email_unconfirmed)",
        "409": "The account holds as many tokens as it may (too_many_tokens)",
        "413": "A body over the limit (body_too_large)",
        "429": "Too many failed attempts (rate_limited), with Retry-After",
    },
    token=False,
    description="The only call that takes a password. name, scopes (the "
    "product's defaults when left out), ttl_days and resources, what it is "
    'limited to by kind ({"dataset": [public ids]}), as the token form '
    "offers them. No Idempotency-Key: the token is kept nowhere, so an "
    "answer cannot be given twice.",
    requestBody={
        "content": {
            "application/json": {
                "schema": {
                    "type": "object",
                    "required": ["email", "password"],
                    "properties": {
                        "email": _TEXT,
                        "password": {**_TEXT, "format": "password"},
                        "name": _TEXT,
                        "scopes": {"type": "array", "items": _TEXT},
                        "ttl_days": {"type": ["integer", "null"]},
                        "resources": {
                            "type": "object",
                            "additionalProperties": {
                                "type": "array",
                                "items": _TEXT,
                            },
                        },
                    },
                }
            }
        }
    },
)


def _token_of_mine(token_id: int):
    """The token of that id: the caller itself, or another of its account
    when it may manage them. The scope is asked for before looking, so an
    answer never says which ids exist."""
    if token_id != g.api_token.id:
        require_scope(MANAGE_TOKENS)
    found = ApiToken.query.filter(
        and_(ApiToken.id == token_id, ApiToken.user_id == g.api_user.id)
    ).first()
    if found is None:
        raise Problem(404, "not_found", "No token of this account has that id.")
    return found


@apikeys_bp.route(f"{PREFIX}/tokens/<int:token_id>", methods=["GET"])
@bearer_required()
def v2_token(token_id):
    """Get one of the account's tokens."""
    return _private(jsonify(token_v2(_token_of_mine(token_id))))


v2_token.openapi = _operation(
    "Get one of the account's tokens",
    {
        "200": ("The token", TokenV2),
        **_MANAGED,
        "304": "It has not changed since the ETag in If-None-Match",
        "404": "No token of this account has that id",
    },
    parameters=[_TOKEN_ID],
)


@apikeys_bp.route(f"{PREFIX}/tokens/<int:token_id>", methods=["DELETE"])
@bearer_required()
def v2_revoke_token(token_id):
    """Revoke one of the account's tokens."""
    from splent_framework.services.service_locator import service_proxy

    api_token = _token_of_mine(token_id)
    if not api_token.is_revoked:
        service_proxy("ApiTokenService").revoke(api_token.id, g.api_user)
    return "", 204


v2_revoke_token.openapi = _operation(
    "Revoke one of the account's tokens",
    {
        "204": "Revoked, now or before",
        **_MANAGED,
        "404": "No token of this account has that id",
    },
    description="The token that makes the call may revoke itself: logging "
    "out, for a machine. Another one takes the scope tokens:manage.",
    parameters=[_TOKEN_ID],
)
