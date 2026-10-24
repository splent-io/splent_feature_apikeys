"""Developer tokens: the JSON API used by the splent CLI, and the pages a
developer uses to look after their own tokens.

Only POST /api/v1/auth/tokens accepts a password. Every other API call in the
product authenticates with the resulting Bearer token.
"""

from flask import (
    current_app,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    url_for,
)
from flask_babel import gettext as _
from flask_login import current_user, login_required

from splent_io.splent_feature_auth.decorators import confirm_email_first
from splent_io.splent_feature_auth.tokens import keep_token_private
from splent_io.splent_feature_apikeys import apikeys_bp
from splent_io.splent_feature_apikeys.decorators import (
    CODE_ACCOUNT_INACTIVE,
    error_payload,
    require_token,
)
from splent_io.splent_feature_apikeys.forms import ApiTokenForm, RevokeTokenForm
from splent_io.splent_feature_apikeys.models import as_utc
from splent_io.splent_feature_apikeys.scopes import (
    default_scopes,
    scope_choices,
    scope_writes,
    writing_scopes,
)
from splent_io.splent_feature_apikeys.services import (
    ACCOUNT_INACTIVE,
    EmailUnconfirmed,
    may_write,
)
from splent_io.splent_feature_apikeys.throttle import (
    account_identity,
    account_throttle,
    bucket_key,
    credential_throttle,
    source_throttle,
)
from splent_framework.services.service_locator import service_proxy

api_token_service = service_proxy("ApiTokenService")

# Codes the token endpoint answers with. Never translated: the CLI switches on
# these, and the prose beside them is negotiated by Accept-Language.
CODE_INVALID_REQUEST = "invalid_request"
CODE_INVALID_CREDENTIALS = "invalid_credentials"
CODE_RATE_LIMITED = "rate_limited"
CODE_BODY_TOO_LARGE = "body_too_large"
# The account has to confirm its address before it is granted a scope that
# writes (auth's decorators.CODE_EMAIL_UNCONFIRMED, the same string).
CODE_EMAIL_UNCONFIRMED = "email_unconfirmed"

#: Longest request body the token endpoint will look at. It carries an e-mail,
#: a password, a label and a number, so this is generous by two orders of
#: magnitude. Checked against the Content-Length header BEFORE the body is
#: parsed, because a cap applied afterwards has already let the caller choose
#: how much this process allocates.
MAX_BODY_BYTES = 8 * 1024

#: Longest address the endpoint will even look up. RFC 5321 caps a path at 256
#: octets; anything past that is not an address somebody is failing to log in
#: with.
MAX_EMAIL_LENGTH = 254


def _default_ttl_days() -> int:
    return current_app.config.get("APIKEYS_DEFAULT_TTL_DAYS", 90)


def _max_body_bytes() -> int:
    return int(current_app.config.get("APIKEYS_MAX_BODY_BYTES", MAX_BODY_BYTES))


def _client_address() -> str:
    """The address the throttle counts against.

    ``request.remote_addr`` is the peer, which is the proxy itself unless the
    application is told how many proxies it sits behind. That is a framework
    level decision (``SPLENT_TRUSTED_PROXIES`` installs Werkzeug's ProxyFix),
    made once for the whole app, and this reads whatever it produced.
    """
    return request.remote_addr or "unknown"


def _iso(value):
    value = as_utc(value)
    return value.isoformat() if value is not None else None


def _token_payload(api_token) -> dict:
    """The public description of a token. Never contains the plaintext."""
    return {
        "id": api_token.id,
        "name": api_token.name,
        "prefix": api_token.prefix,
        "scopes": api_token.scope_list,
        "created_at": _iso(api_token.created_at),
        "expires_at": _iso(api_token.expires_at),
        "last_used_at": _iso(api_token.last_used_at),
        "revoked_at": _iso(api_token.revoked_at),
    }


def _requested_scopes(value):
    """Accept a list or a comma separated string, or None for the defaults."""
    if value is None:
        return None
    if isinstance(value, str):
        return [scope.strip() for scope in value.split(",") if scope.strip()]
    if isinstance(value, (list, tuple)):
        return [str(scope) for scope in value]
    raise ValueError("Scopes must be a list or a comma separated string")


def _requested_ttl_days(payload):
    """Absent means the product default, an explicit null means no expiry."""
    if "ttl_days" not in payload:
        return _default_ttl_days()
    value = payload["ttl_days"]
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        raise ValueError("Time to live must be a whole number of days") from None


# =====================================================================
# API — consumed by the splent CLI
# =====================================================================


def _too_many(retry_after: int):
    response = jsonify(
        error_payload(
            CODE_RATE_LIMITED,
            _("Too many failed attempts. Wait a few minutes and try again."),
        )
    )
    response.headers["Retry-After"] = str(retry_after)
    return response, 429


@apikeys_bp.route("/api/v1/auth/tokens", methods=["POST"])
def api_create_token():
    """Exchange an email and password for a token, shown once.

    The only endpoint in the product that reads a password, and therefore the
    only one that throttles.

    Two buckets, consulted at two different moments, and the order is the whole
    design.

    The ADDRESS bucket is checked first, before any password is verified,
    because verifying one is the expensive work worth refusing. It counts
    against the caller's own source address, which is a budget an attacker
    spends on themselves.

    The ACCOUNT bucket is checked only AFTER the credentials have been read,
    and only on the path where they were wrong. Consulting it first would turn
    it into a lockout: five wrong passwords from a stranger would deny the real
    developer a token for as long as the stranger kept typing, and behind a
    reverse proxy that stranger and that developer share one address anyway.
    Checked here, a correct password always wins, and the bucket still refuses
    the guesser.
    """
    # Read before the body is parsed. request.get_json() would allocate
    # whatever the caller sent first and let this decide about it afterwards.
    content_length = request.content_length
    if content_length is not None and content_length > _max_body_bytes():
        return jsonify(
            error_payload(
                CODE_BODY_TOO_LARGE,
                _("The request body is larger than the {limit} KB limit.").format(
                    limit=_max_body_bytes() // 1024
                ),
            )
        ), 413

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify(
            error_payload(
                CODE_INVALID_REQUEST, _("The request body must be a JSON object")
            )
        ), 400

    email = str(payload.get("email") or "").strip()
    password = payload.get("password")
    password = password if isinstance(password, str) else ""

    if len(email) > MAX_EMAIL_LENGTH:
        # Refused on its length alone, before it is looked up or counted. An
        # address this long is not a login attempt, and letting it reach the
        # throttle is what let a caller choose how much memory a bucket key
        # took.
        return jsonify(
            error_payload(
                CODE_INVALID_REQUEST,
                _("The e-mail address is longer than {limit} characters.").format(
                    limit=MAX_EMAIL_LENGTH
                ),
            )
        ), 400

    # Fixed length digests, never the caller's own text. The account is the
    # one the database resolves the address to, so a respelling its
    # collation equates (an accent, full width) brings no fresh budget.
    account = account_identity(email)
    source_key = bucket_key("source", _client_address())
    address_key = bucket_key("address", _client_address(), account)
    account_key = bucket_key("account", account)

    retry_after = source_throttle.retry_after(
        source_key
    ) or credential_throttle.retry_after(address_key)
    if retry_after:
        return _too_many(retry_after)

    user, reason = api_token_service.authenticate(email, password)
    if user is None:
        if reason == ACCOUNT_INACTIVE:
            # The password was right, so this is not a guessing attempt and it
            # does not spend either budget.
            return jsonify(
                error_payload(
                    CODE_ACCOUNT_INACTIVE,
                    _(
                        "This account is not active yet. "
                        "An administrator has to activate it."
                    ),
                )
            ), 403
        source_throttle.record_failure(source_key)
        credential_throttle.record_failure(address_key)
        account_throttle.record_failure(account_key)
        account_retry = account_throttle.retry_after(account_key)
        if account_retry:
            return _too_many(account_retry)
        return jsonify(
            error_payload(CODE_INVALID_CREDENTIALS, _("Invalid email or password"))
        ), 401

    credential_throttle.clear(address_key)
    account_throttle.clear(account_key)

    # Everything the caller can get wrong raises ValueError with a message
    # written to be read by the developer who sent the request.
    try:
        api_token, plaintext = api_token_service.mint(
            user,
            payload.get("name") or "splent CLI",
            _requested_scopes(payload.get("scopes")),
            _requested_ttl_days(payload),
        )
    except EmailUnconfirmed as exc:
        # The right password, so this is no guess: the account is asked to
        # confirm its address on the site, and may still ask for scopes
        # that only read.
        return jsonify(
            {
                **error_payload(
                    CODE_EMAIL_UNCONFIRMED,
                    _(
                        "Confirm your email address on the site before creating "
                        "a token that can write ({scopes}). A token that only "
                        "reads can be created meanwhile."
                    ).format(scopes=", ".join(exc.scopes)),
                ),
                "scopes": exc.scopes,
                "confirm_url": url_for("auth.confirm_email", _external=True),
            }
        ), 403
    except ValueError as exc:
        return jsonify(error_payload(CODE_INVALID_REQUEST, str(exc))), 400

    body = _token_payload(api_token)
    body["token"] = plaintext
    # RFC 6749 section 5.1: nothing between the CLI and the marketplace may
    # keep a response that carries a token.
    response = jsonify(body)
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    return response, 201


@apikeys_bp.route("/api/v1/auth/whoami", methods=["GET"])
@require_token()
def api_whoami():
    """Identity behind the presenting token, and what that token may do."""
    return jsonify(
        {
            "user": {"id": g.api_user.id, "email": g.api_user.email},
            "token": _token_payload(g.api_token),
        }
    )


@apikeys_bp.route("/api/v1/auth/tokens/current", methods=["DELETE"])
@require_token()
def api_revoke_current_token():
    """Revoke the token being presented. Logging out, for a machine."""
    revoked = api_token_service.revoke(g.api_token.id, g.api_user)
    return jsonify({"revoked": revoked, "prefix": g.api_token.prefix})


# =====================================================================
# PAGES — a developer looking after their own tokens
# =====================================================================


@apikeys_bp.route("/developer/tokens", methods=["GET"])
@login_required
def index():
    return render_template(
        "apikeys/index.html",
        tokens=api_token_service.list_for_user(current_user),
        revoke_form=RevokeTokenForm(),
    )


@apikeys_bp.after_request
def _keep_the_new_token_to_this_page(response):
    """The page that shows a new token sends it nowhere else: no Referer,
    no copy in a cache, and no script of another site to read it (auth's
    keep_token_private). Only a page that minted one."""
    if request.endpoint == "apikeys.new" and g.get("apikeys_minted"):
        keep_token_private(response)
    return response


@apikeys_bp.route("/developer/tokens/new", methods=["GET", "POST"])
@login_required
def new():
    form = ApiTokenForm()
    writes_allowed = may_write(current_user)
    if request.method == "GET":
        form.ttl_days.data = _default_ttl_days()
        if not writes_allowed:
            # An account that has to confirm its address first starts from
            # the defaults that only read.
            form.scopes.data = [s for s in default_scopes() if not scope_writes(s)]

    if form.validate_on_submit():
        if not writes_allowed and writing_scopes(form.scopes.data):
            return confirm_email_first(next_url=url_for("apikeys.new"))
        try:
            api_token, plaintext = api_token_service.mint(
                current_user, form.name.data, form.scopes.data, form.ttl_days.data
            )
        except ValueError as exc:
            flash(str(exc), "danger")
            return _new_page(form, writes_allowed)
        # Rendered rather than redirected: the plaintext exists only in this
        # response and must not travel through a flash or the query string.
        g.apikeys_minted = True
        return render_template(
            "apikeys/created.html", api_token=api_token, plaintext=plaintext
        )

    return _new_page(form, writes_allowed)


def _new_page(form, writes_allowed: bool):
    """The form, saying which scopes wait for a confirmed address."""
    offered = [name for name, _label in scope_choices()]
    return render_template(
        "apikeys/new.html",
        form=form,
        waiting_scopes=set() if writes_allowed else set(writing_scopes(offered)),
    )


@apikeys_bp.route("/developer/tokens/<int:token_id>/revoke", methods=["POST"])
@login_required
def revoke(token_id):
    form = RevokeTokenForm()
    if not form.validate_on_submit():
        flash(_("The request could not be verified. Try again."), "danger")
    elif api_token_service.revoke(token_id, current_user):
        flash(_("Token revoked."), "success")
    else:
        flash(
            _("That token does not exist, is not yours, or is already revoked."),
            "danger",
        )
    return redirect(url_for("apikeys.index"))
