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

from splent_io.splent_feature_apikeys import apikeys_bp
from splent_io.splent_feature_apikeys.decorators import require_token
from splent_io.splent_feature_apikeys.forms import ApiTokenForm, RevokeTokenForm
from splent_io.splent_feature_apikeys.models import as_utc
from splent_io.splent_feature_apikeys.services import ACCOUNT_INACTIVE
from splent_io.splent_feature_apikeys.throttle import credential_throttle
from splent_framework.services.service_locator import service_proxy

api_token_service = service_proxy("ApiTokenService")


def _default_ttl_days() -> int:
    return current_app.config.get("APIKEYS_DEFAULT_TTL_DAYS", 90)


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


@apikeys_bp.route("/api/v1/auth/tokens", methods=["POST"])
def api_create_token():
    """Exchange an email and password for a token, shown once.

    The only endpoint in the product that reads a password, and therefore the
    only one that throttles.
    """
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": _("The request body must be a JSON object")}), 400

    email = str(payload.get("email") or "").strip()
    password = payload.get("password")
    password = password if isinstance(password, str) else ""

    # One bucket per caller and account. Failures decay out of the window.
    throttle_key = f"{request.remote_addr or 'unknown'}|{email.lower()}"
    retry_after = credential_throttle.retry_after(throttle_key)
    if retry_after:
        response = jsonify(
            {"error": _("Too many failed attempts. Wait a few minutes and try again.")}
        )
        response.headers["Retry-After"] = str(retry_after)
        return response, 429

    user, reason = api_token_service.authenticate(email, password)
    if user is None:
        if reason == ACCOUNT_INACTIVE:
            # The password was right, so this is not a guessing attempt and it
            # does not spend the caller's budget.
            return jsonify(
                {
                    "error": _(
                        "This account is not active yet. "
                        "An administrator has to activate it."
                    )
                }
            ), 403
        credential_throttle.record_failure(throttle_key)
        return jsonify({"error": _("Invalid email or password")}), 401

    credential_throttle.clear(throttle_key)

    # Everything the caller can get wrong raises ValueError with a message
    # written to be read by the developer who sent the request.
    try:
        api_token, plaintext = api_token_service.mint(
            user,
            payload.get("name") or "splent CLI",
            _requested_scopes(payload.get("scopes")),
            _requested_ttl_days(payload),
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    body = _token_payload(api_token)
    body["token"] = plaintext
    return jsonify(body), 201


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


@apikeys_bp.route("/developer/tokens/new", methods=["GET", "POST"])
@login_required
def new():
    form = ApiTokenForm()
    if request.method == "GET":
        form.ttl_days.data = _default_ttl_days()

    if form.validate_on_submit():
        try:
            api_token, plaintext = api_token_service.mint(
                current_user, form.name.data, form.scopes.data, form.ttl_days.data
            )
        except ValueError as exc:
            flash(str(exc), "danger")
            return render_template("apikeys/new.html", form=form)
        # Rendered rather than redirected: the plaintext exists only in this
        # response and must not travel through a flash or the query string.
        return render_template(
            "apikeys/created.html", api_token=api_token, plaintext=plaintext
        )

    return render_template("apikeys/new.html", form=form)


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
