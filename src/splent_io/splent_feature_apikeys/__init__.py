from splent_framework.blueprints.base_blueprint import create_blueprint
from splent_framework.services.service_locator import register_service

from splent_io.splent_feature_apikeys.services import ApiTokenService

apikeys_bp = create_blueprint(__name__)


def init_feature(app):
    from splent_io.splent_feature_apikeys.throttle import configure_from_app

    register_service(app, "ApiTokenService", ApiTokenService)
    # config.inject_config has already run, so the throttle picks up the
    # product's budget instead of the module defaults.
    configure_from_app(app)
    _exempt_token_api_from_csrf(app)


def _exempt_token_api_from_csrf(app):
    """Machine API: trades email+password for a token, or revokes the bearer
    token it is called with. Neither rides on the session cookie."""
    csrf = app.extensions.get("splent_csrf")
    if csrf is None:
        return
    from splent_io.splent_feature_apikeys.routes import (
        api_create_token,
        api_revoke_current_token,
    )

    csrf.exempt(api_create_token)
    csrf.exempt(api_revoke_current_token)


def inject_context_vars(app):
    return {}
