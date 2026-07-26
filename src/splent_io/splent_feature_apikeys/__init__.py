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


def inject_context_vars(app):
    return {}
