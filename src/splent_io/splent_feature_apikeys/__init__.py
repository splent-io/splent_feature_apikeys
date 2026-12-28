from flask_babel import lazy_gettext as _l
from splent_framework.blueprints.base_blueprint import create_blueprint
from splent_framework.nav.menu_registry import register_menu_item
from splent_framework.services.service_locator import register_service

from splent_io.splent_feature_apikeys.scopes import register_api_scope
from splent_io.splent_feature_apikeys.services import (
    ApiTokenService,
    check_token_lives,
)

apikeys_bp = create_blueprint(__name__)


def init_feature(app):
    from splent_io.splent_feature_apikeys import signals
    from splent_io.splent_feature_apikeys.throttle import configure_from_app

    register_service(app, "ApiTokenService", ApiTokenService)
    # config.inject_config has already run, so the throttle picks up the
    # product's budget instead of the module defaults, and the lives are
    # the product's.
    configure_from_app(app)
    check_token_lives(app)
    # auth's user-password-changed and user-disabled revoke the tokens;
    # say so at start when this auth does not announce them.
    signals.install()
    _exempt_token_api_from_csrf(app)
    _register_builtin_scopes()
    _register_menus()


def _register_menus():
    """The tokens, in the Developer section of the application shell's
    sidebar.

    A shell that draws the menu registry shows them. The sidebar hook in
    hooks.py, with the apikeys.sidebar.developer slot it opens, stays for
    one minor, for the shells that still draw slots, and a shell draws one
    or the other, never both. The list matches every screen of the
    blueprint, and New API token, a longer match, wins on its own.

    Administrators also get the page where they revoke every token of an
    account, in the admin section.
    """
    register_menu_item(
        "apikeys",
        _l("API tokens"),
        endpoint="apikeys.index",
        icon="key",
        section="developer",
        order=20,
        match="apikeys.",
    )
    register_menu_item(
        "apikeys_new",
        _l("New API token"),
        endpoint="apikeys.new",
        icon="plus-circle",
        section="developer",
        order=30,
    )
    # No roles: the entry takes the ones role_required asks for on the page,
    # so only administrators see it.
    register_menu_item(
        "apikeys_admin",
        _l("API tokens"),
        endpoint="apikeys.admin_tokens",
        icon="key",
        section="admin",
        order=40,
        match="apikeys.admin_",
    )


def _register_builtin_scopes():
    """The scopes of the SPLENT command line, which the marketplace's registry
    checks and products have offered since this feature existed.

    Registered here so those products keep them without a line of
    configuration. A product with other uses for its tokens leaves them out
    by listing what it does offer in APIKEYS_SCOPES.
    """
    register_api_scope("read_spl", _l("Read product lines from the command line"))
    # write_spl lets a token publish, and still stays a default: the
    # marketplace's command-line clients ask for a token without naming its
    # scopes (splent login) and then publish with it (spl:publish). It
    # writes all the same, so only a confirmed address is granted it.
    register_api_scope(
        "write_spl", _l("Publish product lines and their releases"), writes=True
    )
    # API v2 lists and revokes the account's other tokens with it. Only for
    # who asks: a script that reads has no use for it, and one that leaks
    # would switch the others off.
    register_api_scope(
        "tokens:manage",
        _l("See and revoke your other tokens"),
        order=200,
        default=False,
    )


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
