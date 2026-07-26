"""Template hooks for splent_feature_apikeys.

The feature adds one entry to the authenticated sidebar so a logged in
developer can find their tokens. Nothing is shown to anonymous visitors.
"""

from flask import render_template

from splent_framework.hooks.template_hooks import register_template_hook


def apikeys_sidebar_item():
    return render_template("hooks/sidebar_tokens.html")


register_template_hook("layout.authenticated_sidebar", apikeys_sidebar_item)
