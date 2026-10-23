"""The token pages extend shell('app'), so they follow SPLENT_SHELL_APP.

A stand-in layout is served for these tests next to the product's templates.
"""

import pytest
from jinja2 import ChoiceLoader, DictLoader

STAND_IN = "apikeys_test_shell.html"
STAND_IN_SOURCE = (
    '<!doctype html><main id="apikeys-test-shell">'
    "{% block content %}{% endblock %}</main>"
)


@pytest.mark.parametrize("path", ["/developer/tokens", "/developer/tokens/new"])
def test_the_pages_follow_the_application_shell(
    test_client, test_app, developer, password, monkeypatch, path
):
    test_client.post("/login", data={"email": developer.email, "password": password})
    monkeypatch.setattr(
        test_app,
        "jinja_loader",
        ChoiceLoader([DictLoader({STAND_IN: STAND_IN_SOURCE}), test_app.jinja_loader]),
    )
    monkeypatch.setitem(test_app.config, "SPLENT_SHELL_APP", STAND_IN)

    response = test_client.get(path)

    assert response.status_code == 200
    assert 'id="apikeys-test-shell"' in response.get_data(as_text=True)
