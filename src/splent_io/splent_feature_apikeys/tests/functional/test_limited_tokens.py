"""A token limited to some resources of a kind a feature registers (AP-4),
asked for on the JSON endpoint and on the form, and said back."""

import pytest

from splent_io.splent_feature_apikeys import resources
from splent_io.splent_feature_apikeys.models import ApiToken
from splent_io.splent_feature_apikeys.resources import register_api_resource


@pytest.fixture
def reports():
    saved = dict(resources._kinds)
    register_api_resource(
        "report", "Reports", choices=lambda user: [(1, "Budget"), (2, "Census")]
    )
    yield
    resources._kinds.clear()
    resources._kinds.update(saved)


def test_the_json_endpoint_limits_a_token(test_client, developer, password, reports):
    response = test_client.post(
        "/api/v1/auth/tokens",
        json={
            "email": developer.email,
            "password": password,
            "scopes": ["read_spl"],
            "resources": {"report": [2]},
        },
    )

    assert response.status_code == 201, response.get_json()
    assert response.get_json()["resources"] == {"report": [2]}
    with test_client.application.app_context():
        assert ApiToken.query.one().restriction("report") == frozenset({2})


def test_the_json_endpoint_refuses_what_the_owner_cannot_reach(
    test_client, developer, password, reports
):
    response = test_client.post(
        "/api/v1/auth/tokens",
        json={
            "email": developer.email,
            "password": password,
            "scopes": ["read_spl"],
            "resources": {"report": [9]},
        },
    )

    assert response.status_code == 400
    assert response.get_json()["code"] == "invalid_request"


def test_a_token_limited_to_nothing_says_so(test_client, developer, password):
    response = test_client.post(
        "/api/v1/auth/tokens",
        json={"email": developer.email, "password": password, "scopes": ["read_spl"]},
    )

    assert response.get_json()["resources"] == {}


def _sign_in(test_client, developer, password):
    test_client.post("/login", data={"email": developer.email, "password": password})


def test_the_form_offers_the_choices_and_the_list_shows_them(
    test_client, developer, password, reports
):
    _sign_in(test_client, developer, password)

    form = test_client.get("/developer/tokens/new")
    assert b"data-token-resources" in form.data and b"Census" in form.data

    created = test_client.post(
        "/developer/tokens/new",
        data={
            "name": "census only",
            "scopes": ["read_spl"],
            "resources": ["report:2"],
            "ttl_days": "30",
        },
    )
    assert created.status_code == 200
    assert b"Census" in created.data

    listed = test_client.get("/developer/tokens")
    assert b"Census" in listed.data


def test_a_product_with_nothing_to_limit_shows_no_field(
    test_client, developer, password
):
    _sign_in(test_client, developer, password)

    form = test_client.get("/developer/tokens/new")

    assert b"data-token-resources" not in form.data
