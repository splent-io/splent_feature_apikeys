"""APIKEYS_REQUIRED_IDENTITY: an account links a provider to create a token, and
the tokens it holds keep working."""

import pytest

from splent_io.splent_feature_apikeys import routes, services

DEVELOPER_EMAIL = "developer@example.com"
DEVELOPER_PASSWORD = "correct horse battery"

TOKENS_URL = "/api/v1/auth/tokens"
CREDENTIALS = {"email": DEVELOPER_EMAIL, "password": DEVELOPER_PASSWORD}


@pytest.fixture
def orcid_required(test_app, monkeypatch):
    monkeypatch.setitem(test_app.config, "APIKEYS_REQUIRED_IDENTITY", "orcid")


class _Identities:
    linked = None

    def identity_of(self, user_id, provider):
        return self.linked


@pytest.fixture
def identities(monkeypatch):
    fake = _Identities()
    monkeypatch.setattr(services, "service_proxy", lambda name: fake)
    return fake


def test_off_by_default_any_account_gets_one(test_client, developer):
    assert test_client.post(TOKENS_URL, json=CREDENTIALS).status_code in (200, 201)


def test_the_api_says_what_to_link(test_client, developer, orcid_required, identities):
    answer = test_client.post(TOKENS_URL, json=CREDENTIALS)

    assert answer.status_code == 403
    body = answer.get_json()
    assert body["code"] == routes.CODE_IDENTITY_REQUIRED
    assert body["provider"] == "orcid"
    assert "ORCID" in str(body)


def test_a_wrong_password_learns_nothing_of_it(
    test_client, developer, orcid_required, identities
):
    answer = test_client.post(
        TOKENS_URL, json={"email": DEVELOPER_EMAIL, "password": "not it"}
    )

    assert answer.status_code == 401


def test_a_linked_account_gets_one(test_client, developer, orcid_required, identities):
    identities.linked = object()

    assert test_client.post(TOKENS_URL, json=CREDENTIALS).status_code in (200, 201)


def test_the_form_asks_for_it_instead(
    test_client, developer, orcid_required, identities
):
    test_client.post(
        "/login", data={"email": DEVELOPER_EMAIL, "password": DEVELOPER_PASSWORD}
    )

    page = test_client.get("/developer/tokens/new")

    assert page.status_code == 200
    assert b"Link your ORCID account" in page.data
    assert b'name="ttl_days"' not in page.data

    refused = test_client.post("/developer/tokens/new", data={"name": "Laptop"})
    assert b"Link your ORCID account" in refused.data


def test_the_tokens_it_holds_keep_working(
    test_client, developer_token, orcid_required, identities
):
    answer = test_client.get(
        "/api/v1/auth/whoami", headers={"Authorization": f"Bearer {developer_token}"}
    )

    assert answer.status_code == 200


def test_without_the_feature_that_keeps_them_nobody_gets_through(
    test_app, developer, orcid_required, monkeypatch
):
    def missing(name):
        raise KeyError(name)

    monkeypatch.setattr(services, "service_proxy", missing)
    with test_app.app_context():
        assert services.identity_missing(developer) == "orcid"
