"""What a token can be limited to (resources.py, AP-4): the kinds features
register, the restriction a caller asks for, checked against what its owner
may limit a token to, and whether a token reaches a resource."""

from types import SimpleNamespace

import pytest

from splent_io.splent_feature_apikeys import resources
from splent_io.splent_feature_apikeys.models import ApiToken, ApiTokenResource
from splent_io.splent_feature_apikeys.resources import (
    clean_resources,
    form_choices,
    register_api_resource,
    token_allows,
)

OWNER = SimpleNamespace(id=7)


@pytest.fixture
def reports():
    saved = dict(resources._kinds)
    register_api_resource(
        "report",
        "Reports",
        choices=lambda user: [(1, "First"), (2, "Second")] if user.id == 7 else [],
    )
    yield
    resources._kinds.clear()
    resources._kinds.update(saved)


def _limited_to(*ids, kind="report"):
    token = ApiToken(scopes="read_spl")
    token.resources = [ApiTokenResource(kind=kind, resource_id=i) for i in ids]
    return token


def test_a_restriction_is_checked_against_the_owners_choices(reports):
    assert clean_resources(OWNER, {"report": [2, "1", 2]}) == {"report": [2, 1]}
    assert clean_resources(OWNER, ["report:1"]) == {"report": [1]}
    assert clean_resources(OWNER, None) == {}


@pytest.mark.parametrize(
    "asked",
    [
        {"report": [3]},
        {"invoice": [1]},
        {"report": ["x"]},
        {"report": [True]},
        {"report": 1},
        "report:1",
    ],
)
def test_a_restriction_to_what_the_owner_cannot_reach_is_refused(reports, asked):
    with pytest.raises(ValueError):
        clean_resources(OWNER, asked)


def test_a_token_reaches_what_it_is_limited_to_alone(reports):
    limited = _limited_to(1)

    assert token_allows(limited, "report", 1)
    assert not token_allows(limited, "report", 2)
    assert token_allows(limited, "report", 2, 1)  # one of its ids counts


def test_a_token_limited_to_nothing_reaches_everything(reports):
    assert token_allows(ApiToken(scopes="read_spl"), "report", 2)
    assert token_allows(_limited_to(1, kind="invoice"), "report", 2)
    assert token_allows(None, "report", 2)


def test_the_form_lists_the_owners_choices_by_kind(reports):
    assert form_choices(OWNER) == [
        ("report:1", "First", "Reports"),
        ("report:2", "Second", "Reports"),
    ]


def test_a_kind_is_one_short_word():
    for kind in ("", "Report", "two words", "x" * 33):
        with pytest.raises(ValueError):
            register_api_resource(kind, choices=lambda user: [])
