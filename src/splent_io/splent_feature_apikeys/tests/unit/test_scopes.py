"""
Unit tests for the scope registry and the two settings that narrow it.

The registry is what features fill from init_feature; APIKEYS_SCOPES and
APIKEYS_DEFAULT_SCOPES are what a product decides. Every reader (the form,
the JSON endpoint, mint) goes through these functions, so they are tested
here once with no database and no HTTP.
"""

from unittest.mock import MagicMock

import pytest

from splent_io.splent_feature_apikeys.scopes import (
    clean_scopes,
    default_scopes,
    is_alias,
    offered_scopes,
    register_api_scope,
    registered_scopes,
    scope_choices,
    scope_label,
    scope_writes,
    writing_scopes,
)
from splent_io.splent_feature_apikeys.services import (
    MAX_SCOPES_LENGTH,
    ApiTokenService,
)

pytestmark = pytest.mark.usefixtures("app_ctx")


def make_service():
    service = ApiTokenService()
    service.repository = MagicMock()
    service.repository.count_usable_for_user.return_value = 0
    return service


@pytest.fixture
def offer_everything(test_app, monkeypatch):
    """No product setting: every registered scope is offered."""
    monkeypatch.setitem(test_app.config, "APIKEYS_SCOPES", [])


# ── what this feature registers itself ───────────────────────────────


def test_the_command_line_scopes_are_registered_by_the_feature():
    assert {"read_spl", "write_spl"} <= set(registered_scopes())


def test_the_command_line_scopes_keep_their_labels():
    assert str(scope_label("write_spl")) == "Publish product lines and their releases"


# ── registering ──────────────────────────────────────────────────────


def test_a_registered_scope_is_offered_with_its_label(
    isolated_scopes, offer_everything
):
    register_api_scope("read_reports", "Read the reports")

    assert "read_reports" in offered_scopes()
    assert ("read_reports", "Read the reports") in scope_choices()


def test_scopes_are_listed_in_registration_order(isolated_scopes, offer_everything):
    isolated_scopes._scopes.clear()
    register_api_scope("b_scope")
    register_api_scope("a_scope")

    assert registered_scopes() == ["b_scope", "a_scope"]


def test_a_lower_order_is_listed_first(isolated_scopes, offer_everything):
    isolated_scopes._scopes.clear()
    register_api_scope("later")
    register_api_scope("sooner", order=10)

    assert registered_scopes() == ["sooner", "later"]


def test_registering_again_replaces_the_label_and_keeps_the_place(
    isolated_scopes, offer_everything
):
    isolated_scopes._scopes.clear()
    register_api_scope("first", "Old label")
    register_api_scope("second")
    register_api_scope("first", "New label")

    assert registered_scopes() == ["first", "second"]
    assert scope_label("first") == "New label"


def test_a_scope_without_a_label_is_shown_by_its_name(isolated_scopes):
    register_api_scope("bare_scope")
    assert scope_label("bare_scope") == "bare_scope"


@pytest.mark.parametrize("name", ["", "read,write", "two words", " padded", None])
def test_a_name_that_would_break_the_stored_list_is_refused(isolated_scopes, name):
    with pytest.raises(ValueError):
        register_api_scope(name, "Label")


# ── what a product offers ────────────────────────────────────────────


def test_without_a_setting_every_registered_scope_is_offered(
    isolated_scopes, offer_everything
):
    register_api_scope("read_reports")

    # An alias (version 2's read_dataset) is offered as what it stands for.
    assert offered_scopes() == [
        name for name in registered_scopes() if not is_alias(name)
    ]
    assert "read_reports" in offered_scopes()


def test_the_setting_offers_only_the_scopes_it_names(
    test_app, monkeypatch, isolated_scopes
):
    register_api_scope("read_reports")
    register_api_scope("write_reports")
    monkeypatch.setitem(test_app.config, "APIKEYS_SCOPES", ["write_reports"])

    assert offered_scopes() == ["write_reports"]
    assert [name for name, _label in scope_choices()] == ["write_reports"]


def test_the_command_line_scopes_go_when_the_product_names_others(
    test_app, monkeypatch, isolated_scopes
):
    register_api_scope("read_reports")
    monkeypatch.setitem(test_app.config, "APIKEYS_SCOPES", ["read_reports"])

    assert "read_spl" not in offered_scopes()
    assert clean_scopes(["read_spl", "read_reports"]) == ["read_reports"]


def test_a_name_no_feature_registered_is_not_offered(test_app, monkeypatch):
    monkeypatch.setitem(test_app.config, "APIKEYS_SCOPES", ["read_spl", "ghost"])

    assert offered_scopes() == ["read_spl"]


def test_a_setting_written_as_one_comma_separated_string_is_read(test_app, monkeypatch):
    monkeypatch.setitem(test_app.config, "APIKEYS_SCOPES", "write_spl, read_spl")

    assert offered_scopes() == ["read_spl", "write_spl"]


# ── what a caller gets when it does not choose ───────────────────────


def test_without_a_setting_the_default_is_everything_offered():
    assert default_scopes() == ["read_spl", "write_spl"]


def test_the_default_setting_narrows_what_is_granted(test_app, monkeypatch):
    monkeypatch.setitem(test_app.config, "APIKEYS_DEFAULT_SCOPES", ["read_spl"])

    assert default_scopes() == ["read_spl"]


def test_a_default_that_is_not_offered_is_never_granted(test_app, monkeypatch):
    monkeypatch.setitem(test_app.config, "APIKEYS_SCOPES", ["read_spl"])
    monkeypatch.setitem(
        test_app.config, "APIKEYS_DEFAULT_SCOPES", ["read_spl", "write_spl"]
    )

    assert default_scopes() == ["read_spl"]


# ── scopes registered with default=False ─────────────────────────────


@pytest.fixture
def reports_scopes(isolated_scopes, offer_everything):
    """A read scope that is a default and a write scope that is not."""
    register_api_scope("read_reports", "Read the reports")
    register_api_scope("write_reports", "Publish reports", default=False)


def test_a_scope_registered_without_default_is_offered(reports_scopes):
    assert {"read_reports", "write_reports"} <= set(offered_scopes())
    assert ("write_reports", "Publish reports") in scope_choices()


def test_a_scope_registered_without_default_is_never_an_implicit_default(
    reports_scopes,
):
    defaults = default_scopes()

    assert "write_reports" not in defaults
    assert "read_reports" in defaults


def test_the_default_setting_can_name_a_scope_registered_without_default(
    test_app, monkeypatch, reports_scopes
):
    monkeypatch.setitem(
        test_app.config, "APIKEYS_DEFAULT_SCOPES", ["read_reports", "write_reports"]
    )

    assert default_scopes() == ["read_reports", "write_reports"]


def test_registering_again_replaces_the_default(isolated_scopes, offer_everything):
    register_api_scope("write_reports", "Publish reports", default=False)
    register_api_scope("write_reports", "Publish reports")

    assert "write_reports" in default_scopes()


def test_default_is_only_accepted_by_name(isolated_scopes):
    with pytest.raises(TypeError):
        register_api_scope("write_reports", "Publish reports", 100, False)


def test_mint_without_scopes_leaves_out_a_scope_registered_without_default(
    reports_scopes,
):
    service = make_service()

    service.mint(MagicMock(id=7), "laptop", None, 30)

    granted = service.repository.create.call_args.kwargs["scopes"].split(",")
    assert "read_reports" in granted
    assert "write_reports" not in granted


def test_mint_grants_a_scope_registered_without_default_when_asked(reports_scopes):
    service = make_service()

    service.mint(MagicMock(id=7), "laptop", ["write_reports"], 30)

    assert service.repository.create.call_args.kwargs["scopes"] == "write_reports"


def test_mint_without_scopes_is_refused_when_no_scope_is_a_default(
    isolated_scopes, offer_everything
):
    isolated_scopes._scopes.clear()
    register_api_scope("write_reports", "Publish reports", default=False)
    service = make_service()

    with pytest.raises(ValueError, match="none by default"):
        service.mint(MagicMock(id=7), "laptop", None, 30)
    service.repository.create.assert_not_called()


# ── minting reads the same answers ───────────────────────────────────


def test_mint_without_scopes_grants_the_configured_default(test_app, monkeypatch):
    monkeypatch.setitem(test_app.config, "APIKEYS_DEFAULT_SCOPES", ["write_spl"])
    service = make_service()

    service.mint(MagicMock(id=7), "laptop", None, 30)

    assert service.repository.create.call_args.kwargs["scopes"] == "write_spl"


def test_mint_grants_a_scope_another_feature_registered(
    isolated_scopes, offer_everything
):
    register_api_scope("read_reports", "Read the reports")
    service = make_service()

    service.mint(MagicMock(id=7), "laptop", ["read_reports"], 30)

    assert service.repository.create.call_args.kwargs["scopes"] == "read_reports"


def test_mint_refuses_a_registered_scope_the_product_does_not_offer(
    isolated_scopes,
):
    register_api_scope("read_reports")
    service = make_service()

    with pytest.raises(ValueError):
        service.mint(MagicMock(id=7), "laptop", ["read_reports"], 30)
    service.repository.create.assert_not_called()


def test_mint_refuses_more_scopes_than_the_column_holds(
    isolated_scopes, offer_everything
):
    names = [f"scope_{index:03d}_{'x' * 20}" for index in range(12)]
    for name in names:
        register_api_scope(name)
    assert len(",".join(names)) > MAX_SCOPES_LENGTH
    service = make_service()

    with pytest.raises(ValueError):
        service.mint(MagicMock(id=7), "laptop", names, 30)
    service.repository.create.assert_not_called()


def test_a_misconfigured_setting_is_logged_once(test_app, monkeypatch, caplog):
    monkeypatch.setitem(test_app.config, "APIKEYS_SCOPES", ["read_spl", "phantom"])
    monkeypatch.setattr("splent_io.splent_feature_apikeys.scopes._warned", set())

    with caplog.at_level("WARNING", logger="splent_io.splent_feature_apikeys.scopes"):
        offered_scopes()
        offered_scopes()

    warnings = [r for r in caplog.records if "phantom" in r.getMessage()]
    assert len(warnings) == 1
    assert "APIKEYS_SCOPES" in warnings[0].getMessage()


# ── Which scopes write ───────────────────────────────────────────────────────


def test_a_scope_that_is_no_default_writes(isolated_scopes):
    register_api_scope("read_reports", "Read")
    register_api_scope("write_reports", "Publish", default=False)

    assert scope_writes("read_reports") is False
    assert scope_writes("write_reports") is True


def test_a_default_scope_can_say_it_writes(isolated_scopes):
    register_api_scope("publish_reports", "Publish", writes=True)

    assert scope_writes("publish_reports") is True


def test_the_command_line_s_publishing_scope_writes():
    assert scope_writes("write_spl") is True
    assert scope_writes("read_spl") is False


def test_an_unknown_scope_is_taken_to_write():
    assert scope_writes("nobody_registered_this") is True
    assert writing_scopes(["read_spl", "nobody_registered_this", "write_spl"]) == [
        "nobody_registered_this",
        "write_spl",
    ]


# ── Aliases ──────────────────────────────────────────────────────────────────
#
# The name an older API gave what a feature now splits into finer scopes
# (version 2.12's read_dataset and write_dataset, dataset_api's datasets:*).


@pytest.fixture
def split_reports(isolated_scopes, offer_everything):
    register_api_scope("reports:read", "Read reports")
    register_api_scope("reports:write", "Write reports", default=False)
    register_api_scope("reports:publish", "Publish reports", default=False)
    register_api_scope("read_reports", "Read (old)", alias_of=["reports:read"])
    register_api_scope(
        "write_reports", "Write (old)", alias_of=["reports:write", "reports:publish"]
    )
    return isolated_scopes


def test_a_token_with_an_alias_has_what_it_stands_for(split_reports):
    from splent_io.splent_feature_apikeys.models import ApiToken

    token = ApiToken(scopes="read_reports,write_reports")

    assert token.has_scope("reports:publish")
    assert token.has_scope("reports:read")
    assert token.has_scope("write_reports")
    assert not ApiToken(scopes="read_reports").has_scope("reports:write")


def test_an_alias_is_never_offered_on_its_own(split_reports):
    assert "read_reports" not in offered_scopes()
    assert "reports:read" in offered_scopes()
    assert "read_reports" in registered_scopes()
    assert ("read_reports", "Read (old)") not in scope_choices()


def test_asking_for_an_alias_asks_for_what_it_stands_for(split_reports):
    assert clean_scopes(["write_reports"]) == ["reports:write", "reports:publish"]


def test_a_setting_that_names_an_alias_names_what_it_stands_for(
    split_reports, test_app, monkeypatch
):
    monkeypatch.setitem(
        test_app.config, "APIKEYS_SCOPES", ["read_reports", "write_reports"]
    )
    monkeypatch.setitem(test_app.config, "APIKEYS_DEFAULT_SCOPES", ["read_reports"])

    assert offered_scopes() == ["reports:read", "reports:write", "reports:publish"]
    assert default_scopes() == ["reports:read"]


def test_an_alias_writes_when_what_it_stands_for_does(split_reports):
    assert scope_writes("write_reports") is True
    assert scope_writes("read_reports") is False


def test_mint_never_stores_an_alias(split_reports):
    from types import SimpleNamespace

    service = make_service()
    service.repository.create.side_effect = (
        lambda commit=True, **fields: SimpleNamespace(**fields)
    )

    row, _plaintext = service.mint(
        SimpleNamespace(id=1), "old client", ["read_reports"], 30
    )

    assert row.scopes == "reports:read"


@pytest.mark.parametrize("alias_of", [[], ["read_itself"]])
def test_an_alias_stands_for_something_else(isolated_scopes, alias_of):
    with pytest.raises(ValueError):
        register_api_scope("read_itself", alias_of=alias_of)
