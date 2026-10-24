"""The current entry of the Developer section, in the product under test.

The list matches every screen of the blueprint and New API token only its
own, so on the new token screen the longer match wins. The product's hide
and order are set aside, so a product that hides one of these entries does
not decide the outcome.
"""

import pytest
from flask_login import login_user

from splent_framework.db import db
from splent_framework.nav.menu_registry import LAYOUT_MENU_CONFIG, menu_sections
from splent_io.splent_feature_auth.models import User


@pytest.fixture(autouse=True)
def no_product_layout(test_app, monkeypatch):
    monkeypatch.setitem(test_app.config, LAYOUT_MENU_CONFIG, {})


def _developer_section(test_app, user_id, path):
    with test_app.test_request_context(path):
        login_user(db.session.get(User, user_id))
        sections = {s["key"]: s["entries"] for s in menu_sections()}
    return sections["developer"]


def _current(entries):
    return [e["key"] for e in entries if e["active"]]


def test_both_entries_for_a_signed_in_account(test_app, developer):
    keys = [e["key"] for e in _developer_section(test_app, developer.id, "/")]

    assert keys.index("apikeys") < keys.index("apikeys_new")


def test_the_list_is_current_on_the_list(test_app, developer):
    entries = _developer_section(test_app, developer.id, "/developer/tokens")

    assert _current(entries) == ["apikeys"]


def test_the_new_token_entry_is_current_on_its_screen(test_app, developer):
    entries = _developer_section(test_app, developer.id, "/developer/tokens/new")

    assert _current(entries) == ["apikeys_new"]


def test_no_developer_section_for_a_visitor(test_app, test_client):
    with test_app.test_request_context("/"):
        keys = [s["key"] for s in menu_sections()]

    assert "developer" not in keys


def _keys_of(test_app, user_id, section):
    with test_app.test_request_context("/"):
        login_user(db.session.get(User, user_id))
        sections = {s["key"]: s["entries"] for s in menu_sections()}
    return [e["key"] for e in sections.get(section, [])]


def test_the_administrators_page_is_in_the_admin_section_for_them_alone(
    test_app, developer
):
    assert "apikeys_admin" not in _keys_of(test_app, developer.id, "admin")
    with test_app.app_context():
        db.session.get(User, developer.id).role = "admin"
        db.session.commit()
    assert "apikeys_admin" in _keys_of(test_app, developer.id, "admin")
