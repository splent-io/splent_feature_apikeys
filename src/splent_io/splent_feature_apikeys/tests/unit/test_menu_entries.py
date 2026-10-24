"""apikeys' entries in the application shell's menus.

A product hides and orders them by key in [tool.splent.layout.menu], so the
keys, sections and order are pinned here. The registry is emptied for each
test and the product's entries are back when it ends.
"""

import pytest

from splent_framework.nav import menu_registry
from splent_io.splent_feature_apikeys import _register_menus


@pytest.fixture
def registered(monkeypatch):
    monkeypatch.setattr(menu_registry, "_items", {})
    monkeypatch.setattr(menu_registry, "_user_items", {})
    _register_menus()


def test_the_sidebar_entries(registered):
    entries = [
        (i.key, i.section, i.order, i.endpoint, i.icon, i.match)
        for i in menu_registry.get_menu_items()
    ]

    assert entries == [
        ("apikeys", "developer", 20, "apikeys.index", "key", ("apikeys.",)),
        (
            "apikeys_new",
            "developer",
            30,
            "apikeys.new",
            "plus-circle",
            ("apikeys.new",),
        ),
        (
            "apikeys_admin",
            "admin",
            40,
            "apikeys.admin_tokens",
            "key",
            ("apikeys.admin_",),
        ),
    ]


def test_nothing_in_the_user_menu(registered):
    assert menu_registry.get_user_menu_items() == []
