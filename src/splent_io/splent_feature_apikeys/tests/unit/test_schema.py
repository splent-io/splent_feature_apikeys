"""[tool.splent.config_schema] says what config.py says.

The schema is what product:validate checks a product's value against and
what the framework resolves at boot, so every key of [tool.splent.config]
is in it and its defaults are the ones inject_config falls back to.
"""

import tomllib
from pathlib import Path

import pytest
from flask import Flask

from splent_io.splent_feature_apikeys.config import inject_config

schema = pytest.importorskip("splent_framework.params.schema")

PYPROJECT = Path(__file__).resolve().parents[5] / "pyproject.toml"


@pytest.fixture
def data():
    if not PYPROJECT.is_file():
        pytest.skip("an installed package ships no pyproject.toml")
    with open(PYPROJECT, "rb") as handle:
        return tomllib.load(handle)


@pytest.fixture
def declared(data):
    return schema.read_pyproject("splent_feature_apikeys", data)


def test_the_schema_can_be_used(declared):
    assert declared.errors == []


def test_every_setting_is_declared(declared, data):
    assert set(declared.params) == set(data["tool"]["splent"]["config"])


def test_the_defaults_are_the_ones_inject_config_keeps(declared, monkeypatch):
    for key in declared.params:
        monkeypatch.delenv(key, raising=False)
    app = Flask(__name__)
    inject_config(app)
    for key, param in declared.params.items():
        assert param.default == app.config[key], key


def test_a_default_life_the_service_refuses_is_refused(declared):
    """Creating a token refuses a life outside 1 to MAX_TTL_DAYS, so a
    default outside it would fail every token issued without one."""
    from splent_io.splent_feature_apikeys.services import MAX_TTL_DAYS

    param = declared.params["APIKEYS_DEFAULT_TTL_DAYS"]
    assert (param.min, param.max) == (1, MAX_TTL_DAYS)


def test_a_header_alias_is_a_header_name(declared):
    param = declared.params["APIKEYS_HEADER_ALIASES"]
    assert param.convert("X-API-Key") == ["X-API-Key"]
    with pytest.raises(schema.ParamError, match="got 'X-API-Key:'"):
        param.convert(["X-API-Key:"])


def test_the_longest_life_is_capped_where_the_service_caps_it(declared):
    """APIKEYS_MAX_TTL_DAYS can lower MAX_TTL_DAYS, never raise it."""
    from splent_io.splent_feature_apikeys.services import MAX_TTL_DAYS

    param = declared.params["APIKEYS_MAX_TTL_DAYS"]
    assert (param.min, param.max) == (1, MAX_TTL_DAYS)


def test_what_revokes_tokens_is_named_by_the_codes_the_tokens_keep(declared):
    from splent_io.splent_feature_apikeys.signals import REVOKE_ON_DEFAULT

    param = declared.params["APIKEYS_REVOKE_ON"]
    assert set(param.choices) == set(REVOKE_ON_DEFAULT)
    with pytest.raises(schema.ParamError):
        param.convert(["email_changed"])


def test_the_notice_thresholds_are_whole_days(declared):
    param = declared.params["APIKEYS_EXPIRY_NOTICE_DAYS"]
    assert param.convert("30,7") == [30, 7]
    with pytest.raises(schema.ParamError):
        param.convert(["soon"])
