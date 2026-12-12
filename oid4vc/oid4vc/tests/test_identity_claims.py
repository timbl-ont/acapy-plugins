"""Required identity claims: parsing, merging and checking."""

import pytest
from acapy_agent.config.settings import Settings

from oid4vc.config import Config, ConfigError
from oid4vc.identity_claims import (
    merge_required_identity_claims,
    unmet_identity_claims,
    with_required_identity_claims,
)


@pytest.mark.parametrize(
    "plugin, tenant, merged",
    [
        (None, None, {}),
        ({"email": None}, None, {"email": None}),
        (None, {"email": None}, {"email": None}),
        # Every claim of either is required.
        ({"email": None}, {"national_id": None}, {"email": None, "national_id": None}),
        # The tenant may fix a value the plugin leaves open.
        ({"email_verified": None}, {"email_verified": True}, {"email_verified": True}),
        # A value the plugin fixes wins.
        ({"email_verified": True}, {"email_verified": None}, {"email_verified": True}),
        ({"email_verified": True}, {"email_verified": False}, {"email_verified": True}),
    ],
)
def test_merge(plugin, tenant, merged):
    assert merge_required_identity_claims(plugin, tenant) == merged


REQUIRED = {"email": None, "email_verified": True}


@pytest.mark.parametrize(
    "expected, unmet",
    [
        ({"email": "a@example.org", "email_verified": True}, []),
        ({"email": "a@example.org"}, ["email_verified=true"]),
        ({"email": "a@example.org", "email_verified": False}, ["email_verified=true"]),
        ({"email_verified": True}, ["email"]),
        ({"email": None, "email_verified": True}, ["email"]),
        (None, ["email", "email_verified=true"]),
    ],
)
def test_unmet(expected, unmet):
    assert unmet_identity_claims(expected, REQUIRED) == unmet


def test_with_required_adds_fixed_values():
    assert with_required_identity_claims({"email": "a@example.org"}, REQUIRED) == {
        "email": "a@example.org",
        "email_verified": True,
    }


@pytest.mark.parametrize(
    "expected, reason",
    [
        ({"email_verified": True}, "email"),
        ({"email": "a@example.org", "email_verified": False}, "email_verified=true"),
    ],
)
def test_with_required_rejects(expected, reason):
    with pytest.raises(ValueError, match=reason):
        with_required_identity_claims(expected, REQUIRED)


def _config(settings, **plugin):
    settings = {**settings}
    settings["plugin_config"] = {
        "oid4vci": {**settings["plugin_config"]["oid4vci"], **plugin}
    }
    return Config.from_settings(Settings(settings))


def test_config_unset(settings):
    assert _config(settings).required_identity_claims is None


@pytest.mark.parametrize(
    "value",
    ['{"email": null, "email_verified": true}', {"email": None, "email_verified": True}],
)
def test_config_plugin_value(settings, value):
    config = _config(settings, required_identity_claims=value)
    assert config.required_identity_claims == {"email": None, "email_verified": True}


def test_config_env(settings, monkeypatch):
    monkeypatch.setenv("OID4VCI_REQUIRED_IDENTITY_CLAIMS", '{"national_id": null}')
    assert _config(settings).required_identity_claims == {"national_id": None}


@pytest.mark.parametrize("value", ["not json", '["email"]', '{"": null}'])
def test_config_invalid(settings, value):
    with pytest.raises(ConfigError, match="required_identity_claims"):
        _config(settings, required_identity_claims=value)
