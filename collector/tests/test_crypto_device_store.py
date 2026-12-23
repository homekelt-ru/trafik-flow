from __future__ import annotations

import json

import pytest
from support import TEST_SECRETS_KEY, make_cipher, make_device, stored_from_config
from trafik_flow.config import ConfigError, DeviceConfig
from trafik_flow.crypto import SecretCipher, SecretError
from trafik_flow.device_store import (
    DeviceConfigError,
    config_to_columns,
    stored_to_config,
)

OTHER_KEY = "cd" * 32


def test_cipher_roundtrip_and_randomness() -> None:
    cipher = make_cipher()
    first = cipher.encrypt("community-secret")
    second = cipher.encrypt("community-secret")
    assert first != second
    assert "community-secret" not in first
    assert cipher.decrypt(first) == "community-secret"
    assert cipher.decrypt(second) == "community-secret"


def test_cipher_wrong_key_raises_secret_error() -> None:
    token = make_cipher().encrypt("secret")
    with pytest.raises(SecretError):
        make_cipher(OTHER_KEY).decrypt(token)
    with pytest.raises(SecretError):
        make_cipher().decrypt("garbage")


@pytest.mark.parametrize("value", ["", "   ", "abc", "z" * 64, "a" * 63, "a" * 65])
def test_cipher_invalid_key(value: str) -> None:
    with pytest.raises(ConfigError):
        SecretCipher(value)


def test_cipher_from_env() -> None:
    assert isinstance(SecretCipher.from_env({"SECRETS_KEY": TEST_SECRETS_KEY}), SecretCipher)
    with pytest.raises(ConfigError, match="SECRETS_KEY"):
        SecretCipher.from_env({})


def test_v2c_roundtrip_and_secret_not_plaintext() -> None:
    cipher = make_cipher()
    config = make_device(
        "mikrotik",
        host="192.0.2.10",
        port=1161,
        poll_interval_seconds=30,
        timeout_seconds=2,
        retries=1,
        interfaces={"include": ["^ether"], "exclude": ["mgmt"]},
        snmp={"version": "v2c", "community": "super-secret-community"},
    )
    columns = config_to_columns(config, cipher)
    assert "super-secret-community" not in json.dumps(columns)
    assert columns["community_enc"] and columns["community_enc"] != "super-secret-community"
    assert columns["snmp_version"] == "v2c"
    assert columns["v3_username"] is None

    stored = stored_from_config(cipher, config, device_id=7)
    restored = stored_to_config(stored, cipher)
    assert restored == config
    assert restored.port == 1161
    assert restored.snmp.community == "super-secret-community"


@pytest.mark.parametrize(
    ("level", "extra"),
    [
        ("authPriv", {}),
        ("authNoPriv", {"priv_protocol": None, "priv_password": None}),
        (
            "noAuthNoPriv",
            {
                "auth_protocol": None,
                "auth_password": None,
                "priv_protocol": None,
                "priv_password": None,
            },
        ),
    ],
)
def test_v3_roundtrip_for_security_levels(level: str, extra: dict[str, object]) -> None:
    cipher = make_cipher()
    snmp: dict[str, object] = {
        "version": "v3",
        "username": "monitor",
        "context_name": "ctx",
        "security_level": level,
        "auth_protocol": "SHA256",
        "auth_password": "auth-pass-123",
        "priv_protocol": "AES256",
        "priv_password": "priv-pass-123",
    }
    snmp.update(extra)
    config = make_device("cisco", host="192.0.2.20", snmp=snmp)
    columns = config_to_columns(config, cipher)
    serialized = json.dumps(columns)
    assert "auth-pass-123" not in serialized
    assert "priv-pass-123" not in serialized
    assert columns["community_enc"] is None
    if level == "noAuthNoPriv":
        assert columns["v3_auth_password_enc"] is None
        assert columns["v3_priv_password_enc"] is None
    if level == "authNoPriv":
        assert columns["v3_auth_password_enc"] is not None
        assert columns["v3_priv_password_enc"] is None

    stored = stored_from_config(cipher, config, device_id=2)
    assert stored_to_config(stored, cipher) == config


def test_stored_to_config_errors_are_clear() -> None:
    cipher = make_cipher()
    config = make_device("r1")
    stored = stored_from_config(cipher, config, device_id=1)

    with pytest.raises(DeviceConfigError, match="SNMP-доступ не настроен"):
        stored_to_config(
            stored.__class__(**{**stored.__dict__, "snmp_version": None}), cipher
        )

    with pytest.raises(DeviceConfigError, match="расшифровать"):
        stored_to_config(
            stored.__class__(**{**stored.__dict__, "community_enc": "garbage"}), cipher
        )
    with pytest.raises(DeviceConfigError, match="расшифровать"):
        stored_to_config(stored, make_cipher(OTHER_KEY))


def test_stored_to_config_without_custom_overrides() -> None:
    cipher = make_cipher()
    stored = stored_from_config(cipher, make_device("r1"), device_id=1)
    restored = stored_to_config(stored, cipher)
    assert isinstance(restored, DeviceConfig)
    assert restored.poll_interval_seconds is None
    assert restored.timeout_seconds is None
    assert restored.retries is None
    assert restored.port == 161
