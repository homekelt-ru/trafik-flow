from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from trafik_flow.config import (
    AppConfig,
    AuthProtocol,
    ConfigError,
    DatabaseSettings,
    DeviceConfig,
    InterfaceFilterConfig,
    PrivProtocol,
    RetentionSettings,
    SecurityLevel,
    load_config,
)

BASE_DEVICE: dict[str, Any] = {
    "name": "router-1",
    "host": "192.0.2.1",
    "snmp": {"version": "v2c", "community": "${COMMUNITY}"},
}


def write_yaml(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "collector.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def test_load_config_with_env_interpolation(tmp_path: Path) -> None:
    path = write_yaml(
        tmp_path,
        """
poll_interval_seconds: 30
timeout_seconds: 2
retries: 1
max_concurrent_devices: 4
devices:
  - name: mikrotik-edge
    host: 192.0.2.10
    snmp:
      version: v2c
      community: ${MIKROTIK_COMMUNITY}
    interfaces:
      include: ['^(ether|sfp)']
      exclude: ['mgmt']
""",
    )

    config = load_config(path, {"MIKROTIK_COMMUNITY": "s3cr3t-community"})

    assert config.poll_interval_seconds == 30
    assert config.max_concurrent_devices == 4
    device = config.devices[0]
    assert device.name == "mikrotik-edge"
    assert device.port == 161
    assert device.snmp.version == "v2c"
    assert device.snmp.community == "s3cr3t-community"
    assert config.poll_interval_for(device) == 30
    assert config.timeout_for(device) == 2
    assert config.retries_for(device) == 1
    assert device.interfaces.matches("ether1")
    assert device.interfaces.matches("SFP-SFP1", description="uplink")
    assert not device.interfaces.matches("ether1-mgmt")
    assert not device.interfaces.matches("wlan1")


def test_device_custom_snmp_port(tmp_path: Path) -> None:
    path = write_yaml(
        tmp_path,
        """
devices:
  - name: mikrotik-custom-port
    host: 192.0.2.10
    port: 1161
    snmp: {version: v2c, community: c}
  - name: cisco-default-port
    host: 192.0.2.20
    snmp: {version: v2c, community: c}
""",
    )
    config = load_config(path, {})
    assert config.devices[0].port == 1161
    assert config.devices[1].port == 161


def test_load_v3_auth_priv_and_protocol_aliases(tmp_path: Path) -> None:
    path = write_yaml(
        tmp_path,
        """
devices:
  - name: cisco-core
    host: core.example.com
    poll_interval_seconds: 15
    timeout_seconds: 1.5
    retries: 0
    snmp:
      version: v3
      username: monitor
      security_level: authpriv
      auth_protocol: sha-256
      auth_password: ${AUTH_PASSWORD}
      priv_protocol: aes
      priv_password: ${PRIV_PASSWORD}
""",
    )
    env = {"AUTH_PASSWORD": "auth-pass-123", "PRIV_PASSWORD": "priv-pass-456"}

    config = load_config(path, env)
    device = config.devices[0]

    assert device.poll_interval_seconds == 15
    assert config.poll_interval_for(device) == 15
    assert config.timeout_for(device) == 1.5
    assert config.retries_for(device) == 0
    snmp = device.snmp
    assert snmp.version == "v3"
    assert snmp.security_level is SecurityLevel.AUTH_PRIV
    assert snmp.auth_protocol is AuthProtocol.SHA256
    assert snmp.priv_protocol is PrivProtocol.AES128
    assert snmp.auth_password == "auth-pass-123"
    assert snmp.priv_password == "priv-pass-456"


@pytest.mark.parametrize(
    ("security_level", "extra", "message"),
    [
        ("authPriv", {}, "priv_protocol"),
        ("authNoPriv", {"priv_protocol": "AES128", "priv_password": "priv-pass-123"}, "нельзя"),
        (
            "noAuthNoPriv",
            {"auth_protocol": "SHA", "auth_password": "auth-pass-123"},
            "нельзя",
        ),
        ("authPriv", {"priv_protocol": "AES128", "priv_password": "short"}, "8"),
        ("authNoPriv", {"auth_password": "short"}, "8"),
    ],
)
def test_v3_security_level_validation(
    tmp_path: Path, security_level: str, extra: dict[str, str], message: str
) -> None:
    snmp: dict[str, Any] = {
        "version": "v3",
        "username": "monitor",
        "security_level": security_level,
        "auth_protocol": "SHA256",
    }
    if security_level != "noAuthNoPriv":
        snmp["auth_password"] = "auth-pass-123"
    snmp.update(extra)
    path = write_yaml(
        tmp_path,
        "devices:\n  - name: cisco\n    host: 192.0.2.2\n    snmp: " + repr(snmp).replace("'", '"') + "\n",
    )

    with pytest.raises(ConfigError) as exc_info:
        load_config(path, {})

    message_text = str(exc_info.value)
    assert message in message_text
    # Секреты не должны попадать в текст ошибки.
    assert "auth-pass-123" not in message_text
    assert "priv-pass-123" not in message_text


def test_missing_env_variable_is_reported_without_secret(tmp_path: Path) -> None:
    path = write_yaml(
        tmp_path,
        """
devices:
  - name: router
    host: 192.0.2.1
    snmp:
      version: v2c
      community: ${MISSING_COMMUNITY}
""",
    )
    with pytest.raises(ConfigError) as exc_info:
        load_config(path, {})
    assert "MISSING_COMMUNITY" in str(exc_info.value)


def test_literal_secret_not_leaked_in_validation_error(tmp_path: Path) -> None:
    path = write_yaml(
        tmp_path,
        """
devices:
  - name: router
    host: 192.0.2.1
    snmp:
      version: v2c
      community: ""
""",
    )
    with pytest.raises(ConfigError) as exc_info:
        load_config(path, {})
    assert "community" in str(exc_info.value)


def test_duplicate_device_names_rejected(tmp_path: Path) -> None:
    path = write_yaml(
        tmp_path,
        """
devices:
  - name: same
    host: 192.0.2.1
    snmp: {version: v2c, community: c1}
  - name: same
    host: 192.0.2.2
    snmp: {version: v2c, community: c2}
""",
    )
    with pytest.raises(ConfigError, match="уникальны"):
        load_config(path, {})


def test_invalid_regex_rejected(tmp_path: Path) -> None:
    path = write_yaml(
        tmp_path,
        """
devices:
  - name: router
    host: 192.0.2.1
    snmp: {version: v2c, community: c}
    interfaces:
      include: ['[']
""",
    )
    with pytest.raises(ConfigError, match="регулярное выражение"):
        load_config(path, {})


def test_extra_fields_rejected(tmp_path: Path) -> None:
    path = write_yaml(
        tmp_path,
        """
devices:
  - name: router
    host: 192.0.2.1
    unknown_option: true
    snmp: {version: v2c, community: c}
""",
    )
    with pytest.raises(ConfigError, match="unknown_option"):
        load_config(path, {})


def test_unsupported_snmp_version_rejected(tmp_path: Path) -> None:
    path = write_yaml(
        tmp_path,
        """
devices:
  - name: router
    host: 192.0.2.1
    snmp: {version: v1, community: c}
""",
    )
    with pytest.raises(ConfigError) as exc_info:
        load_config(path, {})
    assert "snmp" in str(exc_info.value)


def test_wrong_types_in_security_level_are_config_errors(tmp_path: Path) -> None:
    path = write_yaml(
        tmp_path,
        """
devices:
  - name: router
    host: 192.0.2.1
    snmp:
      version: v3
      username: u
      security_level: 123
      auth_protocol: SHA
      auth_password: auth-pass-123
""",
    )
    with pytest.raises(ConfigError, match="security_level"):
        load_config(path, {})


def test_empty_and_no_devices_config(tmp_path: Path) -> None:
    assert load_config(write_yaml(tmp_path, ""), {}).devices == []
    config = load_config(write_yaml(tmp_path, "poll_interval_seconds: 10\n"), {})
    assert config.devices == []
    assert config.max_concurrent_devices == 10
    assert config.timeout_seconds == 3
    assert config.retries == 2


def test_missing_file_and_broken_yaml(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="не удалось прочитать"):
        load_config(tmp_path / "nope.yaml", {})
    path = write_yaml(tmp_path, "devices: [\n")
    with pytest.raises(ConfigError, match="ошибка YAML"):
        load_config(path, {})


def test_non_mapping_root_rejected(tmp_path: Path) -> None:
    path = write_yaml(tmp_path, "- just\n- a list\n")
    with pytest.raises(ConfigError, match="YAML-объектом"):
        load_config(path, {})


def test_interface_filter_matches_description_and_alias() -> None:
    filt = InterfaceFilterConfig(include=[r"uplink"], exclude=[r"temp"])
    assert filt.matches("GigabitEthernet0/1", description="UPLINK to core")
    assert filt.matches("Gi0/2", alias="Uplink backup")
    assert not filt.matches("Gi0/3", alias="Uplink temp")
    assert not filt.matches("Gi0/4", description="access")
    assert InterfaceFilterConfig().matches("anything", "", "")


def test_device_defaults_and_host_validation() -> None:
    device = DeviceConfig.model_validate(BASE_DEVICE | {"snmp": {"version": "v2c", "community": "c"}})
    assert device.host == "192.0.2.1"
    with pytest.raises(Exception):
        DeviceConfig.model_validate(BASE_DEVICE | {"host": "http://192.0.2.1"})
    with pytest.raises(Exception):
        DeviceConfig.model_validate(BASE_DEVICE | {"host": "bad host"})


def test_database_settings_from_env() -> None:
    settings = DatabaseSettings.from_env(
        {
            "DB_HOST": "db.internal",
            "DB_PORT": "6543",
            "DB_NAME": "metrics",
            "DB_USER": "collector",
            "DB_PASSWORD": "super-secret",
        }
    )
    assert settings.host == "db.internal"
    assert settings.port == 6543
    assert settings.connect_kwargs()["dbname"] == "metrics"
    assert "super-secret" not in repr(settings)

    with pytest.raises(ConfigError, match="DB_PASSWORD"):
        DatabaseSettings.from_env({})
    with pytest.raises(ConfigError, match="DB_PORT"):
        DatabaseSettings.from_env({"DB_PASSWORD": "x", "DB_PORT": "abc"})
    with pytest.raises(ConfigError, match="DB_PORT"):
        DatabaseSettings.from_env({"DB_PASSWORD": "x", "DB_PORT": "70000"})


def test_retention_settings_from_env() -> None:
    assert RetentionSettings.from_env({}) == RetentionSettings(30, 730, 7)
    assert RetentionSettings.from_env(
        {
            "RAW_RETENTION_DAYS": "14",
            "HOURLY_RETENTION_DAYS": "365",
            "COMPRESSION_AFTER_DAYS": "3",
        }
    ) == RetentionSettings(14, 365, 3)
    with pytest.raises(ConfigError, match="RAW_RETENTION_DAYS"):
        RetentionSettings.from_env({"RAW_RETENTION_DAYS": "0"})
    with pytest.raises(ConfigError, match="HOURLY_RETENTION_DAYS"):
        RetentionSettings.from_env({"HOURLY_RETENTION_DAYS": "abc"})


def test_app_config_poll_interval_override() -> None:
    config = AppConfig.model_validate(
        {
            "poll_interval_seconds": 60,
            "devices": [
                BASE_DEVICE | {"snmp": {"version": "v2c", "community": "c"}},
                BASE_DEVICE
                | {
                    "name": "router-2",
                    "poll_interval_seconds": 20,
                    "snmp": {"version": "v2c", "community": "c"},
                },
            ],
        }
    )
    assert config.poll_interval_for(config.devices[0]) == 60
    assert config.poll_interval_for(config.devices[1]) == 20
