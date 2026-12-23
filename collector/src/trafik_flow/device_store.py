"""Доменные модели устройств, хранящихся в БД, и преобразование в DeviceConfig."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from pydantic import ValidationError

from .config import DeviceConfig
from .crypto import SecretCipher, SecretError


class DeviceConfigError(Exception):
    """Сохранённые настройки устройства нельзя преобразовать в рабочую конфигурацию."""


class DuplicateDeviceError(Exception):
    """Устройство с таким именем уже существует."""


class VersionConflictError(Exception):
    """Устройство было изменено в другой сессии или вкладке."""


class AggregateCleanupError(Exception):
    """Устройство удалено, но не удалось очистить материализованные часовые агрегаты."""


@dataclass(frozen=True)
class StoredDevice:
    id: int
    name: str
    host: str
    port: int
    enabled: bool
    snmp_version: str | None
    community_enc: str | None
    v3_username: str | None
    v3_context_name: str
    v3_security_level: str | None
    v3_auth_protocol: str | None
    v3_auth_password_enc: str | None
    v3_priv_protocol: str | None
    v3_priv_password_enc: str | None
    poll_interval_seconds: float | None
    timeout_seconds: float | None
    retries: int | None
    include_patterns: tuple[str, ...]
    exclude_patterns: tuple[str, ...]
    updated_at: datetime

    @property
    def configured(self) -> bool:
        return self.snmp_version in ("v2c", "v3")


@dataclass(frozen=True)
class DeviceStatus:
    last_attempt_at: datetime | None = None
    last_success_at: datetime | None = None
    last_error: str | None = None
    last_duration_ms: int | None = None


def _decrypt_optional(cipher: SecretCipher, token: str | None, label: str) -> str | None:
    if not token:
        return None
    try:
        return cipher.decrypt(token)
    except SecretError as exc:
        raise DeviceConfigError(
            f"не удалось расшифровать {label}: проверьте, что SECRETS_KEY не менялся"
        ) from exc


def stored_to_config(stored: StoredDevice, cipher: SecretCipher) -> DeviceConfig:
    """Расшифровать секреты и собрать валидную DeviceConfig из записи БД."""
    if stored.snmp_version is None:
        raise DeviceConfigError("SNMP-доступ не настроен")
    if stored.snmp_version not in ("v2c", "v3"):
        raise DeviceConfigError(f"неизвестная версия SNMP: {stored.snmp_version}")

    snmp: dict[str, Any]
    if stored.snmp_version == "v2c":
        community = _decrypt_optional(cipher, stored.community_enc, "SNMP community")
        if not community:
            raise DeviceConfigError("не задан SNMP community")
        snmp = {"version": "v2c", "community": community}
    else:
        if not stored.v3_username:
            raise DeviceConfigError("не задан SNMPv3 username")
        level = stored.v3_security_level or "authPriv"
        snmp = {
            "version": "v3",
            "username": stored.v3_username,
            "context_name": stored.v3_context_name or "",
            "security_level": level,
        }
        if level in ("authNoPriv", "authPriv"):
            if not stored.v3_auth_protocol:
                raise DeviceConfigError("не задан протокол аутентификации SNMPv3")
            auth_password = _decrypt_optional(
                cipher, stored.v3_auth_password_enc, "пароль аутентификации SNMPv3"
            )
            if not auth_password:
                raise DeviceConfigError("не задан пароль аутентификации SNMPv3")
            snmp["auth_protocol"] = stored.v3_auth_protocol
            snmp["auth_password"] = auth_password
        if level == "authPriv":
            if not stored.v3_priv_protocol:
                raise DeviceConfigError("не задан протокол шифрования SNMPv3")
            priv_password = _decrypt_optional(
                cipher, stored.v3_priv_password_enc, "пароль шифрования SNMPv3"
            )
            if not priv_password:
                raise DeviceConfigError("не задан пароль шифрования SNMPv3")
            snmp["priv_protocol"] = stored.v3_priv_protocol
            snmp["priv_password"] = priv_password

    data: dict[str, Any] = {
        "name": stored.name,
        "host": stored.host,
        "port": stored.port,
        "snmp": snmp,
        "interfaces": {
            "include": list(stored.include_patterns),
            "exclude": list(stored.exclude_patterns),
        },
    }
    if stored.poll_interval_seconds is not None:
        data["poll_interval_seconds"] = stored.poll_interval_seconds
    if stored.timeout_seconds is not None:
        data["timeout_seconds"] = stored.timeout_seconds
    if stored.retries is not None:
        data["retries"] = stored.retries

    try:
        return DeviceConfig.model_validate(data)
    except ValidationError as exc:
        details = exc.errors(include_url=False, include_context=False, include_input=False)
        parts = [
            f"{'.'.join(str(part) for part in item.get('loc', ()))}: {item.get('msg', 'ошибка')}"
            for item in details
        ]
        raise DeviceConfigError("некорректные настройки устройства: " + "; ".join(parts)) from exc


def config_to_columns(config: DeviceConfig, cipher: SecretCipher) -> dict[str, Any]:
    """Преобразовать DeviceConfig в колонки таблицы devices (секреты шифруются)."""
    snmp = config.snmp
    columns: dict[str, Any] = {
        "name": config.name,
        "host": config.host,
        "port": config.port,
        "snmp_version": snmp.version,
        "community_enc": None,
        "v3_username": None,
        "v3_context_name": "",
        "v3_security_level": None,
        "v3_auth_protocol": None,
        "v3_auth_password_enc": None,
        "v3_priv_protocol": None,
        "v3_priv_password_enc": None,
        "poll_interval_seconds": config.poll_interval_seconds,
        "timeout_seconds": config.timeout_seconds,
        "retries": config.retries,
        "include_patterns": list(config.interfaces.include),
        "exclude_patterns": list(config.interfaces.exclude),
    }
    if snmp.version == "v2c":
        columns["community_enc"] = cipher.encrypt(snmp.community)
    else:
        columns["v3_username"] = snmp.username
        columns["v3_context_name"] = snmp.context_name
        columns["v3_security_level"] = snmp.security_level.value
        if snmp.security_level.value in ("authNoPriv", "authPriv"):
            assert snmp.auth_protocol is not None and snmp.auth_password is not None
            columns["v3_auth_protocol"] = snmp.auth_protocol.value
            columns["v3_auth_password_enc"] = cipher.encrypt(snmp.auth_password)
        if snmp.security_level.value == "authPriv":
            assert snmp.priv_protocol is not None and snmp.priv_password is not None
            columns["v3_priv_protocol"] = snmp.priv_protocol.value
            columns["v3_priv_password_enc"] = cipher.encrypt(snmp.priv_password)
    return columns
