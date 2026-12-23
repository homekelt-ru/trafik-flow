"""Разбор и проверка формы устройства в админ-панели."""

from __future__ import annotations

import math
import re
from collections.abc import Mapping
from typing import Any

from pydantic import ValidationError

from ..config import AuthProtocol, DeviceConfig, PrivProtocol
from ..crypto import SecretCipher, SecretError
from ..device_store import StoredDevice

SNMP_VERSIONS = ("v2c", "v3")
SECURITY_LEVELS = ("authPriv", "authNoPriv", "noAuthNoPriv")
AUTH_PROTOCOLS = tuple(protocol.value for protocol in AuthProtocol)
PRIV_PROTOCOLS = tuple(protocol.value for protocol in PrivProtocol)
SECRET_FIELDS = ("community", "auth_password", "priv_password")

DEFAULT_VALUES: dict[str, str] = {
    "name": "",
    "host": "",
    "port": "161",
    "enabled": "1",
    "snmp_version": "v2c",
    "community": "",
    "v3_username": "",
    "v3_context_name": "",
    "v3_security_level": "authPriv",
    "auth_protocol": "SHA256",
    "auth_password": "",
    "priv_protocol": "AES128",
    "priv_password": "",
    "poll_interval_seconds": "",
    "timeout_seconds": "",
    "retries": "",
    "include_patterns": "",
    "exclude_patterns": "",
}

_PUBLIC_FORM_FIELDS = (
    "name",
    "host",
    "port",
    "snmp_version",
    "v3_username",
    "v3_context_name",
    "v3_security_level",
    "auth_protocol",
    "priv_protocol",
    "poll_interval_seconds",
    "timeout_seconds",
    "retries",
    "include_patterns",
    "exclude_patterns",
    "enabled",
)


def new_form_values() -> dict[str, str]:
    return dict(DEFAULT_VALUES)


def _format_number(value: float | None) -> str:
    if value is None:
        return ""
    if float(value).is_integer():
        return str(int(value))
    return str(value)


def edit_form_values(stored: StoredDevice) -> dict[str, str]:
    values = new_form_values()
    values.update(
        {
            "name": stored.name,
            "host": stored.host,
            "port": str(stored.port),
            "enabled": "1" if stored.enabled else "",
            "snmp_version": stored.snmp_version or "v2c",
            "v3_username": stored.v3_username or "",
            "v3_context_name": stored.v3_context_name or "",
            "v3_security_level": stored.v3_security_level or "authPriv",
            "auth_protocol": stored.v3_auth_protocol or "SHA256",
            "priv_protocol": stored.v3_priv_protocol or "AES128",
            "poll_interval_seconds": _format_number(stored.poll_interval_seconds),
            "timeout_seconds": _format_number(stored.timeout_seconds),
            "retries": "" if stored.retries is None else str(stored.retries),
            "include_patterns": "\n".join(stored.include_patterns),
            "exclude_patterns": "\n".join(stored.exclude_patterns),
        }
    )
    # Секреты никогда не возвращаются в браузер.
    for field in SECRET_FIELDS:
        values[field] = ""
    return values


def reusable_secrets(cipher: SecretCipher, stored: StoredDevice | None) -> dict[str, bool]:
    """Какие сохранённые секреты можно оставить без изменений (успешно расшифровываются)."""
    flags = {field: False for field in SECRET_FIELDS}
    if stored is None:
        return flags

    def check(token: str | None) -> bool:
        if not token:
            return False
        try:
            cipher.decrypt(token)
            return True
        except SecretError:
            return False

    if stored.snmp_version == "v2c":
        flags["community"] = check(stored.community_enc)
    if stored.snmp_version == "v3":
        flags["auth_password"] = check(stored.v3_auth_password_enc)
        flags["priv_password"] = check(stored.v3_priv_password_enc)
    return flags


def _text(source: Mapping[str, Any], key: str, default: str = "") -> str:
    value = source.get(key, default)
    if value is None:
        return default
    return str(value).replace("\r\n", "\n").replace("\r", "\n")


def _map_validation_location(location: tuple[Any, ...]) -> str:
    parts = [str(part) for part in location]
    for name in (
        "name",
        "host",
        "port",
        "poll_interval_seconds",
        "timeout_seconds",
        "retries",
    ):
        if name in parts:
            return name
    for name, field in (
        ("username", "v3_username"),
        ("context_name", "v3_context_name"),
        ("security_level", "v3_security_level"),
        ("auth_protocol", "auth_protocol"),
        ("auth_password", "auth_password"),
        ("priv_protocol", "priv_protocol"),
        ("priv_password", "priv_password"),
        ("community", "community"),
        ("include", "include_patterns"),
        ("exclude", "exclude_patterns"),
    ):
        if name in parts:
            return field
    return "_form"


def parse_device_form(
    source: Mapping[str, Any],
    cipher: SecretCipher,
    existing: StoredDevice | None = None,
) -> tuple[DeviceConfig | None, dict[str, str], dict[str, str], bool]:
    """Проверить форму и собрать DeviceConfig.

    Возвращает (config или None при ошибках, значения для формы без секретов,
    ошибки по полям, включено ли устройство).
    """
    values = new_form_values()
    for field in _PUBLIC_FORM_FIELDS:
        if field == "enabled":
            continue
        values[field] = _text(source, field, DEFAULT_VALUES[field])
    for field in SECRET_FIELDS:
        values[field] = ""
    enabled = _text(source, "enabled", "").strip().lower() in {"1", "on", "true", "yes"}
    values["enabled"] = "1" if enabled else ""

    errors: dict[str, str] = {}

    name = _text(source, "name", "").strip()
    if not name:
        errors["name"] = "Укажите имя устройства"
    elif len(name) > 128:
        errors["name"] = "Имя устройства — не длиннее 128 символов"
    elif any(char in name for char in "\r\n\t"):
        errors["name"] = "Имя устройства не должно содержать переводы строк и табуляцию"

    host = _text(source, "host", "").strip()
    if not host:
        errors["host"] = "Укажите адрес устройства"
    elif any(char.isspace() for char in host):
        errors["host"] = "Адрес не должен содержать пробелы"
    elif "://" in host:
        errors["host"] = "Укажите адрес без http:// или https://"

    port = 161
    raw_port = _text(source, "port", "161").strip()
    try:
        port = int(raw_port)
        if not 1 <= port <= 65535:
            raise ValueError
    except ValueError:
        errors["port"] = "Порт — целое число от 1 до 65535"
        port = 161

    def parse_optional_number(
        field: str,
        raw: str,
        label: str,
        *,
        max_value: float | None = None,
    ) -> float | None:
        text = raw.strip().replace(",", ".")
        if not text:
            return None
        try:
            value = float(text)
        except ValueError:
            errors[field] = f"{label}: укажите число"
            return None
        if not math.isfinite(value) or value <= 0:
            errors[field] = f"{label}: число должно быть больше нуля"
            return None
        if max_value is not None and value > max_value:
            errors[field] = f"{label}: значение должно быть не больше {int(max_value)}"
            return None
        return value

    poll_interval = parse_optional_number(
        "poll_interval_seconds",
        _text(source, "poll_interval_seconds", ""),
        "Интервал опроса",
    )
    timeout = parse_optional_number(
        "timeout_seconds",
        _text(source, "timeout_seconds", ""),
        "Таймаут SNMP",
        max_value=60,
    )
    retries: int | None = None
    raw_retries = _text(source, "retries", "").strip()
    if raw_retries:
        try:
            retries = int(raw_retries)
            if not 0 <= retries <= 10:
                raise ValueError
        except ValueError:
            errors["retries"] = "Повторы SNMP — целое число от 0 до 10"
            retries = None

    def parse_patterns(field: str, raw: str, label: str) -> list[str]:
        patterns: list[str] = []
        for line in raw.splitlines():
            pattern = line.strip()
            if not pattern:
                continue
            try:
                re.compile(pattern, re.IGNORECASE)
            except re.error as exc:
                errors[field] = f"{label}: некорректное выражение «{pattern}» ({exc.msg})"
                return []
            patterns.append(pattern)
        return patterns

    include = parse_patterns(
        "include_patterns", _text(source, "include_patterns", ""), "Включаемые интерфейсы"
    )
    exclude = parse_patterns(
        "exclude_patterns", _text(source, "exclude_patterns", ""), "Исключаемые интерфейсы"
    )

    version = _text(source, "snmp_version", "v2c").strip()
    if version not in SNMP_VERSIONS:
        errors["snmp_version"] = "Выберите версию SNMP"

    # Сохранённый секрет нельзя автоматически отправлять на новый адрес/порт:
    # при смене endpoint его нужно ввести заново.
    endpoint_changed = existing is not None and (
        host.lower() != existing.host.lower() or port != existing.port
    )
    allow_reuse = existing is not None and not endpoint_changed

    snmp: dict[str, Any] = {}

    def resolve_secret(
        field: str,
        label: str,
        required_message: str,
        existing_token: str | None,
        *,
        reuse_allowed: bool,
    ) -> str | None:
        submitted = _text(source, field, "")
        if submitted:
            return submitted
        if existing_token and reuse_allowed:
            try:
                return cipher.decrypt(existing_token)
            except SecretError:
                errors[field] = (
                    f"Сохранённый {label} не удаётся расшифровать — введите новое значение"
                )
                return None
        if existing_token and endpoint_changed:
            errors[field] = (
                f"Адрес или UDP-порт устройства изменены — введите {label} заново"
            )
            return None
        errors[field] = required_message
        return None

    if version == "v2c":
        existing_token = (
            existing.community_enc if existing is not None and existing.snmp_version == "v2c" else None
        )
        community = resolve_secret(
            "community",
            "community",
            "Укажите SNMP community",
            existing_token,
            reuse_allowed=allow_reuse,
        )
        if community is not None:
            snmp = {"version": "v2c", "community": community}
    elif version == "v3":
        username = _text(source, "v3_username", "").strip()
        if not username:
            errors["v3_username"] = "Укажите имя пользователя SNMPv3"
        context_name = _text(source, "v3_context_name", "").strip()
        if len(context_name) > 32:
            errors["v3_context_name"] = "Имя контекста — не длиннее 32 символов"
        level = _text(source, "v3_security_level", "authPriv").strip()
        if level not in SECURITY_LEVELS:
            errors["v3_security_level"] = "Выберите уровень безопасности"
            level = "authPriv"

        snmp = {
            "version": "v3",
            "username": username,
            "context_name": context_name,
            "security_level": level,
        }
        same_v3 = existing is not None and existing.snmp_version == "v3"

        if level in ("authNoPriv", "authPriv"):
            auth_protocol = _text(source, "auth_protocol", "SHA256").strip().upper()
            if auth_protocol not in AUTH_PROTOCOLS:
                errors["auth_protocol"] = "Выберите протокол аутентификации"
            auth_password = resolve_secret(
                "auth_password",
                "пароль аутентификации",
                "Укажите пароль аутентификации",
                existing.v3_auth_password_enc if same_v3 else None,
                reuse_allowed=allow_reuse,
            )
            if auth_password is not None and len(auth_password) < 8:
                errors["auth_password"] = "Пароль аутентификации — не короче 8 символов"
            if auth_password is not None:
                snmp["auth_protocol"] = auth_protocol
                snmp["auth_password"] = auth_password

        if level == "authPriv":
            priv_protocol = _text(source, "priv_protocol", "AES128").strip().upper()
            if priv_protocol not in PRIV_PROTOCOLS:
                errors["priv_protocol"] = "Выберите протокол шифрования"
            priv_password = resolve_secret(
                "priv_password",
                "пароль шифрования",
                "Укажите пароль шифрования",
                existing.v3_priv_password_enc if same_v3 else None,
                reuse_allowed=allow_reuse,
            )
            if priv_password is not None and len(priv_password) < 8:
                errors["priv_password"] = "Пароль шифрования — не короче 8 символов"
            if priv_password is not None:
                snmp["priv_protocol"] = priv_protocol
                snmp["priv_password"] = priv_password

    if errors:
        return None, values, errors, enabled

    data: dict[str, Any] = {
        "name": name,
        "host": host,
        "port": port,
        "snmp": snmp,
        "interfaces": {"include": include, "exclude": exclude},
    }
    if poll_interval is not None:
        data["poll_interval_seconds"] = poll_interval
    if timeout is not None:
        data["timeout_seconds"] = timeout
    if retries is not None:
        data["retries"] = retries

    try:
        return DeviceConfig.model_validate(data), values, errors, enabled
    except ValidationError as exc:
        details = exc.errors(include_url=False, include_context=False, include_input=False)
        for item in details:
            field = _map_validation_location(tuple(item.get("loc", ())))
            if field == "_form":
                errors["_form"] = "Проверьте заполнение формы"
            else:
                errors.setdefault(field, "Некорректное значение")
        return None, values, errors, enabled
