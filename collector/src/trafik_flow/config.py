"""Загрузка конфигурации коллектора и настроек окружения."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from enum import Enum
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Any, Literal, Mapping, Union

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)


class ConfigError(Exception):
    """Ошибка чтения или проверки конфигурации."""


class AuthProtocol(str, Enum):
    MD5 = "MD5"
    SHA = "SHA"
    SHA224 = "SHA224"
    SHA256 = "SHA256"
    SHA384 = "SHA384"
    SHA512 = "SHA512"


class PrivProtocol(str, Enum):
    DES = "DES"
    DES3 = "3DES"
    AES128 = "AES128"
    AES192 = "AES192"
    AES256 = "AES256"


class SecurityLevel(str, Enum):
    NO_AUTH_NO_PRIV = "noAuthNoPriv"
    AUTH_NO_PRIV = "authNoPriv"
    AUTH_PRIV = "authPriv"


_SECURITY_LEVELS = {
    "noauthnopriv": SecurityLevel.NO_AUTH_NO_PRIV,
    "authnopriv": SecurityLevel.AUTH_NO_PRIV,
    "authpriv": SecurityLevel.AUTH_PRIV,
}
_AUTH_ALIASES = {
    "SHA1": "SHA",
    "HMACMD5": "MD5",
    "HMACSHA": "SHA",
    "HMACSHA1": "SHA",
}
_PRIV_ALIASES = {
    "AES": "AES128",
    "AESCFB128": "AES128",
    "AESCFB192": "AES192",
    "AESCFB256": "AES256",
    "DES3": "3DES",
    "TRIPLEDES": "3DES",
}
_PRIV_BY_VALUE = {protocol.value: protocol for protocol in PrivProtocol}
_AUTH_BY_VALUE = {protocol.value: protocol for protocol in AuthProtocol}


def _normalize_token(value: Any) -> Any:
    if not isinstance(value, str):
        return value
    return re.sub(r"[\s_\-]+", "", value).upper()


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class SnmpV2cConfig(_Model):
    version: Literal["v2c"]
    community: str = Field(min_length=1)

    @field_validator("community")
    @classmethod
    def _validate_community(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("SNMP community не может быть пустым")
        return value


class SnmpV3Config(_Model):
    version: Literal["v3"]
    username: str = Field(min_length=1)
    # Необязательное имя контекста SNMPv3 (обычно пустое).
    context_name: str = Field(default="", max_length=32)
    security_level: SecurityLevel = SecurityLevel.AUTH_PRIV
    auth_protocol: AuthProtocol | None = None
    auth_password: str | None = None
    priv_protocol: PrivProtocol | None = None
    priv_password: str | None = None

    @field_validator("username")
    @classmethod
    def _validate_username(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("SNMPv3 username не может быть пустым")
        return value

    @field_validator("security_level", mode="before")
    @classmethod
    def _normalize_security_level(cls, value: Any) -> Any:
        if isinstance(value, SecurityLevel) or value is None:
            return value
        if not isinstance(value, str):
            raise ValueError(
                "security_level должен быть одним из: noAuthNoPriv, authNoPriv, authPriv"
            )
        key = _normalize_token(value).lower()
        if key not in _SECURITY_LEVELS:
            raise ValueError(
                "security_level должен быть одним из: noAuthNoPriv, authNoPriv, authPriv"
            )
        return _SECURITY_LEVELS[key]

    @field_validator("auth_protocol", mode="before")
    @classmethod
    def _normalize_auth_protocol(cls, value: Any) -> Any:
        if value is None or isinstance(value, AuthProtocol):
            return value
        if not isinstance(value, str):
            raise ValueError(
                "auth_protocol должен быть одним из: MD5, SHA, SHA224, SHA256, SHA384, SHA512"
            )
        key = _normalize_token(value)
        key = _AUTH_ALIASES.get(key, key)
        if key not in _AUTH_BY_VALUE:
            raise ValueError(
                "auth_protocol должен быть одним из: MD5, SHA, SHA224, SHA256, SHA384, SHA512"
            )
        return _AUTH_BY_VALUE[key]

    @field_validator("priv_protocol", mode="before")
    @classmethod
    def _normalize_priv_protocol(cls, value: Any) -> Any:
        if value is None or isinstance(value, PrivProtocol):
            return value
        if not isinstance(value, str):
            raise ValueError(
                "priv_protocol должен быть одним из: DES, 3DES, AES128, AES192, AES256"
            )
        key = _normalize_token(value)
        key = _PRIV_ALIASES.get(key, key)
        if key not in _PRIV_BY_VALUE:
            raise ValueError(
                "priv_protocol должен быть одним из: DES, 3DES, AES128, AES192, AES256"
            )
        return _PRIV_BY_VALUE[key]

    @model_validator(mode="after")
    def _check_security_settings(self) -> "SnmpV3Config":
        level = self.security_level
        auth_fields = (self.auth_protocol, self.auth_password)
        priv_fields = (self.priv_protocol, self.priv_password)

        if level is SecurityLevel.NO_AUTH_NO_PRIV:
            if any(value is not None for value in (*auth_fields, *priv_fields)):
                raise ValueError(
                    "для noAuthNoPriv нельзя задавать auth_protocol, auth_password, "
                    "priv_protocol и priv_password"
                )
            return self

        if self.auth_protocol is None or not self.auth_password:
            raise ValueError(
                f"для {level.value} необходимо задать auth_protocol и auth_password"
            )
        if len(self.auth_password) < 8:
            raise ValueError("auth_password должен быть не короче 8 символов (RFC 3414)")

        if level is SecurityLevel.AUTH_NO_PRIV:
            if any(value is not None for value in priv_fields):
                raise ValueError(
                    "для authNoPriv нельзя задавать priv_protocol и priv_password"
                )
            return self

        if self.priv_protocol is None or not self.priv_password:
            raise ValueError("для authPriv необходимо задать priv_protocol и priv_password")
        if len(self.priv_password) < 8:
            raise ValueError("priv_password должен быть не короче 8 символов (RFC 3414)")
        return self


SnmpConfig = Annotated[Union[SnmpV2cConfig, SnmpV3Config], Field(discriminator="version")]


@lru_cache(maxsize=256)
def _compile_patterns(patterns: tuple[str, ...]) -> tuple[re.Pattern[str], ...]:
    return tuple(re.compile(pattern, re.IGNORECASE) for pattern in patterns)


class InterfaceFilterConfig(_Model):
    include: list[str] = Field(default_factory=list)
    exclude: list[str] = Field(default_factory=list)

    @field_validator("include", "exclude")
    @classmethod
    def _validate_patterns(cls, value: list[str]) -> list[str]:
        for pattern in value:
            if not pattern:
                raise ValueError("шаблон фильтра не может быть пустым")
            try:
                re.compile(pattern, re.IGNORECASE)
            except re.error as exc:
                raise ValueError(f"некорректное регулярное выражение {pattern!r}: {exc}") from exc
        return value

    def matches(self, name: str, description: str = "", alias: str = "") -> bool:
        """Проверить, подходит ли интерфейс под фильтр.

        Шаблоны ищутся без учёта регистра в имени, описании и alias.
        Пустой include означает «все интерфейсы», exclude имеет приоритет.
        """
        haystacks = tuple(part for part in (name, description, alias) if part)
        includes = _compile_patterns(tuple(self.include))
        excludes = _compile_patterns(tuple(self.exclude))
        if includes and not any(pattern.search(part) for pattern in includes for part in haystacks):
            return False
        if any(pattern.search(part) for pattern in excludes for part in haystacks):
            return False
        return True


class DeviceConfig(_Model):
    name: str = Field(min_length=1, max_length=128)
    host: str = Field(min_length=1)
    port: int = Field(default=161, ge=1, le=65535)
    poll_interval_seconds: float | None = Field(default=None, gt=0)
    timeout_seconds: float | None = Field(default=None, gt=0, le=60)
    retries: int | None = Field(default=None, ge=0, le=10)
    snmp: SnmpConfig
    interfaces: InterfaceFilterConfig = Field(default_factory=InterfaceFilterConfig)

    @field_validator("name", "host")
    @classmethod
    def _strip_required(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("значение не может быть пустым")
        return value

    @field_validator("host")
    @classmethod
    def _validate_host(cls, value: str) -> str:
        if any(char.isspace() for char in value):
            raise ValueError("host не должен содержать пробелы")
        if "://" in value:
            raise ValueError("host указывается без схемы, например 192.0.2.10 или router.example.com")
        return value


class AppConfig(_Model):
    poll_interval_seconds: float = Field(default=60, gt=0)
    timeout_seconds: float = Field(default=3, gt=0, le=60)
    retries: int = Field(default=2, ge=0, le=10)
    max_concurrent_devices: int = Field(default=10, ge=1, le=100)
    devices: list[DeviceConfig] = Field(default_factory=list)

    @field_validator("devices")
    @classmethod
    def _validate_unique_names(cls, devices: list[DeviceConfig]) -> list[DeviceConfig]:
        seen: set[str] = set()
        duplicates: list[str] = []
        for device in devices:
            if device.name in seen:
                duplicates.append(device.name)
            seen.add(device.name)
        if duplicates:
            raise ValueError(f"имена устройств должны быть уникальны: {', '.join(duplicates)}")
        return devices

    def poll_interval_for(self, device: DeviceConfig) -> float:
        return device.poll_interval_seconds or self.poll_interval_seconds

    def timeout_for(self, device: DeviceConfig) -> float:
        return device.timeout_seconds or self.timeout_seconds

    def retries_for(self, device: DeviceConfig) -> int:
        return self.retries if device.retries is None else device.retries


_ENV_PLACEHOLDER = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


def _interpolate_env(value: Any, env: Mapping[str, str], path: str) -> Any:
    if isinstance(value, str):
        def replace(match: re.Match[str]) -> str:
            name = match.group(1)
            if name not in env:
                raise ConfigError(f"{path}: не задана переменная окружения {name}")
            return env[name]

        return _ENV_PLACEHOLDER.sub(replace, value)
    if isinstance(value, list):
        return [_interpolate_env(item, env, f"{path}[{index}]") for index, item in enumerate(value)]
    if isinstance(value, dict):
        return {
            key: _interpolate_env(item, env, f"{path}.{key}" if path else str(key))
            for key, item in value.items()
        }
    return value


def _format_validation_error(error: ValidationError) -> str:
    # include_input=False: значения секретов не должны попадать в логи и сообщения.
    details = error.errors(include_url=False, include_context=False, include_input=False)
    parts = []
    for item in details:
        location = ".".join(str(part) for part in item.get("loc", ())) or "config"
        parts.append(f"{location}: {item.get('msg', 'некорректное значение')}")
    return "; ".join(parts)


def load_config(path: str | os.PathLike[str], env: Mapping[str, str] | None = None) -> AppConfig:
    """Прочитать YAML-конфигурацию, подставить ${VAR} из окружения и проверить схему."""
    source = Path(path)
    try:
        text = source.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"не удалось прочитать конфигурацию {source}: {exc.strerror or exc}") from exc

    try:
        data = yaml.safe_load(text)
    except yaml.MarkedYAMLError as exc:
        mark = exc.problem_mark
        where = f" (строка {mark.line + 1}, столбец {mark.column + 1})" if mark else ""
        raise ConfigError(f"ошибка YAML{where}: {exc.problem or 'некорректный документ'}") from exc
    except yaml.YAMLError as exc:
        raise ConfigError(f"ошибка YAML: {exc.__class__.__name__}") from exc

    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ConfigError("корневой элемент конфигурации должен быть YAML-объектом")

    environment = os.environ if env is None else env
    interpolated = _interpolate_env(data, environment, "")
    try:
        return AppConfig.model_validate(interpolated)
    except ValidationError as exc:
        raise ConfigError(_format_validation_error(exc)) from exc


@dataclass(frozen=True)
class DatabaseSettings:
    host: str
    port: int
    name: str
    user: str
    password: str = field(repr=False)

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "DatabaseSettings":
        environment = os.environ if env is None else env

        def required(name: str) -> str:
            value = environment.get(name, "")
            if not value:
                raise ConfigError(f"не задана переменная окружения {name}")
            return value

        raw_port = environment.get("DB_PORT", "5432")
        try:
            port = int(raw_port)
        except ValueError as exc:
            raise ConfigError("DB_PORT должен быть целым числом") from exc
        if not 1 <= port <= 65535:
            raise ConfigError("DB_PORT должен быть в диапазоне 1..65535")

        return cls(
            host=environment.get("DB_HOST", "localhost"),
            port=port,
            name=environment.get("DB_NAME", "trafik"),
            user=environment.get("DB_USER", "trafik"),
            password=required("DB_PASSWORD"),
        )

    def connect_kwargs(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "port": self.port,
            "dbname": self.name,
            "user": self.user,
            "password": self.password,
            "application_name": "trafik-collector",
        }


@dataclass(frozen=True)
class RetentionSettings:
    raw_days: int = 30
    hourly_days: int = 730
    compression_after_days: int = 7
    flow_days: int = 30

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "RetentionSettings":
        environment = os.environ if env is None else env

        def positive_int(name: str, default: int) -> int:
            raw = environment.get(name, str(default))
            try:
                value = int(raw)
            except ValueError as exc:
                raise ConfigError(f"{name} должен быть целым числом") from exc
            if value < 1:
                raise ConfigError(f"{name} должен быть положительным целым числом")
            return value

        return cls(
            raw_days=positive_int("RAW_RETENTION_DAYS", 30),
            hourly_days=positive_int("HOURLY_RETENTION_DAYS", 730),
            compression_after_days=positive_int("COMPRESSION_AFTER_DAYS", 7),
            flow_days=positive_int("FLOW_RETENTION_DAYS", 30),
        )


@dataclass(frozen=True)
class FlowSettings:
    """Настройки UDP-приёмника NetFlow/IPFIX."""

    listen_host: str = "0.0.0.0"
    listen_port: int = 2055
    flush_interval_seconds: float = 5.0
    aggregation_seconds: int = 10
    queue_size: int = 10000
    max_pending_records: int = 200000
    template_ttl_seconds: float = 1800.0
    max_exporters: int = 2048
    exporter_retention_days: int = 30

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "FlowSettings":
        environment = os.environ if env is None else env

        def positive_int(name: str, default: int) -> int:
            raw = environment.get(name, str(default)).strip()
            try:
                value = int(raw)
            except ValueError as exc:
                raise ConfigError(f"{name} должен быть целым числом") from exc
            if value < 1:
                raise ConfigError(f"{name} должен быть положительным целым числом")
            return value

        def positive_float(name: str, default: float) -> float:
            raw = environment.get(name, str(default)).strip()
            try:
                value = float(raw)
            except ValueError as exc:
                raise ConfigError(f"{name} должен быть числом") from exc
            if not value > 0:
                raise ConfigError(f"{name} должен быть положительным числом")
            return value

        listen_port = positive_int("FLOW_LISTEN_PORT", 2055)
        if listen_port > 65535:
            raise ConfigError("FLOW_LISTEN_PORT должен быть в диапазоне 1..65535")
        listen_host = environment.get("FLOW_LISTEN_HOST", "0.0.0.0").strip() or "0.0.0.0"
        return cls(
            listen_host=listen_host,
            listen_port=listen_port,
            flush_interval_seconds=positive_float("FLOW_FLUSH_INTERVAL_SECONDS", 5.0),
            aggregation_seconds=positive_int("FLOW_AGGREGATION_SECONDS", 10),
            queue_size=positive_int("FLOW_QUEUE_SIZE", 10000),
            max_pending_records=positive_int("FLOW_MAX_PENDING_RECORDS", 200000),
            template_ttl_seconds=positive_float("FLOW_TEMPLATE_TTL_SECONDS", 1800.0),
            max_exporters=positive_int("FLOW_MAX_EXPORTERS", 2048),
            exporter_retention_days=positive_int("FLOW_EXPORTER_RETENTION_DAYS", 30),
        )
