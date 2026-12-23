"""Опрос MikroTik и Cisco по SNMP (IF-MIB) через pysnmp."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Protocol

from pysnmp.hlapi.v3arch.asyncio import (
    USM_AUTH_HMAC96_MD5,
    USM_AUTH_HMAC96_SHA,
    USM_AUTH_HMAC128_SHA224,
    USM_AUTH_HMAC192_SHA256,
    USM_AUTH_HMAC256_SHA384,
    USM_AUTH_HMAC384_SHA512,
    USM_PRIV_CBC56_DES,
    USM_PRIV_CBC168_3DES,
    USM_PRIV_CFB128_AES,
    USM_PRIV_CFB192_AES_BLUMENTHAL,
    USM_PRIV_CFB256_AES_BLUMENTHAL,
    CommunityData,
    ContextData,
    EndOfMibView,
    NoSuchInstance,
    NoSuchObject,
    ObjectIdentity,
    ObjectType,
    SnmpEngine,
    UdpTransportTarget,
    UsmUserData,
    bulk_walk_cmd,
)

from .config import (
    AuthProtocol,
    DeviceConfig,
    PrivProtocol,
    SecurityLevel,
    SnmpConfig,
    SnmpV2cConfig,
    SnmpV3Config,
)
from .models import FetchResult, InterfaceSnapshot

logger = logging.getLogger(__name__)

# Базовые OID столбцов IF-MIB (без индекса интерфейса).
OID_IF_DESCR = "1.3.6.1.2.1.2.2.1.2"
OID_IF_SPEED = "1.3.6.1.2.1.2.2.1.5"
OID_IF_OPER_STATUS = "1.3.6.1.2.1.2.2.1.8"
OID_IF_IN_OCTETS = "1.3.6.1.2.1.2.2.1.10"
OID_IF_IN_DISCARDS = "1.3.6.1.2.1.2.2.1.13"
OID_IF_IN_ERRORS = "1.3.6.1.2.1.2.2.1.14"
OID_IF_OUT_OCTETS = "1.3.6.1.2.1.2.2.1.16"
OID_IF_OUT_DISCARDS = "1.3.6.1.2.1.2.2.1.19"
OID_IF_OUT_ERRORS = "1.3.6.1.2.1.2.2.1.20"

OID_IF_NAME = "1.3.6.1.2.1.31.1.1.1.1"
OID_IF_HC_IN_OCTETS = "1.3.6.1.2.1.31.1.1.1.6"
OID_IF_HC_OUT_OCTETS = "1.3.6.1.2.1.31.1.1.1.10"
OID_IF_HIGH_SPEED = "1.3.6.1.2.1.31.1.1.1.15"
OID_IF_ALIAS = "1.3.6.1.2.1.31.1.1.1.18"

_AUTH_PROTOCOLS = {
    AuthProtocol.MD5: USM_AUTH_HMAC96_MD5,
    AuthProtocol.SHA: USM_AUTH_HMAC96_SHA,
    AuthProtocol.SHA224: USM_AUTH_HMAC128_SHA224,
    AuthProtocol.SHA256: USM_AUTH_HMAC192_SHA256,
    AuthProtocol.SHA384: USM_AUTH_HMAC256_SHA384,
    AuthProtocol.SHA512: USM_AUTH_HMAC384_SHA512,
}

# AES192/AES256 используем в варианте Blumenthal: его ожидают Cisco-устройства
# и большинство реализаций USM (например, net-snmp).
_PRIV_PROTOCOLS = {
    PrivProtocol.DES: USM_PRIV_CBC56_DES,
    PrivProtocol.DES3: USM_PRIV_CBC168_3DES,
    PrivProtocol.AES128: USM_PRIV_CFB128_AES,
    PrivProtocol.AES192: USM_PRIV_CFB192_AES_BLUMENTHAL,
    PrivProtocol.AES256: USM_PRIV_CFB256_AES_BLUMENTHAL,
}


class SnmpError(Exception):
    """Ошибка SNMP-опроса устройства."""


@dataclass(frozen=True)
class ColumnSpec:
    name: str
    oid: str
    optional: bool = False


COLUMN_SPECS: tuple[ColumnSpec, ...] = (
    # Порядок важен: обязательные столбцы опрашиваются первыми, поэтому
    # недоступное устройство обнаруживается на первом же запросе.
    ColumnSpec("if_descr", OID_IF_DESCR),
    ColumnSpec("if_oper_status", OID_IF_OPER_STATUS),
    ColumnSpec("in_octets_32", OID_IF_IN_OCTETS),
    ColumnSpec("out_octets_32", OID_IF_OUT_OCTETS),
    ColumnSpec("if_name", OID_IF_NAME, optional=True),
    ColumnSpec("if_alias", OID_IF_ALIAS, optional=True),
    ColumnSpec("if_high_speed", OID_IF_HIGH_SPEED, optional=True),
    ColumnSpec("if_speed", OID_IF_SPEED, optional=True),
    ColumnSpec("in_octets_64", OID_IF_HC_IN_OCTETS, optional=True),
    ColumnSpec("out_octets_64", OID_IF_HC_OUT_OCTETS, optional=True),
    ColumnSpec("in_errors", OID_IF_IN_ERRORS, optional=True),
    ColumnSpec("out_errors", OID_IF_OUT_ERRORS, optional=True),
    ColumnSpec("in_discards", OID_IF_IN_DISCARDS, optional=True),
    ColumnSpec("out_discards", OID_IF_OUT_DISCARDS, optional=True),
)


def build_auth_data(snmp: SnmpConfig) -> CommunityData | UsmUserData:
    """Преобразовать настройки SNMP в объект аутентификации pysnmp."""
    if isinstance(snmp, SnmpV2cConfig):
        return CommunityData(snmp.community, mpModel=1)

    if not isinstance(snmp, SnmpV3Config):  # pragma: no cover - защита от новых типов
        raise SnmpError(f"неподдерживаемая версия SNMP: {getattr(snmp, 'version', snmp)!r}")

    username = snmp.username
    if snmp.security_level is SecurityLevel.NO_AUTH_NO_PRIV:
        return UsmUserData(username)

    assert snmp.auth_protocol is not None and snmp.auth_password is not None
    auth_protocol = _AUTH_PROTOCOLS[snmp.auth_protocol]
    if snmp.security_level is SecurityLevel.AUTH_NO_PRIV:
        return UsmUserData(username, authKey=snmp.auth_password, authProtocol=auth_protocol)

    assert snmp.priv_protocol is not None and snmp.priv_password is not None
    return UsmUserData(
        username,
        authKey=snmp.auth_password,
        privKey=snmp.priv_password,
        authProtocol=auth_protocol,
        privProtocol=_PRIV_PROTOCOLS[snmp.priv_protocol],
    )


def build_context_data(snmp: SnmpConfig) -> ContextData:
    """Контекст SNMP: для v3 может быть задано непустое context_name."""
    if isinstance(snmp, SnmpV3Config) and snmp.context_name:
        return ContextData(contextName=snmp.context_name)
    return ContextData()


def _var_bind_oid(var_bind: Any) -> tuple[int, ...]:
    """Извлечь OID из ObjectType ответа SNMP."""
    identity = var_bind[0]
    get_oid = getattr(identity, "get_oid", None)
    oid = get_oid() if callable(get_oid) else identity
    return tuple(int(part) for part in oid)


def extract_if_index(oid: tuple[int, ...], base_oid: str) -> int | None:
    """Вернуть индекс интерфейса, если OID является дочерним для base_oid."""
    base = tuple(int(part) for part in base_oid.split("."))
    if len(oid) != len(base) + 1 or oid[: len(base)] != base:
        return None
    return oid[-1]


async def walk_column(
    engine: SnmpEngine,
    auth_data: CommunityData | UsmUserData,
    target: UdpTransportTarget,
    base_oid: str,
    context_data: ContextData | None = None,
    max_repetitions: int = 25,
) -> dict[int, Any]:
    """Пройти таблицу SNMP по base_oid через GETBULK и вернуть {ifIndex: значение}."""
    result: dict[int, Any] = {}
    context = context_data if context_data is not None else ContextData()
    try:
        async for error_indication, error_status, error_index, var_binds in bulk_walk_cmd(
            engine,
            auth_data,
            target,
            context,
            0,
            max_repetitions,
            ObjectType(ObjectIdentity(base_oid)),
            lexicographicMode=False,
            lookupMib=False,
        ):
            if error_indication:
                raise SnmpError(f"SNMP: {error_indication}")
            if error_status:
                message = f"SNMP: {error_status}"
                if error_index:
                    message += f" (индекс {error_index})"
                raise SnmpError(message)
            for var_bind in var_binds:
                if_index = extract_if_index(_var_bind_oid(var_bind), base_oid)
                if if_index is None:
                    continue
                value = var_bind[1]
                if isinstance(value, (NoSuchInstance, NoSuchObject, EndOfMibView)):
                    continue
                result[if_index] = value
    except SnmpError:
        raise
    except Exception as exc:  # pysnmp может выбрасывать собственные исключения
        raise SnmpError(f"SNMP: {type(exc).__name__}: {exc}") from exc
    return result


ColumnWalker = Callable[
    [SnmpEngine, CommunityData | UsmUserData, UdpTransportTarget, str, ContextData],
    Awaitable[dict[int, Any]],
]


async def collect_columns(
    engine: SnmpEngine,
    auth_data: CommunityData | UsmUserData,
    target: UdpTransportTarget,
    specs: tuple[ColumnSpec, ...] = COLUMN_SPECS,
    walk: ColumnWalker | None = None,
    context_data: ContextData | None = None,
) -> tuple[dict[str, dict[int, Any]], tuple[str, ...]]:
    """Собрать столбцы IF-MIB.

    Ошибка необязательного столбца (например, ifAlias на старом устройстве)
    не отменяет опрос: она попадёт в предупреждения, а столбец будет пустым.
    Ошибка обязательного столбца выбрасывает SnmpError.
    """
    walk_fn: ColumnWalker = walk_column if walk is None else walk
    context = context_data if context_data is not None else ContextData()
    columns: dict[str, dict[int, Any]] = {}
    warnings: list[str] = []
    for spec in specs:
        try:
            columns[spec.name] = await walk_fn(engine, auth_data, target, spec.oid, context)
        except SnmpError as exc:
            if not spec.optional:
                raise
            warnings.append(f"{spec.name} ({spec.oid}): {exc}")
            columns[spec.name] = {}
    return columns, tuple(warnings)


def _as_int(value: Any) -> int | None:
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _as_text(value: Any) -> str:
    if value is None:
        return ""
    as_octets = getattr(value, "asOctets", None)
    if callable(as_octets):
        raw = as_octets()
    elif isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
    else:
        raw = None
    if raw is not None:
        return raw.decode("utf-8", errors="replace").replace("\x00", "").strip()
    return str(value).replace("\x00", "").strip()


def build_interfaces(columns: dict[str, dict[int, Any]]) -> list[InterfaceSnapshot]:
    """Собрать интерфейсы из столбцов IF-MIB с fallback для необязательных полей."""
    names = columns.get("if_name", {})
    descriptions = columns.get("if_descr", {})
    aliases = columns.get("if_alias", {})
    high_speeds = columns.get("if_high_speed", {})
    speeds = columns.get("if_speed", {})
    oper_statuses = columns.get("if_oper_status", {})
    in_32 = columns.get("in_octets_32", {})
    out_32 = columns.get("out_octets_32", {})
    in_64 = columns.get("in_octets_64", {})
    out_64 = columns.get("out_octets_64", {})
    in_errors = columns.get("in_errors", {})
    out_errors = columns.get("out_errors", {})
    in_discards = columns.get("in_discards", {})
    out_discards = columns.get("out_discards", {})

    all_indices: set[int] = set()
    for column in (
        names,
        descriptions,
        aliases,
        high_speeds,
        speeds,
        oper_statuses,
        in_32,
        out_32,
        in_64,
        out_64,
        in_errors,
        out_errors,
        in_discards,
        out_discards,
    ):
        all_indices.update(column)

    interfaces: list[InterfaceSnapshot] = []
    for if_index in sorted(all_indices):
        description = _as_text(descriptions.get(if_index))
        name = _as_text(names.get(if_index)) or description or f"if{if_index}"
        alias = _as_text(aliases.get(if_index))

        high_speed_mbps = _as_int(high_speeds.get(if_index))
        raw_speed = _as_int(speeds.get(if_index))
        speed_bps: int | None
        if high_speed_mbps is not None and high_speed_mbps > 0:
            speed_bps = high_speed_mbps * 1_000_000
        elif raw_speed is not None and raw_speed > 0:
            speed_bps = raw_speed
        else:
            speed_bps = None

        interfaces.append(
            InterfaceSnapshot(
                if_index=if_index,
                name=name,
                description=description,
                alias=alias,
                speed_bps=speed_bps,
                oper_status=_as_int(oper_statuses.get(if_index)),
                in_octets_32=_as_int(in_32.get(if_index)),
                out_octets_32=_as_int(out_32.get(if_index)),
                in_octets_64=_as_int(in_64.get(if_index)),
                out_octets_64=_as_int(out_64.get(if_index)),
                in_errors=_as_int(in_errors.get(if_index)),
                out_errors=_as_int(out_errors.get(if_index)),
                in_discards=_as_int(in_discards.get(if_index)),
                out_discards=_as_int(out_discards.get(if_index)),
            )
        )
    return interfaces


async def fetch_device(
    engine: SnmpEngine,
    device: DeviceConfig,
    *,
    timeout: float,
    retries: int,
    walk: ColumnWalker | None = None,
) -> FetchResult:
    """Опросить одно устройство. При ошибке обязательного столбца выбрасывает SnmpError."""
    auth_data = build_auth_data(device.snmp)
    try:
        target = await UdpTransportTarget.create(
            (device.host, device.port), timeout=timeout, retries=retries
        )
    except Exception as exc:
        raise SnmpError(f"не удалось подготовить транспорт для {device.host}: {exc}") from exc

    columns, warnings = await collect_columns(
        engine,
        auth_data,
        target,
        walk=walk,
        context_data=build_context_data(device.snmp),
    )
    interfaces = build_interfaces(columns)
    return FetchResult(interfaces=tuple(interfaces), warnings=warnings)


class SnmpBackend(Protocol):
    async def fetch(self, device: DeviceConfig, *, timeout: float, retries: int) -> FetchResult: ...


class PysnmpBackend:
    """SNMP-бэкенд на pysnmp с одним SNMP-движком на процесс коллектора."""

    def __init__(self) -> None:
        self._engine = SnmpEngine()

    async def fetch(self, device: DeviceConfig, *, timeout: float, retries: int) -> FetchResult:
        return await fetch_device(self._engine, device, timeout=timeout, retries=retries)

    def close(self) -> None:
        close = getattr(self._engine, "close_dispatcher", None)
        if callable(close):
            try:
                close()
            except Exception:  # pragma: no cover - закрытие не должно ронять завершение работы
                logger.debug("Не удалось корректно закрыть SNMP-движок", exc_info=True)
