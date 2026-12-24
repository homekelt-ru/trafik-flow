"""Разбор NetFlow v5/v9 и IPFIX (NetFlow v10) датаграмм.

Модуль не зависит от БД и сетевого транспорта: на вход подаётся UDP-датаграмма
и адрес экспортёра, на выходе — нормализованные записи о потоках. Шаблоны
NetFlow v9/IPFIX кешируются между датаграммами, поэтому один экземпляр
FlowDecoder должен использоваться для всего времени работы приёмника.
"""

from __future__ import annotations

import ipaddress
import socket
import struct
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

_UINT32_MASK = 0xFFFFFFFF
_MAX_TEMPLATE_FIELDS = 512
_MAX_RECORDS_PER_PACKET = 100_000

PROTOCOL_NAMES: dict[int, str] = {
    1: "ICMP",
    2: "IGMP",
    6: "TCP",
    17: "UDP",
    47: "GRE",
    50: "ESP",
    51: "AH",
    58: "ICMPv6",
    89: "OSPF",
    103: "PIM",
    132: "SCTP",
}


def protocol_name(protocol: int) -> str:
    """Человекочитаемое имя IP-протокола по номеру."""
    return PROTOCOL_NAMES.get(protocol, f"proto-{protocol}")


def flow_service_name(
    protocol: int, src_port: int | None, dst_port: int | None
) -> str:
    """Классификация службы — Python-копия SQL-функции flow_service_name()."""
    if protocol in (6, 17) and (
        dst_port in (5060, 5061) or src_port in (5060, 5061)
    ):
        return "SIP"
    if protocol == 6 and (
        dst_port in (443, 8443) or src_port in (443, 8443)
    ):
        return "HTTPS"
    if protocol == 17 and (dst_port == 443 or src_port == 443):
        return "HTTPS"
    if protocol == 6 and (
        dst_port in (25, 465, 587) or src_port in (25, 465, 587)
    ):
        return "SMTP"
    if protocol == 6 and (
        dst_port in (143, 993) or src_port in (143, 993)
    ):
        return "IMAP"
    if protocol == 6 and (
        dst_port in (110, 995) or src_port in (110, 995)
    ):
        return "POP3"
    if protocol == 6 and (dst_port in (80, 8080) or src_port in (80, 8080)):
        return "HTTP"
    if protocol in (6, 17) and (
        dst_port in (53, 853) or src_port in (53, 853)
    ):
        return "DNS"
    if protocol == 6 and (dst_port == 22 or src_port == 22):
        return "SSH"
    if protocol in (6, 17) and (dst_port == 3389 or src_port == 3389):
        return "RDP"
    if protocol == 17 and (dst_port == 123 or src_port == 123):
        return "NTP"
    if protocol == 17 and (
        dst_port in (161, 162) or src_port in (161, 162)
    ):
        return "SNMP"
    if protocol == 17 and (dst_port in (67, 68) or src_port in (67, 68)):
        return "DHCP"
    if protocol == 6 and (dst_port == 179 or src_port == 179):
        return "BGP"
    if protocol == 6 and (dst_port == 445 or src_port == 445):
        return "SMB"
    if protocol == 6 and (dst_port == 23 or src_port == 23):
        return "Telnet"
    if protocol == 6 and (dst_port in (20, 21) or src_port in (20, 21)):
        return "FTP"
    if protocol == 17 and (
        dst_port in (500, 4500) or src_port in (500, 4500)
    ):
        return "IPsec"
    if protocol == 17 and (dst_port == 1194 or src_port == 1194):
        return "OpenVPN"
    if protocol == 17 and (dst_port == 51820 or src_port == 51820):
        return "WireGuard"
    if protocol == 6 and (dst_port == 3306 or src_port == 3306):
        return "MySQL"
    if protocol == 6 and (dst_port == 5432 or src_port == 5432):
        return "PostgreSQL"
    if protocol == 6 and (dst_port == 6379 or src_port == 6379):
        return "Redis"
    if protocol == 6:
        return "Другое (TCP)"
    if protocol == 17:
        return "Другое (UDP)"
    if protocol == 1:
        return "ICMP"
    if protocol == 58:
        return "ICMPv6"
    if protocol == 47:
        return "GRE"
    return protocol_name(protocol)


class FlowParseError(Exception):
    """Датаграмма NetFlow/IPFIX не может быть разобрана."""


@dataclass(frozen=True)
class FlowRecord:
    """Нормализованная запись о потоке."""

    timestamp: datetime
    exporter: str
    exporter_id: int
    src_ip: str
    dst_ip: str
    protocol: int
    src_port: int | None = None
    dst_port: int | None = None
    input_if: int | None = None
    output_if: int | None = None
    direction: int | None = None
    bytes: int = 0
    packets: int = 0
    flows: int = 1


@dataclass(frozen=True)
class DecodedFlowPacket:
    """Результат разбора одной UDP-датаграммы."""

    version: int
    exporter: str
    exporter_id: int
    exported_at: datetime
    records: tuple[FlowRecord, ...]
    templates_defined: int = 0


@dataclass(frozen=True)
class FlowExporterDelta:
    """Прирост счётчиков экспортёра для одного сброса в БД."""

    exporter: str
    exporter_id: int
    protocol_version: int | None
    last_seen_at: datetime
    packets_received: int = 0
    flows_received: int = 0
    parse_errors: int = 0
    dropped_packets: int = 0
    dropped_records: int = 0
    last_error: str | None = None


@dataclass(frozen=True)
class FlowExporterStatus:
    """Текущее состояние экспортёра из таблицы flow_exporters."""

    exporter: str
    exporter_id: int
    protocol_version: int | None
    first_seen_at: datetime
    last_seen_at: datetime
    packets_received: int
    flows_received: int
    parse_errors: int
    dropped_packets: int
    dropped_records: int
    last_error: str | None


@dataclass(frozen=True)
class _Field:
    ie: int
    length: int


@dataclass(frozen=True)
class _Template:
    fields: tuple[_Field, ...]
    expires_at: float


_V5_HEADER = struct.Struct("!HHIIIIBBH")
_V5_RECORD = struct.Struct("!4s4s4sHHIIIIHHBBBBHHBBH")
# RFC 3954: version(2), count(2), sysUpTime(4), unixSecs(4),
# flowSequence(4), sourceId(4) — 20 байт, без unix_nsecs.
_V9_HEADER = struct.Struct("!HHIIII")
_IPFIX_HEADER = struct.Struct("!HHIII")
_SET_HEADER = struct.Struct("!HH")
_TEMPLATE_HEADER = struct.Struct("!HH")
_V9_FIELD = struct.Struct("!HH")
_IPFIX_FIELD = struct.Struct("!HH")


def _utc_from_epoch(seconds: float) -> datetime:
    try:
        return datetime.fromtimestamp(seconds, tz=timezone.utc)
    except (OverflowError, OSError, ValueError) as exc:
        raise FlowParseError(f"некорректная временная метка: {seconds!r}") from exc


def _flow_time(
    exported_at: datetime,
    sys_uptime: int,
    first_switched: int | None,
    last_switched: int | None,
) -> datetime:
    """Время окончания потока по sysUpTime и LAST_SWITCHED/FIRST_SWITCHED."""
    switched = last_switched if last_switched is not None else first_switched
    if switched is None:
        return exported_at
    delta_ms = (sys_uptime - switched) & _UINT32_MASK
    # Если разница больше половины 32-битного счётчика, это, скорее всего,
    # рассинхронизация часов экспортёра; используем время экспорта.
    if delta_ms > 0x7FFFFFFF:
        return exported_at
    return exported_at - timedelta(milliseconds=delta_ms)


class _InvalidRecord(Exception):
    """Значения записи не помещаются в схему БД; запись пропускается."""


MAX_COUNTER_VALUE = (1 << 63) - 1
_MAX_INTEGER_VALUE = (1 << 31) - 1
_MAX_SMALLINT_VALUE = 32767
_MAX_PORT_VALUE = 65535


def _uint(raw: bytes | None) -> int | None:
    if raw is None or len(raw) == 0:
        return None
    if len(raw) > 16:
        raise _InvalidRecord("числовое поле слишком длинное")
    return int.from_bytes(raw, "big", signed=False)


def _checked_uint(raw: bytes | None, max_value: int) -> int | None:
    value = _uint(raw)
    if value is not None and value > max_value:
        raise _InvalidRecord(f"значение {value} превышает допустимое {max_value}")
    return value


def _ip_from_raw(raw: bytes | None) -> str | None:
    if not raw:
        return None
    if len(raw) == 4:
        return socket.inet_ntop(socket.AF_INET, raw)
    if len(raw) == 16:
        return socket.inet_ntop(socket.AF_INET6, raw)
    raise _InvalidRecord(f"некорректная длина IP-адреса: {len(raw)}")


def _extract_ips(
    values: Mapping[int, bytes], v4_src: int, v4_dst: int, v6_src: int, v6_dst: int
) -> tuple[str, str] | None:
    src = _ip_from_raw(values.get(v6_src)) or _ip_from_raw(values.get(v4_src))
    dst = _ip_from_raw(values.get(v6_dst)) or _ip_from_raw(values.get(v4_dst))
    if src is None and dst is None:
        return None
    has_v6 = bool(values.get(v6_src) or values.get(v6_dst))
    missing = "::" if has_v6 else "0.0.0.0"
    return src or missing, dst or missing


def _protocol_number(values: Mapping[int, bytes], ie: int = 4) -> int:
    return _checked_uint(values.get(ie), 255) or 0


def _ports(values: Mapping[int, bytes]) -> tuple[int | None, int | None]:
    return (
        _checked_uint(values.get(7), _MAX_PORT_VALUE),
        _checked_uint(values.get(11), _MAX_PORT_VALUE),
    )


def _interfaces(
    values: Mapping[int, bytes], input_ie: int = 10, output_ie: int = 14
) -> tuple[int | None, int | None]:
    return (
        _checked_uint(values.get(input_ie), _MAX_INTEGER_VALUE),
        _checked_uint(values.get(output_ie), _MAX_INTEGER_VALUE),
    )


class FlowDecoder:
    """Потоковый декодер NetFlow v5/v9/IPFIX с кешем шаблонов."""

    def __init__(
        self,
        *,
        template_ttl_seconds: float = 1800.0,
        clock: Callable[[], float] = time.monotonic,
        max_templates: int = 16384,
        max_records_per_packet: int = _MAX_RECORDS_PER_PACKET,
    ) -> None:
        self._template_ttl = template_ttl_seconds
        self._clock = clock
        self._max_templates = max_templates
        self._max_records = max_records_per_packet
        self._templates: dict[tuple[str, int, int, int, int], _Template] = {}
        self._last_prune_at = float("-inf")
        self._exporter_cache: dict[str, str] = {}

    # --- Кеш шаблонов ---

    def _template_key(
        self,
        exporter: str,
        exporter_port: int,
        version: int,
        source_id: int,
        template_id: int,
    ) -> tuple[str, int, int, int, int]:
        # Транспортная сессия (IP + UDP-порт) входит в ключ: два экспортёра
        # за одним NAT с одинаковыми domain/template ID не перезапишут шаблоны.
        return exporter, exporter_port, version, source_id, template_id

    def _store_template(
        self,
        exporter: str,
        exporter_port: int,
        version: int,
        source_id: int,
        template_id: int,
        fields: tuple[_Field, ...],
        now: float,
    ) -> None:
        if template_id < 256:
            return
        # Периодическая очистка истёкших шаблонов (не на каждом пакете).
        if now - self._last_prune_at >= min(self._template_ttl / 4, 60.0):
            self._prune_templates(now)
            self._last_prune_at = now
        key = self._template_key(exporter, exporter_port, version, source_id, template_id)
        if key not in self._templates and len(self._templates) >= self._max_templates:
            # Ограничиваем память: удаляем самую старую запись кеша за O(1).
            self._templates.pop(next(iter(self._templates)), None)
        self._templates[key] = _Template(fields=fields, expires_at=now + self._template_ttl)

    def _get_template(
        self,
        exporter: str,
        exporter_port: int,
        version: int,
        source_id: int,
        template_id: int,
        now: float,
    ) -> _Template | None:
        key = self._template_key(exporter, exporter_port, version, source_id, template_id)
        template = self._templates.get(key)
        if template is None:
            return None
        if template.expires_at <= now:
            self._templates.pop(key, None)
            return None
        return template

    def _remove_template(
        self,
        exporter: str,
        exporter_port: int,
        version: int,
        source_id: int,
        template_id: int,
    ) -> None:
        self._templates.pop(
            self._template_key(exporter, exporter_port, version, source_id, template_id),
            None,
        )

    def _prune_templates(self, now: float) -> None:
        expired = [key for key, template in self._templates.items() if template.expires_at <= now]
        for key in expired:
            self._templates.pop(key, None)

    # --- Публичная точка входа ---

    def decode_datagram(
        self,
        data: bytes,
        exporter: str,
        *,
        exporter_port: int = 0,
        received_at: datetime | None = None,
    ) -> DecodedFlowPacket:
        """Разобрать одну UDP-датаграмму.

        ``received_at`` используется только как fallback, если в пакете нет
        пригодной временной метки; для NetFlow v5/v9/IPFIX время обычно берётся
        из заголовка/полей записи.
        """
        exporter_ip = self._exporter_cache.get(exporter)
        if exporter_ip is None:
            try:
                exporter_ip = str(ipaddress.ip_address(exporter))
            except ValueError as exc:
                raise FlowParseError(f"некорректный адрес экспортёра: {exporter!r}") from exc
            if len(self._exporter_cache) >= 256:
                self._exporter_cache.clear()
            self._exporter_cache[exporter] = exporter_ip
        raw = bytes(data)
        if len(raw) < 2:
            raise FlowParseError("датаграмма слишком короткая")
        (version,) = struct.unpack_from("!H", raw, 0)
        if version == 5:
            return self._decode_v5(raw, exporter_ip)
        if version == 9:
            return self._decode_v9(raw, exporter_ip, exporter_port)
        if version == 10:
            return self._decode_ipfix(
                raw, exporter_ip, exporter_port, received_at=received_at
            )
        raise FlowParseError(f"неподдерживаемая версия NetFlow/IPFIX: {version}")

    # --- NetFlow v5 ---

    def _decode_v5(self, raw: bytes, exporter: str) -> DecodedFlowPacket:
        if len(raw) < _V5_HEADER.size:
            raise FlowParseError("короткий заголовок NetFlow v5")
        (
            _version,
            count,
            sys_uptime,
            unix_secs,
            unix_nsecs,
            _flow_sequence,
            _engine_type,
            _engine_id,
            _sampling_interval,
        ) = _V5_HEADER.unpack_from(raw, 0)
        if count > self._max_records:
            raise FlowParseError("слишком много записей NetFlow v5")
        expected = _V5_HEADER.size + count * _V5_RECORD.size
        if len(raw) < expected:
            raise FlowParseError("датаграмма NetFlow v5 обрезана")
        exported_at = _utc_from_epoch(unix_secs + unix_nsecs / 1_000_000_000)
        records: list[FlowRecord] = []
        for index in range(count):
            (
                src_raw,
                dst_raw,
                _next_hop,
                input_if,
                output_if,
                packets,
                octets,
                first_switched,
                last_switched,
                src_port,
                dst_port,
                _pad1,
                _tcp_flags,
                protocol,
                _tos,
                _src_as,
                _dst_as,
                _src_mask,
                _dst_mask,
                _pad2,
            ) = _V5_RECORD.unpack_from(raw, _V5_HEADER.size + index * _V5_RECORD.size)
            records.append(
                FlowRecord(
                    timestamp=_flow_time(
                        exported_at, sys_uptime, first_switched, last_switched
                    ),
                    exporter=exporter,
                    exporter_id=0,
                    src_ip=socket.inet_ntop(socket.AF_INET, src_raw),
                    dst_ip=socket.inet_ntop(socket.AF_INET, dst_raw),
                    protocol=protocol,
                    src_port=src_port,
                    dst_port=dst_port,
                    input_if=input_if,
                    output_if=output_if,
                    bytes=octets,
                    packets=packets,
                )
            )
        return DecodedFlowPacket(
            version=5,
            exporter=exporter,
            exporter_id=0,
            exported_at=exported_at,
            records=tuple(records),
        )

    # --- NetFlow v9 ---

    def _decode_v9(
        self, raw: bytes, exporter: str, exporter_port: int
    ) -> DecodedFlowPacket:
        if len(raw) < _V9_HEADER.size:
            raise FlowParseError("короткий заголовок NetFlow v9")
        (
            _version,
            _count,
            sys_uptime,
            unix_secs,
            _flow_sequence,
            source_id,
        ) = _V9_HEADER.unpack_from(raw, 0)
        exported_at = _utc_from_epoch(unix_secs)
        now = self._clock()
        records: list[FlowRecord] = []
        templates_defined = 0
        offset = _V9_HEADER.size
        while offset + _SET_HEADER.size <= len(raw):
            set_id, set_length = _SET_HEADER.unpack_from(raw, offset)
            if set_length < _SET_HEADER.size:
                raise FlowParseError("некорректная длина FlowSet в NetFlow v9")
            end = offset + set_length
            if end > len(raw):
                raise FlowParseError("FlowSet NetFlow v9 выходит за границы датаграммы")
            body = raw[offset + _SET_HEADER.size : end]
            if set_id == 0:
                templates_defined += self._parse_v9_templates(
                    body, exporter, exporter_port, source_id, now
                )
            elif set_id == 1:
                # Options Template FlowSet: служебные записи не нужны для анализа.
                # Шаблон с тем же ID мог быть определён ранее — убираем его,
                # чтобы не разобрать options-данные старым шаблоном.
                self._withdraw_v9_options_templates(
                    body, exporter, exporter_port, source_id
                )
            elif set_id >= 256:
                template = self._get_template(
                    exporter, exporter_port, 9, source_id, set_id, now
                )
                if template is not None:
                    self._decode_v9_data(
                        body,
                        template,
                        exporter=exporter,
                        exporter_id=source_id,
                        exported_at=exported_at,
                        sys_uptime=sys_uptime,
                        records=records,
                    )
            offset = end
        return DecodedFlowPacket(
            version=9,
            exporter=exporter,
            exporter_id=source_id,
            exported_at=exported_at,
            records=tuple(records),
            templates_defined=templates_defined,
        )

    def _parse_v9_templates(
        self,
        body: bytes,
        exporter: str,
        exporter_port: int,
        source_id: int,
        now: float,
    ) -> int:
        offset = 0
        defined = 0
        while offset + _TEMPLATE_HEADER.size <= len(body):
            template_id, field_count = _TEMPLATE_HEADER.unpack_from(body, offset)
            offset += _TEMPLATE_HEADER.size
            if template_id == 0 and field_count == 0:
                break  # выравнивающий padding в конце FlowSet
            if field_count == 0:
                self._remove_template(exporter, exporter_port, 9, source_id, template_id)
                continue
            if field_count > _MAX_TEMPLATE_FIELDS:
                raise FlowParseError("слишком много полей в шаблоне NetFlow v9")
            needed = field_count * _V9_FIELD.size
            if offset + needed > len(body):
                raise FlowParseError("шаблон NetFlow v9 обрезан")
            fields = tuple(
                _Field(*_V9_FIELD.unpack_from(body, offset + index * _V9_FIELD.size))
                for index in range(field_count)
            )
            offset += needed
            self._store_template(
                exporter, exporter_port, 9, source_id, template_id, fields, now
            )
            defined += 1
        return defined

    def _withdraw_v9_options_templates(
        self, body: bytes, exporter: str, exporter_port: int, source_id: int
    ) -> None:
        """NetFlow v9 options-шаблон: извлекаем template ID и не кешируем его."""
        offset = 0
        while offset + _TEMPLATE_HEADER.size <= len(body):
            template_id, field_count = _TEMPLATE_HEADER.unpack_from(body, offset)
            offset += _TEMPLATE_HEADER.size
            if template_id == 0 and field_count == 0:
                break
            if field_count > _MAX_TEMPLATE_FIELDS:
                raise FlowParseError("слишком много полей в options-шаблоне NetFlow v9")
            needed = field_count * _V9_FIELD.size
            if offset + needed > len(body):
                raise FlowParseError("options-шаблон NetFlow v9 обрезан")
            offset += needed
            self._remove_template(exporter, exporter_port, 9, source_id, template_id)

    def _decode_v9_data(
        self,
        body: bytes,
        template: _Template,
        *,
        exporter: str,
        exporter_id: int,
        exported_at: datetime,
        sys_uptime: int,
        records: list[FlowRecord],
    ) -> None:
        if not template.fields:
            return
        record_length = sum(field.length for field in template.fields)
        if record_length <= 0 or record_length > 65535:
            raise FlowParseError("некорректная длина записи в шаблоне NetFlow v9")
        for offset in range(0, len(body) - record_length + 1, record_length):
            values: dict[int, bytes] = {}
            position = offset
            for field in template.fields:
                values[field.ie] = body[position : position + field.length]
                position += field.length
            record = self._build_v9_record(
                values,
                exporter=exporter,
                exporter_id=exporter_id,
                exported_at=exported_at,
                sys_uptime=sys_uptime,
            )
            if record is not None:
                if len(records) >= self._max_records:
                    raise FlowParseError("слишком много записей в датаграмме NetFlow v9")
                records.append(record)

    def _build_v9_record(
        self,
        values: Mapping[int, bytes],
        *,
        exporter: str,
        exporter_id: int,
        exported_at: datetime,
        sys_uptime: int,
    ) -> FlowRecord | None:
        try:
            addresses = _extract_ips(values, 8, 12, 27, 28)
            if addresses is None:
                return None
            src_ip, dst_ip = addresses
            octets = _checked_uint(values.get(1), MAX_COUNTER_VALUE)
            if octets is None:
                octets = _checked_uint(values.get(23), MAX_COUNTER_VALUE)
            packets = _checked_uint(values.get(2), MAX_COUNTER_VALUE)
            if packets is None:
                packets = _checked_uint(values.get(24), MAX_COUNTER_VALUE)
            octets = octets or 0
            packets = packets or 0
            if octets == 0 and packets == 0:
                return None
            src_port, dst_port = _ports(values)
            input_if, output_if = _interfaces(values)
            timestamp = self._v9_timestamp(values, exported_at, sys_uptime)
            return FlowRecord(
                timestamp=timestamp,
                exporter=exporter,
                exporter_id=exporter_id,
                src_ip=src_ip,
                dst_ip=dst_ip,
                protocol=_protocol_number(values),
                src_port=src_port,
                dst_port=dst_port,
                input_if=input_if,
                output_if=output_if,
                direction=_checked_uint(values.get(61), _MAX_SMALLINT_VALUE),
                bytes=octets,
                packets=packets,
            )
        except _InvalidRecord:
            return None

    @staticmethod
    def _v9_timestamp(
        values: Mapping[int, bytes], exported_at: datetime, sys_uptime: int
    ) -> datetime:
        # Некоторые экспортёры (включая отдельные версии RouterOS/Cisco)
        # передают в NetFlow v9 поля 152/153 в формате IPFIX
        # (flowStart/EndMilliseconds). Если они есть — используем их.
        for ie in (153, 152):
            value = _uint(values.get(ie))
            if value is None:
                continue
            try:
                timestamp = datetime.fromtimestamp(value / 1000.0, tz=timezone.utc)
            except (OverflowError, OSError, ValueError):
                continue
            if 946684800 <= timestamp.timestamp() <= 4102444800:
                return timestamp
        return _flow_time(
            exported_at,
            sys_uptime,
            _uint(values.get(22)),
            _uint(values.get(21)),
        )

    # --- IPFIX (NetFlow v10) ---

    def _decode_ipfix(
        self,
        raw: bytes,
        exporter: str,
        exporter_port: int,
        *,
        received_at: datetime | None = None,
    ) -> DecodedFlowPacket:
        if len(raw) < _IPFIX_HEADER.size:
            raise FlowParseError("короткий заголовок IPFIX")
        version, message_length, export_time, _sequence, domain_id = (
            _IPFIX_HEADER.unpack_from(raw, 0)
        )
        if message_length < _IPFIX_HEADER.size:
            raise FlowParseError("некорректная длина сообщения IPFIX")
        if message_length > len(raw):
            raise FlowParseError("сообщение IPFIX обрезано")
        raw = raw[:message_length]
        exported_at = _utc_from_epoch(export_time)
        now = self._clock()
        records: list[FlowRecord] = []
        templates_defined = 0
        offset = _IPFIX_HEADER.size
        while offset + _SET_HEADER.size <= len(raw):
            set_id, set_length = _SET_HEADER.unpack_from(raw, offset)
            if set_length < _SET_HEADER.size:
                raise FlowParseError("некорректная длина набора IPFIX")
            end = offset + set_length
            if end > len(raw):
                raise FlowParseError("набор IPFIX выходит за границы сообщения")
            body = raw[offset + _SET_HEADER.size : end]
            if set_id == 2:
                templates_defined += self._parse_ipfix_templates(
                    body, exporter, exporter_port, domain_id, now
                )
            elif set_id == 3:
                # Options Template Set не нужен для учёта потоков, но его
                # template ID нужно убрать из кеша, чтобы не разобрать
                # options-данные старым шаблоном.
                self._withdraw_ipfix_options_templates(
                    body, exporter, exporter_port, domain_id
                )
            elif set_id >= 256:
                template = self._get_template(
                    exporter, exporter_port, 10, domain_id, set_id, now
                )
                if template is not None:
                    self._decode_ipfix_data(
                        body,
                        template,
                        exporter=exporter,
                        exporter_id=domain_id,
                        exported_at=exported_at,
                        fallback_at=received_at or exported_at,
                        records=records,
                    )
            offset = end
        return DecodedFlowPacket(
            version=10,
            exporter=exporter,
            exporter_id=domain_id,
            exported_at=exported_at,
            records=tuple(records),
            templates_defined=templates_defined,
        )

    def _parse_ipfix_templates(
        self,
        body: bytes,
        exporter: str,
        exporter_port: int,
        domain_id: int,
        now: float,
    ) -> int:
        offset = 0
        defined = 0
        while offset + _TEMPLATE_HEADER.size <= len(body):
            template_id, field_count = _TEMPLATE_HEADER.unpack_from(body, offset)
            offset += _TEMPLATE_HEADER.size
            if template_id == 0 and field_count == 0:
                break
            if field_count == 0:
                self._remove_template(exporter, exporter_port, 10, domain_id, template_id)
                continue
            if field_count > _MAX_TEMPLATE_FIELDS:
                raise FlowParseError("слишком много полей в шаблоне IPFIX")
            fields: list[_Field] = []
            for _ in range(field_count):
                if offset + _IPFIX_FIELD.size > len(body):
                    raise FlowParseError("шаблон IPFIX обрезан")
                raw_id, length = _IPFIX_FIELD.unpack_from(body, offset)
                offset += _IPFIX_FIELD.size
                enterprise = bool(raw_id & 0x8000)
                ie = raw_id & 0x7FFF
                if enterprise:
                    # Enterprise-specific information element: 4 байта номера
                    # предприятия следуют сразу за полем. Значение такого поля
                    # не должно перекрывать стандартный IE с тем же номером.
                    if offset + 4 > len(body):
                        raise FlowParseError("шаблон IPFIX обрезан в enterprise-поле")
                    offset += 4
                    ie = -1
                fields.append(_Field(ie=ie, length=length))
            self._store_template(
                exporter, exporter_port, 10, domain_id, template_id, tuple(fields), now
            )
            defined += 1
        return defined

    def _withdraw_ipfix_options_templates(
        self, body: bytes, exporter: str, exporter_port: int, domain_id: int
    ) -> None:
        offset = 0
        while offset + 6 <= len(body):
            template_id, field_count, _scope_count = struct.unpack_from("!HHH", body, offset)
            offset += 6
            if template_id == 0 and field_count == 0:
                break
            if field_count > _MAX_TEMPLATE_FIELDS:
                raise FlowParseError("слишком много полей в options-шаблоне IPFIX")
            for _ in range(field_count):
                if offset + _IPFIX_FIELD.size > len(body):
                    raise FlowParseError("options-шаблон IPFIX обрезан")
                raw_id, _length = _IPFIX_FIELD.unpack_from(body, offset)
                offset += _IPFIX_FIELD.size
                if raw_id & 0x8000:
                    if offset + 4 > len(body):
                        raise FlowParseError("options-шаблон IPFIX обрезан")
                    offset += 4
            self._remove_template(exporter, exporter_port, 10, domain_id, template_id)

    @staticmethod
    def _parse_ipfix_record(
        body: bytes, offset: int, fields: tuple[_Field, ...]
    ) -> tuple[dict[int, bytes], int] | None:
        values: dict[int, bytes] = {}
        position = offset
        for field in fields:
            if field.length == 0xFFFF:
                if position >= len(body):
                    return None
                first = body[position]
                if first < 255:
                    length = first
                    position += 1
                else:
                    if position + 3 > len(body):
                        return None
                    length = int.from_bytes(body[position + 1 : position + 3], "big")
                    position += 3
            else:
                length = field.length
            if position + length > len(body):
                return None
            raw_value = body[position : position + length]
            position += length
            if field.ie >= 0:
                values[field.ie] = raw_value
        return values, position

    def _decode_ipfix_data(
        self,
        body: bytes,
        template: _Template,
        *,
        exporter: str,
        exporter_id: int,
        exported_at: datetime,
        fallback_at: datetime,
        records: list[FlowRecord],
    ) -> None:
        if not template.fields:
            return
        offset = 0
        while offset < len(body):
            parsed = self._parse_ipfix_record(body, offset, template.fields)
            if parsed is None:
                break  # padding или обрезанная запись
            values, new_offset = parsed
            if new_offset <= offset:
                break
            offset = new_offset
            record = self._build_ipfix_record(
                values,
                exporter=exporter,
                exporter_id=exporter_id,
                exported_at=exported_at,
                fallback_at=fallback_at,
            )
            if record is not None:
                if len(records) >= self._max_records:
                    raise FlowParseError("слишком много записей в сообщении IPFIX")
                records.append(record)

    @staticmethod
    def _ipfix_timestamp(
        values: Mapping[int, bytes], exported_at: datetime, fallback_at: datetime
    ) -> datetime:
        # 153/152 — dateTimeMilliseconds, 151/150 — dateTimeSeconds.
        for ie, scale in ((153, 1_000.0), (152, 1_000.0), (151, 1.0), (150, 1.0)):
            value = _uint(values.get(ie))
            if value is None:
                continue
            try:
                timestamp = datetime.fromtimestamp(value / scale, tz=timezone.utc)
            except (OverflowError, OSError, ValueError):
                continue
            if 946684800 <= timestamp.timestamp() <= 4102444800:  # 2000..2100
                return timestamp
        if exported_at.year >= 2000:
            return exported_at
        return fallback_at

    def _build_ipfix_record(
        self,
        values: Mapping[int, bytes],
        *,
        exporter: str,
        exporter_id: int,
        exported_at: datetime,
        fallback_at: datetime,
    ) -> FlowRecord | None:
        try:
            addresses = _extract_ips(values, 8, 12, 27, 28)
            if addresses is None:
                return None
            src_ip, dst_ip = addresses
            octets = _checked_uint(values.get(1), MAX_COUNTER_VALUE)
            if octets is None:
                octets = _checked_uint(values.get(23), MAX_COUNTER_VALUE)
            if octets is None:
                # IE 85 — octetTotalCount (только IPFIX).
                octets = _checked_uint(values.get(85), MAX_COUNTER_VALUE)
            packets = _checked_uint(values.get(2), MAX_COUNTER_VALUE)
            if packets is None:
                packets = _checked_uint(values.get(24), MAX_COUNTER_VALUE)
            if packets is None:
                # IE 86 — packetTotalCount (только IPFIX).
                packets = _checked_uint(values.get(86), MAX_COUNTER_VALUE)
            octets = octets or 0
            packets = packets or 0
            if octets == 0 and packets == 0:
                return None
            src_port, dst_port = _ports(values)
            input_if, output_if = _interfaces(values)
            return FlowRecord(
                timestamp=self._ipfix_timestamp(values, exported_at, fallback_at),
                exporter=exporter,
                exporter_id=exporter_id,
                src_ip=src_ip,
                dst_ip=dst_ip,
                protocol=_protocol_number(values),
                src_port=src_port,
                dst_port=dst_port,
                input_if=input_if,
                output_if=output_if,
                direction=_checked_uint(values.get(61), _MAX_SMALLINT_VALUE),
                bytes=octets,
                packets=packets,
            )
        except _InvalidRecord:
            return None
