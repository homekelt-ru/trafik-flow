"""Работа с TimescaleDB: устройства из админки, замеры, состояние опроса."""

from __future__ import annotations

import asyncio
import ipaddress
import logging
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Any

from psycopg import AsyncConnection, errors
from psycopg_pool import AsyncConnectionPool

from .config import DatabaseSettings, DeviceConfig
from .crypto import SecretCipher
from .device_store import (
    AggregateCleanupError,
    DeviceStatus,
    DuplicateDeviceError,
    StoredDevice,
    VersionConflictError,
    config_to_columns,
)
from .flows import FlowExporterDelta, FlowExporterStatus, FlowRecord, flow_service_name
from .models import InterfaceSnapshot, Sample

logger = logging.getLogger(__name__)

_DEVICE_COLUMNS = (
    "id, name, host, port, enabled, snmp_version, community_enc, v3_username, "
    "v3_context_name, v3_security_level, v3_auth_protocol, v3_auth_password_enc, "
    "v3_priv_protocol, v3_priv_password_enc, poll_interval_seconds, timeout_seconds, "
    "retries, include_patterns, exclude_patterns, updated_at"
)

_DEVICE_WRITE_FIELDS = (
    "name",
    "host",
    "port",
    "enabled",
    "snmp_version",
    "community_enc",
    "v3_username",
    "v3_context_name",
    "v3_security_level",
    "v3_auth_protocol",
    "v3_auth_password_enc",
    "v3_priv_protocol",
    "v3_priv_password_enc",
    "poll_interval_seconds",
    "timeout_seconds",
    "retries",
    "include_patterns",
    "exclude_patterns",
)

_INSERT_SAMPLES = """
INSERT INTO samples (
    time, interface_id, in_octets, out_octets, in_bps, out_bps,
    in_errors, out_errors, in_discards, out_discards,
    in_errors_delta, out_errors_delta, in_discards_delta, out_discards_delta,
    in_errors_ps, out_errors_ps, in_discards_ps, out_discards_ps,
    oper_status, utilization_in_pct, utilization_out_pct
)
SELECT * FROM unnest(
    %s::timestamptz[], %s::bigint[], %s::bigint[], %s::bigint[],
    %s::double precision[], %s::double precision[],
    %s::bigint[], %s::bigint[], %s::bigint[], %s::bigint[],
    %s::bigint[], %s::bigint[], %s::bigint[], %s::bigint[],
    %s::double precision[], %s::double precision[],
    %s::double precision[], %s::double precision[],
    %s::smallint[], %s::double precision[], %s::double precision[]
)
ON CONFLICT (time, interface_id) DO NOTHING
"""

_COPY_FLOW_RECORDS = """
COPY flow_records (
    time, exporter_ip, exporter_id, src_ip, dst_ip, protocol,
    src_port, dst_port, input_if, output_if, direction, bytes, packets, flows
) FROM STDIN
"""

_ROLLUP_CASTS = {
    "bucket": "timestamptz[]",
    "exporter_ip": "inet[]",
    "protocol": "smallint[]",
    "service": "text[]",
    "dst_port": "integer[]",
    "src_ip": "inet[]",
    "dst_ip": "inet[]",
    "bytes": "bigint[]",
    "packets": "bigint[]",
    "flows": "bigint[]",
}

_ROLLUP_COMMON: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("stats", ("exporter_ip", "protocol", "service")),
    ("sources", ("src_ip",)),
    ("destinations", ("dst_ip",)),
    ("ports", ("protocol", "service", "dst_port")),
    ("pairs", ("exporter_ip", "protocol", "service", "src_ip", "dst_ip")),
)

_ROLLUP_SPECS: tuple[tuple[str, tuple[str, ...], tuple[str, ...]], ...] = tuple(
    (
        f"flow_{kind}_5m",
        ("bucket", *keys),
        ("bytes", "packets", "flows"),
    )
    for kind, keys in _ROLLUP_COMMON
)


def _rollup_upsert_sql(
    table: str, keys: tuple[str, ...], values: tuple[str, ...]
) -> str:
    columns = (*keys, *values)
    arrays = ", ".join(f"%s::{_ROLLUP_CASTS[column]}" for column in columns)
    assignments = ", ".join(
        f"{value} = {table}.{value} + EXCLUDED.{value}" for value in values
    )
    return (
        f"INSERT INTO {table} ({', '.join(columns)}) "
        f"SELECT * FROM unnest({arrays}) "
        f"ON CONFLICT ({', '.join(keys)}) DO UPDATE SET {assignments}"
    )


_ROLLUP_SQL = {
    table: _rollup_upsert_sql(table, keys, values)
    for table, keys, values in _ROLLUP_SPECS
}


_RAW_ROLLUP_INSERT = (
    """
    INSERT INTO flow_stats_5m (
        bucket, exporter_ip, protocol, service, bytes, packets, flows
    )
    SELECT time_bucket(INTERVAL '5 minutes', time), exporter_ip,
           protocol,
           flow_service_name(protocol, src_port, dst_port),
           sum(bytes)::bigint, sum(packets)::bigint,
           sum(flows)::bigint
    FROM flow_records WHERE time >= %s AND time < %s
    GROUP BY 1, 2, 3, 4
    """,
    """
    INSERT INTO flow_sources_5m (bucket, src_ip, bytes, packets, flows)
    SELECT time_bucket(INTERVAL '5 minutes', time), src_ip,
           sum(bytes)::bigint, sum(packets)::bigint,
           sum(flows)::bigint
    FROM flow_records WHERE time >= %s AND time < %s
    GROUP BY 1, 2
    """,
    """
    INSERT INTO flow_destinations_5m (bucket, dst_ip, bytes, packets, flows)
    SELECT time_bucket(INTERVAL '5 minutes', time), dst_ip,
           sum(bytes)::bigint, sum(packets)::bigint,
           sum(flows)::bigint
    FROM flow_records WHERE time >= %s AND time < %s
    GROUP BY 1, 2
    """,
    """
    INSERT INTO flow_ports_5m (
        bucket, protocol, service, dst_port, bytes, packets, flows
    )
    SELECT time_bucket(INTERVAL '5 minutes', time), protocol,
           flow_service_name(protocol, src_port, dst_port),
           COALESCE(dst_port, -1),
           sum(bytes)::bigint, sum(packets)::bigint,
           sum(flows)::bigint
    FROM flow_records WHERE time >= %s AND time < %s
    GROUP BY 1, 2, 3, 4
    """,
    """
    INSERT INTO flow_pairs_5m (
        bucket, exporter_ip, protocol, service, src_ip, dst_ip,
        bytes, packets, flows
    )
    SELECT time_bucket(INTERVAL '5 minutes', time), exporter_ip,
           protocol,
           flow_service_name(protocol, src_port, dst_port),
           src_ip, dst_ip,
           sum(bytes)::bigint, sum(packets)::bigint,
           sum(flows)::bigint
    FROM flow_records WHERE time >= %s AND time < %s
    GROUP BY 1, 2, 3, 4, 5, 6
    """,
)


def _bucket_5m(timestamp: datetime) -> datetime:
    utc = timestamp.astimezone(timezone.utc)
    return utc.replace(minute=(utc.minute // 5) * 5, second=0, microsecond=0)


def _bucket_hour(timestamp: datetime) -> datetime:
    return timestamp.astimezone(timezone.utc).replace(
        minute=0, second=0, microsecond=0
    )


def _bucket_day(timestamp: datetime) -> datetime:
    return timestamp.astimezone(timezone.utc).replace(
        hour=0, minute=0, second=0, microsecond=0
    )


def _collect_flow_rollups(
    flows: Sequence[FlowRecord],
) -> tuple[dict[str, list[tuple[Any, ...]]], list[datetime]]:
    """Сгруппировать пачку потоков в 5-минутные агрегаты для дашборда."""
    stats: dict[tuple[datetime, str, int, str], list[int]] = {}
    sources: dict[tuple[datetime, str], list[int]] = {}
    destinations: dict[tuple[datetime, str], list[int]] = {}
    ports: dict[tuple[datetime, int, str, int], list[int]] = {}
    pairs: dict[tuple[datetime, str, int, str, str, str], list[int]] = {}
    dirty_hours: set[datetime] = set()

    for flow in flows:
        bucket = _bucket_5m(flow.timestamp)
        dirty_hours.add(_bucket_hour(bucket))
        service = flow_service_name(flow.protocol, flow.src_port, flow.dst_port)
        dst_port = -1 if flow.dst_port is None else flow.dst_port
        b, p, f = flow.bytes, flow.packets, flow.flows

        key = (bucket, flow.exporter, flow.protocol, service)
        row = stats.get(key)
        if row is None:
            stats[key] = [b, p, f]
        else:
            row[0] += b
            row[1] += p
            row[2] += f

        key_src = (bucket, flow.src_ip)
        row = sources.get(key_src)
        if row is None:
            sources[key_src] = [b, p, f]
        else:
            row[0] += b
            row[1] += p
            row[2] += f

        key_dst = (bucket, flow.dst_ip)
        row = destinations.get(key_dst)
        if row is None:
            destinations[key_dst] = [b, p, f]
        else:
            row[0] += b
            row[1] += p
            row[2] += f

        key_port = (bucket, flow.protocol, service, dst_port)
        row = ports.get(key_port)
        if row is None:
            ports[key_port] = [b, p, f]
        else:
            row[0] += b
            row[1] += p
            row[2] += f

        key_pair = (
            bucket,
            flow.exporter,
            flow.protocol,
            service,
            flow.src_ip,
            flow.dst_ip,
        )
        row = pairs.get(key_pair)
        if row is None:
            pairs[key_pair] = [b, p, f]
        else:
            row[0] += b
            row[1] += p
            row[2] += f

    return (
        {
            "flow_stats_5m": [(*key, *value) for key, value in stats.items()],
            "flow_sources_5m": [(*key, *value) for key, value in sources.items()],
            "flow_destinations_5m": [
                (*key, *value) for key, value in destinations.items()
            ],
            "flow_ports_5m": [(*key, *value) for key, value in ports.items()],
            "flow_pairs_5m": [(*key, *value) for key, value in pairs.items()],
        },
        sorted(dirty_hours),
    )

_UPSERT_FLOW_EXPORTER = """
INSERT INTO flow_exporters (
    exporter_ip, exporter_id, protocol_version, first_seen_at, last_seen_at,
    packets_received, flows_received, parse_errors, dropped_packets,
    dropped_records, last_error, updated_at
) VALUES (
    %s::inet, %s, %s, %s, %s,
    %s, %s, %s, %s,
    %s, %s, now()
)
ON CONFLICT (exporter_ip, exporter_id) DO UPDATE
SET protocol_version = COALESCE(EXCLUDED.protocol_version, flow_exporters.protocol_version),
    last_seen_at = GREATEST(flow_exporters.last_seen_at, EXCLUDED.last_seen_at),
    packets_received = flow_exporters.packets_received + EXCLUDED.packets_received,
    flows_received = flow_exporters.flows_received + EXCLUDED.flows_received,
    parse_errors = flow_exporters.parse_errors + EXCLUDED.parse_errors,
    dropped_packets = flow_exporters.dropped_packets + EXCLUDED.dropped_packets,
    dropped_records = flow_exporters.dropped_records + EXCLUDED.dropped_records,
    last_error = COALESCE(EXCLUDED.last_error, flow_exporters.last_error),
    updated_at = now()
"""


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _safe_filter_text(value: str | None, max_length: int) -> str:
    if not value:
        return ""
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        # Управляющие символы и NUL недопустимы в текстовых параметрах psycopg.
        return ""
    return value.strip()[:max_length]


def _ip_filter_condition(column: str, value: str | None) -> tuple[str, str] | None:
    text = _safe_filter_text(value, 64)
    if not text:
        return None
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        # Частичный адрес (например, 192.168.1.) ищем как подстроку.
        return f"host({column}) ILIKE %s", f"%{_escape_like(text)}%"
    if getattr(address, "scope_id", None):
        # IPv6 с идентификатором зоны (fe80::1%eth0) не является inet для
        # PostgreSQL — ищем как подстроку, не отдавая его в ::inet.
        return f"host({column}) ILIKE %s", f"%{_escape_like(text)}%"
    # Полный IP сравниваем напрямую с inet: это быстрее ILIKE по host()
    # и позволяет использовать индекс (src_ip/dst_ip, time DESC).
    return f"{column} = %s::inet", str(address)


def _flow_conditions(
    since: datetime,
    until: datetime,
    src_ip: str | None,
    dst_ip: str | None,
    service: str | None,
    table: str,
) -> tuple[str, list[Any]]:
    # Агрегаты хранят корзины по времени начала; включаем корзину, в которую
    # попадает since, чтобы не терять данные у левой границы периода.
    if "_1d" in table:
        bucket_interval = "1 day"
    elif "_1h" in table:
        bucket_interval = "1 hour"
    else:
        bucket_interval = "5 minutes"
    clauses = [
        f"bucket >= time_bucket(INTERVAL '{bucket_interval}', %s)",
        "bucket <= %s",
    ]
    params: list[Any] = [since, until]
    for column, value in (("src_ip", src_ip), ("dst_ip", dst_ip)):
        condition = _ip_filter_condition(column, value)
        if condition is not None:
            clauses.append(condition[0])
            params.append(condition[1])
    cleaned_service = _safe_filter_text(service, 128)
    if cleaned_service:
        clauses.append("service = %s")
        params.append(cleaned_service)
    return " AND ".join(clauses), params


def _raw_flow_conditions(
    since: datetime,
    until: datetime,
    src_ip: str | None,
    dst_ip: str | None,
    service: str | None,
) -> tuple[str, list[Any]]:
    clauses = ["time >= %s", "time <= %s"]
    params: list[Any] = [since, until]
    for column, value in (("src_ip", src_ip), ("dst_ip", dst_ip)):
        condition = _ip_filter_condition(column, value)
        if condition is not None:
            clauses.append(condition[0])
            params.append(condition[1])
    cleaned_service = _safe_filter_text(service, 128)
    if cleaned_service:
        clauses.append("flow_service_name(protocol, src_port, dst_port) = %s")
        params.append(cleaned_service)
    return " AND ".join(clauses), params


def _has_ip_filters(src_ip: str | None, dst_ip: str | None) -> bool:
    return bool(_safe_filter_text(src_ip, 64) or _safe_filter_text(dst_ip, 64))


def _has_flow_filters(
    src_ip: str | None, dst_ip: str | None, service: str | None
) -> bool:
    return _has_ip_filters(src_ip, dst_ip) or bool(_safe_filter_text(service, 128))


def _flow_stats_table(since: datetime, until: datetime) -> str:
    # Небольшой запас на выравнивание since по границе часа/суток.
    if until - since > timedelta(hours=37):
        return "flow_stats_1h_live"
    return "flow_stats_5m"


def _flow_dimension_table(kind: str, since: datetime, until: datetime) -> str:
    span = until - since
    if span <= timedelta(hours=1, minutes=10):
        suffix = "5m"
    elif span <= timedelta(hours=37):
        suffix = "1h_live"
    else:
        suffix = "1d_live"
    return f"flow_{kind}_{suffix}"


def _flow_table_granularity(table: str) -> int:
    if "_1d" in table:
        return 86400
    if "_1h" in table:
        return 3600
    return 300


_MAX_ERROR_LENGTH = 1000
_ROLLUP_REFRESH_LOCK_ID = 815_202_001
_ROLLUP_HOUR_LOCK_NS = 815_202


def _row_to_stored_device(row: tuple[Any, ...]) -> StoredDevice:
    return StoredDevice(
        id=int(row[0]),
        name=row[1],
        host=row[2],
        port=int(row[3]),
        enabled=bool(row[4]),
        snmp_version=row[5],
        community_enc=row[6],
        v3_username=row[7],
        v3_context_name=row[8] or "",
        v3_security_level=row[9],
        v3_auth_protocol=row[10],
        v3_auth_password_enc=row[11],
        v3_priv_protocol=row[12],
        v3_priv_password_enc=row[13],
        poll_interval_seconds=row[14],
        timeout_seconds=row[15],
        retries=row[16],
        include_patterns=tuple(row[17] or ()),
        exclude_patterns=tuple(row[18] or ()),
        updated_at=row[19],
    )


class Repository:
    def __init__(
        self,
        settings: DatabaseSettings,
        cipher: SecretCipher | None = None,
        *,
        pool_max_size: int = 0,
    ) -> None:
        self._settings = settings
        self._cipher = cipher
        # Пул включается явно для долгоживущих процессов (collector/admin).
        # В тестах и разовых CLI-утилитах (healthcheck) по умолчанию
        # используются обычные одноразовые соединения.
        self._pool_max_size = max(0, pool_max_size)
        self._pool: AsyncConnectionPool | None = None
        self._pool_loop: asyncio.AbstractEventLoop | None = None
        self._pool_lock: asyncio.Lock | None = None
        self._pool_lock_loop: asyncio.AbstractEventLoop | None = None

    def _connection_kwargs(self, *, autocommit: bool = False) -> dict[str, Any]:
        kwargs = self._settings.connect_kwargs()
        kwargs["connect_timeout"] = 10
        kwargs["autocommit"] = autocommit
        return kwargs

    @staticmethod
    def _finish_pool_connections_sync(pool: AsyncConnectionPool) -> None:
        """Best-effort закрытие сокетов, если event loop пула уже закрыт.

        Штатно пул закрывается через async close() в том же loop. Этот путь
        нужен только при некорректном использовании Repository из другого
        (уже остановленного) event loop.
        """
        connections = list(getattr(pool, "_pool", ()))
        for conn in connections:
            try:
                pgconn = getattr(conn, "pgconn", None)
                if pgconn is not None:
                    pgconn.finish()
            except Exception:
                pass
        try:
            pool._pool.clear()  # type: ignore[attr-defined]
        except Exception:
            pass

    async def _close_pool(
        self, pool: AsyncConnectionPool, loop: asyncio.AbstractEventLoop | None
    ) -> None:
        """Закрыть пул в том event loop, которому он принадлежит."""
        current = asyncio.get_running_loop()
        if loop is None or loop is current:
            await pool.close()
            return
        if loop.is_running() and not loop.is_closed():
            try:
                future = asyncio.run_coroutine_threadsafe(pool.close(), loop)
                await asyncio.wrap_future(future)
                return
            except Exception as exc:
                logger.warning("Не удалось закрыть пул БД в исходном event loop: %s", exc)
        self._finish_pool_connections_sync(pool)

    async def _get_pool(self) -> AsyncConnectionPool:
        loop = asyncio.get_running_loop()
        if self._pool is not None and self._pool_loop is not loop:
            old_pool = self._pool
            old_loop = self._pool_loop
            self._pool = None
            self._pool_loop = None
            self._pool_lock = None
            self._pool_lock_loop = None
            await self._close_pool(old_pool, old_loop)

        lock = self._pool_lock
        if lock is None or self._pool_lock_loop is not loop:
            lock = asyncio.Lock()
            self._pool_lock = lock
            self._pool_lock_loop = loop
        # Первый параллельный запрос (например, gather() на странице «Потоки»)
        # должен создать ровно один пул, остальные ждут его и переиспользуют.
        async with lock:
            if self._pool is not None and self._pool_loop is loop:
                return self._pool
            kwargs = self._connection_kwargs()
            pool = AsyncConnectionPool(
                "",
                kwargs=kwargs,
                min_size=1,
                max_size=self._pool_max_size,
                open=False,
            )
            try:
                # wait=False: пул открывается один раз, а ожидание соединений
                # идёт уже в pool.connection(); при недоступной БД параллельные
                # запросы не выстраиваются в очередь на повторное открытие.
                await pool.open(wait=False, timeout=15.0)
            except BaseException:
                # В том числе отмена задачи во время открытия: не оставляем пул.
                try:
                    await asyncio.shield(pool.close())
                except BaseException:
                    pass
                raise
            self._pool = pool
            self._pool_loop = loop
            return pool

    @asynccontextmanager
    async def _connection(self, *, autocommit: bool = False) -> AsyncIterator[AsyncConnection]:
        if autocommit or self._pool_max_size <= 0:
            async with await AsyncConnection.connect(
                **self._connection_kwargs(autocommit=autocommit)
            ) as conn:
                yield conn
            return
        pool = await self._get_pool()
        async with pool.connection() as conn:
            yield conn

    async def close(self) -> None:
        pool = self._pool
        loop = self._pool_loop
        self._pool = None
        self._pool_loop = None
        self._pool_lock = None
        self._pool_lock_loop = None
        if pool is not None:
            await self._close_pool(pool, loop)

    def _require_cipher(self) -> SecretCipher:
        if self._cipher is None:
            raise RuntimeError("Для работы с настройками устройств нужен SecretCipher")
        return self._cipher

    async def ping(self) -> None:
        async with self._connection() as conn:
            await conn.execute("SELECT 1")

    # --- Служебные настройки приложения ---

    async def get_setting(self, key: str) -> str | None:
        async with self._connection() as conn:
            cursor = await conn.execute(
                "SELECT value FROM app_settings WHERE key = %s", (key,)
            )
            row = await cursor.fetchone()
            return row[0] if row else None

    async def set_setting(self, key: str, value: str) -> None:
        async with self._connection() as conn:
            async with conn.transaction():
                await conn.execute(
                    """
                    INSERT INTO app_settings (key, value, updated_at)
                    VALUES (%s, %s, now())
                    ON CONFLICT (key) DO UPDATE
                    SET value = EXCLUDED.value, updated_at = now()
                    """,
                    (key, value),
                )

    # --- Устройства (источник истины — таблица devices) ---

    async def list_stored_devices(self, *, enabled_only: bool = False) -> list[StoredDevice]:
        where = " WHERE enabled = true" if enabled_only else ""
        async with self._connection() as conn:
            cursor = await conn.execute(
                f"SELECT {_DEVICE_COLUMNS} FROM devices{where} ORDER BY name, id"
            )
            rows = await cursor.fetchall()
            return [_row_to_stored_device(row) for row in rows]

    async def get_stored_device(self, device_id: int) -> StoredDevice | None:
        async with self._connection() as conn:
            cursor = await conn.execute(
                f"SELECT {_DEVICE_COLUMNS} FROM devices WHERE id = %s", (device_id,)
            )
            row = await cursor.fetchone()
            return _row_to_stored_device(row) if row else None

    async def create_device(self, config: DeviceConfig, *, enabled: bool = True) -> int:
        cipher = self._require_cipher()
        columns = config_to_columns(config, cipher)
        columns["enabled"] = enabled
        fields = list(_DEVICE_WRITE_FIELDS)
        placeholders = ", ".join(["%s"] * len(fields))
        sql = (
            f"INSERT INTO devices ({', '.join(fields)}) VALUES ({placeholders}) "
            "ON CONFLICT (name) DO NOTHING RETURNING id"
        )
        async with self._connection() as conn:
            async with conn.transaction():
                cursor = await conn.execute(sql, tuple(columns[name] for name in fields))
                row = await cursor.fetchone()
        if row is None:
            raise DuplicateDeviceError(f"Устройство с именем «{config.name}» уже существует")
        return int(row[0])

    async def update_device(
        self,
        device_id: int,
        config: DeviceConfig,
        *,
        enabled: bool,
        expected_updated_at: datetime | None = None,
    ) -> bool:
        """Обновить устройство.

        Если передан expected_updated_at, изменение выполняется только при
        совпадении версии записи (оптимистичная блокировка); иначе выбрасывается
        VersionConflictError, а данные остаются нетронутыми.
        """
        cipher = self._require_cipher()
        columns = config_to_columns(config, cipher)
        columns["enabled"] = enabled
        fields = list(_DEVICE_WRITE_FIELDS)
        assignments = ", ".join(f"{name} = %s" for name in fields)
        where = "id = %s"
        values: tuple[Any, ...] = tuple(columns[name] for name in fields) + (device_id,)
        if expected_updated_at is not None:
            where += " AND updated_at = %s"
            values = values + (expected_updated_at,)
        sql = (
            f"UPDATE devices SET {assignments}, updated_at = now() "
            f"WHERE {where} RETURNING id"
        )
        try:
            async with self._connection() as conn:
                async with conn.transaction():
                    cursor = await conn.execute(sql, values)
                    row = await cursor.fetchone()
                    if row is not None:
                        return True
                    # Строка не обновлена: различаем «не найдено» и конфликт версий.
                    exists = await conn.execute(
                        "SELECT 1 FROM devices WHERE id = %s", (device_id,)
                    )
                    if await exists.fetchone() is None:
                        return False
                    raise VersionConflictError(
                        "Устройство уже изменено в другой сессии или вкладке"
                    )
        except errors.UniqueViolation as exc:
            raise DuplicateDeviceError(f"Устройство с именем «{config.name}» уже существует") from exc

    async def import_legacy_devices(self, devices: Sequence[DeviceConfig]) -> int:
        """Однократно перенести устройства из YAML в БД.

        Заполняет настройки только у строк, у которых они ещё не заданы
        (snmp_version IS NULL), поэтому не перезаписывает данные из админки.
        """
        cipher = self._require_cipher()
        fields = list(_DEVICE_WRITE_FIELDS)
        placeholders = ", ".join(["%s"] * len(fields))
        updates = ", ".join(
            f"{name} = EXCLUDED.{name}" for name in fields if name != "name"
        )
        sql = (
            f"INSERT INTO devices ({', '.join(fields)}) VALUES ({placeholders}) "
            f"ON CONFLICT (name) DO UPDATE SET {updates}, updated_at = now() "
            "WHERE devices.snmp_version IS NULL RETURNING id"
        )
        imported = 0
        async with self._connection() as conn:
            async with conn.transaction():
                for config in devices:
                    columns = config_to_columns(config, cipher)
                    columns["enabled"] = True
                    cursor = await conn.execute(sql, tuple(columns[name] for name in fields))
                    if await cursor.fetchone() is not None:
                        imported += 1
        return imported

    async def set_device_enabled(self, device_id: int, enabled: bool) -> bool:
        async with self._connection() as conn:
            async with conn.transaction():
                cursor = await conn.execute(
                    "UPDATE devices SET enabled = %s, updated_at = now() "
                    "WHERE id = %s RETURNING id",
                    (enabled, device_id),
                )
                return await cursor.fetchone() is not None

    async def delete_device(self, device_id: int) -> bool:
        """Удалить устройство, его замеры и материализованные часовые агрегаты.

        Устройство и сырые данные удаляются в транзакции. Затем вне транзакции
        пересчитывается окно continuous aggregate, в котором были данные этого
        устройства: иначе материализованные строки старше окна штатного refresh
        остались бы в БД до истечения retention.
        """
        async with self._connection(autocommit=True) as conn:
            async with conn.transaction():
                cursor = await conn.execute(
                    """
                    SELECT min(bucket), max(bucket)
                    FROM samples_hourly
                    WHERE interface_id IN (SELECT id FROM interfaces WHERE device_id = %s)
                    """,
                    (device_id,),
                )
                bucket_range = await cursor.fetchone()
                deleted_cursor = await conn.execute(
                    "DELETE FROM devices WHERE id = %s RETURNING id", (device_id,)
                )
                deleted = await deleted_cursor.fetchone() is not None

            if not deleted:
                return False

            if bucket_range is not None and bucket_range[0] is not None:
                bucket_start = bucket_range[0]
                bucket_end = bucket_range[1] + timedelta(hours=1)
                try:
                    await conn.execute(
                        "CALL refresh_continuous_aggregate("
                        "'samples_hourly', %s::timestamptz, %s::timestamptz)",
                        (bucket_start, bucket_end),
                    )
                except Exception as exc:
                    logger.error(
                        "Устройство %s удалено, но очистка samples_hourly не удалась: %s",
                        device_id,
                        exc,
                    )
                    raise AggregateCleanupError(
                        "устройство удалено, но не удалось очистить материализованные "
                        "часовые агрегаты; повторите удаление или пересчёт агрегатов"
                    ) from exc
        return True

    async def get_device_statuses(self) -> dict[int, DeviceStatus]:
        async with self._connection() as conn:
            cursor = await conn.execute(
                "SELECT device_id, last_attempt_at, last_success_at, last_error, "
                "last_duration_ms FROM collector_state"
            )
            rows = await cursor.fetchall()
        return {
            int(row[0]): DeviceStatus(
                last_attempt_at=row[1],
                last_success_at=row[2],
                last_error=row[3],
                last_duration_ms=row[4],
            )
            for row in rows
        }

    # --- Замеры и состояние опроса ---

    async def save_poll_success(
        self,
        *,
        device_id: int,
        interfaces: Sequence[InterfaceSnapshot],
        samples: Sequence[Sample],
        polled_at: datetime,
        duration_ms: int,
        expected_updated_at: datetime | None = None,
    ) -> bool:
        """В одной транзакции обновить интерфейсы, записать замеры и статус опроса.

        Если передан expected_updated_at, перед записью строка устройства
        блокируется и проверяется, что устройство всё ещё включено и его
        настройки не изменились. Устаревший результат отбрасывается (False).
        """
        async with self._connection() as conn:
            async with conn.transaction():
                current = await conn.execute(
                    "SELECT enabled, updated_at FROM devices WHERE id = %s FOR UPDATE",
                    (device_id,),
                )
                device_row = await current.fetchone()
                if (
                    device_row is None
                    or not device_row[0]
                    or (
                        expected_updated_at is not None
                        and device_row[1] != expected_updated_at
                    )
                ):
                    return False

                selected_indices = [interface.if_index for interface in interfaces]
                await conn.execute(
                    """
                    UPDATE interfaces
                    SET present = false, updated_at = now()
                    WHERE device_id = %s AND present = true
                      AND NOT (if_index = ANY(%s::integer[]))
                    """,
                    (device_id, selected_indices),
                )

                interface_ids: dict[int, int] = {}
                if interfaces:
                    cursor = await conn.execute(
                        """
                        INSERT INTO interfaces (
                            device_id, if_index, name, description, alias,
                            speed_bps, oper_status, present, updated_at
                        )
                        SELECT
                            %s, u.if_index, u.name, u.description, u.alias,
                            u.speed_bps, u.oper_status, true, now()
                        FROM unnest(
                            %s::integer[], %s::text[], %s::text[], %s::text[],
                            %s::bigint[], %s::smallint[]
                        ) AS u(
                            if_index, name, description, alias, speed_bps, oper_status
                        )
                        ON CONFLICT (device_id, if_index) DO UPDATE
                        SET name = EXCLUDED.name,
                            description = EXCLUDED.description,
                            alias = EXCLUDED.alias,
                            speed_bps = EXCLUDED.speed_bps,
                            oper_status = EXCLUDED.oper_status,
                            present = true,
                            updated_at = now()
                        RETURNING if_index, id
                        """,
                        (
                            device_id,
                            selected_indices,
                            [interface.name for interface in interfaces],
                            [interface.description for interface in interfaces],
                            [interface.alias for interface in interfaces],
                            [interface.speed_bps for interface in interfaces],
                            [interface.oper_status for interface in interfaces],
                        ),
                    )
                    rows = await cursor.fetchall()
                    interface_ids = {int(row[0]): int(row[1]) for row in rows}

                rows = [
                    (
                        sample.timestamp,
                        interface_ids[sample.if_index],
                        sample.in_octets,
                        sample.out_octets,
                        sample.in_bps,
                        sample.out_bps,
                        sample.in_errors,
                        sample.out_errors,
                        sample.in_discards,
                        sample.out_discards,
                        sample.in_errors_delta,
                        sample.out_errors_delta,
                        sample.in_discards_delta,
                        sample.out_discards_delta,
                        sample.in_errors_ps,
                        sample.out_errors_ps,
                        sample.in_discards_ps,
                        sample.out_discards_ps,
                        sample.oper_status,
                        sample.utilization_in_pct,
                        sample.utilization_out_pct,
                    )
                    for sample in samples
                    if sample.if_index in interface_ids
                ]
                if rows:
                    # Один INSERT ... SELECT unnest() вместо executemany:
                    # на устройствах с большим числом интерфейсов это один
                    # запрос и один план вместо сотен отдельных INSERT.
                    await conn.execute(
                        _INSERT_SAMPLES,
                        tuple(list(column) for column in zip(*rows, strict=True)),
                    )

                await conn.execute(
                    """
                    INSERT INTO collector_state (
                        device_id, last_attempt_at, last_success_at, last_error,
                        last_duration_ms, updated_at
                    )
                    VALUES (%s, %s, %s, NULL, %s, now())
                    ON CONFLICT (device_id) DO UPDATE
                    SET last_attempt_at = EXCLUDED.last_attempt_at,
                        last_success_at = EXCLUDED.last_success_at,
                        last_error = NULL,
                        last_duration_ms = EXCLUDED.last_duration_ms,
                        updated_at = now()
                    """,
                    (device_id, polled_at, polled_at, duration_ms),
                )
                return True

    async def save_poll_failure(
        self,
        *,
        device_id: int,
        failed_at: datetime,
        error: str,
        duration_ms: int | None,
        expected_updated_at: datetime | None = None,
    ) -> bool:
        """Зафиксировать неудачный опрос, не затирая время последнего успеха.

        Как и для успешного опроса, устаревший результат для изменённого,
        отключённого или удалённого устройства не записывается (False).
        """
        async with self._connection() as conn:
            async with conn.transaction():
                current = await conn.execute(
                    "SELECT enabled, updated_at FROM devices WHERE id = %s FOR UPDATE",
                    (device_id,),
                )
                device_row = await current.fetchone()
                if (
                    device_row is None
                    or not device_row[0]
                    or (
                        expected_updated_at is not None
                        and device_row[1] != expected_updated_at
                    )
                ):
                    return False

                await conn.execute(
                    """
                    INSERT INTO collector_state (
                        device_id, last_attempt_at, last_error, last_duration_ms, updated_at
                    )
                    VALUES (%s, %s, %s, %s, now())
                    ON CONFLICT (device_id) DO UPDATE
                    SET last_attempt_at = EXCLUDED.last_attempt_at,
                        last_error = EXCLUDED.last_error,
                        last_duration_ms = EXCLUDED.last_duration_ms,
                        updated_at = now()
                    """,
                    (device_id, failed_at, error[:_MAX_ERROR_LENGTH], duration_ms),
                )
                return True

    async def heartbeat(self, at: datetime) -> None:
        async with self._connection() as conn:
            async with conn.transaction():
                await conn.execute(
                    """
                    INSERT INTO collector_heartbeat (id, last_heartbeat_at)
                    VALUES (1, %s)
                    ON CONFLICT (id) DO UPDATE
                    SET last_heartbeat_at = EXCLUDED.last_heartbeat_at
                    """,
                    (at,),
                )

    async def get_last_heartbeat(self) -> datetime | None:
        async with self._connection() as conn:
            cursor = await conn.execute(
                "SELECT last_heartbeat_at FROM collector_heartbeat WHERE id = 1"
            )
            row = await cursor.fetchone()
            return row[0] if row else None

    # --- Потоки NetFlow/IPFIX ---

    async def save_flow_batch(
        self,
        flows: Sequence[FlowRecord],
        exporters: Sequence[FlowExporterDelta],
    ) -> None:
        """Записать пачку агрегированных потоков и обновить счётчики экспортёров."""
        if not flows and not exporters:
            return
        async with self._connection() as conn:
            async with conn.transaction():
                if flows:
                    rollups, dirty_hours = _collect_flow_rollups(flows)
                    # Разделяемые блокировки на час(ы): backfill/rebuild
                    # пересобирает пересекающиеся корзины под эксклюзивной
                    # блокировкой, поэтому live-запись и пересборка не гоняются.
                    await self._lock_hours_shared(conn, dirty_hours)
                    rows = [
                        (
                            flow.timestamp,
                            flow.exporter,
                            flow.exporter_id,
                            flow.src_ip,
                            flow.dst_ip,
                            flow.protocol,
                            flow.src_port,
                            flow.dst_port,
                            flow.input_if,
                            flow.output_if,
                            flow.direction,
                            flow.bytes,
                            flow.packets,
                            flow.flows,
                        )
                        for flow in flows
                    ]
                    # COPY вместо executemany: на больших пачках потоков это
                    # в разы дешевле по CPU и WAL на стороне PostgreSQL.
                    async with conn.cursor() as cursor:
                        async with cursor.copy(_COPY_FLOW_RECORDS) as copy:
                            for row in rows:
                                await copy.write_row(row)
                    for table, _keys, _values in _ROLLUP_SPECS:
                        rollup_rows = rollups[table]
                        if not rollup_rows:
                            continue
                        await conn.execute(
                            _ROLLUP_SQL[table],
                            tuple(
                                list(column)
                                for column in zip(*rollup_rows, strict=True)
                            ),
                        )
                    if dirty_hours:
                        await conn.execute(
                            """
                            INSERT INTO flow_rollup_dirty (bucket, changed_at)
                            SELECT bucket, clock_timestamp()
                            FROM unnest(%s::timestamptz[]) AS t(bucket)
                            ON CONFLICT (bucket) DO UPDATE
                            SET changed_at = EXCLUDED.changed_at
                            """,
                            (dirty_hours,),
                        )
                if exporters:
                    exporter_rows = [
                        (
                            item.exporter,
                            item.exporter_id,
                            item.protocol_version,
                            item.last_seen_at,
                            item.last_seen_at,
                            item.packets_received,
                            item.flows_received,
                            item.parse_errors,
                            item.dropped_packets,
                            item.dropped_records,
                            item.last_error[:_MAX_ERROR_LENGTH]
                            if item.last_error
                            else None,
                        )
                        for item in exporters
                    ]
                    async with conn.cursor() as cursor:
                        await cursor.executemany(_UPSERT_FLOW_EXPORTER, exporter_rows)

    async def _lock_hours_shared(
        self, conn: AsyncConnection, hours: Sequence[datetime]
    ) -> None:
        keys = sorted({int(_bucket_hour(hour).timestamp()) // 3600 for hour in hours})
        for key in keys:
            await conn.execute(
                "SELECT pg_advisory_xact_lock_shared(%s, %s)",
                (_ROLLUP_HOUR_LOCK_NS, key),
            )

    async def _lock_hours_exclusive(
        self, conn: AsyncConnection, start: datetime, end: datetime
    ) -> None:
        if start >= end:
            return
        current = _bucket_hour(start)
        last = _bucket_hour(end - timedelta(microseconds=1))
        while current <= last:
            await conn.execute(
                "SELECT pg_advisory_xact_lock(%s, %s)",
                (_ROLLUP_HOUR_LOCK_NS, int(current.timestamp()) // 3600),
            )
            current += timedelta(hours=1)

    async def _recompute_hour_range(
        self, conn: AsyncConnection, start_hour: datetime, end_hour: datetime
    ) -> None:
        if start_hour >= end_hour:
            return
        await self._lock_hours_exclusive(conn, start_hour, end_hour)
        for kind, keys in _ROLLUP_COMMON:
            key_sql = ", ".join(keys)
            group_sql = ", ".join(str(i) for i in range(1, len(keys) + 2))
            await conn.execute(
                f"""
                INSERT INTO flow_{kind}_1h (
                    bucket, {key_sql}, bytes, packets, flows
                )
                SELECT
                    time_bucket(INTERVAL '1 hour', bucket),
                    {key_sql},
                    sum(bytes)::bigint,
                    sum(packets)::bigint,
                    sum(flows)::bigint
                FROM flow_{kind}_5m
                WHERE bucket >= %s AND bucket < %s
                GROUP BY {group_sql}
                ON CONFLICT (bucket, {key_sql}) DO UPDATE
                SET bytes = EXCLUDED.bytes,
                    packets = EXCLUDED.packets,
                    flows = EXCLUDED.flows
                """,
                (start_hour, end_hour),
            )

    async def _recompute_day_range(
        self, conn: AsyncConnection, start_day: datetime, end_day: datetime
    ) -> None:
        if start_day >= end_day:
            return
        for kind, keys in _ROLLUP_COMMON:
            if kind == "stats":
                continue
            key_sql = ", ".join(keys)
            group_sql = ", ".join(str(i) for i in range(1, len(keys) + 2))
            await conn.execute(
                f"""
                INSERT INTO flow_{kind}_1d (
                    bucket, {key_sql}, bytes, packets, flows
                )
                SELECT
                    time_bucket(INTERVAL '1 day', bucket),
                    {key_sql},
                    sum(bytes)::bigint,
                    sum(packets)::bigint,
                    sum(flows)::bigint
                FROM flow_{kind}_1h
                WHERE bucket >= %s AND bucket < %s
                GROUP BY {group_sql}
                ON CONFLICT (bucket, {key_sql}) DO UPDATE
                SET bytes = EXCLUDED.bytes,
                    packets = EXCLUDED.packets,
                    flows = EXCLUDED.flows
                """,
                (start_day, end_day),
            )

    async def refresh_flow_rollups(self, *, as_of: datetime | None = None) -> None:
        """Идемпотентно пересобрать 1h/1d из 5m по изменённым часам/суткам.

        Очередь flow_rollup_dirty отмечает часы, в которые писались 5m-суммы.
        Пересборка часа/суток — replace-upsert из 5m/1h (а не прибавление),
        поэтому повторные/параллельные запуски и опоздавшие потоки не
        задваивают счётчики. Advisory lock сериализует несколько коллекторов.
        """
        reference = as_of if as_of is not None else datetime.now(timezone.utc)
        utc = reference.astimezone(timezone.utc)
        closed_hour = _bucket_hour(utc)
        closed_day = _bucket_day(utc)
        async with self._connection() as conn:
            async with conn.transaction():
                await conn.execute("SET LOCAL lock_timeout = '5s'")
                await conn.execute("SET LOCAL statement_timeout = '30000ms'")
                await conn.execute(
                    "SELECT pg_advisory_xact_lock(%s)", (_ROLLUP_REFRESH_LOCK_ID,)
                )
                cursor = await conn.execute(
                    "SELECT hours_ready_until, days_ready_until "
                    "FROM flow_rollup_state WHERE id = 1"
                )
                state = await cursor.fetchone()
                if state is None:
                    cursor = await conn.execute(
                        "SELECT min(bucket) FROM flow_stats_5m"
                    )
                    first = await cursor.fetchone()
                    if first is not None and first[0] is not None:
                        start_hour = _bucket_hour(first[0])
                        await self._recompute_hour_range(
                            conn, start_hour, closed_hour
                        )
                        start_day = _bucket_day(first[0])
                        await self._recompute_day_range(conn, start_day, closed_day)
                    await conn.execute(
                        "INSERT INTO flow_rollup_state "
                        "(id, hours_ready_until, days_ready_until) "
                        "VALUES (1, %s, %s) "
                        "ON CONFLICT (id) DO UPDATE "
                        "SET hours_ready_until = EXCLUDED.hours_ready_until, "
                        "days_ready_until = EXCLUDED.days_ready_until",
                        (closed_hour, closed_day),
                    )
                    await conn.execute("DELETE FROM flow_rollup_dirty")
                    return

                hours_ready, days_ready = state
                if hours_ready.tzinfo is None:
                    hours_ready = hours_ready.replace(tzinfo=timezone.utc)
                if days_ready.tzinfo is None:
                    days_ready = days_ready.replace(tzinfo=timezone.utc)

                cursor = await conn.execute(
                    "SELECT bucket, changed_at FROM flow_rollup_dirty "
                    "WHERE bucket < %s ORDER BY bucket",
                    (closed_hour,),
                )
                dirty_rows = await cursor.fetchall()
                dirty_map = {row[0]: row[1] for row in dirty_rows}

                # Сначала берём блокировки всех затронутых часов в едином
                # возрастающем порядке — иначе возможен deadlock с save_flow_batch.
                affected_hours: set[datetime] = set()
                if hours_ready < closed_hour:
                    hour_cursor = hours_ready
                    while hour_cursor < closed_hour:
                        affected_hours.add(hour_cursor)
                        hour_cursor += timedelta(hours=1)
                for hour_bucket in dirty_map:
                    if hour_bucket < hours_ready:
                        affected_hours.add(_bucket_hour(hour_bucket))
                for hour_bucket in sorted(affected_hours):
                    await conn.execute(
                        "SELECT pg_advisory_xact_lock(%s, %s)",
                        (
                            _ROLLUP_HOUR_LOCK_NS,
                            int(hour_bucket.timestamp()) // 3600,
                        ),
                    )

                if hours_ready < closed_hour:
                    await self._recompute_hour_range(conn, hours_ready, closed_hour)
                for hour_bucket in sorted(dirty_map):
                    if hour_bucket < hours_ready:
                        await self._recompute_hour_range(
                            conn, hour_bucket, hour_bucket + timedelta(hours=1)
                        )

                if days_ready < closed_day:
                    await self._recompute_day_range(conn, days_ready, closed_day)
                dirty_days: set[datetime] = set()
                for hour_bucket in dirty_map:
                    day_bucket = _bucket_day(hour_bucket)
                    if day_bucket >= closed_day:
                        continue
                    if days_ready < closed_day and day_bucket >= days_ready:
                        continue
                    dirty_days.add(day_bucket)
                for day_bucket in sorted(dirty_days):
                    await self._recompute_day_range(
                        conn, day_bucket, day_bucket + timedelta(days=1)
                    )

                new_hours = max(hours_ready, closed_hour)
                new_days = max(days_ready, closed_day)
                # Удаляем только те записи очереди, которые не изменились во
                # время пересчёта (иначе следующий запуск обработает их снова).
                for hour_bucket, changed_at in dirty_map.items():
                    await conn.execute(
                        "DELETE FROM flow_rollup_dirty "
                        "WHERE bucket = %s AND changed_at = %s",
                        (hour_bucket, changed_at),
                    )
                await conn.execute(
                    "UPDATE flow_rollup_state "
                    "SET hours_ready_until = %s, days_ready_until = %s WHERE id = 1",
                    (new_hours, new_days),
                )

    async def rebuild_recent_flow_rollups(
        self, *, minutes: int = 30, as_of: datetime | None = None
    ) -> None:
        """Пересобрать 5m-агрегаты за последние минуты из сырых flow_records.

        Запускается при старте коллектора: подхватывает строки, записанные
        старым контейнером во время обновления/перезапуска, и исключает
        расхождение агрегатов с flow_records. После успешной пересборки
        сохраняет курсор backfill, чтобы фон не пропустил это окно при сбое.
        """
        reference = as_of if as_of is not None else datetime.now(timezone.utc)
        utc = reference.astimezone(timezone.utc)
        start = _bucket_5m(utc - timedelta(minutes=max(1, minutes)))
        # Верхняя граница — начало следующей 5m-корзины: включает текущую
        # корзину целиком (в том числе записи с опережающими часами внутри
        # неё) и не трогает более поздние корзины.
        end_bucket = _bucket_5m(utc) + timedelta(minutes=5)
        async with self._connection() as conn:
            async with conn.transaction():
                await conn.execute("SET LOCAL lock_timeout = '5s'")
                await conn.execute("SET LOCAL statement_timeout = '120000ms'")
                await conn.execute(
                    "SELECT pg_advisory_xact_lock(%s)", (_ROLLUP_REFRESH_LOCK_ID,)
                )
                await self._lock_hours_exclusive(conn, start, end_bucket)
                for kind, _keys in _ROLLUP_COMMON:
                    await conn.execute(
                        f"DELETE FROM flow_{kind}_5m "
                        "WHERE bucket >= %s AND bucket < %s",
                        (start, end_bucket),
                    )
                for statement in _RAW_ROLLUP_INSERT:
                    await conn.execute(statement, (start, end_bucket))
                dirty_start = _bucket_hour(start)
                dirty_end = _bucket_hour(
                    end_bucket - timedelta(microseconds=1)
                )
                await conn.execute(
                    """
                    INSERT INTO flow_rollup_dirty (bucket, changed_at)
                    SELECT hour_bucket, clock_timestamp()
                    FROM generate_series(%s::timestamptz, %s::timestamptz,
                                         INTERVAL '1 hour') AS t(hour_bucket)
                    ON CONFLICT (bucket) DO UPDATE
                    SET changed_at = EXCLUDED.changed_at
                    """,
                    (dirty_start, dirty_end),
                )
                # Если курсор backfill ещё не задан, продолжаем с более старой
                # границы уже пересобранного окна. При ошибке rebuild курсор не
                # появится, и backfill начнёт с текущей 5m-корзины.
                await conn.execute(
                    "INSERT INTO app_settings (key, value, updated_at) "
                    "VALUES ('flow_backfill_cursor', %s, now()) "
                    "ON CONFLICT (key) DO NOTHING",
                    (start.isoformat(),),
                )

    async def backfill_flow_rollups_step(
        self, *, chunk_minutes: int = 15, as_of: datetime | None = None
    ) -> bool:
        """Один шаг фонового дозаполнения истории из flow_records.

        Идёт от свежих данных к старым 15-минутными окнами, сохраняя курсор
        в app_settings. Возвращает True, если остались более старые окна.
        """
        reference = as_of if as_of is not None else datetime.now(timezone.utc)
        utc = reference.astimezone(timezone.utc)
        async with self._connection() as conn:
            async with conn.transaction():
                await conn.execute("SET LOCAL lock_timeout = '5s'")
                await conn.execute("SET LOCAL statement_timeout = '120000ms'")
                await conn.execute(
                    "SELECT pg_advisory_xact_lock(%s)", (_ROLLUP_REFRESH_LOCK_ID,)
                )
                cursor = await conn.execute(
                    "SELECT key, value FROM app_settings "
                    "WHERE key IN ('flow_backfill_cursor', 'flow_backfill_min')"
                )
                values = {row[0]: row[1] for row in await cursor.fetchall()}
                if "flow_backfill_cursor" in values:
                    backfill_cursor = datetime.fromisoformat(
                        values["flow_backfill_cursor"]
                    )
                    if backfill_cursor.tzinfo is None:
                        backfill_cursor = backfill_cursor.replace(
                            tzinfo=timezone.utc
                        )
                else:
                    # Нет курсора (например, startup-rebuild не удался):
                    # начинаем с текущей 5m-корзины, чтобы не пропустить её.
                    backfill_cursor = _bucket_5m(utc) + timedelta(minutes=5)
                    await conn.execute(
                        "INSERT INTO app_settings (key, value, updated_at) "
                        "VALUES ('flow_backfill_cursor', %s, now()) "
                        "ON CONFLICT (key) DO UPDATE SET "
                        "value = EXCLUDED.value, updated_at = now()",
                        (backfill_cursor.isoformat(),),
                    )

                if "flow_backfill_min" in values:
                    min_raw = values["flow_backfill_min"]
                    if not min_raw:
                        return False
                    min_time = datetime.fromisoformat(min_raw)
                    if min_time.tzinfo is None:
                        min_time = min_time.replace(tzinfo=timezone.utc)
                else:
                    min_cursor = await conn.execute(
                        "SELECT min(time) FROM flow_records"
                    )
                    min_row = await min_cursor.fetchone()
                    min_time = min_row[0] if min_row is not None else None
                    if min_time is None:
                        await conn.execute(
                            "INSERT INTO app_settings (key, value, updated_at) "
                            "VALUES ('flow_backfill_min', '', now()) "
                            "ON CONFLICT (key) DO UPDATE SET "
                            "value = EXCLUDED.value, updated_at = now()"
                        )
                        return False
                    min_time = min_time.astimezone(timezone.utc)
                    await conn.execute(
                        "INSERT INTO app_settings (key, value, updated_at) "
                        "VALUES ('flow_backfill_min', %s, now()) "
                        "ON CONFLICT (key) DO UPDATE SET "
                        "value = EXCLUDED.value, updated_at = now()",
                        (min_time.isoformat(),),
                    )

                backfill_cursor = _bucket_5m(backfill_cursor)
                min_bucket = _bucket_5m(min_time)
                if backfill_cursor <= min_bucket:
                    return False
                chunk_start = _bucket_5m(
                    backfill_cursor - timedelta(minutes=max(1, chunk_minutes))
                )
                if chunk_start < min_bucket:
                    chunk_start = min_bucket
                if chunk_start >= backfill_cursor:
                    return False
                await self._lock_hours_exclusive(
                    conn, chunk_start, backfill_cursor
                )
                for kind, _keys in _ROLLUP_COMMON:
                    await conn.execute(
                        f"DELETE FROM flow_{kind}_5m "
                        "WHERE bucket >= %s AND bucket < %s",
                        (chunk_start, backfill_cursor),
                    )
                for statement in _RAW_ROLLUP_INSERT:
                    await conn.execute(
                        statement, (chunk_start, backfill_cursor)
                    )
                dirty_start = _bucket_hour(chunk_start)
                dirty_end = _bucket_hour(
                    backfill_cursor - timedelta(microseconds=1)
                )
                await conn.execute(
                    """
                    INSERT INTO flow_rollup_dirty (bucket, changed_at)
                    SELECT hour_bucket, clock_timestamp()
                    FROM generate_series(%s::timestamptz, %s::timestamptz,
                                         INTERVAL '1 hour') AS t(hour_bucket)
                    ON CONFLICT (bucket) DO UPDATE
                    SET changed_at = EXCLUDED.changed_at
                    """,
                    (dirty_start, dirty_end),
                )
                await conn.execute(
                    "UPDATE app_settings SET value = %s, updated_at = now() "
                    "WHERE key = 'flow_backfill_cursor'",
                    (chunk_start.isoformat(),),
                )
                return chunk_start > min_bucket

    # --- Аналитика для встроенной веб-панели ---

    async def get_interface_loads(self, limit: int = 200) -> list[dict[str, Any]]:
        """Последний замер каждого активного интерфейса за последние 15 минут."""
        async with self._connection() as conn:
            cursor = await conn.execute(
                """
                WITH latest AS (
                    SELECT DISTINCT ON (s.interface_id)
                        s.interface_id, s.time, s.in_bps, s.out_bps,
                        s.utilization_in_pct, s.utilization_out_pct, s.oper_status
                    FROM samples s
                    WHERE s.time >= now() - INTERVAL '15 minutes'
                    ORDER BY s.interface_id, s.time DESC
                )
                SELECT
                    l.interface_id, d.id, d.name, i.name, i.alias,
                    l.oper_status, l.time, l.in_bps, l.out_bps,
                    l.utilization_in_pct, l.utilization_out_pct
                FROM latest l
                JOIN interfaces i ON i.id = l.interface_id
                JOIN devices d ON d.id = i.device_id
                WHERE i.present = true AND d.enabled = true
                ORDER BY
                    GREATEST(
                        COALESCE(l.utilization_in_pct, 0),
                        COALESCE(l.utilization_out_pct, 0)
                    ) DESC,
                    d.name,
                    i.name
                LIMIT %s
                """,
                (limit,),
            )
            rows = await cursor.fetchall()
        return [
            {
                "interface_id": int(row[0]),
                "device_id": int(row[1]),
                "device_name": row[2],
                "interface_name": row[3],
                "alias": row[4] or "",
                "oper_status": row[5],
                "time": row[6],
                "in_bps": row[7],
                "out_bps": row[8],
                "util_in_pct": row[9],
                "util_out_pct": row[10],
            }
            for row in rows
        ]

    async def get_interface_load_count(self) -> int:
        """Число активных интерфейсов со свежими замерами (без ограничения выдачи)."""
        async with self._connection() as conn:
            cursor = await conn.execute(
                """
                SELECT count(DISTINCT s.interface_id)
                FROM samples s
                JOIN interfaces i ON i.id = s.interface_id
                JOIN devices d ON d.id = i.device_id
                WHERE s.time >= now() - INTERVAL '15 minutes'
                  AND i.present = true AND d.enabled = true
                """
            )
            row = await cursor.fetchone()
        return int(row[0]) if row else 0

    async def get_traffic_interfaces(self) -> list[dict[str, Any]]:
        async with self._connection() as conn:
            cursor = await conn.execute(
                """
                SELECT
                    i.id, d.id, d.name, i.if_index, i.name, i.description,
                    i.alias, i.speed_bps, i.oper_status
                FROM interfaces i
                JOIN devices d ON d.id = i.device_id
                WHERE i.present = true AND d.enabled = true
                ORDER BY d.name, i.name, i.if_index
                """
            )
            rows = await cursor.fetchall()
        return [
            {
                "id": int(row[0]),
                "device_id": int(row[1]),
                "device_name": row[2],
                "if_index": int(row[3]),
                "name": row[4],
                "description": row[5] or "",
                "alias": row[6] or "",
                "speed_bps": row[7],
                "oper_status": row[8],
            }
            for row in rows
        ]

    async def get_interface_traffic(
        self,
        interface_id: int,
        since: datetime,
        *,
        hourly: bool = False,
        until: datetime | None = None,
    ) -> list[dict[str, Any]]:
        """Ряд скорости интерфейса: сырые замеры или часовые агрегаты."""
        if until is None:
            until = datetime.now(timezone.utc)
        async with self._connection() as conn:
            if hourly:
                cursor = await conn.execute(
                    """
                    SELECT
                        bucket, avg_in_bps, avg_out_bps, max_in_bps, max_out_bps,
                        avg_in_util_pct, avg_out_util_pct,
                        in_errors, out_errors, in_discards, out_discards
                    FROM samples_hourly
                    WHERE interface_id = %s AND bucket >= %s AND bucket <= %s
                    ORDER BY bucket
                    """,
                    (interface_id, since, until),
                )
                rows = await cursor.fetchall()
                return [
                    {
                        "time": row[0],
                        "in_bps": row[1],
                        "out_bps": row[2],
                        "max_in_bps": row[3],
                        "max_out_bps": row[4],
                        "util_in_pct": row[5],
                        "util_out_pct": row[6],
                        "errors": int((row[7] or 0) + (row[8] or 0)),
                        "discards": int((row[9] or 0) + (row[10] or 0)),
                        "oper_status": None,
                    }
                    for row in rows
                ]

            cursor = await conn.execute(
                """
                SELECT
                    time, in_bps, out_bps, utilization_in_pct, utilization_out_pct,
                    oper_status, in_errors_delta, out_errors_delta,
                    in_discards_delta, out_discards_delta
                FROM samples
                WHERE interface_id = %s AND time >= %s AND time <= %s
                ORDER BY time
                """,
                (interface_id, since, until),
            )
            rows = await cursor.fetchall()
        return [
            {
                "time": row[0],
                "in_bps": row[1],
                "out_bps": row[2],
                "max_in_bps": row[1],
                "max_out_bps": row[2],
                "util_in_pct": row[3],
                "util_out_pct": row[4],
                "errors": int((row[6] or 0) + (row[7] or 0)),
                "discards": int((row[8] or 0) + (row[9] or 0)),
                "oper_status": row[5],
            }
            for row in rows
        ]

    async def get_flow_summary(
        self,
        since: datetime,
        *,
        until: datetime | None = None,
        src_ip: str | None = None,
        dst_ip: str | None = None,
        service: str | None = None,
    ) -> dict[str, int]:
        if until is None:
            until = datetime.now(timezone.utc)
        async with self._connection() as conn:
            if _has_flow_filters(src_ip, dst_ip, service):
                table = _flow_dimension_table("pairs", since, until)
                where, params = _flow_conditions(
                    since, until, src_ip, dst_ip, service, table
                )
                cursor = await conn.execute(
                    f"""
                    SELECT
                        COALESCE(sum(bytes), 0)::bigint,
                        COALESCE(sum(packets), 0)::bigint,
                        COALESCE(sum(flows), 0)::bigint,
                        count(DISTINCT src_ip),
                        count(DISTINCT dst_ip),
                        count(DISTINCT protocol),
                        count(DISTINCT exporter_ip)
                    FROM {table}
                    WHERE {where}
                    """,
                    params,
                )
                row = await cursor.fetchone()
                assert row is not None
                return {
                    "bytes": int(row[0]),
                    "packets": int(row[1]),
                    "flows": int(row[2]),
                    "sources": int(row[3]),
                    "destinations": int(row[4]),
                    "protocols": int(row[5]),
                    "exporters": int(row[6]),
                }

            stats_table = _flow_stats_table(since, until)
            where, params = _flow_conditions(
                since, until, None, None, None, stats_table
            )
            cursor = await conn.execute(
                f"""
                SELECT
                    COALESCE(sum(bytes), 0)::bigint,
                    COALESCE(sum(packets), 0)::bigint,
                    COALESCE(sum(flows), 0)::bigint,
                    count(DISTINCT protocol),
                    count(DISTINCT exporter_ip)
                FROM {stats_table}
                WHERE {where}
                """,
                params,
            )
            row = await cursor.fetchone()
            assert row is not None

            sources_table = _flow_dimension_table("sources", since, until)
            sources_where, sources_params = _flow_conditions(
                since, until, None, None, None, sources_table
            )
            destinations_table = _flow_dimension_table(
                "destinations", since, until
            )
            destinations_where, destinations_params = _flow_conditions(
                since, until, None, None, None, destinations_table
            )
            cursor = await conn.execute(
                f"""
                SELECT
                    (SELECT count(DISTINCT src_ip) FROM {sources_table}
                     WHERE {sources_where}),
                    (SELECT count(DISTINCT dst_ip) FROM {destinations_table}
                     WHERE {destinations_where})
                """,
                [*sources_params, *destinations_params],
            )
            counts = await cursor.fetchone()
            assert counts is not None
            return {
                "bytes": int(row[0]),
                "packets": int(row[1]),
                "flows": int(row[2]),
                "sources": int(counts[0]),
                "destinations": int(counts[1]),
                "protocols": int(row[3]),
                "exporters": int(row[4]),
            }

    async def get_flow_timeseries(
        self,
        since: datetime,
        bucket_seconds: int,
        *,
        until: datetime | None = None,
        src_ip: str | None = None,
        dst_ip: str | None = None,
        service: str | None = None,
    ) -> list[dict[str, Any]]:
        if until is None:
            until = datetime.now(timezone.utc)
        if _has_ip_filters(src_ip, dst_ip):
            table = _flow_dimension_table("pairs", since, until)
        else:
            table = _flow_stats_table(since, until)
        # Не дробим часовые/суточные агрегаты в более мелкие корзины — иначе
        # объём часа попал бы в одну 5-минутную точку с ложным пиком.
        effective_seconds = max(
            int(bucket_seconds), _flow_table_granularity(table)
        )
        interval = f"{effective_seconds} seconds"
        where, params = _flow_conditions(
            since, until, src_ip, dst_ip, service, table
        )
        async with self._connection() as conn:
            cursor = await conn.execute(
                f"""
                SELECT
                    time_bucket(INTERVAL '{interval}', bucket) AS bucket,
                    protocol,
                    sum(bytes)::bigint,
                    sum(packets)::bigint
                FROM {table}
                WHERE {where}
                GROUP BY bucket, protocol
                ORDER BY bucket, protocol
                """,
                params,
            )
            rows = await cursor.fetchall()
        return [
            {
                "time": row[0],
                "protocol": int(row[1]),
                "bytes": int(row[2]),
                "packets": int(row[3]),
            }
            for row in rows
        ]

    async def get_flow_protocols(
        self,
        since: datetime,
        *,
        until: datetime | None = None,
        src_ip: str | None = None,
        dst_ip: str | None = None,
        service: str | None = None,
    ) -> list[dict[str, Any]]:
        if until is None:
            until = datetime.now(timezone.utc)
        if _has_ip_filters(src_ip, dst_ip):
            table = _flow_dimension_table("pairs", since, until)
        else:
            table = _flow_stats_table(since, until)
        where, params = _flow_conditions(
            since, until, src_ip, dst_ip, service, table
        )
        async with self._connection() as conn:
            cursor = await conn.execute(
                f"""
                SELECT
                    protocol,
                    flow_protocol_name(protocol),
                    sum(bytes)::bigint,
                    sum(packets)::bigint,
                    sum(flows)::bigint
                FROM {table}
                WHERE {where}
                GROUP BY protocol
                ORDER BY sum(bytes) DESC, protocol
                """,
                params,
            )
            rows = await cursor.fetchall()
        return [
            {
                "protocol": int(row[0]),
                "name": row[1],
                "bytes": int(row[2]),
                "packets": int(row[3]),
                "flows": int(row[4]),
            }
            for row in rows
        ]

    async def get_flow_services(
        self,
        since: datetime,
        *,
        until: datetime | None = None,
        src_ip: str | None = None,
        dst_ip: str | None = None,
        service: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        if until is None:
            until = datetime.now(timezone.utc)
        if _has_ip_filters(src_ip, dst_ip):
            table = _flow_dimension_table("pairs", since, until)
        else:
            table = _flow_stats_table(since, until)
        where, params = _flow_conditions(
            since, until, src_ip, dst_ip, service, table
        )
        async with self._connection() as conn:
            cursor = await conn.execute(
                f"""
                SELECT
                    service,
                    sum(bytes)::bigint,
                    sum(packets)::bigint,
                    sum(flows)::bigint
                FROM {table}
                WHERE {where}
                GROUP BY service
                ORDER BY sum(bytes) DESC, service
                LIMIT %s
                """,
                [*params, limit],
            )
            rows = await cursor.fetchall()
        return [
            {
                "name": row[0],
                "bytes": int(row[1]),
                "packets": int(row[2]),
                "flows": int(row[3]),
            }
            for row in rows
        ]

    async def get_flow_service_options(
        self,
        since: datetime,
        *,
        until: datetime | None = None,
    ) -> list[str]:
        if until is None:
            until = datetime.now(timezone.utc)
        table = _flow_stats_table(since, until)
        where, params = _flow_conditions(since, until, None, None, None, table)
        async with self._connection() as conn:
            cursor = await conn.execute(
                f"""
                SELECT DISTINCT service
                FROM {table}
                WHERE {where}
                ORDER BY service
                LIMIT 200
                """,
                params,
            )
            rows = await cursor.fetchall()
        return [str(row[0]) for row in rows if row[0]]

    async def get_top_flow_sources(
        self,
        since: datetime,
        limit: int = 15,
        *,
        until: datetime | None = None,
        src_ip: str | None = None,
        dst_ip: str | None = None,
        service: str | None = None,
    ) -> list[dict[str, Any]]:
        if until is None:
            until = datetime.now(timezone.utc)
        if _has_flow_filters(src_ip, dst_ip, service):
            table = _flow_dimension_table("pairs", since, until)
            where, params = _flow_conditions(
                since, until, src_ip, dst_ip, service, table
            )
        else:
            table = _flow_dimension_table("sources", since, until)
            where, params = _flow_conditions(
                since, until, None, None, None, table
            )
        async with self._connection() as conn:
            cursor = await conn.execute(
                f"""
                SELECT
                    host(src_ip), sum(bytes)::bigint, sum(packets)::bigint,
                    sum(flows)::bigint
                FROM {table}
                WHERE {where}
                GROUP BY src_ip
                ORDER BY sum(bytes) DESC, host(src_ip)
                LIMIT %s
                """,
                [*params, limit],
            )
            rows = await cursor.fetchall()
        return [
            {
                "ip": row[0],
                "bytes": int(row[1]),
                "packets": int(row[2]),
                "flows": int(row[3]),
            }
            for row in rows
        ]

    async def get_top_flow_destinations(
        self,
        since: datetime,
        limit: int = 15,
        *,
        until: datetime | None = None,
        src_ip: str | None = None,
        dst_ip: str | None = None,
        service: str | None = None,
    ) -> list[dict[str, Any]]:
        if until is None:
            until = datetime.now(timezone.utc)
        if _has_flow_filters(src_ip, dst_ip, service):
            table = _flow_dimension_table("pairs", since, until)
            where, params = _flow_conditions(
                since, until, src_ip, dst_ip, service, table
            )
        else:
            table = _flow_dimension_table("destinations", since, until)
            where, params = _flow_conditions(
                since, until, None, None, None, table
            )
        async with self._connection() as conn:
            cursor = await conn.execute(
                f"""
                SELECT
                    host(dst_ip), sum(bytes)::bigint, sum(packets)::bigint,
                    sum(flows)::bigint
                FROM {table}
                WHERE {where}
                GROUP BY dst_ip
                ORDER BY sum(bytes) DESC, host(dst_ip)
                LIMIT %s
                """,
                [*params, limit],
            )
            rows = await cursor.fetchall()
        return [
            {
                "ip": row[0],
                "bytes": int(row[1]),
                "packets": int(row[2]),
                "flows": int(row[3]),
            }
            for row in rows
        ]

    async def get_top_flow_conversations(
        self,
        since: datetime,
        limit: int = 50,
        *,
        until: datetime | None = None,
        src_ip: str | None = None,
        dst_ip: str | None = None,
        service: str | None = None,
    ) -> list[dict[str, Any]]:
        if until is None:
            until = datetime.now(timezone.utc)
        table = _flow_dimension_table("pairs", since, until)
        where, params = _flow_conditions(
            since, until, src_ip, dst_ip, service, table
        )
        async with self._connection() as conn:
            cursor = await conn.execute(
                f"""
                SELECT
                    host(src_ip), host(dst_ip), protocol,
                    flow_protocol_name(protocol),
                    service,
                    sum(bytes)::bigint, sum(packets)::bigint, sum(flows)::bigint
                FROM {table}
                WHERE {where}
                GROUP BY src_ip, dst_ip, protocol, service
                ORDER BY sum(bytes) DESC
                LIMIT %s
                """,
                [*params, limit],
            )
            rows = await cursor.fetchall()
        return [
            {
                "src_ip": row[0],
                "dst_ip": row[1],
                "protocol": int(row[2]),
                "protocol_name": row[3],
                "service": row[4],
                "bytes": int(row[5]),
                "packets": int(row[6]),
                "flows": int(row[7]),
            }
            for row in rows
        ]

    async def get_top_flow_ports(
        self,
        since: datetime,
        limit: int = 20,
        *,
        until: datetime | None = None,
        src_ip: str | None = None,
        dst_ip: str | None = None,
        service: str | None = None,
    ) -> list[dict[str, Any]]:
        if until is None:
            until = datetime.now(timezone.utc)
        async with self._connection() as conn:
            if _has_ip_filters(src_ip, dst_ip):
                # В агрегате портов нет IP; для поиска по IP используем сырые
                # записи (точный IP идёт по индексу src_ip/dst_ip).
                where, params = _raw_flow_conditions(
                    since, until, src_ip, dst_ip, service
                )
                cursor = await conn.execute(
                    f"""
                    SELECT
                        dst_port, protocol, flow_protocol_name(protocol),
                        flow_service_name(protocol, src_port, dst_port),
                        sum(bytes)::bigint, sum(packets)::bigint
                    FROM flow_records
                    WHERE {where}
                    GROUP BY dst_port, protocol,
                        flow_service_name(protocol, src_port, dst_port)
                    ORDER BY sum(bytes) DESC
                    LIMIT %s
                    """,
                    [*params, limit],
                )
            else:
                table = _flow_dimension_table("ports", since, until)
                where, params = _flow_conditions(
                    since, until, None, None, service, table
                )
                cursor = await conn.execute(
                    f"""
                    SELECT
                        dst_port, protocol, flow_protocol_name(protocol),
                        service,
                        sum(bytes)::bigint, sum(packets)::bigint
                    FROM {table}
                    WHERE {where}
                    GROUP BY dst_port, protocol, service
                    ORDER BY sum(bytes) DESC
                    LIMIT %s
                    """,
                    [*params, limit],
                )
            rows = await cursor.fetchall()
        return [
            {
                "dst_port": None if row[0] == -1 else row[0],
                "protocol": int(row[1]),
                "protocol_name": row[2],
                "service": row[3],
                "bytes": int(row[4]),
                "packets": int(row[5]),
            }
            for row in rows
        ]

    async def list_flow_exporters(self, limit: int = 500) -> list[FlowExporterStatus]:
        async with self._connection() as conn:
            cursor = await conn.execute(
                """
                SELECT host(exporter_ip), exporter_id, protocol_version,
                       first_seen_at, last_seen_at, packets_received,
                       flows_received, parse_errors, dropped_packets,
                       dropped_records, last_error
                FROM flow_exporters
                ORDER BY last_seen_at DESC, exporter_ip
                LIMIT %s
                """,
                (limit,),
            )
            rows = await cursor.fetchall()
        return [
            FlowExporterStatus(
                exporter=str(row[0]),
                exporter_id=int(row[1]),
                protocol_version=int(row[2]) if row[2] is not None else None,
                first_seen_at=row[3],
                last_seen_at=row[4],
                packets_received=int(row[5]),
                flows_received=int(row[6]),
                parse_errors=int(row[7]),
                dropped_packets=int(row[8]),
                dropped_records=int(row[9]),
                last_error=row[10],
            )
            for row in rows
        ]

    async def prune_flow_exporters(self, older_than: datetime) -> int:
        """Удалить записи экспортёров, не присылавших пакеты с указанного времени."""
        async with self._connection() as conn:
            async with conn.transaction():
                cursor = await conn.execute(
                    "DELETE FROM flow_exporters WHERE last_seen_at < %s",
                    (older_than,),
                )
                return int(cursor.rowcount or 0)
