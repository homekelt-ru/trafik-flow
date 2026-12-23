"""Работа с TimescaleDB: устройства из админки, замеры, состояние опроса."""

from __future__ import annotations

import logging
from collections.abc import Sequence
from datetime import datetime, timedelta
from typing import Any

from psycopg import AsyncConnection, errors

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

_INSERT_SAMPLE = """
INSERT INTO samples (
    time, interface_id, in_octets, out_octets, in_bps, out_bps,
    in_errors, out_errors, in_discards, out_discards,
    in_errors_delta, out_errors_delta, in_discards_delta, out_discards_delta,
    in_errors_ps, out_errors_ps, in_discards_ps, out_discards_ps,
    oper_status, utilization_in_pct, utilization_out_pct
) VALUES (
    %s, %s, %s, %s, %s, %s,
    %s, %s, %s, %s,
    %s, %s, %s, %s,
    %s, %s, %s, %s,
    %s, %s, %s
)
ON CONFLICT (time, interface_id) DO NOTHING
"""

_MAX_ERROR_LENGTH = 1000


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
    def __init__(self, settings: DatabaseSettings, cipher: SecretCipher | None = None) -> None:
        self._settings = settings
        self._cipher = cipher

    def _connect(self, *, autocommit: bool = False) -> AsyncConnection:
        kwargs = self._settings.connect_kwargs()
        kwargs["connect_timeout"] = 10
        kwargs["autocommit"] = autocommit
        return AsyncConnection.connect(**kwargs)

    def _require_cipher(self) -> SecretCipher:
        if self._cipher is None:
            raise RuntimeError("Для работы с настройками устройств нужен SecretCipher")
        return self._cipher

    async def ping(self) -> None:
        async with await self._connect() as conn:
            await conn.execute("SELECT 1")

    # --- Служебные настройки приложения ---

    async def get_setting(self, key: str) -> str | None:
        async with await self._connect() as conn:
            cursor = await conn.execute(
                "SELECT value FROM app_settings WHERE key = %s", (key,)
            )
            row = await cursor.fetchone()
            return row[0] if row else None

    async def set_setting(self, key: str, value: str) -> None:
        async with await self._connect() as conn:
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
        async with await self._connect() as conn:
            cursor = await conn.execute(
                f"SELECT {_DEVICE_COLUMNS} FROM devices{where} ORDER BY name, id"
            )
            rows = await cursor.fetchall()
            return [_row_to_stored_device(row) for row in rows]

    async def get_stored_device(self, device_id: int) -> StoredDevice | None:
        async with await self._connect() as conn:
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
        async with await self._connect() as conn:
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
            async with await self._connect() as conn:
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
        async with await self._connect() as conn:
            async with conn.transaction():
                for config in devices:
                    columns = config_to_columns(config, cipher)
                    columns["enabled"] = True
                    cursor = await conn.execute(sql, tuple(columns[name] for name in fields))
                    if await cursor.fetchone() is not None:
                        imported += 1
        return imported

    async def set_device_enabled(self, device_id: int, enabled: bool) -> bool:
        async with await self._connect() as conn:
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
        async with await self._connect(autocommit=True) as conn:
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
        async with await self._connect() as conn:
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
        async with await self._connect() as conn:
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
                    UPDATE interfaces
                    SET present = false, updated_at = now()
                    WHERE device_id = %s AND present = true
                    """,
                    (device_id,),
                )

                interface_ids: dict[int, int] = {}
                for interface in interfaces:
                    cursor = await conn.execute(
                        """
                        INSERT INTO interfaces (
                            device_id, if_index, name, description, alias,
                            speed_bps, oper_status, present, updated_at
                        )
                        VALUES (%s, %s, %s, %s, %s, %s, %s, true, now())
                        ON CONFLICT (device_id, if_index) DO UPDATE
                        SET name = EXCLUDED.name,
                            description = EXCLUDED.description,
                            alias = EXCLUDED.alias,
                            speed_bps = EXCLUDED.speed_bps,
                            oper_status = EXCLUDED.oper_status,
                            present = true,
                            updated_at = now()
                        RETURNING id
                        """,
                        (
                            device_id,
                            interface.if_index,
                            interface.name,
                            interface.description,
                            interface.alias,
                            interface.speed_bps,
                            interface.oper_status,
                        ),
                    )
                    row = await cursor.fetchone()
                    assert row is not None
                    interface_ids[interface.if_index] = int(row[0])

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
                    async with conn.cursor() as cursor:
                        await cursor.executemany(_INSERT_SAMPLE, rows)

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
        async with await self._connect() as conn:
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
        async with await self._connect() as conn:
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
        async with await self._connect() as conn:
            cursor = await conn.execute(
                "SELECT last_heartbeat_at FROM collector_heartbeat WHERE id = 1"
            )
            row = await cursor.fetchone()
            return row[0] if row else None
