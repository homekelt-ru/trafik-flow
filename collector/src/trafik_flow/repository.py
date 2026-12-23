"""Запись собранной статистики в TimescaleDB через psycopg 3."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime

from psycopg import AsyncConnection

from .config import DatabaseSettings, DeviceConfig
from .models import InterfaceSnapshot, Sample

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


class Repository:
    def __init__(self, settings: DatabaseSettings) -> None:
        self._settings = settings

    def _connect(self) -> AsyncConnection:
        kwargs = self._settings.connect_kwargs()
        kwargs["connect_timeout"] = 10
        return AsyncConnection.connect(**kwargs)

    async def sync_devices(self, devices: Sequence[DeviceConfig]) -> dict[str, int]:
        """Создать/обновить устройства из конфига и вернуть соответствие name -> id.

        Устройства, которых больше нет в конфиге, помечаются enabled = false;
        их история и интерфейсы сохраняются.
        """
        ids: dict[str, int] = {}
        async with await self._connect() as conn:
            async with conn.transaction():
                for device in devices:
                    cursor = await conn.execute(
                        """
                        INSERT INTO devices (name, host, enabled, updated_at)
                        VALUES (%s, %s, true, now())
                        ON CONFLICT (name) DO UPDATE
                        SET host = EXCLUDED.host,
                            enabled = true,
                            updated_at = now()
                        RETURNING id
                        """,
                        (device.name, device.host),
                    )
                    row = await cursor.fetchone()
                    assert row is not None
                    ids[device.name] = int(row[0])

                if ids:
                    await conn.execute(
                        """
                        UPDATE devices
                        SET enabled = false, updated_at = now()
                        WHERE enabled = true AND name <> ALL(%s)
                        """,
                        (list(ids),),
                    )
                else:
                    await conn.execute(
                        "UPDATE devices SET enabled = false, updated_at = now() WHERE enabled = true"
                    )
        return ids

    async def save_poll_success(
        self,
        *,
        device_id: int,
        interfaces: Sequence[InterfaceSnapshot],
        samples: Sequence[Sample],
        polled_at: datetime,
        duration_ms: int,
    ) -> None:
        """В одной транзакции обновить интерфейсы, записать замеры и статус опроса."""
        async with await self._connect() as conn:
            async with conn.transaction():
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

    async def save_poll_failure(
        self,
        *,
        device_id: int,
        failed_at: datetime,
        error: str,
        duration_ms: int | None,
    ) -> None:
        """Зафиксировать неудачный опрос, не затирая время последнего успеха."""
        async with await self._connect() as conn:
            async with conn.transaction():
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
