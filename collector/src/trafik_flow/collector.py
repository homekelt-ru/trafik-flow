"""Планировщик и логика опроса устройств."""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable, Sequence
from datetime import datetime, timezone

from .config import AppConfig, DeviceConfig
from .models import Sample
from .rates import RateTracker
from .repository import Repository
from .snmp import SnmpBackend

logger = logging.getLogger(__name__)

_HEARTBEAT_INTERVAL_SECONDS = 30.0


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _format_error(exc: BaseException) -> str:
    text = str(exc).strip() or exc.__class__.__name__
    return f"{exc.__class__.__name__}: {text}"[:500]


class TrafficCollector:
    def __init__(
        self,
        config: AppConfig,
        repository: Repository,
        snmp: SnmpBackend,
        *,
        clock: Callable[[], datetime] = _utc_now,
        monotonic: Callable[[], float] = time.monotonic,
        tracker: RateTracker | None = None,
    ) -> None:
        self._config = config
        self._repository = repository
        self._snmp = snmp
        self._clock = clock
        self._monotonic = monotonic
        self._tracker = tracker if tracker is not None else RateTracker()

    @property
    def tracker(self) -> RateTracker:
        return self._tracker

    async def poll_due(self, devices: Sequence[DeviceConfig]) -> None:
        """Синхронизировать устройства с БД и опросить переданные устройства.

        Ошибка синхронизации с БД выбрасывается наружу: без неё нельзя
        записать результаты. Ошибки отдельных устройств изолированы.
        """
        if not devices:
            return

        device_ids = await self._repository.sync_devices(self._config.devices)
        semaphore = asyncio.Semaphore(self._config.max_concurrent_devices)
        tasks = []
        for device in devices:
            device_id = device_ids.get(device.name)
            if device_id is None:
                logger.error("Устройство отсутствует в БД после синхронизации: device=%s", device.name)
                continue
            tasks.append(self._poll_device(device, device_id, semaphore))
        if tasks:
            await asyncio.gather(*tasks)

    async def _poll_device(
        self, device: DeviceConfig, device_id: int, semaphore: asyncio.Semaphore
    ) -> None:
        async with semaphore:
            polled_at = self._clock()
            started = self._monotonic()
            try:
                result = await self._snmp.fetch(
                    device,
                    timeout=self._config.timeout_for(device),
                    retries=self._config.retries_for(device),
                )
            except Exception as exc:
                duration_ms = int((self._monotonic() - started) * 1000)
                error = _format_error(exc)
                logger.warning("SNMP-опрос не удался: device=%s error=%s", device.name, error)
                try:
                    await self._repository.save_poll_failure(
                        device_id=device_id,
                        failed_at=polled_at,
                        error=error,
                        duration_ms=duration_ms,
                    )
                except Exception as db_exc:
                    logger.error(
                        "Не удалось сохранить ошибку опроса: device=%s error=%s",
                        device.name,
                        _format_error(db_exc),
                    )
                return

            for warning in result.warnings:
                logger.warning("Необязательный столбец не получен: device=%s %s", device.name, warning)

            selected = [
                interface
                for interface in result.interfaces
                if device.interfaces.matches(
                    interface.name, interface.description, interface.alias
                )
            ]
            if result.interfaces and not selected:
                logger.warning(
                    "Ни один интерфейс не прошёл фильтр: device=%s total=%d "
                    "include=%s exclude=%s",
                    device.name,
                    len(result.interfaces),
                    device.interfaces.include,
                    device.interfaces.exclude,
                )

            snapshot = self._tracker.snapshot_device(device.name)
            try:
                samples: list[Sample] = [
                    self._tracker.update(device.name, interface, polled_at)
                    for interface in selected
                ]
                self._tracker.prune(device.name, {interface.if_index for interface in selected})
                duration_ms = int((self._monotonic() - started) * 1000)
                await self._repository.save_poll_success(
                    device_id=device_id,
                    interfaces=selected,
                    samples=samples,
                    polled_at=polled_at,
                    duration_ms=duration_ms,
                )
            except Exception as exc:
                # Замер не сохранён — возвращаем базовые счётчики к последнему
                # успешно записанному состоянию, чтобы не потерять интервал.
                self._tracker.restore_device(device.name, snapshot)
                logger.error(
                    "Не удалось сохранить результаты опроса: device=%s error=%s",
                    device.name,
                    _format_error(exc),
                )
                return

            logger.info(
                "Опрос выполнен: device=%s interfaces=%d duration_ms=%d",
                device.name,
                len(selected),
                duration_ms,
            )

    async def run_once(self) -> None:
        """Опросить все устройства один раз (режим --once)."""
        await self.poll_due(self._config.devices)
        await self._repository.heartbeat(self._clock())

    async def run_forever(self, stop_event: asyncio.Event | None = None) -> None:
        """Опрашивать устройства по индивидуальному расписанию до остановки."""
        stop = stop_event if stop_event is not None else asyncio.Event()
        next_due = {device.name: self._monotonic() for device in self._config.devices}

        logger.info(
            "Коллектор запущен: devices=%d poll_interval=%ss max_concurrent=%d",
            len(self._config.devices),
            self._config.poll_interval_seconds,
            self._config.max_concurrent_devices,
        )

        while not stop.is_set():
            now = self._monotonic()
            due = [
                device
                for device in self._config.devices
                if next_due.get(device.name, now) <= now
            ]
            if due:
                try:
                    await self.poll_due(due)
                except Exception as exc:
                    logger.error("Цикл опроса не выполнен: %s", _format_error(exc))
                finished = self._monotonic()
                for device in due:
                    next_due[device.name] = finished + self._config.poll_interval_for(device)

            try:
                await self._repository.heartbeat(self._clock())
            except Exception as exc:
                logger.error("Не удалось обновить heartbeat: %s", _format_error(exc))

            if stop.is_set():
                break

            now = self._monotonic()
            next_wake = now + _HEARTBEAT_INTERVAL_SECONDS
            if next_due:
                next_wake = min(next_wake, min(next_due.values()))
            delay = max(0.0, next_wake - now)
            try:
                await asyncio.wait_for(stop.wait(), timeout=delay)
            except asyncio.TimeoutError:
                continue

        logger.info("Коллектор остановлен")
