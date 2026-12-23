"""Планировщик и логика опроса устройств, настройки которых хранятся в БД."""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone

from .config import AppConfig, DeviceConfig
from .crypto import SecretCipher
from .device_store import DeviceConfigError, stored_to_config
from .models import Sample
from .rates import RateTracker
from .repository import Repository
from .snmp import SnmpBackend

logger = logging.getLogger(__name__)

_HEARTBEAT_INTERVAL_SECONDS = 30.0

# Результаты одного опроса устройства.
OUTCOME_SAVED = "saved"      # успешный опрос записан
OUTCOME_FAILED = "failed"    # ошибка SNMP записана в collector_state
OUTCOME_STALE = "stale"      # устройство изменилось/отключено — результат отброшен
OUTCOME_ERROR = "error"      # не удалось записать результат в БД


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _format_error(exc: BaseException) -> str:
    text = str(exc).strip() or exc.__class__.__name__
    return f"{exc.__class__.__name__}: {text}"[:500]


def _tracker_key(device_id: int) -> str:
    return f"device:{device_id}"


@dataclass(frozen=True)
class PollTarget:
    device_id: int
    config: DeviceConfig
    updated_at: datetime


class TrafficCollector:
    def __init__(
        self,
        config: AppConfig,
        repository: Repository,
        snmp: SnmpBackend,
        cipher: SecretCipher,
        *,
        clock: Callable[[], datetime] = _utc_now,
        monotonic: Callable[[], float] = time.monotonic,
        tracker: RateTracker | None = None,
        refresh_interval_seconds: float = 5.0,
    ) -> None:
        self._config = config
        self._repository = repository
        self._snmp = snmp
        self._cipher = cipher
        self._clock = clock
        self._monotonic = monotonic
        self._tracker = tracker if tracker is not None else RateTracker()
        self._refresh_interval = refresh_interval_seconds
        self._devices: dict[int, PollTarget] = {}
        self._broken: dict[int, tuple[datetime, str]] = {}
        self._next_due: dict[int, float] = {}
        self._force_refresh = False

    @property
    def tracker(self) -> RateTracker:
        return self._tracker

    @property
    def devices(self) -> dict[int, PollTarget]:
        return dict(self._devices)

    async def reload_devices(self) -> None:
        """Загрузить актуальные настройки устройств из БД.

        Новые и изменённые устройства получают немедленный опрос и чистую
        базовую линию счётчиков; удалённые и отключённые — убираются из
        расписания. Устройства с некорректными настройками не ломают опрос
        остальных: для них фиксируется ошибка в collector_state.
        """
        stored_devices = await self._repository.list_stored_devices(enabled_only=True)
        now = self._monotonic()

        targets: dict[int, PollTarget] = {}
        broken: dict[int, tuple[str, datetime, str]] = {}
        for stored in stored_devices:
            try:
                device_config = stored_to_config(stored, self._cipher)
            except DeviceConfigError as exc:
                broken[stored.id] = (stored.name, stored.updated_at, str(exc))
                continue
            targets[stored.id] = PollTarget(stored.id, device_config, stored.updated_at)

        for old_id in list(self._devices):
            if old_id not in targets:
                self._tracker.reset_device(_tracker_key(old_id))
                self._next_due.pop(old_id, None)

        for device_id, target in targets.items():
            old = self._devices.get(device_id)
            if old is None or old.updated_at != target.updated_at or old.config != target.config:
                self._tracker.reset_device(_tracker_key(device_id))
                self._next_due[device_id] = now
                if old is not None:
                    logger.info(
                        "Настройки устройства изменены, опрос перенесён: device=%s",
                        target.config.name,
                    )

        self._devices = targets

        new_broken: dict[int, tuple[datetime, str]] = {}
        for device_id, (name, updated_at, error) in broken.items():
            previous = self._broken.get(device_id)
            if previous is not None and previous == (updated_at, error):
                new_broken[device_id] = previous
                continue
            logger.error("Некорректные настройки устройства: device=%s error=%s", name, error)
            try:
                saved = await self._repository.save_poll_failure(
                    device_id=device_id,
                    failed_at=self._clock(),
                    error=f"Ошибка настроек: {error}",
                    duration_ms=None,
                    expected_updated_at=updated_at,
                )
            except Exception as exc:
                # Ошибку не кешируем: при следующей загрузке попробуем записать снова.
                logger.error(
                    "Не удалось сохранить ошибку настроек: device=%s error=%s",
                    name,
                    _format_error(exc),
                )
                continue
            if saved:
                new_broken[device_id] = (updated_at, error)
            else:
                # Устройство изменилось между чтением и записью — перечитаем настройки.
                self._force_refresh = True
        self._broken = new_broken

    def _restore_or_reset(self, target: PollTarget, snapshot: object) -> None:
        key = _tracker_key(target.device_id)
        current = self._devices.get(target.device_id)
        if current is not None and current.updated_at == target.updated_at:
            self._tracker.restore_device(key, snapshot)  # type: ignore[arg-type]
        else:
            self._tracker.reset_device(key)

    async def _poll_target(self, target: PollTarget, semaphore: asyncio.Semaphore) -> str:
        device = target.config
        device_id = target.device_id
        tracker_key = _tracker_key(device_id)
        async with semaphore:
            polled_at = self._clock()
            started = self._monotonic()
            try:
                result = await self._snmp.fetch(
                    device,
                    timeout=self._config.timeout_for(device),
                    retries=self._config.retries_for(device),
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                duration_ms = int((self._monotonic() - started) * 1000)
                error = _format_error(exc)
                logger.warning("SNMP-опрос не удался: device=%s error=%s", device.name, error)
                try:
                    recorded = await self._repository.save_poll_failure(
                        device_id=device_id,
                        failed_at=polled_at,
                        error=error,
                        duration_ms=duration_ms,
                        expected_updated_at=target.updated_at,
                    )
                except asyncio.CancelledError:
                    raise
                except Exception as db_exc:
                    logger.error(
                        "Не удалось сохранить ошибку опроса: device=%s error=%s",
                        device.name,
                        _format_error(db_exc),
                    )
                    return OUTCOME_ERROR
                if recorded:
                    return OUTCOME_FAILED
                logger.info(
                    "Результат устаревшего опроса отброшен: device=%s", device.name
                )
                return OUTCOME_STALE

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

            snapshot = self._tracker.snapshot_device(tracker_key)
            try:
                samples: list[Sample] = [
                    self._tracker.update(tracker_key, interface, polled_at)
                    for interface in selected
                ]
                self._tracker.prune(tracker_key, {interface.if_index for interface in selected})
                duration_ms = int((self._monotonic() - started) * 1000)
                saved = await self._repository.save_poll_success(
                    device_id=device_id,
                    interfaces=selected,
                    samples=samples,
                    polled_at=polled_at,
                    duration_ms=duration_ms,
                    expected_updated_at=target.updated_at,
                )
            except asyncio.CancelledError:
                self._restore_or_reset(target, snapshot)
                raise
            except Exception as exc:
                # Замер не сохранён — возвращаем базовые счётчики к последнему
                # успешно записанному состоянию, чтобы не потерять интервал.
                self._restore_or_reset(target, snapshot)
                logger.error(
                    "Не удалось сохранить результаты опроса: device=%s error=%s",
                    device.name,
                    _format_error(exc),
                )
                return OUTCOME_ERROR

            if not saved:
                # Настройки изменились, устройство отключено или удалено, пока
                # шёл опрос. Старый результат не записан — сбрасываем счётчики.
                self._tracker.reset_device(tracker_key)
                logger.info("Результат устаревшего опроса отброшен: device=%s", device.name)
                return OUTCOME_STALE

            logger.info(
                "Опрос выполнен: device=%s interfaces=%d duration_ms=%d",
                device.name,
                len(selected),
                duration_ms,
            )
            return OUTCOME_SAVED

    async def poll_devices(self, targets: list[PollTarget]) -> list[str]:
        """Опросить переданные устройства с ограничением параллельности."""
        if not targets:
            return []
        semaphore = asyncio.Semaphore(self._config.max_concurrent_devices)
        return list(
            await asyncio.gather(*(self._poll_target(target, semaphore) for target in targets))
        )

    def _apply_outcome(self, target: PollTarget, outcome: str) -> None:
        now = self._monotonic()
        device_id = target.device_id
        current = self._devices.get(device_id)
        if current is None:
            self._next_due.pop(device_id, None)
            return
        if current.updated_at != target.updated_at:
            # Пока шёл опрос, настройки изменились: новый опрос — сразу.
            self._tracker.reset_device(_tracker_key(device_id))
            self._next_due[device_id] = now
            return
        if outcome == OUTCOME_STALE:
            # В БД устройство уже другое, но коллектор ещё не перечитал его.
            # Форсируем внеочередную загрузку настроек; повторный опрос старой
            # конфигурации не запускаем.
            self._force_refresh = True
            self._next_due[device_id] = now + self._refresh_interval
            return
        self._next_due[device_id] = now + self._config.poll_interval_for(current.config)

    @staticmethod
    async def _wait_for_event_or_timeout(
        stop: asyncio.Event, wake: asyncio.Event, timeout: float
    ) -> None:
        stop_task = asyncio.create_task(stop.wait())
        wake_task = asyncio.create_task(wake.wait())
        try:
            await asyncio.wait(
                {stop_task, wake_task},
                timeout=timeout,
                return_when=asyncio.FIRST_COMPLETED,
            )
        finally:
            for task in (stop_task, wake_task):
                if not task.done():
                    task.cancel()
            await asyncio.gather(stop_task, wake_task, return_exceptions=True)

    async def run_once(self) -> None:
        """Загрузить устройства из БД, опросить все включённые один раз и выйти."""
        await self.reload_devices()
        await self.poll_devices(list(self._devices.values()))
        await self._repository.heartbeat(self._clock())

    async def run_forever(self, stop_event: asyncio.Event | None = None) -> None:
        """Опрашивать устройства по расписанию, подхватывая изменения из БД.

        Опросы выполняются фоновыми задачами и не блокируют перечитывание
        настроек и запись heartbeat: даже если одно устройство отвечает
        минутами, остальные устройства и изменения из админки применяются
        без задержки.
        """
        stop = stop_event if stop_event is not None else asyncio.Event()
        wake = asyncio.Event()
        in_flight: dict[int, asyncio.Task[None]] = {}
        semaphore = asyncio.Semaphore(self._config.max_concurrent_devices)
        next_refresh = self._monotonic()
        next_heartbeat = self._monotonic()

        async def run_poll(target: PollTarget) -> None:
            device_id = target.device_id
            try:
                outcome = await self._poll_target(target, semaphore)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # pragma: no cover - защита от неожиданных ошибок
                logger.error(
                    "Опрос устройства завершился неожиданной ошибкой: device=%s error=%s",
                    target.config.name,
                    _format_error(exc),
                )
                outcome = OUTCOME_ERROR
            finally:
                in_flight.pop(device_id, None)
                wake.set()
            self._apply_outcome(target, outcome)
            wake.set()

        logger.info(
            "Коллектор запущен: poll_interval=%ss max_concurrent=%d refresh_interval=%ss",
            self._config.poll_interval_seconds,
            self._config.max_concurrent_devices,
            self._refresh_interval,
        )

        try:
            while not stop.is_set():
                now = self._monotonic()
                if self._force_refresh or now >= next_refresh:
                    self._force_refresh = False
                    try:
                        await self.reload_devices()
                    except Exception as exc:
                        logger.error("Не удалось загрузить устройства из БД: %s", _format_error(exc))
                    next_refresh = self._monotonic() + self._refresh_interval
                    now = self._monotonic()

                for device_id, due_at in sorted(self._next_due.items()):
                    if device_id not in self._devices or device_id in in_flight:
                        continue
                    if due_at <= now:
                        target = self._devices[device_id]
                        in_flight[device_id] = asyncio.create_task(run_poll(target))

                if self._monotonic() >= next_heartbeat:
                    try:
                        await self._repository.heartbeat(self._clock())
                    except Exception as exc:
                        logger.error("Не удалось обновить heartbeat: %s", _format_error(exc))
                    next_heartbeat = self._monotonic() + _HEARTBEAT_INTERVAL_SECONDS

                if stop.is_set():
                    break

                now = self._monotonic()
                wake_at = min(next_refresh, next_heartbeat)
                for device_id, due_at in self._next_due.items():
                    if device_id in self._devices and device_id not in in_flight:
                        wake_at = min(wake_at, due_at)
                delay = max(0.0, wake_at - now)
                wake.clear()
                await self._wait_for_event_or_timeout(stop, wake, delay)
        finally:
            tasks = list(in_flight.values())
            for task in tasks:
                task.cancel()
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)
            logger.info("Коллектор остановлен")
