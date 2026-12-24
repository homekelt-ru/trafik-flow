"""UDP-приёмник NetFlow v5/v9/IPFIX с агрегацией и записью в TimescaleDB."""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from psycopg import errors as pg_errors

from .config import FlowSettings
from .flows import (
    MAX_COUNTER_VALUE,
    FlowDecoder,
    FlowExporterDelta,
    FlowParseError,
    FlowRecord,
)
from .repository import Repository

logger = logging.getLogger(__name__)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _format_error(exc: BaseException) -> str:
    text = str(exc).strip() or exc.__class__.__name__
    return f"{exc.__class__.__name__}: {text}"[:500]


@dataclass
class _ExporterAccumulator:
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

    def as_delta(self) -> FlowExporterDelta:
        return FlowExporterDelta(
            exporter=self.exporter,
            exporter_id=self.exporter_id,
            protocol_version=self.protocol_version,
            last_seen_at=self.last_seen_at,
            packets_received=self.packets_received,
            flows_received=self.flows_received,
            parse_errors=self.parse_errors,
            dropped_packets=self.dropped_packets,
            dropped_records=self.dropped_records,
            last_error=self.last_error,
        )


class _PendingFlow:
    """Мутабельный аккумулятор потока на время окна агрегации.

    В отличие от frozen FlowRecord не создаёт новый объект на каждую
    повторную запись с тем же ключом — при высокой нагрузке это заметно
    снижает нагрузку на CPU и сборщик мусора.
    """

    __slots__ = (
        "timestamp",
        "exporter",
        "exporter_id",
        "src_ip",
        "dst_ip",
        "protocol",
        "src_port",
        "dst_port",
        "input_if",
        "output_if",
        "direction",
        "bytes",
        "packets",
        "flows",
    )

    def __init__(self, record: FlowRecord, timestamp: datetime) -> None:
        self.timestamp = timestamp
        self.exporter = record.exporter
        self.exporter_id = record.exporter_id
        self.src_ip = record.src_ip
        self.dst_ip = record.dst_ip
        self.protocol = record.protocol
        self.src_port = record.src_port
        self.dst_port = record.dst_port
        self.input_if = record.input_if
        self.output_if = record.output_if
        self.direction = record.direction
        self.bytes = record.bytes
        self.packets = record.packets
        self.flows = record.flows

    def as_record(self) -> FlowRecord:
        return FlowRecord(
            timestamp=self.timestamp,
            exporter=self.exporter,
            exporter_id=self.exporter_id,
            src_ip=self.src_ip,
            dst_ip=self.dst_ip,
            protocol=self.protocol,
            src_port=self.src_port,
            dst_port=self.dst_port,
            input_if=self.input_if,
            output_if=self.output_if,
            direction=self.direction,
            bytes=self.bytes,
            packets=self.packets,
            flows=self.flows,
        )


class _DatagramQueueProtocol(asyncio.DatagramProtocol):
    """Складывает UDP-датаграммы в ограниченную очередь, не блокируя loop."""

    def __init__(self, queue: asyncio.Queue[tuple[bytes, str, int]]) -> None:
        self._queue = queue
        self._dropped: dict[str, int] = {}
        self._logger = logger

    def datagram_received(self, data: bytes, addr: tuple[object, ...]) -> None:
        exporter = str(addr[0])
        port = int(addr[1]) if len(addr) > 1 else 0
        try:
            self._queue.put_nowait((bytes(data), exporter, port))
        except asyncio.QueueFull:
            self._dropped[exporter] = self._dropped.get(exporter, 0) + 1

    def error_received(self, exc: Exception) -> None:  # pragma: no cover - сетевые сбои
        self._logger.warning("Ошибка UDP-приёмника NetFlow/IPFIX: %s", _format_error(exc))

    def connection_lost(self, exc: Exception | None) -> None:  # pragma: no cover
        if exc is not None:
            self._logger.warning("UDP-приёмник NetFlow/IPFIX остановлен: %s", _format_error(exc))

    def take_dropped(self) -> dict[str, int]:
        dropped = self._dropped
        self._dropped = {}
        return dropped


class FlowReceiver:
    """Приём датаграмм NetFlow/IPFIX и периодическая запись в БД."""

    def __init__(
        self,
        settings: FlowSettings,
        repository: Repository,
        *,
        decoder: FlowDecoder | None = None,
        clock: Callable[[], datetime] = _utc_now,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self._settings = settings
        self._repository = repository
        self._decoder = decoder or FlowDecoder(
            template_ttl_seconds=settings.template_ttl_seconds
        )
        self._clock = clock
        self._monotonic = monotonic
        self._queue: asyncio.Queue[tuple[bytes, str, int]] = asyncio.Queue(
            maxsize=settings.queue_size
        )
        self._pending: dict[tuple[object, ...], _PendingFlow] = {}
        self._stats: dict[tuple[str, int], _ExporterAccumulator] = {}
        self._transport: asyncio.BaseTransport | None = None
        self._protocol: _DatagramQueueProtocol | None = None
        self.bound_address: tuple[str, int] | None = None

    def _get_stats(self, exporter: str, exporter_id: int, now: datetime) -> _ExporterAccumulator:
        key = (exporter, exporter_id)
        accumulator = self._stats.get(key)
        if accumulator is None:
            if len(self._stats) >= self._settings.max_exporters:
                # Ограничиваем память при потоке поддельных/новых адресов.
                self._stats.pop(next(iter(self._stats)), None)
            accumulator = _ExporterAccumulator(
                exporter=exporter,
                exporter_id=exporter_id,
                protocol_version=None,
                last_seen_at=now,
            )
            self._stats[key] = accumulator
        return accumulator

    def _process_datagram(
        self, raw: bytes, exporter: str, exporter_port: int, protocol: _DatagramQueueProtocol
    ) -> None:
        now = self._clock()
        try:
            packet = self._decoder.decode_datagram(
                raw, exporter, exporter_port=exporter_port, received_at=now
            )
        except FlowParseError as exc:
            accumulator = self._get_stats(exporter, 0, now)
            accumulator.parse_errors += 1
            accumulator.last_seen_at = now
            accumulator.last_error = f"Ошибка разбора: {exc}"[:1000]
            logger.debug(
                "Не удалось разобрать датаграмму NetFlow/IPFIX: exporter=%s error=%s",
                exporter,
                exc,
            )
            return
        except Exception as exc:  # pragma: no cover - защита от неожиданных ошибок парсера
            accumulator = self._get_stats(exporter, 0, now)
            accumulator.parse_errors += 1
            accumulator.last_seen_at = now
            accumulator.last_error = f"Внутренняя ошибка разбора: {_format_error(exc)}"[:1000]
            logger.warning(
                "Неожиданная ошибка разбора NetFlow/IPFIX: exporter=%s error=%s",
                exporter,
                _format_error(exc),
            )
            return

        accumulator = self._get_stats(packet.exporter, packet.exporter_id, now)
        accumulator.protocol_version = packet.version
        accumulator.last_seen_at = now
        accumulator.packets_received += 1
        accumulator.flows_received += len(packet.records)

        aggregation = self._settings.aggregation_seconds
        bucket_cache: dict[int, datetime] = {}
        for record in packet.records:
            seconds = int(record.timestamp.timestamp())
            bucket_seconds = seconds - (seconds % aggregation)
            bucket = bucket_cache.get(bucket_seconds)
            if bucket is None:
                bucket = datetime.fromtimestamp(bucket_seconds, tz=timezone.utc)
                bucket_cache[bucket_seconds] = bucket
            key = (
                bucket,
                record.exporter,
                record.exporter_id,
                record.src_ip,
                record.dst_ip,
                record.protocol,
                record.src_port,
                record.dst_port,
                record.input_if,
                record.output_if,
                record.direction,
            )
            existing = self._pending.get(key)
            if existing is not None:
                existing.bytes = min(MAX_COUNTER_VALUE, existing.bytes + record.bytes)
                existing.packets = min(MAX_COUNTER_VALUE, existing.packets + record.packets)
                existing.flows = min(MAX_COUNTER_VALUE, existing.flows + record.flows)
            elif len(self._pending) < self._settings.max_pending_records:
                self._pending[key] = _PendingFlow(record, bucket)
            else:
                accumulator.dropped_records += 1
                accumulator.last_error = "Буфер потоков переполнен: запись отброшена"

        dropped = protocol.take_dropped()
        if dropped:
            for dropped_exporter, count in dropped.items():
                dropped_acc = self._get_stats(dropped_exporter, 0, now)
                dropped_acc.dropped_packets += count
                dropped_acc.last_seen_at = now
                dropped_acc.last_error = "Очередь UDP-приёмника переполнена: пакет отброшен"

    async def flush(self) -> bool:
        """Записать накопленную пачку в БД. При ошибке данные остаются в буфере."""
        dropped = self._protocol.take_dropped() if self._protocol is not None else {}
        if dropped:
            now = self._clock()
            for dropped_exporter, count in dropped.items():
                dropped_acc = self._get_stats(dropped_exporter, 0, now)
                dropped_acc.dropped_packets += count
                dropped_acc.last_seen_at = now
                dropped_acc.last_error = "Очередь UDP-приёмника переполнена: пакет отброшен"
        if not self._pending and not self._stats:
            return True
        flows = [item.as_record() for item in self._pending.values()]
        exporters = [item.as_delta() for item in self._stats.values()]
        try:
            await self._repository.save_flow_batch(flows, exporters)
        except asyncio.CancelledError:
            raise
        except (pg_errors.DataError, pg_errors.IntegrityError) as exc:
            # Постоянная ошибка данных: повторять ту же пачку бессмысленно,
            # иначе она навсегда заблокирует запись всех следующих потоков.
            logger.error(
                "Пачка потоков содержит некорректные данные и отброшена "
                "(записей %d): %s",
                len(self._pending),
                _format_error(exc),
            )
            self._pending.clear()
            self._stats.clear()
            return False
        except Exception as exc:
            logger.error(
                "Не удалось сохранить потоки в БД (в буфере %d записей): %s",
                len(self._pending),
                _format_error(exc),
            )
            return False
        self._pending.clear()
        self._stats.clear()
        return True

    async def _prune_exporters(self) -> None:
        cutoff = self._clock() - timedelta(days=self._settings.exporter_retention_days)
        try:
            removed = await self._repository.prune_flow_exporters(cutoff)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning("Не удалось очистить устаревших экспортёров: %s", _format_error(exc))
            return
        if removed:
            logger.info(
                "Удалено устаревших записей экспортёров (старше %s): %d",
                cutoff.isoformat(),
                removed,
            )

    def _drain_queue(self, protocol: _DatagramQueueProtocol, limit: int | None = None) -> None:
        processed = 0
        while limit is None or processed < limit:
            try:
                raw, exporter, port = self._queue.get_nowait()
            except asyncio.QueueEmpty:
                break
            self._process_datagram(raw, exporter, port, protocol)
            processed += 1

    async def _consume(self, stop: asyncio.Event, protocol: _DatagramQueueProtocol) -> None:
        next_flush = self._monotonic() + self._settings.flush_interval_seconds
        next_prune = self._monotonic() + 3600.0
        while not stop.is_set():
            now = self._monotonic()
            timeout = max(0.0, min(0.25, next_flush - now))
            try:
                raw, exporter, port = await asyncio.wait_for(
                    self._queue.get(), timeout=timeout
                )
            except asyncio.TimeoutError:
                pass
            else:
                self._process_datagram(raw, exporter, port, protocol)
                # Разбираем накопившуюся очередь порциями, чтобы не задерживать flush.
                self._drain_queue(protocol, limit=1000)

            if self._monotonic() >= next_flush:
                await self.flush()
                next_flush = self._monotonic() + self._settings.flush_interval_seconds
            if self._monotonic() >= next_prune:
                await self._prune_exporters()
                next_prune = self._monotonic() + 3600.0

    async def run(self, stop_event: asyncio.Event | None = None) -> None:
        stop = stop_event if stop_event is not None else asyncio.Event()
        loop = asyncio.get_running_loop()
        transport, protocol = await loop.create_datagram_endpoint(
            lambda: _DatagramQueueProtocol(self._queue),
            local_addr=(self._settings.listen_host, self._settings.listen_port),
        )
        self._transport = transport
        self._protocol = protocol
        sockname = transport.get_extra_info("sockname")
        if sockname:
            self.bound_address = (str(sockname[0]), int(sockname[1]))
        logger.info(
            "Приём NetFlow/IPFIX запущен: udp://%s:%d flush_interval=%ss aggregation=%ss",
            self._settings.listen_host,
            self._settings.listen_port,
            self._settings.flush_interval_seconds,
            self._settings.aggregation_seconds,
        )
        await self._prune_exporters()
        try:
            await self._consume(stop, protocol)
        finally:
            transport.close()
            self._transport = None
            # При штатной остановке дочитываем уже принятые из сокета датаграммы.
            self._drain_queue(protocol)
            for attempt in range(3):
                if await self.flush():
                    break
                if attempt < 2:
                    await asyncio.sleep(0.1)
            logger.info("Приём NetFlow/IPFIX остановлен")
