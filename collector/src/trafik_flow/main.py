"""Точка входа коллектора trafik-flow."""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import signal
from collections.abc import Sequence

from .bootstrap import import_legacy_config
from .collector import TrafficCollector
from .config import AppConfig, ConfigError, DatabaseSettings, FlowSettings
from .crypto import SecretCipher
from .flow_receiver import FlowReceiver
from .logging_config import configure_logging
from .repository import Repository
from .snmp import PysnmpBackend

logger = logging.getLogger(__name__)


async def _rollup_loop(repository: Repository, stop: asyncio.Event) -> None:
    """Фоновая сборка часовых/суточных агрегатов дашборда из 5m-таблиц."""
    while not stop.is_set():
        try:
            await repository.refresh_flow_rollups()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning(
                "Не удалось обновить агрегаты потоков: %s: %s",
                type(exc).__name__,
                exc,
            )
        try:
            await asyncio.wait_for(stop.wait(), timeout=15.0)
        except asyncio.TimeoutError:
            pass


async def _backfill_loop(repository: Repository, stop: asyncio.Event) -> None:
    """Фоновое дозаполнение истории из flow_records после обновления."""
    while not stop.is_set():
        try:
            more = await repository.backfill_flow_rollups_step()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning(
                "Не удалось дозаполнить исторические агрегаты потоков: %s: %s",
                type(exc).__name__,
                exc,
            )
            try:
                await asyncio.wait_for(stop.wait(), timeout=10.0)
            except asyncio.TimeoutError:
                pass
            continue
        if not more:
            return
        try:
            await asyncio.wait_for(stop.wait(), timeout=0.2)
        except asyncio.TimeoutError:
            pass


async def _run_forever(
    collector: TrafficCollector, receiver: FlowReceiver, repository: Repository
) -> None:
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):

        def request_stop(*_args: object) -> None:
            stop.set()

        try:
            loop.add_signal_handler(sig, request_stop)
        except (NotImplementedError, RuntimeError):  # pragma: no cover - не main thread / Windows
            pass

    snmp_task = asyncio.create_task(collector.run_forever(stop))
    flow_task = asyncio.create_task(receiver.run(stop))
    rollup_task = asyncio.create_task(_rollup_loop(repository, stop))
    backfill_task = asyncio.create_task(_backfill_loop(repository, stop))
    tasks = (snmp_task, flow_task, rollup_task, backfill_task)
    try:
        done, _ = await asyncio.wait(
            {snmp_task, flow_task}, return_when=asyncio.FIRST_COMPLETED
        )
        failure: BaseException | None = None
        for task in done:
            exc = task.exception()
            if exc is not None:
                failure = exc
                break
        stop.set()
        for task in (rollup_task, backfill_task):
            if not task.done():
                task.cancel()
        results = await asyncio.gather(*tasks, return_exceptions=True)
        if failure is not None:
            raise failure
        for result in results:
            if isinstance(result, BaseException) and not isinstance(
                result, asyncio.CancelledError
            ):
                raise result
    finally:
        stop.set()
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def _run(
    *,
    config: AppConfig,
    repository: Repository,
    cipher: SecretCipher,
    backend: PysnmpBackend,
    config_path: str,
    once: bool,
    flow_settings: FlowSettings | None = None,
) -> None:
    try:
        await import_legacy_config(repository, config_path)
        collector = TrafficCollector(
            config=config, repository=repository, snmp=backend, cipher=cipher
        )
        if once:
            await collector.run_once()
            return
        try:
            await repository.rebuild_recent_flow_rollups()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning(
                "Не удалось пересобрать свежие агрегаты потоков при старте: %s: %s",
                type(exc).__name__,
                exc,
            )
        receiver = FlowReceiver(flow_settings or FlowSettings(), repository)
        await _run_forever(collector, receiver, repository)
    finally:
        await repository.close()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="trafik-collector",
        description=(
            "Сбор статистики интерфейсов MikroTik и Cisco по SNMP и приём "
            "NetFlow v5/v9/IPFIX"
        ),
    )
    parser.add_argument(
        "--config",
        default=os.environ.get("CONFIG_PATH", "/app/config/collector.yaml"),
        help=(
            "путь к legacy YAML для однократного импорта устройств "
            "(по умолчанию CONFIG_PATH или /app/config/collector.yaml)"
        ),
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="загрузить устройства из БД, опросить все включённые один раз и завершить работу",
    )
    parser.add_argument(
        "--log-level",
        default=os.environ.get("LOG_LEVEL", "INFO"),
        help="уровень логирования: DEBUG, INFO, WARNING, ERROR",
    )
    args = parser.parse_args(argv)

    configure_logging(args.log_level)

    try:
        database = DatabaseSettings.from_env()
        cipher = SecretCipher.from_env()
        flow_settings = FlowSettings.from_env()
    except ConfigError as exc:
        logger.error("Ошибка конфигурации: %s", exc)
        return 2

    backend = PysnmpBackend()
    try:
        asyncio.run(
            _run(
                config=AppConfig(),
                repository=Repository(database, cipher, pool_max_size=10),
                cipher=cipher,
                backend=backend,
                config_path=args.config,
                once=args.once,
                flow_settings=flow_settings,
            )
        )
    except ConfigError as exc:
        logger.error("Ошибка конфигурации: %s", exc)
        return 2
    except Exception as exc:
        logger.error("Критическая ошибка коллектора: %s: %s", type(exc).__name__, exc)
        return 1
    finally:
        backend.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
