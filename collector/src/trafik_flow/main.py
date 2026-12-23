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
from .config import AppConfig, ConfigError, DatabaseSettings
from .crypto import SecretCipher
from .logging_config import configure_logging
from .repository import Repository
from .snmp import PysnmpBackend

logger = logging.getLogger(__name__)


async def _run_forever(collector: TrafficCollector) -> None:
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):

        def request_stop(*_args: object) -> None:
            stop.set()

        try:
            loop.add_signal_handler(sig, request_stop)
        except (NotImplementedError, RuntimeError):  # pragma: no cover - не main thread / Windows
            pass
    await collector.run_forever(stop)


async def _run(
    *,
    config: AppConfig,
    repository: Repository,
    cipher: SecretCipher,
    backend: PysnmpBackend,
    config_path: str,
    once: bool,
) -> None:
    await import_legacy_config(repository, config_path)
    collector = TrafficCollector(
        config=config, repository=repository, snmp=backend, cipher=cipher
    )
    if once:
        await collector.run_once()
    else:
        await _run_forever(collector)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="trafik-collector",
        description="Сбор статистики трафика MikroTik и Cisco по SNMP",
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
    except ConfigError as exc:
        logger.error("Ошибка конфигурации: %s", exc)
        return 2

    backend = PysnmpBackend()
    try:
        asyncio.run(
            _run(
                config=AppConfig(),
                repository=Repository(database, cipher),
                cipher=cipher,
                backend=backend,
                config_path=args.config,
                once=args.once,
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
