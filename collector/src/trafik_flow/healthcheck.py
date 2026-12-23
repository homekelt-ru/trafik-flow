"""Docker healthcheck: проверяет свежесть heartbeat коллектора в БД."""

from __future__ import annotations

import asyncio
import logging
import os
from collections.abc import Mapping
from datetime import datetime, timezone

from .config import ConfigError, DatabaseSettings
from .logging_config import configure_logging
from .repository import Repository

logger = logging.getLogger(__name__)


def max_age_from_env(env: Mapping[str, str] | None = None) -> int:
    environment = os.environ if env is None else env
    raw = environment.get("HEALTHCHECK_MAX_AGE_SECONDS", "300")
    try:
        value = int(raw)
    except ValueError as exc:
        raise ConfigError("HEALTHCHECK_MAX_AGE_SECONDS должен быть целым числом") from exc
    if value < 10:
        raise ConfigError("HEALTHCHECK_MAX_AGE_SECONDS должен быть не меньше 10")
    return value


async def check_heartbeat(settings: DatabaseSettings, max_age_seconds: int) -> tuple[bool, str]:
    repository = Repository(settings)
    try:
        last = await repository.get_last_heartbeat()
    except Exception as exc:
        return False, f"база данных недоступна: {type(exc).__name__}: {exc}"
    if last is None:
        return False, "heartbeat ещё не записан"
    if last.tzinfo is None:
        last = last.replace(tzinfo=timezone.utc)
    age = (datetime.now(timezone.utc) - last).total_seconds()
    if age > max_age_seconds:
        return False, f"heartbeat устарел: {age:.0f} с > {max_age_seconds} с"
    return True, f"heartbeat {max(age, 0):.0f} с назад"


def main() -> int:
    configure_logging()
    try:
        settings = DatabaseSettings.from_env()
        max_age = max_age_from_env()
    except ConfigError as exc:
        logger.error("Ошибка конфигурации healthcheck: %s", exc)
        return 2

    ok, message = asyncio.run(check_heartbeat(settings, max_age))
    if ok:
        logger.info("Healthcheck OK: %s", message)
        return 0
    logger.error("Healthcheck FAILED: %s", message)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
