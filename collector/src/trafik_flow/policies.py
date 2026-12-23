"""Применение политик хранения и сжатия TimescaleDB (идемпотентно)."""

from __future__ import annotations

import asyncio
import logging

from psycopg import AsyncConnection

from .config import ConfigError, DatabaseSettings, RetentionSettings
from .logging_config import configure_logging

logger = logging.getLogger(__name__)

_GRANT_READONLY = """
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'grafana_ro') THEN
        GRANT USAGE ON SCHEMA public TO grafana_ro;
        GRANT SELECT ON ALL TABLES IN SCHEMA public TO grafana_ro;
    END IF;
END
$$
"""


async def apply_policies(settings: DatabaseSettings, retention: RetentionSettings) -> None:
    """Пересоздать retention/compression-политики с параметрами из окружения."""
    kwargs = settings.connect_kwargs()
    kwargs["connect_timeout"] = 10
    kwargs["autocommit"] = True

    async with await AsyncConnection.connect(**kwargs) as conn:
        # Retention для сырых данных и часовых агрегатов.
        await conn.execute("SELECT remove_retention_policy('samples', if_exists => TRUE)")
        await conn.execute(
            "SELECT add_retention_policy('samples', make_interval(days => %s), if_not_exists => TRUE)",
            (retention.raw_days,),
        )
        await conn.execute("SELECT remove_retention_policy('samples_hourly', if_exists => TRUE)")
        await conn.execute(
            "SELECT add_retention_policy('samples_hourly', make_interval(days => %s), if_not_exists => TRUE)",
            (retention.hourly_days,),
        )

        # Политика сжатия сырых чанков.
        await conn.execute("SELECT remove_compression_policy('samples', if_exists => TRUE)")
        await conn.execute(
            "SELECT add_compression_policy('samples', make_interval(days => %s), if_not_exists => TRUE)",
            (retention.compression_after_days,),
        )

        # Grafana подключается ролью grafana_ro, созданной скриптом db/init.
        await conn.execute(_GRANT_READONLY)


def main() -> int:
    configure_logging()
    try:
        settings = DatabaseSettings.from_env()
        retention = RetentionSettings.from_env()
    except ConfigError as exc:
        logger.error("Ошибка конфигурации: %s", exc)
        return 2

    try:
        asyncio.run(apply_policies(settings, retention))
    except Exception as exc:
        logger.error("Не удалось применить политики хранения: %s: %s", type(exc).__name__, exc)
        return 1

    logger.info(
        "Политики применены: raw_retention_days=%d hourly_retention_days=%d compression_after_days=%d",
        retention.raw_days,
        retention.hourly_days,
        retention.compression_after_days,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
