"""Применение политик хранения и сжатия TimescaleDB (идемпотентно)."""

from __future__ import annotations

import asyncio
import logging

from psycopg import AsyncConnection

from .config import ConfigError, DatabaseSettings, RetentionSettings
from .logging_config import configure_logging

logger = logging.getLogger(__name__)

# Установки прежних версий создавали роль grafana_ro скриптом db/init.
# После удаления Grafana роль и её гранты больше не нужны.
_REMOVE_LEGACY_GRAFANA_ROLE = """
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'grafana_ro') THEN
        BEGIN
            EXECUTE format(
                'REVOKE ALL ON DATABASE %I FROM grafana_ro', current_database()
            );
            REASSIGN OWNED BY grafana_ro TO CURRENT_USER;
            DROP OWNED BY grafana_ro;
        EXCEPTION
            WHEN insufficient_privilege THEN
                RAISE NOTICE 'Недостаточно прав для отзыва грантов grafana_ro';
        END;
        BEGIN
            DROP ROLE grafana_ro;
        EXCEPTION
            WHEN dependent_objects_still_exist OR insufficient_privilege THEN
                RAISE NOTICE 'Роль grafana_ro не удалена: есть зависимости или нет прав';
        END;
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

        # Срок хранения и сжатие записей о потоках NetFlow/IPFIX.
        await conn.execute("SELECT remove_retention_policy('flow_records', if_exists => TRUE)")
        await conn.execute(
            "SELECT add_retention_policy('flow_records', make_interval(days => %s), if_not_exists => TRUE)",
            (retention.flow_days,),
        )
        await conn.execute("SELECT remove_compression_policy('flow_records', if_exists => TRUE)")
        await conn.execute(
            "SELECT add_compression_policy('flow_records', make_interval(days => %s), if_not_exists => TRUE)",
            (retention.compression_after_days,),
        )

        # Предварительные агрегаты дашборда: 5m/1h нужны для периодов до
        # 36 часов, 1d — для 7/30 дней. Обновляются коллектором без CAGG.
        base_days = min(retention.flow_days, 7)
        base_tables = (
            "flow_stats_5m",
            "flow_sources_5m",
            "flow_sources_1h",
            "flow_destinations_5m",
            "flow_destinations_1h",
            "flow_ports_5m",
            "flow_ports_1h",
            "flow_pairs_5m",
            "flow_pairs_1h",
        )
        # Статистика по протоколам/службам очень компактна и нужна для
        # графиков за 7/30 дней, поэтому храним её весь FLOW_RETENTION_DAYS.
        daily_tables = (
            "flow_stats_1h",
            "flow_sources_1d",
            "flow_destinations_1d",
            "flow_ports_1d",
            "flow_pairs_1d",
        )
        for table in base_tables:
            await conn.execute(
                f"SELECT remove_retention_policy('{table}', if_exists => TRUE)"
            )
            await conn.execute(
                "SELECT add_retention_policy(%s, make_interval(days => %s), if_not_exists => TRUE)",
                (table, base_days),
            )
        for table in daily_tables:
            await conn.execute(
                f"SELECT remove_retention_policy('{table}', if_exists => TRUE)"
            )
            await conn.execute(
                "SELECT add_retention_policy(%s, make_interval(days => %s), if_not_exists => TRUE)",
                (table, retention.flow_days),
            )

        await conn.execute(_REMOVE_LEGACY_GRAFANA_ROLE)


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
        "Политики применены: raw_retention_days=%d hourly_retention_days=%d "
        "flow_retention_days=%d compression_after_days=%d",
        retention.raw_days,
        retention.hourly_days,
        retention.flow_days,
        retention.compression_after_days,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
