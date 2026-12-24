"""Оптимизация записи и чтения flow_records.

Удаляются неиспользуемые индексы (protocol, exporter): каждый вставленный
поток обновлял их, создавая лишнюю нагрузку на запись. Индексы по src_ip/dst_ip
остаются для поиска по IP. SQL-функции классификации помечаются PARALLEL SAFE,
чтобы группировка по службам/протоколам могла распараллеливаться.

Revision ID: 0005_flow_query_performance
Revises: 0004_flow_services
Create Date: 2026-12-24
"""

from __future__ import annotations

from alembic import op

revision = "0005_flow_query_performance"
down_revision = "0004_flow_services"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("DROP INDEX IF EXISTS flow_records_protocol_time_idx")
    op.execute("DROP INDEX IF EXISTS flow_records_exporter_time_idx")
    op.execute("ALTER FUNCTION flow_protocol_name(integer) PARALLEL SAFE")
    op.execute(
        "ALTER FUNCTION flow_service_name(integer, integer, integer) PARALLEL SAFE"
    )
    # Суточные чанки вместо 7-дневных по умолчанию: старые сжатые данные
    # читаются точнее по диапазону времени, а retention/compression работают
    # чаще и меньшими порциями. Существующие чанки не пересоздаются.
    op.execute("SELECT set_chunk_time_interval('flow_records', INTERVAL '1 day')")


def downgrade() -> None:
    op.execute("SELECT set_chunk_time_interval('flow_records', INTERVAL '7 days')")
    op.execute(
        "CREATE INDEX IF NOT EXISTS flow_records_protocol_time_idx "
        "ON flow_records (protocol, time DESC)"
    )
    op.execute(
        "CREATE INDEX IF NOT EXISTS flow_records_exporter_time_idx "
        "ON flow_records (exporter_ip, time DESC)"
    )
    op.execute("ALTER FUNCTION flow_service_name(integer, integer, integer) PARALLEL UNSAFE")
    op.execute("ALTER FUNCTION flow_protocol_name(integer) PARALLEL UNSAFE")
