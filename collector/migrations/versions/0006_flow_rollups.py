"""Предварительные агрегаты потоков для быстрой веб-панели.

Коллектор пишет компактные 5-минутные суммы (stats, sources, destinations,
ports, pairs) в той же транзакции, что и flow_records. Фоновая задача
пересобирает из них часы/сутки (replace-upsert, идемпотентно) по очереди
изменённых часов. Live-вью объединяют готовые агрегаты с ещё не перенесёнными
5m-корзинами по фактическому водяному знаку, поэтому данные не пропадают на
границе и не задваиваются.

Revision ID: 0006_flow_rollups
Revises: 0005_flow_query_performance
Create Date: 2026-12-24
"""

from __future__ import annotations

from alembic import op

revision = "0006_flow_rollups"
down_revision = "0005_flow_query_performance"
branch_labels = None
depends_on = None

_SCHEMA = {
    "stats": (
        "exporter_ip inet NOT NULL, protocol smallint NOT NULL, "
        "service text NOT NULL",
        "exporter_ip, protocol, service",
    ),
    "sources": ("src_ip inet NOT NULL", "src_ip"),
    "destinations": ("dst_ip inet NOT NULL", "dst_ip"),
    "ports": (
        "protocol smallint NOT NULL, service text NOT NULL, dst_port integer NOT NULL",
        "protocol, service, dst_port",
    ),
    "pairs": (
        "exporter_ip inet NOT NULL, protocol smallint NOT NULL, "
        "service text NOT NULL, src_ip inet NOT NULL, dst_ip inet NOT NULL",
        "exporter_ip, protocol, service, src_ip, dst_ip",
    ),
}

_SUFFIXES = {
    "stats": ("5m", "1h"),
    "sources": ("5m", "1h", "1d"),
    "destinations": ("5m", "1h", "1d"),
    "ports": ("5m", "1h", "1d"),
    "pairs": ("5m", "1h", "1d"),
}

_INDEXES = (
    "CREATE INDEX flow_pairs_5m_src_idx ON flow_pairs_5m (src_ip, bucket DESC)",
    "CREATE INDEX flow_pairs_5m_dst_idx ON flow_pairs_5m (dst_ip, bucket DESC)",
    "CREATE INDEX flow_pairs_5m_service_idx ON flow_pairs_5m (service, bucket DESC)",
    "CREATE INDEX flow_pairs_1h_src_idx ON flow_pairs_1h (src_ip, bucket DESC)",
    "CREATE INDEX flow_pairs_1h_dst_idx ON flow_pairs_1h (dst_ip, bucket DESC)",
    "CREATE INDEX flow_pairs_1h_service_idx ON flow_pairs_1h (service, bucket DESC)",
    "CREATE INDEX flow_pairs_1d_src_idx ON flow_pairs_1d (src_ip, bucket DESC)",
    "CREATE INDEX flow_pairs_1d_dst_idx ON flow_pairs_1d (dst_ip, bucket DESC)",
    "CREATE INDEX flow_pairs_1d_service_idx ON flow_pairs_1d (service, bucket DESC)",
)


def _create_table(name: str, columns: str, keys: str) -> str:
    return (
        f"CREATE TABLE {name} (bucket timestamptz NOT NULL, {columns}, "
        f"bytes bigint NOT NULL, packets bigint NOT NULL, flows bigint NOT NULL, "
        f"PRIMARY KEY (bucket, {keys}))"
    )


def _live_view_sql(kind: str, suffix: str, keys: str) -> str:
    columns = f"bucket, {keys}, bytes, packets, flows"
    if suffix == "1h":
        source = f"flow_{kind}_1h"
        recent = f"flow_{kind}_5m"
        watermark = (
            "(SELECT hours_ready_until FROM flow_rollup_state WHERE id = 1)"
        )
    else:
        source = f"flow_{kind}_1d"
        recent = f"flow_{kind}_1h_live"
        watermark = (
            "(SELECT days_ready_until FROM flow_rollup_state WHERE id = 1)"
        )
    return f"""
    CREATE VIEW flow_{kind}_{suffix}_live AS
    SELECT {columns} FROM {source}
    UNION ALL
    SELECT {columns} FROM {recent}
    WHERE bucket >= {watermark}
    """


def upgrade() -> None:
    for kind, (columns, keys) in _SCHEMA.items():
        for suffix in _SUFFIXES[kind]:
            name = f"flow_{kind}_{suffix}"
            op.execute(_create_table(name, columns, keys))
            op.execute(
                f"SELECT create_hypertable('{name}', by_range('bucket'), if_not_exists => TRUE)"
            )
            chunk = "7 days" if suffix == "1d" else "1 day"
            op.execute(
                f"SELECT set_chunk_time_interval('{name}', INTERVAL '{chunk}')"
            )

    op.execute(
        """
        CREATE TABLE flow_rollup_state (
            id smallint PRIMARY KEY CHECK (id = 1),
            hours_ready_until timestamptz NOT NULL,
            days_ready_until timestamptz NOT NULL
        )
        """
    )
    op.execute(
        """
        CREATE TABLE flow_rollup_dirty (
            bucket timestamptz PRIMARY KEY,
            changed_at timestamptz NOT NULL
        )
        """
    )

    for statement in _INDEXES:
        op.execute(statement)

    for kind, (_columns, keys) in _SCHEMA.items():
        suffixes = ("1h",) if kind == "stats" else ("1h", "1d")
        for suffix in suffixes:
            op.execute(_live_view_sql(kind, suffix, keys))

    op.execute(
        """
        INSERT INTO flow_rollup_state (id, hours_ready_until, days_ready_until)
        VALUES (
            1,
            time_bucket(INTERVAL '1 hour', now()),
            time_bucket(INTERVAL '1 day', now())
        )
        """
    )


def downgrade() -> None:
    # 1d_live зависит от 1h_live, а live-вью — от flow_rollup_state.
    for kind in _SCHEMA:
        if "1d" in _SUFFIXES[kind]:
            op.execute(f"DROP VIEW IF EXISTS flow_{kind}_1d_live")
    for kind in _SCHEMA:
        op.execute(f"DROP VIEW IF EXISTS flow_{kind}_1h_live")
    op.execute("DROP TABLE IF EXISTS flow_rollup_dirty")
    op.execute("DROP TABLE IF EXISTS flow_rollup_state")
    for kind in _SCHEMA:
        for suffix in reversed(_SUFFIXES[kind]):
            op.execute(f"DROP TABLE IF EXISTS flow_{kind}_{suffix} CASCADE")
