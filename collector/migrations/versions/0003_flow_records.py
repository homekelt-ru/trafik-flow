"""Таблицы для NetFlow/IPFIX: потоки и состояние экспортёров.

Revision ID: 0003_flow_records
Revises: 0002_admin_device_settings
Create Date: 2026-12-23
"""

from __future__ import annotations

from alembic import op

revision = "0003_flow_records"
down_revision = "0002_admin_device_settings"
branch_labels = None
depends_on = None

_CREATE_FLOW_RECORDS = """
CREATE TABLE flow_records (
    time timestamptz NOT NULL,
    exporter_ip inet NOT NULL,
    exporter_id bigint NOT NULL DEFAULT 0,
    src_ip inet NOT NULL,
    dst_ip inet NOT NULL,
    protocol smallint NOT NULL CHECK (protocol >= 0 AND protocol <= 255),
    src_port integer CHECK (src_port IS NULL OR (src_port >= 0 AND src_port <= 65535)),
    dst_port integer CHECK (dst_port IS NULL OR (dst_port >= 0 AND dst_port <= 65535)),
    input_if integer,
    output_if integer,
    direction smallint,
    bytes bigint NOT NULL CHECK (bytes >= 0),
    packets bigint NOT NULL CHECK (packets >= 0),
    flows integer NOT NULL DEFAULT 1 CHECK (flows > 0)
)
"""

_CREATE_FLOW_EXPORTERS = """
CREATE TABLE flow_exporters (
    exporter_ip inet NOT NULL,
    exporter_id bigint NOT NULL DEFAULT 0,
    protocol_version smallint,
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL,
    packets_received bigint NOT NULL DEFAULT 0,
    flows_received bigint NOT NULL DEFAULT 0,
    parse_errors bigint NOT NULL DEFAULT 0,
    dropped_packets bigint NOT NULL DEFAULT 0,
    dropped_records bigint NOT NULL DEFAULT 0,
    last_error text,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (exporter_ip, exporter_id)
)
"""

_CREATE_PROTOCOL_FUNCTION = """
CREATE OR REPLACE FUNCTION flow_protocol_name(protocol_number integer)
RETURNS text
LANGUAGE sql
IMMUTABLE
AS $$
    SELECT CASE protocol_number
        WHEN 1 THEN 'ICMP'
        WHEN 2 THEN 'IGMP'
        WHEN 6 THEN 'TCP'
        WHEN 17 THEN 'UDP'
        WHEN 47 THEN 'GRE'
        WHEN 50 THEN 'ESP'
        WHEN 51 THEN 'AH'
        WHEN 58 THEN 'ICMPv6'
        WHEN 89 THEN 'OSPF'
        WHEN 103 THEN 'PIM'
        WHEN 132 THEN 'SCTP'
        ELSE 'proto-' || protocol_number::text
    END
$$
"""

_INDEXES = (
    "CREATE INDEX flow_records_src_time_idx ON flow_records (src_ip, time DESC)",
    "CREATE INDEX flow_records_dst_time_idx ON flow_records (dst_ip, time DESC)",
    "CREATE INDEX flow_records_protocol_time_idx ON flow_records (protocol, time DESC)",
    "CREATE INDEX flow_records_exporter_time_idx ON flow_records (exporter_ip, time DESC)",
)


def upgrade() -> None:
    op.execute(_CREATE_FLOW_RECORDS)
    op.execute(_CREATE_FLOW_EXPORTERS)
    op.execute(_CREATE_PROTOCOL_FUNCTION)

    op.execute(
        "SELECT create_hypertable('flow_records', by_range('time'), if_not_exists => TRUE)"
    )
    for statement in _INDEXES:
        op.execute(statement)

    # Сжатие старых чанков настраивается политикой trafik-apply-policies.
    op.execute(
        "ALTER TABLE flow_records SET ("
        "timescaledb.compress, "
        "timescaledb.compress_segmentby = 'exporter_ip'"
        ")"
    )


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS flow_records CASCADE")
    op.execute("DROP TABLE IF EXISTS flow_exporters CASCADE")
    op.execute("DROP FUNCTION IF EXISTS flow_protocol_name(integer)")
