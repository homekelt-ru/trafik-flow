"""Настройки подключения устройств в БД для админ-панели.

Revision ID: 0002_admin_device_settings
Revises: 0001_initial_schema
Create Date: 2026-12-23
"""

from __future__ import annotations

from alembic import op

revision = "0002_admin_device_settings"
down_revision = "0001_initial_schema"
branch_labels = None
depends_on = None

_COLUMNS = (
    "port integer NOT NULL DEFAULT 161 CHECK (port >= 1 AND port <= 65535)",
    "snmp_version text CHECK (snmp_version IN ('v2c', 'v3'))",
    "community_enc text",
    "v3_username text",
    "v3_context_name text NOT NULL DEFAULT ''",
    "v3_security_level text CHECK (v3_security_level IN ('noAuthNoPriv', 'authNoPriv', 'authPriv'))",
    "v3_auth_protocol text",
    "v3_auth_password_enc text",
    "v3_priv_protocol text",
    "v3_priv_password_enc text",
    "poll_interval_seconds double precision CHECK (poll_interval_seconds IS NULL OR poll_interval_seconds > 0)",
    "timeout_seconds double precision CHECK (timeout_seconds IS NULL OR timeout_seconds > 0)",
    "retries integer CHECK (retries IS NULL OR (retries >= 0 AND retries <= 10))",
    "include_patterns text[] NOT NULL DEFAULT '{}'",
    "exclude_patterns text[] NOT NULL DEFAULT '{}'",
)


def upgrade() -> None:
    for definition in _COLUMNS:
        op.execute(f"ALTER TABLE devices ADD COLUMN {definition}")

    op.execute("CREATE INDEX devices_enabled_idx ON devices (enabled)")

    # Служебные флаги приложения (например, признак однократного импорта YAML).
    op.execute(
        """
        CREATE TABLE app_settings (
            key text PRIMARY KEY,
            value text NOT NULL,
            updated_at timestamptz NOT NULL DEFAULT now()
        )
        """
    )


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS app_settings")
    op.execute("DROP INDEX IF EXISTS devices_enabled_idx")
    for definition in reversed(_COLUMNS):
        column = definition.split(" ", 1)[0]
        op.execute(f"ALTER TABLE devices DROP COLUMN IF EXISTS {column}")
