"""Классификация потоков по службам (SIP, HTTPS, SMTP, IMAP и др.).

Revision ID: 0004_flow_services
Revises: 0003_flow_records
Create Date: 2026-12-23
"""

from __future__ import annotations

from alembic import op

revision = "0004_flow_services"
down_revision = "0003_flow_records"
branch_labels = None
depends_on = None

_CREATE_SERVICE_FUNCTION = """
CREATE OR REPLACE FUNCTION flow_service_name(
    protocol_number integer,
    src_port integer,
    dst_port integer
)
RETURNS text
LANGUAGE sql
IMMUTABLE
AS $$
    SELECT CASE
        WHEN protocol_number IN (6, 17) AND (
            dst_port IN (5060, 5061) OR src_port IN (5060, 5061)
        ) THEN 'SIP'
        WHEN protocol_number = 6 AND (
            dst_port IN (443, 8443) OR src_port IN (443, 8443)
        ) THEN 'HTTPS'
        WHEN protocol_number = 17 AND (dst_port = 443 OR src_port = 443)
            THEN 'HTTPS'
        WHEN protocol_number = 6 AND (
            dst_port IN (25, 465, 587) OR src_port IN (25, 465, 587)
        ) THEN 'SMTP'
        WHEN protocol_number = 6 AND (
            dst_port IN (143, 993) OR src_port IN (143, 993)
        ) THEN 'IMAP'
        WHEN protocol_number = 6 AND (
            dst_port IN (110, 995) OR src_port IN (110, 995)
        ) THEN 'POP3'
        WHEN protocol_number = 6 AND (
            dst_port IN (80, 8080) OR src_port IN (80, 8080)
        ) THEN 'HTTP'
        WHEN protocol_number IN (6, 17) AND (
            dst_port IN (53, 853) OR src_port IN (53, 853)
        ) THEN 'DNS'
        WHEN protocol_number = 6 AND (dst_port = 22 OR src_port = 22) THEN 'SSH'
        WHEN protocol_number IN (6, 17) AND (
            dst_port = 3389 OR src_port = 3389
        ) THEN 'RDP'
        WHEN protocol_number = 17 AND (dst_port = 123 OR src_port = 123) THEN 'NTP'
        WHEN protocol_number = 17 AND (
            dst_port IN (161, 162) OR src_port IN (161, 162)
        ) THEN 'SNMP'
        WHEN protocol_number = 17 AND (
            dst_port IN (67, 68) OR src_port IN (67, 68)
        ) THEN 'DHCP'
        WHEN protocol_number = 6 AND (dst_port = 179 OR src_port = 179) THEN 'BGP'
        WHEN protocol_number = 6 AND (dst_port = 445 OR src_port = 445) THEN 'SMB'
        WHEN protocol_number = 6 AND (dst_port = 23 OR src_port = 23) THEN 'Telnet'
        WHEN protocol_number = 6 AND (
            dst_port IN (20, 21) OR src_port IN (20, 21)
        ) THEN 'FTP'
        WHEN protocol_number = 17 AND (
            dst_port IN (500, 4500) OR src_port IN (500, 4500)
        ) THEN 'IPsec'
        WHEN protocol_number = 17 AND (
            dst_port = 1194 OR src_port = 1194
        ) THEN 'OpenVPN'
        WHEN protocol_number = 17 AND (
            dst_port = 51820 OR src_port = 51820
        ) THEN 'WireGuard'
        WHEN protocol_number = 6 AND (dst_port = 3306 OR src_port = 3306) THEN 'MySQL'
        WHEN protocol_number = 6 AND (
            dst_port = 5432 OR src_port = 5432
        ) THEN 'PostgreSQL'
        WHEN protocol_number = 6 AND (dst_port = 6379 OR src_port = 6379) THEN 'Redis'
        WHEN protocol_number = 6 THEN 'Другое (TCP)'
        WHEN protocol_number = 17 THEN 'Другое (UDP)'
        WHEN protocol_number = 1 THEN 'ICMP'
        WHEN protocol_number = 58 THEN 'ICMPv6'
        WHEN protocol_number = 47 THEN 'GRE'
        ELSE flow_protocol_name(protocol_number)
    END
$$
"""


def upgrade() -> None:
    op.execute(_CREATE_SERVICE_FUNCTION)


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS flow_service_name(integer, integer, integer)")
