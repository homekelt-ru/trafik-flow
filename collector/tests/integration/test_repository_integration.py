"""Интеграционные тесты с настоящей TimescaleDB.

Запускаются только при заданной переменной TEST_DATABASE_URL, например:
    TEST_DATABASE_URL=postgresql://trafik:password@127.0.0.1:5432/trafik_test \\
        pytest -m integration

ВНИМАНИЕ: схема public в указанной БД очищается перед тестами.
Используйте только отдельную тестовую базу.
"""

from __future__ import annotations

import asyncio
import os
import re
import socket
import struct
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import psycopg
import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy.engine import make_url
from support import FakeClock, FakeSnmp, make_cipher, make_device
from trafik_flow.admin.app import create_app
from trafik_flow.admin.settings import AdminSettings
from trafik_flow.bootstrap import import_legacy_config
from trafik_flow.collector import TrafficCollector
from trafik_flow.config import (
    AppConfig,
    DatabaseSettings,
    DeviceConfig,
    FlowSettings,
    RetentionSettings,
)
from trafik_flow.crypto import SecretCipher
from trafik_flow.device_store import (
    DeviceConfigError,
    DuplicateDeviceError,
    VersionConflictError,
    stored_to_config,
)
from trafik_flow.flow_receiver import FlowReceiver
from trafik_flow.flows import (
    FlowExporterDelta,
    FlowRecord,
    flow_service_name as python_service_name,
)
from trafik_flow.models import FetchResult, InterfaceSnapshot, Sample
from trafik_flow.policies import apply_policies
from trafik_flow.repository import Repository
from trafik_flow.snmp import SnmpError

TEST_DATABASE_URL = os.environ.get("TEST_DATABASE_URL")
if not TEST_DATABASE_URL:
    pytest.skip(
        "TEST_DATABASE_URL не задана — интеграционные тесты с TimescaleDB пропущены",
        allow_module_level=True,
    )

pytestmark = pytest.mark.integration

COLLECTOR_DIR = Path(__file__).resolve().parents[2]
_url = make_url(TEST_DATABASE_URL)
SETTINGS = DatabaseSettings(
    host=_url.host or "localhost",
    port=_url.port or 5432,
    name=_url.database or "",
    user=_url.username or "",
    password=_url.password or "",
)
CIPHER: SecretCipher = make_cipher()
# Отсчёт от текущего времени, чтобы retention-политика (30 дней) не удалила
# тестовые замеры прямо во время выполнения тестов.
T0 = (datetime.now(timezone.utc) - timedelta(hours=2)).replace(microsecond=0)


def _connect(**extra: Any) -> psycopg.Connection[Any]:
    kwargs = SETTINGS.connect_kwargs()
    kwargs.update(extra)
    return psycopg.connect(**kwargs)


def _repo() -> Repository:
    return Repository(SETTINGS, CIPHER)


def _device(name: str, host: str = "192.0.2.1", **kwargs: Any) -> DeviceConfig:
    return make_device(name, host=host, **kwargs)


def _v3_device(name: str = "cisco-core", **kwargs: Any) -> DeviceConfig:
    return make_device(
        name,
        host="192.0.2.20",
        port=1161,
        snmp={
            "version": "v3",
            "username": "monitor",
            "context_name": "public",
            "security_level": "authPriv",
            "auth_protocol": "SHA256",
            "auth_password": "auth-pass-123",
            "priv_protocol": "AES256",
            "priv_password": "priv-pass-123",
        },
        interfaces={"include": ["^GigabitEthernet"], "exclude": ["mgmt"]},
        **kwargs,
    )


def _iface(if_index: int, name: str, **kwargs: Any) -> InterfaceSnapshot:
    return InterfaceSnapshot(if_index=if_index, name=name, speed_bps=1_000_000_000, **kwargs)


def _sample(if_index: int, timestamp: datetime, **kwargs: Any) -> Sample:
    return Sample(timestamp=timestamp, if_index=if_index, **kwargs)


@pytest.fixture(scope="session", autouse=True)
def migrated_database() -> None:
    """Пересоздать схему в тестовой БД и применить миграции и политики."""
    with _connect(autocommit=True) as conn:
        conn.execute("DROP EXTENSION IF EXISTS timescaledb CASCADE")
        conn.execute("DROP SCHEMA IF EXISTS public CASCADE")
        conn.execute("CREATE SCHEMA public")

    alembic_cfg = Config(str(COLLECTOR_DIR / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(COLLECTOR_DIR / "migrations"))
    sync_url = _url.set(drivername="postgresql+psycopg")
    alembic_cfg.set_main_option(
        "sqlalchemy.url", sync_url.render_as_string(hide_password=False).replace("%", "%%")
    )
    command.upgrade(alembic_cfg, "head")
    asyncio.run(apply_policies(SETTINGS, RetentionSettings()))


@pytest.fixture(autouse=True)
def clean_tables() -> None:
    with _connect(autocommit=True) as conn:
        conn.execute(
            "TRUNCATE TABLE devices, collector_heartbeat, app_settings, "
            "flow_records, flow_exporters RESTART IDENTITY CASCADE"
        )
        conn.execute("TRUNCATE TABLE flow_rollup_dirty")
        conn.execute(
            "TRUNCATE TABLE flow_stats_5m, flow_sources_5m, "
            "flow_destinations_5m, flow_ports_5m, flow_pairs_5m"
        )
        for view in (
            "flow_stats_1h",
            "flow_sources_1h",
            "flow_sources_1d",
            "flow_destinations_1h",
            "flow_destinations_1d",
            "flow_ports_1h",
            "flow_ports_1d",
            "flow_pairs_1h",
            "flow_pairs_1d",
        ):
            conn.execute(f"TRUNCATE TABLE {view}")


async def test_device_crud_encrypts_secrets_and_hides_disabled() -> None:
    repo = _repo()
    v2c = make_device(
        "alpha",
        host="192.0.2.10",
        port=1161,
        poll_interval_seconds=30,
        timeout_seconds=2.5,
        retries=1,
        interfaces={"include": ["^ether"], "exclude": ["mgmt"]},
        snmp={"version": "v2c", "community": "secret-community-alpha"},
    )
    v3 = _v3_device()

    alpha_id = await repo.create_device(v2c, enabled=True)
    beta_id = await repo.create_device(v3, enabled=False)
    assert alpha_id != beta_id

    with pytest.raises(DuplicateDeviceError):
        await repo.create_device(v2c)
    with pytest.raises(DuplicateDeviceError):
        await repo.update_device(beta_id, make_device("alpha"), enabled=True)

    stored = await repo.list_stored_devices()
    assert [item.name for item in stored] == ["alpha", "cisco-core"]
    alpha_stored, beta_stored = stored
    assert stored_to_config(alpha_stored, CIPHER) == v2c
    assert stored_to_config(beta_stored, CIPHER) == v3
    assert alpha_stored.community_enc != "secret-community-alpha"
    assert "secret-community-alpha" not in str(alpha_stored)
    assert beta_stored.v3_auth_password_enc != "auth-pass-123"
    assert beta_stored.v3_priv_password_enc != "priv-pass-123"
    assert await repo.list_stored_devices(enabled_only=True) == [alpha_stored]

    # В БД нет открытых секретов.
    with _connect() as conn:
        raw = conn.execute(
            "SELECT community_enc, v3_auth_password_enc, v3_priv_password_enc, "
            "v3_priv_protocol, include_patterns FROM devices ORDER BY id"
        ).fetchall()
    assert raw[0][0] != "secret-community-alpha"
    assert raw[0][4] == ["^ether"]
    assert raw[1][1] not in (None, "auth-pass-123")
    assert raw[1][2] not in (None, "priv-pass-123")
    assert raw[1][3] == "AES256"
    assert CIPHER.decrypt(raw[1][1]) == "auth-pass-123"

    # Обновление: новый секрет, отключение, сброс индивидуальных интервалов.
    updated_config = make_device(
        "alpha-renamed",
        host="192.0.2.11",
        snmp={"version": "v2c", "community": "new-community-alpha"},
    )
    assert await repo.update_device(alpha_id, updated_config, enabled=False) is True
    alpha_updated = await repo.get_stored_device(alpha_id)
    assert alpha_updated is not None
    assert alpha_updated.name == "alpha-renamed"
    assert alpha_updated.enabled is False
    assert alpha_updated.poll_interval_seconds is None
    assert CIPHER.decrypt(alpha_updated.community_enc) == "new-community-alpha"
    assert await repo.list_stored_devices(enabled_only=True) == []

    assert await repo.set_device_enabled(alpha_id, True) is True
    assert (await repo.get_stored_device(alpha_id)).enabled is True
    assert await repo.set_device_enabled(9999, True) is False

    # Переключение версии SNMP очищает неиспользуемые секреты.
    assert await repo.update_device(alpha_id, _v3_device("alpha-renamed"), enabled=True)
    switched = await repo.get_stored_device(alpha_id)
    assert switched is not None
    assert switched.snmp_version == "v3"
    assert switched.community_enc is None
    assert CIPHER.decrypt(switched.v3_auth_password_enc) == "auth-pass-123"

    # Удаление и повторное удаление.
    with _connect() as conn:
        conn.execute(
            "INSERT INTO collector_state (device_id, last_attempt_at, last_error) "
            "VALUES (%s, now(), 'err')",
            (alpha_id,),
        )
    assert await repo.delete_device(alpha_id) is True
    assert await repo.get_stored_device(alpha_id) is None
    assert await repo.delete_device(alpha_id) is False
    with _connect() as conn:
        state_count = conn.execute(
            "SELECT count(*) FROM collector_state WHERE device_id = %s", (alpha_id,)
        ).fetchone()
    assert state_count == (0,)


async def test_optimistic_locking_and_stale_poll_results() -> None:
    repo = _repo()
    device_id = await repo.create_device(_device("r1"), enabled=True)
    initial = await repo.get_stored_device(device_id)
    assert initial is not None
    version1 = initial.updated_at

    # Неверная версия — конфликт, данные не меняются.
    with pytest.raises(VersionConflictError):
        await repo.update_device(
            device_id,
            _device("r1", host="192.0.2.99"),
            enabled=True,
            expected_updated_at=version1 - timedelta(seconds=1),
        )
    unchanged = await repo.get_stored_device(device_id)
    assert unchanged is not None and unchanged.host == "192.0.2.1"

    # Верная версия — обновление проходит, версия меняется.
    assert await repo.update_device(
        device_id,
        _device("r1", host="192.0.2.77"),
        enabled=True,
        expected_updated_at=version1,
    )
    current = await repo.get_stored_device(device_id)
    assert current is not None
    version2 = current.updated_at
    assert current.host == "192.0.2.77"
    assert version2 != version1

    # Результаты опроса со старой версией отбрасываются (успех и ошибка).
    stale_success = await repo.save_poll_success(
        device_id=device_id,
        interfaces=[_iface(1, "ether1")],
        samples=[_sample(1, T0, in_bps=100.0)],
        polled_at=T0,
        duration_ms=1,
        expected_updated_at=version1,
    )
    stale_failure = await repo.save_poll_failure(
        device_id=device_id,
        failed_at=T0,
        error="SNMP: timeout",
        duration_ms=1,
        expected_updated_at=version1,
    )
    assert stale_success is False
    assert stale_failure is False
    with _connect() as conn:
        assert conn.execute("SELECT count(*) FROM samples").fetchone() == (0,)
        assert conn.execute("SELECT count(*) FROM interfaces").fetchone() == (0,)
        assert conn.execute("SELECT count(*) FROM collector_state").fetchone() == (0,)

    # Для актуальной версии результаты записываются.
    assert await repo.save_poll_success(
        device_id=device_id,
        interfaces=[_iface(1, "ether1")],
        samples=[_sample(1, T0, in_bps=100.0)],
        polled_at=T0,
        duration_ms=1,
        expected_updated_at=version2,
    )
    assert await repo.save_poll_failure(
        device_id=device_id,
        failed_at=T0 + timedelta(seconds=60),
        error="SNMP: timeout",
        duration_ms=2,
        expected_updated_at=version2,
    )
    with _connect() as conn:
        assert conn.execute("SELECT count(*) FROM samples").fetchone() == (1,)
        assert conn.execute("SELECT count(*) FROM collector_state").fetchone() == (1,)

    # После отключения результаты даже с актуальной версией не пишутся.
    assert await repo.set_device_enabled(device_id, False) is True
    disabled_version = (await repo.get_stored_device(device_id)).updated_at
    assert await repo.save_poll_success(
        device_id=device_id,
        interfaces=[_iface(1, "ether1")],
        samples=[_sample(1, T0 + timedelta(seconds=120), in_bps=200.0)],
        polled_at=T0 + timedelta(seconds=120),
        duration_ms=1,
        expected_updated_at=disabled_version,
    ) is False
    with _connect() as conn:
        assert conn.execute("SELECT count(*) FROM samples").fetchone() == (1,)


async def test_delete_device_cleans_materialized_hourly_aggregates() -> None:
    repo = _repo()
    device_id = await repo.create_device(_device("to-delete"), enabled=True)
    # Данные старше окна штатного refresh (3 дня): без явного пересчёта
    # материализованные строки остались бы в samples_hourly.
    old_hour = (datetime.now(timezone.utc) - timedelta(days=10)).replace(
        minute=0, second=0, microsecond=0
    )
    await repo.save_poll_success(
        device_id=device_id,
        interfaces=[_iface(1, "ether1")],
        samples=[
            _sample(
                1,
                old_hour + timedelta(minutes=5),
                in_bps=100.0,
                out_bps=50.0,
                in_errors_delta=2,
                out_errors_delta=1,
            )
        ],
        polled_at=old_hour + timedelta(minutes=5),
        duration_ms=1,
    )
    with _connect(autocommit=True) as conn:
        interface_id = conn.execute(
            "SELECT id FROM interfaces WHERE device_id = %s", (device_id,)
        ).fetchone()[0]
        conn.execute("CALL refresh_continuous_aggregate('samples_hourly', NULL, NULL)")
        before = conn.execute(
            "SELECT count(*) FROM samples_hourly WHERE interface_id = %s",
            (interface_id,),
        ).fetchone()[0]
    assert before == 1

    assert await repo.delete_device(device_id) is True

    with _connect() as conn:
        assert conn.execute("SELECT count(*) FROM devices").fetchone() == (0,)
        assert conn.execute("SELECT count(*) FROM interfaces").fetchone() == (0,)
        assert conn.execute("SELECT count(*) FROM samples").fetchone() == (0,)
        assert conn.execute(
            "SELECT count(*) FROM samples_hourly WHERE interface_id = %s",
            (interface_id,),
        ).fetchone() == (0,)


async def test_app_settings_roundtrip() -> None:
    repo = _repo()
    assert await repo.get_setting("legacy_config_imported") is None
    await repo.set_setting("legacy_config_imported", "imported=1")
    assert await repo.get_setting("legacy_config_imported") == "imported=1"
    await repo.set_setting("legacy_config_imported", "imported=2")
    assert await repo.get_setting("legacy_config_imported") == "imported=2"


async def test_bootstrap_imports_legacy_yaml_once(tmp_path: Path) -> None:
    repo = _repo()
    # Строка от старой версии коллектора: устройство есть, но настроек SNMP нет.
    with _connect() as conn:
        legacy_id = conn.execute(
            "INSERT INTO devices (name, host) VALUES ('legacy', '192.0.2.50') RETURNING id"
        ).fetchone()[0]
    path = tmp_path / "collector.yaml"
    path.write_text(
        """
poll_interval_seconds: 45
timeout_seconds: 4
retries: 1
devices:
  - name: legacy
    host: 192.0.2.51
    poll_interval_seconds: 20
    snmp: {version: v2c, community: "${LEGACY_COMMUNITY}"}
  - name: imported-new
    host: 192.0.2.52
    snmp: {version: v2c, community: another-secret}
""",
        encoding="utf-8",
    )

    imported = await import_legacy_config(repo, path, {"LEGACY_COMMUNITY": "legacy-secret"})
    assert imported == 2

    stored = {item.name: item for item in await repo.list_stored_devices()}
    assert set(stored) == {"legacy", "imported-new"}
    assert stored["legacy"].id == legacy_id  # история устройства сохранена
    assert stored["legacy"].host == "192.0.2.51"
    assert stored["legacy"].poll_interval_seconds == 20
    assert stored["legacy"].timeout_seconds == 4
    assert stored["legacy"].retries == 1
    assert CIPHER.decrypt(stored["legacy"].community_enc) == "legacy-secret"
    assert stored["imported-new"].poll_interval_seconds == 45
    assert stored["imported-new"].timeout_seconds == 4
    assert stored["imported-new"].retries == 1
    assert stored_to_config(stored["imported-new"], CIPHER).snmp.community == "another-secret"

    # Повторный запуск не импортирует и не перезаписывает устройства.
    assert await import_legacy_config(repo, path, {"LEGACY_COMMUNITY": "changed"}) == 0
    assert len(await repo.list_stored_devices()) == 2


async def test_broken_secret_is_reported_not_leaked() -> None:
    repo = _repo()
    await repo.create_device(_device("r1"))
    with _connect() as conn:
        conn.execute("UPDATE devices SET community_enc = 'corrupted-token'")
    stored = (await repo.list_stored_devices())[0]
    with pytest.raises(DeviceConfigError, match="расшифровать"):
        stored_to_config(stored, CIPHER)
    with pytest.raises(DeviceConfigError, match="расшифровать"):
        stored_to_config(stored, SecretCipher("cd" * 32))


async def test_save_poll_success_persists_interfaces_samples_and_state() -> None:
    repo = _repo()
    device_id = await repo.create_device(_device("r1"), enabled=True)

    interfaces = [
        _iface(1, "ether1", description="uplink", alias="to-core", oper_status=1),
        _iface(2, "ether2", oper_status=2),
    ]
    samples = [
        _sample(
            1,
            T0,
            in_octets=1000,
            out_octets=2000,
            in_bps=100_000_000.0,
            out_bps=50_000_000.0,
            in_errors=1,
            out_errors=2,
            in_discards=3,
            out_discards=4,
            in_errors_delta=1,
            out_errors_delta=2,
            in_discards_delta=3,
            out_discards_delta=4,
            in_errors_ps=1 / 60,
            out_errors_ps=2 / 60,
            in_discards_ps=3 / 60,
            out_discards_ps=4 / 60,
            oper_status=1,
            utilization_in_pct=10.0,
            utilization_out_pct=5.0,
        ),
        _sample(2, T0, in_octets=0, out_octets=0, in_bps=None, out_bps=None),
    ]
    await repo.save_poll_success(
        device_id=device_id,
        interfaces=interfaces,
        samples=samples,
        polled_at=T0,
        duration_ms=123,
    )

    with _connect() as conn:
        iface_rows = conn.execute(
            "SELECT id, if_index, name, description, alias, speed_bps, oper_status, present "
            "FROM interfaces WHERE device_id = %s ORDER BY if_index",
            (device_id,),
        ).fetchall()
        assert [row[1:8] for row in iface_rows] == [
            (1, "ether1", "uplink", "to-core", 1_000_000_000, 1, True),
            (2, "ether2", "", "", 1_000_000_000, 2, True),
        ]
        ids_by_index = {row[1]: row[0] for row in iface_rows}

        sample_rows = conn.execute(
            "SELECT interface_id, in_octets, out_octets, in_bps, out_bps, "
            "in_errors, out_errors, in_errors_ps, utilization_in_pct, utilization_out_pct "
            "FROM samples ORDER BY time, interface_id"
        ).fetchall()
        assert sample_rows[0] == (
            ids_by_index[1],
            1000,
            2000,
            100_000_000.0,
            50_000_000.0,
            1,
            2,
            1 / 60,
            10.0,
            5.0,
        )
        assert sample_rows[1][0] == ids_by_index[2]
        assert sample_rows[1][3] is None

        state = conn.execute(
            "SELECT last_attempt_at, last_success_at, last_error, last_duration_ms "
            "FROM collector_state WHERE device_id = %s",
            (device_id,),
        ).fetchone()
        assert state == (T0, T0, None, 123)

    # Второй опрос: интерфейс 2 перестал присутствовать, дубль замера игнорируется.
    await repo.save_poll_success(
        device_id=device_id,
        interfaces=[_iface(1, "ether1-renamed", oper_status=1)],
        samples=[
            _sample(1, T0, in_bps=1.0),  # тот же (time, interface_id) — DO NOTHING
            _sample(1, T0 + timedelta(seconds=60), in_bps=200_000_000.0),
        ],
        polled_at=T0 + timedelta(seconds=60),
        duration_ms=50,
    )
    with _connect() as conn:
        present = conn.execute(
            "SELECT if_index, name, present FROM interfaces WHERE device_id = %s ORDER BY if_index",
            (device_id,),
        ).fetchall()
        assert present == [(1, "ether1-renamed", True), (2, "ether2", False)]
        count, first_bps, last_bps = conn.execute(
            "SELECT count(*), min(in_bps), max(in_bps) FROM samples"
        ).fetchone()
        assert count == 3
        assert first_bps == pytest.approx(100_000_000.0)
        assert last_bps == pytest.approx(200_000_000.0)
        state = conn.execute(
            "SELECT last_success_at, last_duration_ms FROM collector_state"
        ).fetchone()
        assert state == (T0 + timedelta(seconds=60), 50)
        statuses = await repo.get_device_statuses()
        assert statuses[device_id].last_error is None
        assert statuses[device_id].last_success_at == T0 + timedelta(seconds=60)


async def test_failure_keeps_last_success_and_truncates_error() -> None:
    repo = _repo()
    device_id = await repo.create_device(_device("r1"))
    await repo.save_poll_success(
        device_id=device_id,
        interfaces=[_iface(1, "ether1")],
        samples=[],
        polled_at=T0,
        duration_ms=10,
    )
    failed_at = T0 + timedelta(seconds=60)
    await repo.save_poll_failure(
        device_id=device_id,
        failed_at=failed_at,
        error="E" * 2500,
        duration_ms=9000,
    )
    with _connect() as conn:
        state = conn.execute(
            "SELECT last_attempt_at, last_success_at, last_error, last_duration_ms "
            "FROM collector_state WHERE device_id = %s",
            (device_id,),
        ).fetchone()
    assert state is not None
    assert state[0] == failed_at
    assert state[1] == T0
    assert len(state[2]) == 1000
    assert state[3] == 9000

    await repo.save_poll_success(
        device_id=device_id,
        interfaces=[_iface(1, "ether1")],
        samples=[],
        polled_at=failed_at + timedelta(seconds=60),
        duration_ms=12,
    )
    with _connect() as conn:
        state = conn.execute(
            "SELECT last_error, last_success_at, last_duration_ms FROM collector_state"
        ).fetchone()
    assert state == (None, failed_at + timedelta(seconds=60), 12)


async def test_flow_records_exporters_and_analytics_queries() -> None:
    repo = _repo()
    now = datetime.now(timezone.utc).replace(microsecond=0)
    flows = [
        FlowRecord(
            timestamp=now,
            exporter="192.0.2.1",
            exporter_id=42,
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            protocol=6,
            src_port=12345,
            dst_port=443,
            input_if=1,
            output_if=2,
            direction=1,
            bytes=1000,
            packets=10,
            flows=2,
        ),
        FlowRecord(
            timestamp=now,
            exporter="192.0.2.1",
            exporter_id=42,
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            protocol=6,
            src_port=12345,
            dst_port=443,
            input_if=1,
            output_if=2,
            direction=1,
            bytes=500,
            packets=5,
            flows=1,
        ),
        FlowRecord(
            timestamp=now - timedelta(minutes=1),
            exporter="192.0.2.1",
            exporter_id=42,
            src_ip="10.0.0.3",
            dst_ip="10.0.0.4",
            protocol=17,
            src_port=5353,
            dst_port=53,
            bytes=300,
            packets=3,
            flows=1,
        ),
        FlowRecord(
            timestamp=now,
            exporter="192.0.2.1",
            exporter_id=42,
            src_ip="10.0.0.5",
            dst_ip="10.0.0.6",
            protocol=17,
            src_port=5060,
            dst_port=5060,
            bytes=200,
            packets=2,
            flows=1,
        ),
        FlowRecord(
            timestamp=now,
            exporter="192.0.2.1",
            exporter_id=42,
            src_ip="10.0.0.7",
            dst_ip="10.0.0.8",
            protocol=6,
            src_port=40000,
            dst_port=587,
            bytes=400,
            packets=4,
            flows=1,
        ),
        FlowRecord(
            timestamp=now,
            exporter="192.0.2.1",
            exporter_id=42,
            src_ip="10.0.0.9",
            dst_ip="10.0.0.10",
            protocol=6,
            src_port=50000,
            dst_port=993,
            bytes=600,
            packets=6,
            flows=1,
        ),
    ]
    await repo.save_flow_batch(
        flows,
        [
            FlowExporterDelta(
                exporter="192.0.2.1",
                exporter_id=42,
                protocol_version=9,
                last_seen_at=now,
                packets_received=2,
                flows_received=3,
                parse_errors=1,
                dropped_packets=1,
                dropped_records=2,
                last_error="ошибка разбора",
            )
        ],
    )
    await repo.save_flow_batch(
        [],
        [
            FlowExporterDelta(
                exporter="192.0.2.1",
                exporter_id=42,
                protocol_version=10,
                last_seen_at=now + timedelta(seconds=10),
                packets_received=1,
                flows_received=1,
                last_error=None,
            ),
            FlowExporterDelta(
                exporter="192.0.2.99",
                exporter_id=1,
                protocol_version=9,
                last_seen_at=now - timedelta(days=40),
                packets_received=1,
                flows_received=1,
            ),
        ],
    )
    # Будущая метка от экспортёра с неверными часами не должна попадать в аналитику.
    await repo.save_flow_batch(
        [
            FlowRecord(
                timestamp=now + timedelta(hours=2),
                exporter="192.0.2.1",
                exporter_id=42,
                src_ip="10.9.9.9",
                dst_ip="10.9.9.10",
                protocol=6,
                bytes=99999,
                packets=999,
                flows=1,
            )
        ],
        [],
    )

    with _connect() as conn:
        assert conn.execute("SELECT count(*) FROM flow_records").fetchone() == (7,)
        assert conn.execute(
            "SELECT flow_protocol_name(6), flow_protocol_name(17)"
        ).fetchone() == ("TCP", "UDP")
        assert conn.execute(
            "SELECT flow_service_name(6, 50000, 993), "
            "flow_service_name(17, 5060, 5060), "
            "flow_service_name(6, 40000, 587), "
            "flow_service_name(6, 443, 50000)"
        ).fetchone() == ("IMAP", "SIP", "SMTP", "HTTPS")

    exporters = await repo.list_flow_exporters(limit=10)
    assert len(exporters) == 2
    assert exporters[0].exporter == "192.0.2.1"
    exporter = exporters[0]
    assert exporter.exporter == "192.0.2.1"
    assert exporter.exporter_id == 42
    assert exporter.protocol_version == 10
    assert exporter.packets_received == 3
    assert exporter.flows_received == 4
    assert exporter.parse_errors == 1
    assert exporter.dropped_packets == 1
    assert exporter.dropped_records == 2
    assert exporter.last_error == "ошибка разбора"
    assert exporter.last_seen_at == now + timedelta(seconds=10)

    since = now - timedelta(minutes=5)
    until = now + timedelta(minutes=1)
    summary = await repo.get_flow_summary(since, until=until)
    assert summary == {
        "bytes": 3000,
        "packets": 30,
        "flows": 7,
        "sources": 5,
        "destinations": 5,
        "protocols": 2,
        "exporters": 1,
    }
    protocols = await repo.get_flow_protocols(since, until=until)
    assert protocols[0]["name"] == "TCP"
    assert protocols[0]["bytes"] == 2500
    assert protocols[0]["flows"] == 5
    assert protocols[1]["name"] == "UDP"
    assert protocols[1]["bytes"] == 500

    services = await repo.get_flow_services(since, until=until)
    services_by_name = {row["name"]: row for row in services}
    assert services_by_name["HTTPS"]["bytes"] == 1500
    assert services_by_name["IMAP"]["bytes"] == 600
    assert services_by_name["SMTP"]["bytes"] == 400
    assert services_by_name["DNS"]["bytes"] == 300
    assert services_by_name["SIP"]["bytes"] == 200
    options = await repo.get_flow_service_options(since, until=until)
    assert {"SIP", "HTTPS", "SMTP", "IMAP", "DNS"} <= set(options)

    # Фильтры по службе и IP источника/назначения применяются ко всем запросам.
    sip_summary = await repo.get_flow_summary(since, until=until, service="SIP")
    assert sip_summary["bytes"] == 200
    assert sip_summary["flows"] == 1
    https_summary = await repo.get_flow_summary(since, until=until, service="HTTPS")
    assert https_summary["bytes"] == 1500
    source_summary = await repo.get_flow_summary(since, until=until, src_ip="10.0.0.7")
    assert source_summary["bytes"] == 400
    source_summary_partial = await repo.get_flow_summary(
        since, until=until, src_ip="10.0.0."
    )
    assert source_summary_partial["bytes"] == 3000
    dest_summary = await repo.get_flow_summary(since, until=until, dst_ip="10.0.0.8")
    assert dest_summary["bytes"] == 400
    combo_summary = await repo.get_flow_summary(
        since, until=until, src_ip="10.0.0.7", dst_ip="10.0.0.8", service="SMTP"
    )
    assert combo_summary["bytes"] == 400
    empty_summary = await repo.get_flow_summary(since, until=until, service="IMAP", dst_ip="10.0.0.8")
    assert empty_summary["bytes"] == 0
    filtered_services = await repo.get_flow_services(since, until=until, service="SIP")
    assert [row["name"] for row in filtered_services] == ["SIP"]

    timeseries = await repo.get_flow_timeseries(since, 60, until=until)
    assert sum(point["bytes"] for point in timeseries) == 3000
    assert {point["protocol"] for point in timeseries} == {6, 17}

    sources = await repo.get_top_flow_sources(since, until=until)
    assert sources[0] == {
        "ip": "10.0.0.1",
        "bytes": 1500,
        "packets": 15,
        "flows": 3,
    }
    destinations = await repo.get_top_flow_destinations(since, until=until)
    assert destinations[0]["ip"] == "10.0.0.2"
    assert destinations[0]["bytes"] == 1500
    conversations = await repo.get_top_flow_conversations(since, until=until)
    assert conversations[0]["src_ip"] == "10.0.0.1"
    assert conversations[0]["dst_ip"] == "10.0.0.2"
    assert conversations[0]["protocol_name"] == "TCP"
    assert conversations[0]["service"] == "HTTPS"
    assert conversations[0]["bytes"] == 1500
    filtered_conversations = await repo.get_top_flow_conversations(
        since, until=until, service="SMTP"
    )
    assert len(filtered_conversations) == 1
    assert filtered_conversations[0]["service"] == "SMTP"
    ports = await repo.get_top_flow_ports(since, until=until)
    assert ports[0]["dst_port"] == 443
    assert ports[0]["service"] == "HTTPS"
    assert ports[0]["protocol_name"] == "TCP"
    assert ports[0]["bytes"] == 1500
    imap_port = next(row for row in ports if row["dst_port"] == 993)
    assert imap_port["service"] == "IMAP"
    assert len(await repo.list_flow_exporters(limit=1)) == 1

    removed = await repo.prune_flow_exporters(now - timedelta(days=30))
    assert removed == 1
    remaining = await repo.list_flow_exporters()
    assert [item.exporter for item in remaining] == ["192.0.2.1"]


async def test_flow_service_reverse_ports_and_ipv6_search() -> None:
    repo = _repo()
    now = datetime.now(timezone.utc).replace(microsecond=0)
    # Обратный трафик HTTPS: 443 — это порт источника, а не назначения.
    await repo.save_flow_batch(
        [
            FlowRecord(
                timestamp=now,
                exporter="192.0.2.1",
                exporter_id=1,
                src_ip="10.0.0.1",
                dst_ip="10.0.0.2",
                protocol=6,
                src_port=443,
                dst_port=50000,
                bytes=300,
                packets=3,
                flows=1,
            ),
            FlowRecord(
                timestamp=now,
                exporter="192.0.2.1",
                exporter_id=1,
                src_ip="2001:db8::1",
                dst_ip="2001:db8::2",
                protocol=6,
                src_port=40000,
                dst_port=443,
                bytes=500,
                packets=5,
                flows=1,
            ),
        ],
        [],
    )
    since = now - timedelta(minutes=5)
    until = now + timedelta(minutes=1)

    https_summary = await repo.get_flow_summary(since, until=until, service="HTTPS")
    assert https_summary["bytes"] == 800
    assert https_summary["flows"] == 2

    ports = await repo.get_top_flow_ports(since, until=until, service="HTTPS")
    by_dst = {row["dst_port"]: row for row in ports}
    assert by_dst[50000]["service"] == "HTTPS"
    assert by_dst[443]["service"] == "HTTPS"

    # Полный IPv6 в развёрнутой записи должен находиться независимо от сжатия.
    full_ipv6 = await repo.get_flow_summary(
        since, until=until, src_ip="2001:0db8:0:0:0:0:0:1"
    )
    assert full_ipv6["bytes"] == 500
    partial_ipv6 = await repo.get_flow_summary(since, until=until, dst_ip="2001:db8:")
    assert partial_ipv6["bytes"] == 500

    # IPv6 с идентификатором зоны не должен приводить к ошибке приведения к inet.
    scoped_ipv6 = await repo.get_flow_summary(
        since, until=until, src_ip="fe80::1%eth0"
    )
    assert scoped_ipv6["bytes"] == 0

    # Управляющие символы в фильтрах не должны ломать SQL-запросы.
    safe = await repo.get_flow_summary(since, until=until, src_ip="\x00", service="\x00")
    assert safe["bytes"] == 800


async def test_pooled_repository_reuses_connections_and_closes() -> None:
    repo = Repository(SETTINGS, CIPHER, pool_max_size=3)
    now = datetime.now(timezone.utc).replace(microsecond=0)
    try:
        await repo.ping()
        device_id = await repo.create_device(_device("pooled"), enabled=True)
        await repo.save_poll_success(
            device_id=device_id,
            interfaces=[_iface(1, "ether1")],
            samples=[_sample(1, now, in_bps=1000.0, out_bps=500.0)],
            polled_at=now,
            duration_ms=1,
        )
        await repo.save_flow_batch(
            [
                FlowRecord(
                    timestamp=now,
                    exporter="192.0.2.1",
                    exporter_id=1,
                    src_ip="10.0.0.1",
                    dst_ip="10.0.0.2",
                    protocol=6,
                    src_port=12345,
                    dst_port=443,
                    bytes=512,
                    packets=4,
                    flows=1,
                )
            ],
            [],
        )
        summary = await repo.get_flow_summary(
            now - timedelta(minutes=1), until=now + timedelta(minutes=1)
        )
        assert summary["bytes"] == 512
        pool = repo._pool
        assert pool is not None
        # Все операции выполнены через пул; повторные запросы не открывают новые соединения.
        assert pool.get_stats()["requests_num"] >= 5
        assert pool.get_stats()["pool_size"] <= 3
    finally:
        await repo.close()
    assert repo._pool is None


async def test_flow_rollup_refresh_and_live_views() -> None:
    repo = _repo()
    now = datetime.now(timezone.utc).replace(microsecond=0)

    def flow(ts: datetime, size: int, src: str, dst: str, exporter: str = "192.0.2.1") -> FlowRecord:
        return FlowRecord(
            timestamp=ts,
            exporter=exporter,
            exporter_id=1,
            src_ip=src,
            dst_ip=dst,
            protocol=6,
            src_port=12345,
            dst_port=443,
            bytes=size,
            packets=5,
            flows=1,
        )

    # Текущая открытая 5m-корзина видна через live-вью сразу.
    await repo.save_flow_batch([flow(now, 100, "10.0.0.5", "10.0.0.6")], [])
    live_sources = await repo.get_top_flow_sources(
        now - timedelta(hours=3), 15, until=now
    )
    assert any(
        row["ip"] == "10.0.0.5" and row["bytes"] == 100 for row in live_sources
    )

    # Закрытый час и вчерашние сутки: проверяем перенос в 1h/1d и late-repair.
    closed_hour = (now - timedelta(hours=2)).replace(
        minute=0, second=0, microsecond=0
    )
    closed_ts = closed_hour + timedelta(minutes=10)
    yesterday = (now - timedelta(days=1)).replace(
        hour=12, minute=0, second=0, microsecond=0
    )
    await repo.save_flow_batch(
        [
            flow(closed_ts, 1024, "10.0.0.1", "10.0.0.2"),
            flow(yesterday, 512, "10.0.0.77", "10.0.0.88", "192.0.2.7"),
        ],
        [],
    )
    # Параллельные refresh сериализуются advisory lock и не задваивают суммы.
    await asyncio.gather(repo.refresh_flow_rollups(), repo.refresh_flow_rollups())
    summary = await repo.get_flow_summary(now - timedelta(days=7), until=now)
    assert summary["bytes"] == 100 + 1024 + 512
    assert summary["exporters"] == 2
    filtered = await repo.get_flow_summary(
        now - timedelta(days=7), until=now, src_ip="10.0.0.77"
    )
    assert filtered["bytes"] == 512
    assert filtered["exporters"] == 1

    # Опоздавший поток в уже перенесённый час подхватывается очередью dirty.
    await repo.save_flow_batch(
        [flow(closed_ts + timedelta(seconds=5), 256, "10.0.0.1", "10.0.0.2")], []
    )
    await repo.refresh_flow_rollups()
    await repo.refresh_flow_rollups()
    assert (
        await repo.get_flow_summary(now - timedelta(days=7), until=now)
    )["bytes"] == 100 + 1024 + 256 + 512

    with _connect() as conn:
        hourly_rows = conn.execute(
            "SELECT count(*) FROM flow_stats_1h WHERE bucket = %s",
            (closed_hour,),
        ).fetchone()[0]
        daily_rows = conn.execute(
            "SELECT count(*) FROM flow_sources_1d WHERE bucket = %s",
            ((now - timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0),),
        ).fetchone()[0]
    assert hourly_rows >= 1
    assert daily_rows >= 1

    # Потеря состояния восстанавливается из 5m без двойного учёта.
    with _connect(autocommit=True) as conn:
        conn.execute("DELETE FROM flow_rollup_state")
    await repo.refresh_flow_rollups()
    recovered = await repo.get_flow_summary(
        now - timedelta(days=7), until=now
    )
    assert recovered["bytes"] == 1892
    assert (
        await repo.get_flow_summary(now - timedelta(hours=3), until=now)
    )["bytes"] == 100 + 1024 + 256

    # Startup-repair пересобирает свежие 5m из raw без двойного учёта.
    await repo.rebuild_recent_flow_rollups(minutes=60)
    await repo.refresh_flow_rollups()
    assert (
        await repo.get_flow_summary(now - timedelta(days=7), until=now)
    )["bytes"] == 1892


async def test_flow_backfill_step_restores_history_in_chunks() -> None:
    repo = _repo()
    now = datetime.now(timezone.utc).replace(microsecond=0)
    old_ts = (now - timedelta(hours=3)).replace(minute=7, second=0, microsecond=0)
    await repo.save_flow_batch(
        [
            FlowRecord(
                timestamp=old_ts,
                exporter="192.0.2.1",
                exporter_id=1,
                src_ip="10.0.0.7",
                dst_ip="10.0.0.8",
                protocol=6,
                src_port=12345,
                dst_port=443,
                bytes=777,
                packets=3,
                flows=1,
            )
        ],
        [],
    )
    tables = (
        "flow_stats_5m", "flow_stats_1h",
        "flow_sources_5m", "flow_sources_1h", "flow_sources_1d",
        "flow_destinations_5m", "flow_destinations_1h", "flow_destinations_1d",
        "flow_ports_5m", "flow_ports_1h", "flow_ports_1d",
        "flow_pairs_5m", "flow_pairs_1h", "flow_pairs_1d",
    )
    with _connect(autocommit=True) as conn:
        conn.execute("TRUNCATE TABLE " + ", ".join(tables))
        conn.execute("TRUNCATE TABLE flow_rollup_dirty")
        conn.execute("DELETE FROM app_settings WHERE key LIKE 'flow_backfill%'")
    as_of = now + timedelta(hours=1)
    more = await repo.backfill_flow_rollups_step(
        chunk_minutes=60, as_of=as_of
    )
    steps = 1
    while more and steps < 20:
        more = await repo.backfill_flow_rollups_step(
            chunk_minutes=60, as_of=as_of
        )
        steps += 1
    assert more is False
    await repo.refresh_flow_rollups()
    summary = await repo.get_flow_summary(
        now - timedelta(days=7), until=now
    )
    assert summary["bytes"] == 777
    assert summary["sources"] == 1


async def test_rebuild_handles_future_bucket_and_sets_cursor() -> None:
    repo = _repo()
    now = datetime.now(timezone.utc).replace(microsecond=0)
    future_ts = now + timedelta(hours=2)
    current_ts = now
    await repo.save_flow_batch(
        [
            FlowRecord(
                timestamp=current_ts,
                exporter="192.0.2.1",
                exporter_id=1,
                src_ip="10.0.0.1",
                dst_ip="10.0.0.2",
                protocol=6,
                src_port=12345,
                dst_port=443,
                bytes=100,
                packets=1,
                flows=1,
            ),
            FlowRecord(
                timestamp=future_ts,
                exporter="192.0.2.1",
                exporter_id=1,
                src_ip="10.0.0.9",
                dst_ip="10.0.0.10",
                protocol=6,
                src_port=12345,
                dst_port=443,
                bytes=999,
                packets=1,
                flows=1,
            ),
        ],
        [],
    )
    future_bucket = future_ts.replace(
        minute=(future_ts.minute // 5) * 5, second=0, microsecond=0
    )
    current_bucket = now.replace(
        minute=(now.minute // 5) * 5, second=0, microsecond=0
    )
    await repo.rebuild_recent_flow_rollups(as_of=now)
    with _connect() as conn:
        future_rows = conn.execute(
            "SELECT count(*) FROM flow_stats_5m WHERE bucket = %s",
            (future_bucket,),
        ).fetchone()[0]
        current_rows = conn.execute(
            "SELECT count(*) FROM flow_stats_5m WHERE bucket = %s",
            (current_bucket,),
        ).fetchone()[0]
        cursor = conn.execute(
            "SELECT value FROM app_settings "
            "WHERE key = 'flow_backfill_cursor'"
        ).fetchone()
    assert future_rows == 1
    assert current_rows == 1
    expected_start = (
        datetime.fromtimestamp(
            int((now - timedelta(minutes=30)).timestamp())
            - int((now - timedelta(minutes=30)).timestamp()) % 300,
            tz=timezone.utc,
        )
    )
    assert cursor is not None
    assert datetime.fromisoformat(cursor[0]) == expected_start


async def test_failed_rebuild_backfill_includes_current_bucket() -> None:
    repo = _repo()
    now = datetime.now(timezone.utc).replace(microsecond=0)
    await repo.save_flow_batch(
        [
            FlowRecord(
                timestamp=now,
                exporter="192.0.2.1",
                exporter_id=1,
                src_ip="10.0.0.1",
                dst_ip="10.0.0.2",
                protocol=6,
                src_port=12345,
                dst_port=443,
                bytes=321,
                packets=1,
                flows=1,
            )
        ],
        [],
    )
    with _connect(autocommit=True) as conn:
        conn.execute(
            "TRUNCATE TABLE flow_stats_5m, flow_sources_5m, "
            "flow_destinations_5m, flow_ports_5m, flow_pairs_5m, "
            "flow_stats_1h, flow_sources_1h, flow_destinations_1h, "
            "flow_ports_1h, flow_pairs_1h, flow_rollup_dirty"
        )
        conn.execute("DELETE FROM app_settings WHERE key LIKE 'flow_backfill%'")
    # Курсора нет (имитация сбоя startup-rebuild): backfill должен взять
    # текущую 5m-корзину, а не начинать с now-30m.
    await repo.backfill_flow_rollups_step(chunk_minutes=15, as_of=now)
    with _connect() as conn:
        current_bucket = now.replace(
            minute=(now.minute // 5) * 5, second=0, microsecond=0
        )
        rows = conn.execute(
            "SELECT sum(bytes) FROM flow_stats_5m WHERE bucket = %s",
            (current_bucket,),
        ).fetchone()[0]
    assert rows == 321


async def test_concurrent_save_and_backfill_do_not_conflict_or_double() -> None:
    now = datetime.now(timezone.utc).replace(microsecond=0)
    old_ts = (now - timedelta(hours=3)).replace(
        minute=10, second=0, microsecond=0
    )
    with _connect() as conn:
        conn.execute(
            """
            INSERT INTO flow_records (
                time, exporter_ip, exporter_id, src_ip, dst_ip, protocol,
                src_port, dst_port, input_if, output_if, direction,
                bytes, packets, flows
            ) VALUES (
                %s, '192.0.2.1', 1, '10.0.0.1', '10.0.0.2', 6,
                10000, 443, 1, 2, 0, 400, 1, 1
            )
            """,
            (old_ts,),
        )
    repo_backfill = _repo()
    repo_save = _repo()
    as_of = old_ts + timedelta(minutes=35)
    second = FlowRecord(
        timestamp=old_ts + timedelta(seconds=20),
        exporter="192.0.2.1",
        exporter_id=1,
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2",
        protocol=6,
        src_port=10001,
        dst_port=443,
        bytes=600,
        packets=1,
        flows=1,
    )
    await asyncio.gather(
        repo_backfill.backfill_flow_rollups_step(
            chunk_minutes=120, as_of=as_of
        ),
        repo_save.save_flow_batch([second], []),
    )
    bucket = old_ts.replace(minute=10, second=0, microsecond=0)
    with _connect() as conn:
        total_5m = conn.execute(
            "SELECT sum(bytes) FROM flow_stats_5m WHERE bucket = %s",
            (bucket,),
        ).fetchone()[0]
        total_raw = conn.execute(
            "SELECT sum(bytes) FROM flow_records WHERE time >= %s AND time < %s",
            (old_ts - timedelta(minutes=1), old_ts + timedelta(minutes=1)),
        ).fetchone()[0]
    assert total_5m == 1000
    assert total_raw == 1000


async def test_python_service_classification_matches_sql() -> None:
    cases = [
        (6, 12345, 443),
        (17, 53000, 53),
        (6, 443, 50000),
        (17, 5060, 5060),
        (6, 40000, 587),
        (6, 50000, 993),
        (6, 40000, 8080),
        (6, 1, 22),
        (17, 40000, 123),
        (6, 40000, 445),
        (6, 40000, 3306),
        (6, 40000, 5432),
        (6, 40000, 6379),
        (6, 40000, 65000),
        (17, 40000, 65000),
        (1, None, None),
        (58, None, None),
        (47, None, None),
        (2, None, None),
        (50, None, None),
        (99, 1234, 5678),
    ]
    with _connect() as conn:
        for protocol, src_port, dst_port in cases:
            sql_value = conn.execute(
                "SELECT flow_service_name(%s, %s, %s)",
                (protocol, src_port, dst_port),
            ).fetchone()[0]
            assert python_service_name(protocol, src_port, dst_port) == sql_value


async def test_flow_functions_allow_parallel_queries_and_indexes_cleaned() -> None:
    with _connect() as conn:
        parallel = conn.execute(
            "SELECT proname, proparallel FROM pg_proc "
            "WHERE proname IN ('flow_protocol_name', 'flow_service_name') "
            "ORDER BY proname"
        ).fetchall()
        indexes = conn.execute(
            "SELECT indexname FROM pg_indexes "
            "WHERE tablename = 'flow_records' "
            "AND indexname IN ('flow_records_protocol_time_idx', "
            "'flow_records_exporter_time_idx')"
        ).fetchall()
    assert parallel == [("flow_protocol_name", "s"), ("flow_service_name", "s")]
    assert indexes == []


async def test_interface_analytics_queries() -> None:
    repo = _repo()
    device_id = await repo.create_device(_device("r1"), enabled=True)
    now = datetime.now(timezone.utc).replace(microsecond=0)
    prev_hour = now.replace(minute=0, second=0, microsecond=0) - timedelta(hours=1)
    await repo.save_poll_success(
        device_id=device_id,
        interfaces=[
            _iface(1, "ether1", alias="uplink"),
            _iface(2, "ether2", alias="history"),
        ],
        samples=[
            _sample(1, now - timedelta(minutes=1), in_bps=1000.0, out_bps=500.0),
            _sample(1, now, in_bps=3000.0, out_bps=1500.0, utilization_in_pct=0.3),
            _sample(2, prev_hour + timedelta(minutes=5), in_bps=1000.0, out_bps=500.0),
            _sample(2, prev_hour + timedelta(minutes=10), in_bps=3000.0, out_bps=1500.0),
        ],
        polled_at=now,
        duration_ms=1,
    )
    interfaces = await repo.get_traffic_interfaces()
    assert [item["name"] for item in interfaces] == ["ether1", "ether2"]
    assert interfaces[0]["alias"] == "uplink"
    ids = {item["name"]: item["id"] for item in interfaces}

    loads = await repo.get_interface_loads()
    assert len(loads) == 1
    assert loads[0]["interface_name"] == "ether1"
    assert loads[0]["in_bps"] == pytest.approx(3000.0)
    assert loads[0]["util_in_pct"] == pytest.approx(0.3)

    points = await repo.get_interface_traffic(ids["ether1"], now - timedelta(hours=1))
    assert len(points) == 2
    assert points[-1]["in_bps"] == pytest.approx(3000.0)
    assert points[-1]["max_in_bps"] == pytest.approx(3000.0)

    # Для длинных периодов используются часовые агрегаты.
    with _connect(autocommit=True) as conn:
        conn.execute("CALL refresh_continuous_aggregate('samples_hourly', NULL, NULL)")
    hourly = await repo.get_interface_traffic(
        ids["ether2"], now - timedelta(days=7), hourly=True
    )
    assert len(hourly) == 1
    assert hourly[0]["in_bps"] == pytest.approx(2000.0)
    assert hourly[0]["max_in_bps"] == pytest.approx(3000.0)


async def test_flow_receiver_with_real_repository() -> None:
    repo = _repo()
    receiver = FlowReceiver(
        FlowSettings(
            listen_host="127.0.0.1",
            listen_port=0,
            flush_interval_seconds=0.05,
            aggregation_seconds=10,
        ),
        repo,
    )
    stop = asyncio.Event()
    task = asyncio.create_task(receiver.run(stop))
    try:
        for _ in range(100):
            if receiver.bound_address is not None:
                break
            await asyncio.sleep(0.01)
        assert receiver.bound_address is not None
        port = receiver.bound_address[1]
        header = struct.pack("!HHIIIIBBH", 5, 1, 10_000, 1_800_000_000, 0, 1, 0, 0, 0)
        record = struct.pack(
            "!4s4s4sHHIIIIHHBBBBHHBBH",
            bytes([10, 0, 0, 1]),
            bytes([10, 0, 0, 2]),
            b"\x00\x00\x00\x00",
            1,
            2,
            5,
            2500,
            9_000,
            9_500,
            12345,
            443,
            0,
            0x10,
            6,
            0,
            0,
            0,
            0,
            0,
            0,
        )
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setblocking(False)
        loop = asyncio.get_running_loop()
        await loop.sock_sendto(sock, header + record, ("127.0.0.1", port))
        sock.close()
        for _ in range(100):
            with _connect() as conn:
                count = conn.execute("SELECT count(*) FROM flow_records").fetchone()[0]
            if count:
                break
            await asyncio.sleep(0.05)
    finally:
        stop.set()
        await asyncio.wait_for(task, timeout=3)

    with _connect() as conn:
        row = conn.execute(
            "SELECT host(src_ip), host(dst_ip), protocol, src_port, dst_port, "
            "bytes, packets, flows FROM flow_records"
        ).fetchone()
        exporter = conn.execute(
            "SELECT host(exporter_ip), protocol_version, packets_received, flows_received "
            "FROM flow_exporters"
        ).fetchone()
    assert row == ("10.0.0.1", "10.0.0.2", 6, 12345, 443, 2500, 5, 1)
    assert exporter == ("127.0.0.1", 5, 1, 1)


def test_admin_dashboard_pages_with_real_data() -> None:
    repo = _repo()
    admin = AdminSettings(
        username="admin",
        password="admin-pass-123",
        session_secret="s" * 48,
        cookie_secure=False,
    )
    now = datetime.now(timezone.utc).replace(microsecond=0)
    device_id = asyncio.run(repo.create_device(_device("r1"), enabled=True))
    asyncio.run(
        repo.save_poll_success(
            device_id=device_id,
            interfaces=[_iface(1, "ether1", alias="uplink")],
            samples=[_sample(1, now, in_bps=1000.0, out_bps=500.0)],
            polled_at=now,
            duration_ms=1,
        )
    )
    asyncio.run(
        repo.save_flow_batch(
            [
                FlowRecord(
                    timestamp=now,
                    exporter="192.0.2.1",
                    exporter_id=42,
                    src_ip="10.0.0.1",
                    dst_ip="10.0.0.2",
                    protocol=6,
                    src_port=12345,
                    dst_port=443,
                    bytes=2048,
                    packets=10,
                    flows=1,
                )
            ],
            [
                FlowExporterDelta(
                    exporter="192.0.2.1",
                    exporter_id=42,
                    protocol_version=9,
                    last_seen_at=now,
                    packets_received=1,
                    flows_received=1,
                )
            ],
        )
    )

    app = create_app(admin, repo, CIPHER)
    client = TestClient(app, follow_redirects=False)
    page = client.get("/login")
    token = re.search(r'name="csrf_token" value="([^"]+)"', page.text).group(1)  # type: ignore[union-attr]
    assert client.post(
        "/login",
        data={
            "csrf_token": token,
            "username": "admin",
            "password": "admin-pass-123",
            "next": "/overview",
        },
    ).status_code == 303

    overview = client.get("/overview")
    assert overview.status_code == 200
    assert "r1" in overview.text
    assert "ether1" in overview.text

    traffic = client.get("/traffic")
    assert traffic.status_code == 200
    assert "ether1" in traffic.text
    assert "<svg" in traffic.text

    flows = client.get("/flows?period=24h")
    assert flows.status_code == 200
    assert "10.0.0.1" in flows.text
    assert "10.0.0.2" in flows.text
    assert "TCP" in flows.text
    scoped = client.get("/flows?period=24h&src_ip=fe80::1%25eth0")
    assert scoped.status_code == 200
    assert "192.0.2.1" in flows.text
    assert "<svg" in flows.text


def test_admin_app_lifespan_closes_pool_and_can_be_recreated() -> None:
    admin = AdminSettings(
        username="admin",
        password="admin-pass-123",
        session_secret="s" * 48,
        cookie_secure=False,
    )
    for _ in range(2):
        repo = Repository(SETTINGS, CIPHER, pool_max_size=3)
        app = create_app(admin, repo, CIPHER)
        with TestClient(app, follow_redirects=False) as client:
            health = client.get("/healthz")
            assert health.status_code == 200
            assert repo._pool is not None
        assert repo._pool is None


async def test_heartbeat_roundtrip() -> None:
    repo = _repo()
    assert await repo.get_last_heartbeat() is None
    await repo.heartbeat(T0)
    assert await repo.get_last_heartbeat() == T0
    await repo.heartbeat(T0 + timedelta(seconds=30))
    assert await repo.get_last_heartbeat() == T0 + timedelta(seconds=30)


async def test_hourly_continuous_aggregate_and_retention_policies() -> None:
    repo = _repo()
    device_id = await repo.create_device(_device("r1"))
    hour = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
    samples = [
        _sample(
            1,
            hour + timedelta(minutes=5),
            in_bps=100.0,
            out_bps=50.0,
            in_errors_delta=2,
            out_errors_delta=0,
            utilization_in_pct=10.0,
            utilization_out_pct=5.0,
        ),
        _sample(
            1,
            hour + timedelta(minutes=10),
            in_bps=300.0,
            out_bps=150.0,
            in_errors_delta=3,
            out_errors_delta=1,
            utilization_in_pct=30.0,
            utilization_out_pct=15.0,
        ),
    ]
    await repo.save_poll_success(
        device_id=device_id,
        interfaces=[_iface(1, "ether1")],
        samples=samples,
        polled_at=hour + timedelta(minutes=10),
        duration_ms=1,
    )

    with _connect(autocommit=True) as conn:
        conn.execute("CALL refresh_continuous_aggregate('samples_hourly', NULL, NULL)")
        row = conn.execute(
            "SELECT avg_in_bps, max_in_bps, avg_out_bps, max_out_bps, "
            "avg_in_util_pct, max_in_util_pct, in_errors, out_errors "
            "FROM samples_hourly WHERE interface_id = %s AND bucket = %s",
            (
                conn.execute(
                    "SELECT id FROM interfaces WHERE device_id = %s AND if_index = 1",
                    (device_id,),
                ).fetchone()[0],
                hour,
            ),
        ).fetchone()
    assert row is not None
    assert row[0] == pytest.approx(200.0)
    assert row[1] == pytest.approx(300.0)
    assert row[2] == pytest.approx(100.0)
    assert row[3] == pytest.approx(150.0)
    assert row[4] == pytest.approx(20.0)
    assert row[5] == pytest.approx(30.0)
    assert row[6] == 5
    assert row[7] == 1

    await apply_policies(
        SETTINGS,
        RetentionSettings(raw_days=14, hourly_days=365, compression_after_days=3, flow_days=21),
    )
    with _connect() as conn:
        jobs = conn.execute(
            "SELECT proc_name, config->>'drop_after', config->>'compress_after' "
            "FROM timescaledb_information.jobs "
            "WHERE proc_name IN ('policy_retention', 'policy_compression')"
        ).fetchall()
    retention = sorted(row[1] for row in jobs if row[0] == "policy_retention")
    compression = sorted(row[2] for row in jobs if row[0] == "policy_compression")
    expected_retention = sorted(
        ["14 days", "365 days"] + ["21 days"] * 6 + ["7 days"] * 9
    )
    assert retention == expected_retention
    assert compression == ["3 days", "3 days"]
    with _connect() as conn:
        refresh_jobs = conn.execute(
            "SELECT COUNT(*) FROM timescaledb_information.jobs "
            "WHERE proc_name = 'policy_refresh_continuous_aggregate'"
        ).fetchone()
    # Остаётся только штатный refresh samples_hourly.
    assert refresh_jobs == (1,)
    await apply_policies(SETTINGS, RetentionSettings())


def test_admin_web_crud_with_real_repository() -> None:
    """Полный цикл админки (создание, правка без смены секрета, отключение, удаление) на SQL-репозитории."""
    admin = AdminSettings(
        username="admin",
        password="admin-pass-123",
        session_secret="s" * 48,
        cookie_secure=False,
    )
    app = create_app(admin, _repo(), CIPHER)
    client = TestClient(app, follow_redirects=False)

    page = client.get("/login")
    token = re.search(r'name="csrf_token" value="([^"]+)"', page.text).group(1)  # type: ignore[union-attr]
    assert client.post(
        "/login",
        data={
            "csrf_token": token,
            "username": "admin",
            "password": "admin-pass-123",
            "next": "/devices",
        },
    ).status_code == 303
    devices_page = client.get("/devices")
    token = re.search(r'name="csrf_token" value="([^"]+)"', devices_page.text).group(1)  # type: ignore[union-attr]

    payload = {
        "csrf_token": token,
        "name": "web-device",
        "host": "192.0.2.60",
        "port": "1161",
        "enabled": "1",
        "snmp_version": "v2c",
        "community": "web-secret-community",
        "v3_username": "",
        "v3_context_name": "",
        "v3_security_level": "authPriv",
        "auth_protocol": "SHA256",
        "auth_password": "",
        "priv_protocol": "AES128",
        "priv_password": "",
        "poll_interval_seconds": "45",
        "timeout_seconds": "",
        "retries": "",
        "include_patterns": "^ether",
        "exclude_patterns": "",
    }
    created = client.post("/devices/new", data=payload)
    assert created.status_code == 303

    with _connect() as conn:
        row = conn.execute(
            "SELECT id, name, host, port, snmp_version, community_enc, poll_interval_seconds "
            "FROM devices WHERE name = 'web-device'"
        ).fetchone()
    assert row is not None
    device_id = row[0]
    assert row[1:5] == ("web-device", "192.0.2.60", 1161, "v2c")
    assert row[5] != "web-secret-community"
    assert row[6] == 45

    edit = client.get(f"/devices/{device_id}/edit")
    assert edit.status_code == 200
    assert "web-secret-community" not in edit.text
    version = re.search(r'name="version" value="([^"]+)"', edit.text).group(1)  # type: ignore[union-attr]

    # Правка без смены адреса/порта: пустое поле community сохраняет секрет.
    payload.update({"community": "", "poll_interval_seconds": ""})
    updated = client.post(
        f"/devices/{device_id}/edit", data={**payload, "version": version}
    )
    assert updated.status_code == 303
    with _connect() as conn:
        row = conn.execute(
            "SELECT host, community_enc, poll_interval_seconds FROM devices WHERE id = %s",
            (device_id,),
        ).fetchone()
    assert row is not None
    assert row[0] == "192.0.2.60"
    assert row[2] is None
    assert CIPHER.decrypt(row[1]) == "web-secret-community"

    # Смена адреса с пустым community отклоняется: секрет нельзя отправлять на новый endpoint.
    edit = client.get(f"/devices/{device_id}/edit")
    version = re.search(r'name="version" value="([^"]+)"', edit.text).group(1)  # type: ignore[union-attr]
    payload.update({"host": "192.0.2.61", "community": ""})
    rejected = client.post(
        f"/devices/{device_id}/edit", data={**payload, "version": version}
    )
    assert rejected.status_code == 422
    assert "Адрес или UDP-порт устройства изменены" in rejected.text
    with _connect() as conn:
        row = conn.execute(
            "SELECT host, community_enc FROM devices WHERE id = %s", (device_id,)
        ).fetchone()
    assert row is not None and row[0] == "192.0.2.60"
    assert CIPHER.decrypt(row[1]) == "web-secret-community"

    # С новым community смена адреса проходит; чужая версия формы даёт конфликт.
    payload.update({"community": "web-secret-community-2"})
    conflict = client.post(
        f"/devices/{device_id}/edit",
        data={**payload, "version": datetime(2000, 1, 1, tzinfo=timezone.utc).isoformat()},
    )
    assert conflict.status_code == 409
    updated = client.post(
        f"/devices/{device_id}/edit", data={**payload, "version": version}
    )
    assert updated.status_code == 303
    with _connect() as conn:
        row = conn.execute(
            "SELECT host, community_enc, poll_interval_seconds FROM devices WHERE id = %s",
            (device_id,),
        ).fetchone()
    assert row is not None
    assert row[0] == "192.0.2.61"
    assert row[2] is None
    assert CIPHER.decrypt(row[1]) == "web-secret-community-2"

    toggled = client.post(f"/devices/{device_id}/toggle", data={"csrf_token": token})
    assert toggled.status_code == 303
    with _connect() as conn:
        assert conn.execute(
            "SELECT enabled FROM devices WHERE id = %s", (device_id,)
        ).fetchone() == (False,)

    deleted = client.post(f"/devices/{device_id}/delete", data={"csrf_token": token})
    assert deleted.status_code == 303
    assert client.get(f"/devices/{device_id}/edit").status_code == 404


async def test_collector_with_real_repository_end_to_end() -> None:
    repo = _repo()
    await repo.create_device(_device("good"), enabled=True)
    await repo.create_device(_device("bad", host="192.0.2.2"), enabled=True)
    clock = FakeClock(T0)
    snmp = FakeSnmp(
        {
            "good": [
                FetchResult(
                    interfaces=(
                        InterfaceSnapshot(
                            if_index=1, name="ether1", speed_bps=1_000_000_000, in_octets_64=0
                        ),
                    )
                ),
                FetchResult(
                    interfaces=(
                        InterfaceSnapshot(
                            if_index=1,
                            name="ether1",
                            speed_bps=1_000_000_000,
                            in_octets_64=600,
                        ),
                    )
                ),
            ],
            "bad": [SnmpError("SNMP: timeout")],
        }
    )
    collector = TrafficCollector(
        AppConfig(poll_interval_seconds=60),
        repo,
        snmp,
        CIPHER,
        clock=clock,
        monotonic=lambda: 0.0,
    )

    await collector.reload_devices()
    targets = list(collector.devices.values())
    await collector.poll_devices(targets)
    clock.advance(60)
    await collector.poll_devices(targets)
    await repo.heartbeat(clock.now)

    with _connect() as conn:
        devices = conn.execute(
            "SELECT d.name, d.enabled, d.port, d.snmp_version, i.name, i.present "
            "FROM devices d LEFT JOIN interfaces i ON i.device_id = d.id ORDER BY d.name"
        ).fetchall()
        assert devices == [
            ("bad", True, 161, "v2c", None, None),
            ("good", True, 161, "v2c", "ether1", True),
        ]

        rows = conn.execute(
            "SELECT s.time, s.in_bps, s.utilization_in_pct FROM samples s "
            "JOIN interfaces i ON i.id = s.interface_id ORDER BY s.time"
        ).fetchall()
        assert len(rows) == 2
        assert rows[0][0] == T0 and rows[0][1] is None
        assert rows[1][0] == T0 + timedelta(seconds=60)
        assert rows[1][1] == pytest.approx(80.0)
        assert rows[1][2] == pytest.approx(80.0 / 1_000_000_000 * 100)

        bad_state = conn.execute(
            "SELECT cs.last_error, cs.last_success_at FROM collector_state cs "
            "JOIN devices d ON d.id = cs.device_id WHERE d.name = 'bad'"
        ).fetchone()
        assert bad_state is not None
        assert "SnmpError: SNMP: timeout" in bad_state[0]
        assert bad_state[1] is None

        good_state = conn.execute(
            "SELECT cs.last_error, cs.last_success_at FROM collector_state cs "
            "JOIN devices d ON d.id = cs.device_id WHERE d.name = 'good'"
        ).fetchone()
        assert good_state == (None, T0 + timedelta(seconds=60))

        heartbeat = conn.execute(
            "SELECT last_heartbeat_at FROM collector_heartbeat WHERE id = 1"
        ).fetchone()
        assert heartbeat == (T0 + timedelta(seconds=60),)
