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
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import psycopg
import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy.engine import make_url
from trafik_flow.collector import TrafficCollector
from trafik_flow.config import (
    AppConfig,
    DatabaseSettings,
    DeviceConfig,
    RetentionSettings,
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
# Отсчёт от текущего времени, чтобы retention-политика (30 дней) не удалила
# тестовые замеры прямо во время выполнения тестов.
T0 = (datetime.now(timezone.utc) - timedelta(hours=2)).replace(microsecond=0)

_url = make_url(TEST_DATABASE_URL)
SETTINGS = DatabaseSettings(
    host=_url.host or "localhost",
    port=_url.port or 5432,
    name=_url.database or "",
    user=_url.username or "",
    password=_url.password or "",
)


def _connect(**extra: Any) -> psycopg.Connection[Any]:
    kwargs = SETTINGS.connect_kwargs()
    kwargs.update(extra)
    return psycopg.connect(**kwargs)


def _device(name: str, host: str = "192.0.2.1", **kwargs: Any) -> DeviceConfig:
    data: dict[str, Any] = {
        "name": name,
        "host": host,
        "snmp": {"version": "v2c", "community": "c"},
    }
    data.update(kwargs)
    return DeviceConfig.model_validate(data)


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
        conn.execute("TRUNCATE TABLE devices, collector_heartbeat RESTART IDENTITY CASCADE")


async def test_sync_devices_upserts_and_disables_removed() -> None:
    repo = Repository(SETTINGS)
    ids = await repo.sync_devices([_device("a", "192.0.2.1"), _device("b", "192.0.2.2")])
    assert set(ids) == {"a", "b"}

    ids2 = await repo.sync_devices([_device("a", "192.0.2.10"), _device("c", "192.0.2.3")])
    assert ids2["a"] == ids["a"]
    assert ids2["c"] != ids["b"]

    with _connect() as conn:
        rows = conn.execute(
            "SELECT name, host, enabled FROM devices ORDER BY name"
        ).fetchall()
    assert rows == [
        ("a", "192.0.2.10", True),
        ("b", "192.0.2.2", False),
        ("c", "192.0.2.3", True),
    ]

    ids3 = await repo.sync_devices([_device("a", "192.0.2.10")])
    assert ids3 == {"a": ids["a"]}
    with _connect() as conn:
        enabled = conn.execute("SELECT count(*) FROM devices WHERE enabled").fetchone()
    assert enabled == (1,)


async def test_save_poll_success_persists_interfaces_samples_and_state() -> None:
    repo = Repository(SETTINGS)
    device = _device("r1")
    device_id = (await repo.sync_devices([device]))["r1"]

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


async def test_failure_keeps_last_success_and_truncates_error() -> None:
    repo = Repository(SETTINGS)
    device_id = (await repo.sync_devices([_device("r1")]))["r1"]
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

    # Следующий успех очищает ошибку и обновляет last_success.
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


async def test_heartbeat_roundtrip() -> None:
    repo = Repository(SETTINGS)
    assert await repo.get_last_heartbeat() is None
    await repo.heartbeat(T0)
    assert await repo.get_last_heartbeat() == T0
    await repo.heartbeat(T0 + timedelta(seconds=30))
    assert await repo.get_last_heartbeat() == T0 + timedelta(seconds=30)


async def test_hourly_continuous_aggregate_and_retention_policies() -> None:
    repo = Repository(SETTINGS)
    device_id = (await repo.sync_devices([_device("r1")]))["r1"]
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

    # Политики из переменных окружения действительно применяются и обновляются.
    await apply_policies(SETTINGS, RetentionSettings(raw_days=14, hourly_days=365, compression_after_days=3))
    with _connect() as conn:
        jobs = conn.execute(
            "SELECT proc_name, config->>'drop_after', config->>'compress_after' "
            "FROM timescaledb_information.jobs "
            "WHERE proc_name IN ('policy_retention', 'policy_compression')"
        ).fetchall()
    retention = sorted(row[1] for row in jobs if row[0] == "policy_retention")
    compression = [row[2] for row in jobs if row[0] == "policy_compression"]
    assert retention == ["14 days", "365 days"]
    assert compression == ["3 days"]
    await apply_policies(SETTINGS, RetentionSettings())


class _FakeSnmp:
    def __init__(self, results: dict[str, list[FetchResult | Exception]]) -> None:
        self.results = results
        self.counts: dict[str, int] = {}

    async def fetch(self, device: DeviceConfig, *, timeout: float, retries: int) -> FetchResult:
        count = self.counts.get(device.name, 0)
        self.counts[device.name] = count + 1
        outcome = self.results[device.name][min(count, len(self.results[device.name]) - 1)]
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


async def test_collector_with_real_repository_end_to_end() -> None:
    good = _device("good")
    bad = _device("bad", host="192.0.2.2")
    config = AppConfig(devices=[good, bad], poll_interval_seconds=60)
    clock_values = [T0, T0 + timedelta(seconds=60)]
    current = {"now": clock_values[0]}

    def clock() -> datetime:
        return current["now"]

    snmp = _FakeSnmp(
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
    repo = Repository(SETTINGS)
    collector = TrafficCollector(config, repo, snmp, clock=clock, monotonic=lambda: 0.0)

    await collector.poll_due([good, bad])
    current["now"] = clock_values[1]
    await collector.poll_due([good, bad])
    await repo.heartbeat(current["now"])

    with _connect() as conn:
        devices = conn.execute(
            "SELECT d.name, d.enabled, i.name, i.present FROM devices d "
            "LEFT JOIN interfaces i ON i.device_id = d.id ORDER BY d.name"
        ).fetchall()
        assert devices == [("bad", True, None, None), ("good", True, "ether1", True)]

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
