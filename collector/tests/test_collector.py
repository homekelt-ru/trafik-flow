from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

import pytest
from trafik_flow.collector import TrafficCollector
from trafik_flow.config import AppConfig, DeviceConfig
from trafik_flow.models import FetchResult, InterfaceSnapshot
from trafik_flow.snmp import SnmpError

T0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)


def make_device(name: str = "r1", **kwargs: Any) -> DeviceConfig:
    data: dict[str, Any] = {
        "name": name,
        "host": "192.0.2.1",
        "snmp": {"version": "v2c", "community": "c"},
    }
    data.update(kwargs)
    return DeviceConfig.model_validate(data)


def make_config(*devices: DeviceConfig, **kwargs: Any) -> AppConfig:
    return AppConfig(devices=list(devices), **kwargs)


def snap(
    if_index: int,
    name: str,
    *,
    in_octets_64: int | None = None,
    out_octets_64: int | None = None,
    speed_bps: int | None = 1_000_000_000,
    **kwargs: Any,
) -> InterfaceSnapshot:
    return InterfaceSnapshot(
        if_index=if_index,
        name=name,
        speed_bps=speed_bps,
        in_octets_64=in_octets_64,
        out_octets_64=out_octets_64,
        **kwargs,
    )


class FakeSnmp:
    def __init__(self, handler: Callable[[DeviceConfig, int], FetchResult | Exception]) -> None:
        self.handler = handler
        self.calls: list[tuple[str, float, int]] = []
        self.counts: dict[str, int] = {}

    async def fetch(self, device: DeviceConfig, *, timeout: float, retries: int) -> FetchResult:
        self.calls.append((device.name, timeout, retries))
        count = self.counts.get(device.name, 0) + 1
        self.counts[device.name] = count
        outcome = self.handler(device, count)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


class FakeRepository:
    def __init__(self) -> None:
        self.sync_calls: list[list[str]] = []
        self.successes: list[dict[str, Any]] = []
        self.failures: list[dict[str, Any]] = []
        self.heartbeats: list[datetime] = []
        self.sync_error: Exception | None = None
        self.heartbeat_error: Exception | None = None
        self.success_error: Exception | None = None

    async def sync_devices(self, devices: list[DeviceConfig]) -> dict[str, int]:
        self.sync_calls.append([device.name for device in devices])
        if self.sync_error is not None:
            raise self.sync_error
        return {device.name: index for index, device in enumerate(devices, start=1)}

    async def save_poll_success(self, **kwargs: Any) -> None:
        if self.success_error is not None:
            error = self.success_error
            self.success_error = None
            raise error
        self.successes.append(kwargs)

    async def save_poll_failure(self, **kwargs: Any) -> None:
        self.failures.append(kwargs)

    async def heartbeat(self, at: datetime) -> None:
        self.heartbeats.append(at)
        if self.heartbeat_error is not None:
            raise self.heartbeat_error

    async def get_last_heartbeat(self) -> datetime | None:  # pragma: no cover - не используется
        return self.heartbeats[-1] if self.heartbeats else None


class FakeClock:
    def __init__(self, now: datetime = T0) -> None:
        self.now = now

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now = self.now + timedelta(seconds=seconds)


async def test_successful_poll_stores_interfaces_and_rates_across_cycles() -> None:
    device = make_device()
    clock = FakeClock()

    def handler(dev: DeviceConfig, call: int) -> FetchResult:
        offset = 0 if call == 1 else 600
        return FetchResult(
            interfaces=(
                snap(1, "ether1", in_octets_64=offset, out_octets_64=offset),
                snap(2, "ether2", in_octets_64=offset, out_octets_64=offset),
            ),
            warnings=("if_alias: SNMP: timeout",),
        )

    snmp = FakeSnmp(handler)
    repo = FakeRepository()
    collector = TrafficCollector(make_config(device), repo, snmp, clock=clock, monotonic=lambda: 0.0)

    await collector.poll_due([device])
    assert len(repo.successes) == 1
    first = repo.successes[0]
    assert first["device_id"] == 1
    assert [item.name for item in first["interfaces"]] == ["ether1", "ether2"]
    assert len(first["samples"]) == 2
    assert all(sample.in_bps is None for sample in first["samples"])
    assert first["polled_at"] == T0
    assert repo.sync_calls == [["r1"]]

    clock.advance(60)
    await collector.poll_due([device])
    assert len(repo.successes) == 2
    second = repo.successes[1]
    # 600 байт * 8 / 60 с = 80 бит/с; загрузка 80 / 1e9 * 100%.
    assert second["samples"][0].in_bps == pytest.approx(80.0)
    assert second["samples"][0].out_bps == pytest.approx(80.0)
    assert second["samples"][0].utilization_in_pct == pytest.approx(0.000008)
    assert second["polled_at"] == clock.now
    assert repo.sync_calls == [["r1"], ["r1"]]


async def test_interface_filter_applies_to_include_and_exclude() -> None:
    device = make_device(
        interfaces={"include": [r"^ether"], "exclude": [r"mgmt"]}
    )
    result = FetchResult(
        interfaces=(
            snap(1, "ether1"),
            snap(2, "ether1-mgmt"),
            snap(3, "GigabitEthernet0/1"),
        )
    )
    repo = FakeRepository()
    collector = TrafficCollector(
        make_config(device), repo, FakeSnmp(lambda d, c: result), clock=FakeClock()
    )
    await collector.poll_due([device])
    saved = repo.successes[0]
    assert [item.name for item in saved["interfaces"]] == ["ether1"]
    assert [sample.if_index for sample in saved["samples"]] == [1]


async def test_no_matching_interfaces_is_still_success_without_samples() -> None:
    device = make_device(interfaces={"include": [r"^nonexistent$"]})
    result = FetchResult(interfaces=(snap(1, "ether1"),))
    repo = FakeRepository()
    collector = TrafficCollector(
        make_config(device), repo, FakeSnmp(lambda d, c: result), clock=FakeClock()
    )
    await collector.poll_due([device])
    assert len(repo.successes) == 1
    assert repo.successes[0]["interfaces"] == []
    assert repo.successes[0]["samples"] == []
    assert repo.failures == []


async def test_snmp_failure_is_recorded_and_other_device_still_polled() -> None:
    good = make_device("good")
    bad = make_device("bad", host="192.0.2.2")

    def handler(dev: DeviceConfig, call: int) -> FetchResult | Exception:
        if dev.name == "bad":
            return SnmpError("SNMP: No SNMP response received before timeout")
        return FetchResult(interfaces=(snap(1, "ether1"),))

    repo = FakeRepository()
    collector = TrafficCollector(
        make_config(good, bad), repo, FakeSnmp(handler), clock=FakeClock()
    )
    await collector.poll_due([good, bad])

    assert [item["device_id"] for item in repo.successes] == [1]
    assert len(repo.failures) == 1
    failure = repo.failures[0]
    assert failure["device_id"] == 2
    assert failure["failed_at"] == T0
    assert "SnmpError" in failure["error"]
    assert "timeout" in failure["error"]
    assert failure["duration_ms"] == 0


async def test_unexpected_exception_is_isolated_per_device() -> None:
    good = make_device("good")
    bad = make_device("bad")

    def handler(dev: DeviceConfig, call: int) -> FetchResult:
        if dev.name == "bad":
            raise RuntimeError("broken parser")
        return FetchResult(interfaces=(snap(1, "ether1"),))

    repo = FakeRepository()
    collector = TrafficCollector(
        make_config(good, bad), repo, FakeSnmp(handler), clock=FakeClock()
    )
    await collector.poll_due([good, bad])

    assert len(repo.successes) == 1
    assert repo.successes[0]["device_id"] == 1
    assert repo.failures[0]["device_id"] == 2
    assert "RuntimeError: broken parser" in repo.failures[0]["error"]


async def test_per_device_snmp_settings_override_global() -> None:
    inherited = make_device("inherited")
    overridden = make_device("overridden", timeout_seconds=5.5, retries=0)
    repo = FakeRepository()
    snmp = FakeSnmp(lambda d, c: FetchResult(interfaces=(snap(1, "ether1"),)))
    config = make_config(inherited, overridden, timeout_seconds=3.0, retries=2)
    collector = TrafficCollector(config, repo, snmp, clock=FakeClock())

    await collector.poll_due([inherited, overridden])

    calls = {name: (timeout, retries) for name, timeout, retries in snmp.calls}
    assert calls == {"inherited": (3.0, 2), "overridden": (5.5, 0)}


async def test_rollback_tracker_when_database_write_fails() -> None:
    device = make_device()
    clock = FakeClock()

    def handler(dev: DeviceConfig, call: int) -> FetchResult:
        values = {1: 0, 2: 600, 3: 1800}
        value = values[call]
        return FetchResult(interfaces=(snap(1, "ether1", in_octets_64=value),))

    repo = FakeRepository()
    collector = TrafficCollector(
        make_config(device), repo, FakeSnmp(handler), clock=clock, monotonic=lambda: 0.0
    )

    await collector.poll_due([device])  # база: 0 байт в T0
    clock.advance(60)
    repo.success_error = RuntimeError("db write failed")
    await collector.poll_due([device])  # не сохранилось, состояние должно откатиться
    assert len(repo.successes) == 1
    assert repo.failures == []

    clock.advance(60)
    await collector.poll_due([device])  # T0 + 120 с, счётчик 1800
    assert len(repo.successes) == 2
    sample = repo.successes[1]["samples"][0]
    # Если бы база не откатилась, было бы (1800-600)*8/60 = 160 бит/с.
    assert sample.in_bps == pytest.approx(1800 * 8 / 120)


async def test_sync_failure_skips_snmp_and_propagates() -> None:
    device = make_device()
    repo = FakeRepository()
    repo.sync_error = RuntimeError("database is down")
    snmp = FakeSnmp(lambda d, c: FetchResult(interfaces=(snap(1, "ether1"),)))
    collector = TrafficCollector(make_config(device), repo, snmp, clock=FakeClock())

    with pytest.raises(RuntimeError, match="database is down"):
        await collector.poll_due([device])
    assert snmp.calls == []
    assert repo.successes == []
    assert repo.failures == []


async def test_poll_due_with_empty_list_does_nothing() -> None:
    repo = FakeRepository()
    snmp = FakeSnmp(lambda d, c: FetchResult(interfaces=()))
    collector = TrafficCollector(make_config(make_device()), repo, snmp, clock=FakeClock())
    await collector.poll_due([])
    assert repo.sync_calls == []
    assert snmp.calls == []


async def test_run_once_polls_all_devices_and_writes_heartbeat() -> None:
    first = make_device("first", poll_interval_seconds=3600)
    second = make_device("second", poll_interval_seconds=0.1)
    repo = FakeRepository()
    snmp = FakeSnmp(lambda d, c: FetchResult(interfaces=(snap(1, "ether1"),)))
    clock = FakeClock()
    collector = TrafficCollector(make_config(first, second), repo, snmp, clock=clock)

    await collector.run_once()

    assert sorted(name for name, _, _ in snmp.calls) == ["first", "second"]
    assert repo.heartbeats == [T0]


async def test_run_forever_survives_database_errors_and_stops() -> None:
    device = make_device(poll_interval_seconds=0.01)
    repo = FakeRepository()
    repo.sync_error = RuntimeError("database is down")
    repo.heartbeat_error = RuntimeError("database is down")
    snmp = FakeSnmp(lambda d, c: FetchResult(interfaces=(snap(1, "ether1"),)))
    collector = TrafficCollector(
        make_config(device), repo, snmp, clock=FakeClock(), monotonic=lambda: 0.0
    )
    stop = asyncio.Event()

    task = asyncio.create_task(collector.run_forever(stop))
    await asyncio.sleep(0.05)
    stop.set()
    await asyncio.wait_for(task, timeout=1.0)

    assert snmp.calls == []
    assert len(repo.heartbeats) >= 1
    assert task.done() and task.exception() is None
