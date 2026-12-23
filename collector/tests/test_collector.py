from __future__ import annotations

import asyncio
import time
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

import pytest
from support import (
    FakeClock,
    FakeSnmp,
    InMemoryRepository,
    make_cipher,
    make_device,
    stored_from_config,
)
from trafik_flow.collector import TrafficCollector
from trafik_flow.config import AppConfig
from trafik_flow.models import FetchResult, InterfaceSnapshot
from trafik_flow.snmp import SnmpError

T0 = datetime(2026, 1, 2, 12, 0, 0, tzinfo=timezone.utc)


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


def make_collector(
    repo: InMemoryRepository,
    snmp: FakeSnmp,
    *,
    clock: FakeClock | None = None,
    refresh_interval_seconds: float = 5.0,
    monotonic: Callable[[], float] | None = None,
    **config_kwargs: Any,
) -> TrafficCollector:
    config = AppConfig(**config_kwargs)
    return TrafficCollector(
        config,
        repo,  # type: ignore[arg-type]
        snmp,
        repo.cipher,
        clock=clock or FakeClock(T0),
        monotonic=monotonic or (lambda: 0.0),
        refresh_interval_seconds=refresh_interval_seconds,
    )


async def test_successful_poll_stores_interfaces_and_rates_across_cycles() -> None:
    cipher = make_cipher()
    stored = stored_from_config(cipher, make_device("r1"), device_id=1)
    repo = InMemoryRepository(cipher, [stored])
    clock = FakeClock(T0)

    def handler(dev: Any, call: int) -> FetchResult:
        offset = 0 if call == 1 else 600
        return FetchResult(
            interfaces=(
                snap(1, "ether1", in_octets_64=offset, out_octets_64=offset),
                snap(2, "ether2", in_octets_64=offset, out_octets_64=offset),
            ),
            warnings=("if_alias: SNMP: timeout",),
        )

    snmp = FakeSnmp(handler)
    collector = make_collector(repo, snmp, clock=clock)
    await collector.reload_devices()
    assert list(collector.devices) == [1]

    await collector.poll_devices(list(collector.devices.values()))
    assert len(repo.successes) == 1
    first = repo.successes[0]
    assert first["device_id"] == 1
    assert [item.name for item in first["interfaces"]] == ["ether1", "ether2"]
    assert len(first["samples"]) == 2
    assert all(sample.in_bps is None for sample in first["samples"])
    assert repo.statuses[1].last_error is None

    clock.advance(60)
    await collector.reload_devices()
    await collector.poll_devices(list(collector.devices.values()))
    assert len(repo.successes) == 2
    second = repo.successes[1]
    # 600 байт * 8 / 60 с = 80 бит/с; загрузка 80 / 1e9 * 100%.
    assert second["samples"][0].in_bps == pytest.approx(80.0)
    assert second["samples"][0].out_bps == pytest.approx(80.0)
    assert second["samples"][0].utilization_in_pct == pytest.approx(0.000008)
    assert second["polled_at"] == clock.now


async def test_interface_filter_applies_to_include_and_exclude() -> None:
    cipher = make_cipher()
    stored = stored_from_config(
        cipher,
        make_device("r1", interfaces={"include": [r"^ether"], "exclude": [r"mgmt"]}),
        device_id=1,
    )
    repo = InMemoryRepository(cipher, [stored])
    result = FetchResult(
        interfaces=(
            snap(1, "ether1"),
            snap(2, "ether1-mgmt"),
            snap(3, "GigabitEthernet0/1"),
        )
    )
    collector = make_collector(repo, FakeSnmp(lambda d, c: result))
    await collector.reload_devices()
    await collector.poll_devices(list(collector.devices.values()))
    saved = repo.successes[0]
    assert [item.name for item in saved["interfaces"]] == ["ether1"]
    assert [sample.if_index for sample in saved["samples"]] == [1]


async def test_no_matching_interfaces_is_still_success_without_samples() -> None:
    cipher = make_cipher()
    stored = stored_from_config(
        cipher,
        make_device("r1", interfaces={"include": [r"^nonexistent$"]}),
        device_id=1,
    )
    repo = InMemoryRepository(cipher, [stored])
    result = FetchResult(interfaces=(snap(1, "ether1"),))
    collector = make_collector(repo, FakeSnmp(lambda d, c: result))
    await collector.reload_devices()
    await collector.poll_devices(list(collector.devices.values()))
    assert len(repo.successes) == 1
    assert repo.successes[0]["interfaces"] == []
    assert repo.successes[0]["samples"] == []
    assert repo.failures == []


async def test_snmp_failure_is_recorded_and_other_device_still_polled() -> None:
    cipher = make_cipher()
    good = stored_from_config(cipher, make_device("good"), device_id=1)
    bad = stored_from_config(cipher, make_device("bad", host="192.0.2.2"), device_id=2)
    repo = InMemoryRepository(cipher, [good, bad])

    def handler(dev: Any, call: int) -> FetchResult | Exception:
        if dev.name == "bad":
            return SnmpError("SNMP: No SNMP response received before timeout")
        return FetchResult(interfaces=(snap(1, "ether1"),))

    collector = make_collector(repo, FakeSnmp(handler))
    await collector.reload_devices()
    await collector.poll_devices(list(collector.devices.values()))

    assert [item["device_id"] for item in repo.successes] == [1]
    assert len(repo.failures) == 1
    failure = repo.failures[0]
    assert failure["device_id"] == 2
    assert "SnmpError" in failure["error"]
    assert "timeout" in failure["error"]
    assert failure["duration_ms"] == 0


async def test_unexpected_exception_is_isolated_per_device() -> None:
    cipher = make_cipher()
    good = stored_from_config(cipher, make_device("good"), device_id=1)
    bad = stored_from_config(cipher, make_device("bad"), device_id=2)
    repo = InMemoryRepository(cipher, [good, bad])

    def handler(dev: Any, call: int) -> FetchResult:
        if dev.name == "bad":
            raise RuntimeError("broken parser")
        return FetchResult(interfaces=(snap(1, "ether1"),))

    collector = make_collector(repo, FakeSnmp(handler))
    await collector.reload_devices()
    await collector.poll_devices(list(collector.devices.values()))
    assert len(repo.successes) == 1
    assert repo.failures[0]["device_id"] == 2
    assert "RuntimeError: broken parser" in repo.failures[0]["error"]


async def test_per_device_snmp_settings_override_global() -> None:
    cipher = make_cipher()
    inherited = stored_from_config(cipher, make_device("inherited"), device_id=1)
    overridden = stored_from_config(
        cipher,
        make_device("overridden", timeout_seconds=5.5, retries=0),
        device_id=2,
    )
    repo = InMemoryRepository(cipher, [inherited, overridden])
    snmp = FakeSnmp(lambda d, c: FetchResult(interfaces=(snap(1, "ether1"),)))
    collector = make_collector(repo, snmp, timeout_seconds=3.0, retries=2)
    await collector.reload_devices()
    await collector.poll_devices(list(collector.devices.values()))
    calls = {name: (timeout, retries) for name, timeout, retries in snmp.calls}
    assert calls == {"inherited": (3.0, 2), "overridden": (5.5, 0)}


async def test_rollback_tracker_when_database_write_fails() -> None:
    cipher = make_cipher()
    stored = stored_from_config(cipher, make_device("r1"), device_id=1)
    repo = InMemoryRepository(cipher, [stored])
    clock = FakeClock(T0)

    def handler(dev: Any, call: int) -> FetchResult:
        values = {1: 0, 2: 600, 3: 1800}
        return FetchResult(interfaces=(snap(1, "ether1", in_octets_64=values[call]),))

    collector = make_collector(repo, FakeSnmp(handler), clock=clock)
    await collector.reload_devices()
    targets = list(collector.devices.values())

    await collector.poll_devices(targets)  # база: 0 байт в T0
    clock.advance(60)
    repo.save_success_error = RuntimeError("db write failed")
    await collector.poll_devices(targets)  # не сохранилось, состояние откатывается
    assert len(repo.successes) == 1

    clock.advance(60)
    await collector.poll_devices(targets)  # T0 + 120 с, счётчик 1800
    assert len(repo.successes) == 2
    sample = repo.successes[1]["samples"][0]
    # Без отката было бы (1800-600)*8/60 = 160 бит/с.
    assert sample.in_bps == pytest.approx(1800 * 8 / 120)


async def test_reload_applies_changes_additions_and_removals() -> None:
    cipher = make_cipher()
    first = stored_from_config(cipher, make_device("first"), device_id=1)
    repo = InMemoryRepository(cipher, [first])
    clock = FakeClock(T0)

    def handler(dev: Any, call: int) -> FetchResult:
        return FetchResult(interfaces=(snap(1, "ether1", in_octets_64=600),))

    collector = make_collector(repo, FakeSnmp(handler), clock=clock)
    await collector.reload_devices()
    await collector.poll_devices(list(collector.devices.values()))
    assert collector.devices[1].config.poll_interval_seconds is None

    # Изменяем устройство (появился индивидуальный интервал) и добавляем новое.
    clock.advance(60)
    second = replace(
        stored_from_config(
            cipher,
            make_device("first", poll_interval_seconds=30),
            device_id=1,
            updated_at=T0 + timedelta(seconds=60),
        ),
    )
    repo.add_device(second)
    repo.add_device(
        stored_from_config(
            cipher,
            make_device("new-device"),
            device_id=2,
            updated_at=T0 + timedelta(seconds=60),
        )
    )
    await collector.reload_devices()
    assert set(collector.devices) == {1, 2}
    assert collector.devices[1].config.poll_interval_seconds == 30

    await collector.poll_devices(list(collector.devices.values()))
    samples_by_device = {item["device_id"]: item["samples"][0] for item in repo.successes[-2:]}
    # После изменения настроек базовая линия счётчиков сброшена.
    assert samples_by_device[1].in_bps is None
    assert samples_by_device[2].in_bps is None

    # Удаляем первое устройство: оно исчезает из расписания, второе остаётся.
    clock.advance(60)
    await repo.delete_device(1)
    await collector.reload_devices()
    assert set(collector.devices) == {2}
    await collector.poll_devices(list(collector.devices.values()))
    assert repo.successes[-1]["device_id"] == 2
    assert repo.successes[-1]["samples"][0].in_bps is not None

    # Отключённое устройство не загружается для опроса.
    await repo.set_device_enabled(2, False)
    await collector.reload_devices()
    assert collector.devices == {}


async def test_reload_isolates_broken_config_and_records_error_once() -> None:
    cipher = make_cipher()
    good = stored_from_config(cipher, make_device("good"), device_id=1)
    valid_broken = stored_from_config(cipher, make_device("broken"), device_id=2)
    broken = replace(valid_broken, community_enc="not-a-valid-token", updated_at=T0)
    repo = InMemoryRepository(cipher, [good, broken])
    clock = FakeClock(T0)
    result = FetchResult(interfaces=(snap(1, "ether1"),))
    collector = make_collector(repo, FakeSnmp(lambda d, c: result), clock=clock)

    await collector.reload_devices()
    assert set(collector.devices) == {1}
    assert len(repo.failures) == 1
    assert repo.failures[0]["device_id"] == 2
    assert "Ошибка настроек" in repo.failures[0]["error"]
    assert repo.failures[0]["duration_ms"] is None

    # Повторная загрузка без изменений не плодит одинаковые ошибки.
    await collector.reload_devices()
    assert len(repo.failures) == 1

    # Исправляем секрет — устройство возвращается в опрос.
    repo.add_device(
        replace(
            valid_broken,
            updated_at=T0 + timedelta(seconds=60),
        )
    )
    await collector.reload_devices()
    assert set(collector.devices) == {1, 2}
    await collector.poll_devices(list(collector.devices.values()))
    assert {item["device_id"] for item in repo.successes} == {1, 2}


async def test_reload_failure_keeps_previous_devices() -> None:
    cipher = make_cipher()
    stored = stored_from_config(cipher, make_device("r1"), device_id=1)
    repo = InMemoryRepository(cipher, [stored])
    snmp = FakeSnmp(lambda d, c: FetchResult(interfaces=(snap(1, "ether1"),)))
    collector = make_collector(repo, snmp)
    await collector.reload_devices()
    repo.list_error = RuntimeError("database is down")
    with pytest.raises(RuntimeError, match="database is down"):
        await collector.reload_devices()
    assert set(collector.devices) == {1}
    await collector.poll_devices(list(collector.devices.values()))
    assert len(repo.successes) == 1


async def test_poll_devices_with_empty_list_does_nothing() -> None:
    cipher = make_cipher()
    repo = InMemoryRepository(cipher)
    snmp = FakeSnmp(lambda d, c: FetchResult(interfaces=()))
    collector = make_collector(repo, snmp)
    await collector.poll_devices([])
    assert snmp.calls == []


async def test_run_once_loads_enabled_devices_and_writes_heartbeat() -> None:
    cipher = make_cipher()
    enabled = stored_from_config(cipher, make_device("enabled"), device_id=1)
    disabled = stored_from_config(
        cipher, make_device("disabled"), device_id=2, enabled=False
    )
    repo = InMemoryRepository(cipher, [enabled, disabled])
    snmp = FakeSnmp(lambda d, c: FetchResult(interfaces=(snap(1, "ether1"),)))
    clock = FakeClock(T0)
    collector = make_collector(repo, snmp, clock=clock)
    await collector.run_once()
    assert [name for name, _, _ in snmp.calls] == ["enabled"]
    assert [item["device_id"] for item in repo.successes] == [1]
    assert repo.heartbeats == [T0]


async def test_run_once_propagates_database_error() -> None:
    cipher = make_cipher()
    repo = InMemoryRepository(cipher)
    repo.list_error = RuntimeError("database is down")
    collector = make_collector(repo, FakeSnmp(lambda d, c: FetchResult(interfaces=())))
    with pytest.raises(RuntimeError, match="database is down"):
        await collector.run_once()


async def test_run_forever_survives_database_errors_and_stops() -> None:
    cipher = make_cipher()
    repo = InMemoryRepository(cipher)
    repo.list_error = RuntimeError("database is down")
    repo.heartbeat_error = RuntimeError("database is down")
    snmp = FakeSnmp(lambda d, c: FetchResult(interfaces=(snap(1, "ether1"),)))
    collector = make_collector(
        repo, snmp, refresh_interval_seconds=0.01, poll_interval_seconds=0.01
    )
    stop = asyncio.Event()
    task = asyncio.create_task(collector.run_forever(stop))
    await asyncio.sleep(0.04)
    stop.set()
    await asyncio.wait_for(task, timeout=1.0)
    assert snmp.calls == []
    assert len(repo.heartbeats) >= 1
    assert task.done() and task.exception() is None


async def wait_until(predicate: Callable[[], bool], timeout: float = 2.0) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while not predicate():
        if loop.time() >= deadline:
            raise AssertionError("Условие не выполнилось за отведённое время")
        await asyncio.sleep(0.005)


async def test_run_forever_is_not_blocked_by_hung_snmp(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("trafik_flow.collector._HEARTBEAT_INTERVAL_SECONDS", 0.01)
    cipher = make_cipher()
    slow = stored_from_config(
        cipher, make_device("slow", poll_interval_seconds=60), device_id=1
    )
    repo = InMemoryRepository(cipher, [slow])
    slow_started = asyncio.Event()
    release_slow = asyncio.Event()

    async def handler(dev: Any, call: int) -> FetchResult:
        if dev.name == "slow":
            slow_started.set()
            await release_slow.wait()
        return FetchResult(interfaces=(snap(1, "ether1", in_octets_64=0),))

    collector = make_collector(
        repo,
        FakeSnmp(handler),
        refresh_interval_seconds=0.01,
        poll_interval_seconds=60,
        monotonic=time.monotonic,
    )
    stop = asyncio.Event()
    task = asyncio.create_task(collector.run_forever(stop))
    try:
        await asyncio.wait_for(slow_started.wait(), timeout=1.0)

        # Пока «медленное» устройство висит в SNMP, добавляем второе:
        # оно должно опрашиваться, а heartbeat — обновляться.
        repo.add_device(
            stored_from_config(
                cipher,
                make_device("fast", host="192.0.2.2", poll_interval_seconds=0.02),
                device_id=2,
                updated_at=datetime.now(timezone.utc),
            )
        )
        await wait_until(lambda: any(item["device_id"] == 2 for item in repo.successes))
        await wait_until(lambda: len(repo.heartbeats) >= 2)
        assert not any(item["device_id"] == 1 for item in repo.successes)

        release_slow.set()
        await wait_until(lambda: any(item["device_id"] == 1 for item in repo.successes))
    finally:
        release_slow.set()
        stop.set()
        await asyncio.wait_for(task, timeout=2.0)
    assert task.exception() is None


async def test_stale_result_discarded_when_config_changes_mid_poll() -> None:
    cipher = make_cipher()
    old_stored = stored_from_config(
        cipher,
        make_device("mutable", host="192.0.2.1", poll_interval_seconds=0.05),
        device_id=1,
        updated_at=T0,
    )
    repo = InMemoryRepository(cipher, [old_stored])
    first_started = asyncio.Event()
    release_first = asyncio.Event()

    async def handler(dev: Any, call: int) -> FetchResult:
        if call == 1:
            first_started.set()
            await release_first.wait()
            return FetchResult(interfaces=(snap(1, "old-iface", in_octets_64=600),))
        return FetchResult(interfaces=(snap(1, "new-iface", in_octets_64=600),))

    collector = make_collector(
        repo,
        FakeSnmp(handler),
        refresh_interval_seconds=0.01,
        poll_interval_seconds=60,
        monotonic=time.monotonic,
    )
    stop = asyncio.Event()
    task = asyncio.create_task(collector.run_forever(stop))
    try:
        await asyncio.wait_for(first_started.wait(), timeout=1.0)

        # Пока старый опрос ещё выполняется, администратор меняет адрес устройства.
        repo.add_device(
            stored_from_config(
                cipher,
                make_device("mutable", host="192.0.2.77", poll_interval_seconds=0.02),
                device_id=1,
                updated_at=T0 + timedelta(seconds=10),
            )
        )
        # Перезагрузка настроек не блокируется зависшим опросом.
        await wait_until(lambda: collector.devices[1].config.host == "192.0.2.77")
        assert repo.successes == []

        release_first.set()
        await wait_until(
            lambda: any(
                item["interfaces"] and item["interfaces"][0].name == "new-iface"
                for item in repo.successes
            )
        )
    finally:
        release_first.set()
        stop.set()
        await asyncio.wait_for(task, timeout=2.0)
    assert task.exception() is None

    saved_names = {
        item["interfaces"][0].name for item in repo.successes if item["interfaces"]
    }
    assert saved_names == {"new-iface"}
    # Первый замер после смены настроек — без скорости: базовая линия сброшена.
    assert repo.successes[0]["samples"][0].in_bps is None


async def test_stale_snmp_failure_is_not_recorded_after_config_change() -> None:
    cipher = make_cipher()
    old_stored = stored_from_config(
        cipher,
        make_device("mutable", host="192.0.2.1", poll_interval_seconds=0.05),
        device_id=1,
        updated_at=T0,
    )
    repo = InMemoryRepository(cipher, [old_stored])
    first_started = asyncio.Event()
    release_first = asyncio.Event()

    async def handler(dev: Any, call: int) -> FetchResult:
        if call == 1:
            first_started.set()
            await release_first.wait()
            raise SnmpError("SNMP: timeout for old config")
        return FetchResult(interfaces=(snap(1, "ether1", in_octets_64=600),))

    collector = make_collector(
        repo,
        FakeSnmp(handler),
        refresh_interval_seconds=0.01,
        poll_interval_seconds=60,
        monotonic=time.monotonic,
    )
    stop = asyncio.Event()
    task = asyncio.create_task(collector.run_forever(stop))
    try:
        await asyncio.wait_for(first_started.wait(), timeout=1.0)
        repo.add_device(
            stored_from_config(
                cipher,
                make_device("mutable", host="192.0.2.77", poll_interval_seconds=0.02),
                device_id=1,
                updated_at=T0 + timedelta(seconds=10),
            )
        )
        await wait_until(lambda: collector.devices[1].config.host == "192.0.2.77")
        release_first.set()
        await wait_until(
            lambda: any(item["device_id"] == 1 for item in repo.successes)
        )
    finally:
        release_first.set()
        stop.set()
        await asyncio.wait_for(task, timeout=2.0)
    assert task.exception() is None
    assert repo.failures == []
    assert repo.statuses[1].last_error is None


async def test_broken_config_save_error_is_retried_on_next_reload() -> None:
    cipher = make_cipher()
    good = stored_from_config(cipher, make_device("good"), device_id=1)
    broken = replace(
        stored_from_config(cipher, make_device("broken"), device_id=2),
        community_enc="not-a-valid-token",
        updated_at=T0,
    )
    repo = InMemoryRepository(cipher, [good, broken])
    collector = make_collector(
        repo, FakeSnmp(lambda d, c: FetchResult(interfaces=(snap(1, "ether1"),)))
    )
    repo.save_failure_error = RuntimeError("db is down")
    await collector.reload_devices()
    assert set(collector.devices) == {1}
    assert repo.failures == []
    await collector.reload_devices()
    assert repo.failures == []

    repo.save_failure_error = None
    await collector.reload_devices()
    assert len(repo.failures) == 1
    assert repo.failures[0]["device_id"] == 2
    assert "Ошибка настроек" in repo.failures[0]["error"]
    # Теперь ошибка закеширована и не пишется на каждом обходе.
    await collector.reload_devices()
    assert len(repo.failures) == 1


async def test_run_forever_picks_up_device_added_while_running() -> None:
    cipher = make_cipher()
    repo = InMemoryRepository(cipher)
    snmp = FakeSnmp(
        lambda d, c: FetchResult(interfaces=(snap(1, "ether1", in_octets_64=600),))
    )
    collector = make_collector(
        repo,
        snmp,
        refresh_interval_seconds=0.01,
        poll_interval_seconds=0.02,
        monotonic=time.monotonic,
    )
    stop = asyncio.Event()
    task = asyncio.create_task(collector.run_forever(stop))
    try:
        # Ждём, пока коллектор хотя бы раз обратится к БД.
        for _ in range(100):
            if repo.list_calls:
                break
            await asyncio.sleep(0.005)
        repo.add_device(
            stored_from_config(
                cipher,
                make_device("hot-added"),
                device_id=1,
                updated_at=datetime.now(timezone.utc),
            )
        )
        for _ in range(200):
            if snmp.calls:
                break
            await asyncio.sleep(0.01)
    finally:
        stop.set()
        await asyncio.wait_for(task, timeout=2.0)

    assert [name for name, _, _ in snmp.calls] == ["hot-added"]
    assert repo.successes
    assert repo.successes[0]["device_id"] == 1
