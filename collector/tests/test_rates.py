from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from trafik_flow.models import InterfaceSnapshot
from trafik_flow.rates import RateTracker, counter_delta

T0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)


def iface(if_index: int = 1, **kwargs: object) -> InterfaceSnapshot:
    return InterfaceSnapshot(if_index=if_index, name=f"ether{if_index}", **kwargs)


def at(seconds: float) -> datetime:
    return T0 + timedelta(seconds=seconds)


def test_counter_delta_regular_and_reset() -> None:
    assert counter_delta(100, 250, 64) == 150
    assert counter_delta(100, 100, 64) == 0
    assert counter_delta(5000, 100, 32) is None
    assert counter_delta(5000, 100, 64) is None


def test_counter_delta_32bit_wrap() -> None:
    assert counter_delta(2**32 - 100, 50, 32) == 150
    assert counter_delta(2**32 - 1, 0, 32) == 1
    # Ровно половина диапазона — ещё не переполнение, трактуем как сброс.
    assert counter_delta(2**31, 0, 32) is None
    assert counter_delta(2**31 + 1, 0, 32) == 2**31 - 1


def test_first_poll_has_no_rates_but_stores_counters() -> None:
    tracker = RateTracker()
    sample = tracker.update(
        "r1",
        iface(
            speed_bps=1_000_000_000,
            in_octets_64=1_000,
            out_octets_64=2_000,
            in_errors=5,
            out_errors=6,
            in_discards=7,
            out_discards=8,
            oper_status=1,
        ),
        T0,
    )
    assert sample.in_bps is None
    assert sample.out_bps is None
    assert sample.in_octets == 1_000
    assert sample.out_octets == 2_000
    assert sample.in_errors == 5
    assert sample.out_errors == 6
    assert sample.in_discards == 7
    assert sample.out_discards == 8
    assert sample.in_errors_delta is None
    assert sample.in_errors_ps is None
    assert sample.utilization_in_pct is None
    assert sample.utilization_out_pct is None
    assert sample.oper_status == 1
    assert sample.timestamp == T0


def test_rates_utilization_and_error_rates() -> None:
    tracker = RateTracker()
    tracker.update("r1", iface(in_octets_64=1_000, out_octets_64=2_000, in_errors=10, out_errors=20, in_discards=30, out_discards=40), T0)
    sample = tracker.update(
        "r1",
        iface(
            speed_bps=1_000_000_000,
            in_octets_64=1_000 + 750_000_000,
            out_octets_64=2_000 + 375_000_000,
            in_errors=16,
            out_errors=20,
            in_discards=90,
            out_discards=40,
        ),
        at(60),
    )
    assert sample.in_bps == pytest.approx(100_000_000.0)
    assert sample.out_bps == pytest.approx(50_000_000.0)
    assert sample.in_octets == 1_000 + 750_000_000
    assert sample.utilization_in_pct == pytest.approx(10.0)
    assert sample.utilization_out_pct == pytest.approx(5.0)
    assert sample.in_errors_delta == 6
    assert sample.in_errors_ps == pytest.approx(0.1)
    assert sample.out_errors_delta == 0
    assert sample.out_errors_ps == 0.0
    assert sample.in_discards_delta == 60
    assert sample.in_discards_ps == pytest.approx(1.0)
    assert sample.out_discards_delta == 0


def test_uses_64bit_counters_when_available() -> None:
    tracker = RateTracker()
    tracker.update("r1", iface(in_octets_32=1_000, in_octets_64=10_000, out_octets_32=1_000, out_octets_64=20_000), T0)
    sample = tracker.update(
        "r1",
        iface(in_octets_32=1_100, in_octets_64=10_600, out_octets_32=1_100, out_octets_64=20_300),
        at(60),
    )
    # 600 байт * 8 / 60 с = 80 бит/с; 32-битные значения игнорируются.
    assert sample.in_octets == 10_600
    assert sample.out_octets == 20_300
    assert sample.in_bps == pytest.approx(600 * 8 / 60)
    assert sample.out_bps == pytest.approx(300 * 8 / 60)


def test_fallback_to_32bit_and_source_switch_resets_baseline() -> None:
    tracker = RateTracker()
    tracker.update("r1", iface(in_octets_64=10_000, in_octets_32=1_000), T0)
    # 64-битный счётчик пропал: источник сменился, скорость не считаем.
    switched = tracker.update("r1", iface(in_octets_64=None, in_octets_32=1_100), at(60))
    assert switched.in_octets == 1_100
    assert switched.in_bps is None
    # Второй замер подряд с 32-битным счётчиком — скорость уже есть.
    normal = tracker.update("r1", iface(in_octets_64=None, in_octets_32=1_700), at(120))
    assert normal.in_bps == pytest.approx(600 * 8 / 60)
    # 64-битный счётчик вернулся: снова сбрасываем базу.
    returned = tracker.update("r1", iface(in_octets_64=20_000, in_octets_32=1_800), at(180))
    assert returned.in_octets == 20_000
    assert returned.in_bps is None


def test_32bit_wrap_produces_no_negative_rate() -> None:
    tracker = RateTracker()
    tracker.update("r1", iface(in_octets_32=2**32 - 100, out_octets_32=1_000), T0)
    sample = tracker.update("r1", iface(in_octets_32=50, out_octets_32=1_000), at(60))
    assert sample.in_bps == pytest.approx(150 * 8 / 60)
    assert sample.out_bps == 0.0
    assert sample.utilization_in_pct is None


def test_64bit_decrease_is_treated_as_reset() -> None:
    tracker = RateTracker()
    tracker.update("r1", iface(in_octets_64=10_000, out_octets_64=10_000), T0)
    sample = tracker.update("r1", iface(in_octets_64=100, out_octets_64=10_000), at(60))
    assert sample.in_bps is None
    assert sample.in_octets == 100
    # Новое значение стало базой для следующего замера.
    next_sample = tracker.update("r1", iface(in_octets_64=700, out_octets_64=10_000), at(120))
    assert next_sample.in_bps == pytest.approx(600 * 8 / 60)


def test_error_counter_reset_is_handled() -> None:
    tracker = RateTracker()
    tracker.update("r1", iface(in_errors=100, out_errors=50), T0)
    sample = tracker.update("r1", iface(in_errors=2, out_errors=59), at(60))
    assert sample.in_errors_delta is None
    assert sample.in_errors_ps is None
    assert sample.out_errors_delta == 9
    assert sample.out_errors_ps == pytest.approx(9 / 60)
    next_sample = tracker.update("r1", iface(in_errors=5, out_errors=59), at(120))
    assert next_sample.in_errors_delta == 3


def test_non_positive_elapsed_resets_rates() -> None:
    tracker = RateTracker()
    tracker.update("r1", iface(in_octets_64=1_000), T0)
    same_time = tracker.update("r1", iface(in_octets_64=2_000), T0)
    assert same_time.in_bps is None
    earlier = tracker.update("r1", iface(in_octets_64=3_000), at(-10))
    assert earlier.in_bps is None
    normal = tracker.update("r1", iface(in_octets_64=6_000), at(10))
    # Между T0-10 и T0+10 прошло 20 секунд: (6000 - 3000) * 8 / 20 = 1200 бит/с.
    assert normal.in_bps == pytest.approx(3_000 * 8 / 20)


def test_unknown_or_zero_speed_means_no_utilization() -> None:
    tracker = RateTracker()
    tracker.update("r1", iface(in_octets_64=0, speed_bps=None), T0)
    sample = tracker.update("r1", iface(in_octets_64=600, speed_bps=0), at(60))
    assert sample.in_bps == pytest.approx(80.0)
    assert sample.utilization_in_pct is None
    assert sample.utilization_out_pct is None


def test_devices_and_interfaces_are_isolated() -> None:
    tracker = RateTracker()
    tracker.update("r1", iface(1, in_octets_64=0), T0)
    tracker.update("r2", iface(1, in_octets_64=1_000_000), T0)
    tracker.update("r1", iface(2, in_octets_64=0), T0)

    r1_if1 = tracker.update("r1", iface(1, in_octets_64=600), at(60))
    r2_if1 = tracker.update("r2", iface(1, in_octets_64=1_000_600), at(60))
    r1_if2 = tracker.update("r1", iface(2, in_octets_64=1_200), at(60))

    assert r1_if1.in_bps == pytest.approx(80.0)
    assert r2_if1.in_bps == pytest.approx(80.0)
    assert r1_if2.in_bps == pytest.approx(160.0)


def test_prune_forgets_only_removed_interfaces() -> None:
    tracker = RateTracker()
    tracker.update("r1", iface(1, in_octets_64=0), T0)
    tracker.update("r1", iface(2, in_octets_64=0), T0)
    tracker.prune("r1", {2})
    kept = tracker.update("r1", iface(2, in_octets_64=600), at(60))
    new_if = tracker.update("r1", iface(1, in_octets_64=600), at(60))
    assert kept.in_bps == pytest.approx(80.0)
    assert new_if.in_bps is None
    tracker.prune("r1", set())
    again = tracker.update("r1", iface(2, in_octets_64=1_200), at(120))
    assert again.in_bps is None
    tracker.prune("unknown", {1})  # не должно падать


def test_snapshot_and_restore_rollback_baseline() -> None:
    tracker = RateTracker()
    tracker.update("r1", iface(in_octets_64=1_000), T0)
    snapshot = tracker.snapshot_device("r1")

    first_attempt = tracker.update("r1", iface(in_octets_64=1_600), at(60))
    assert first_attempt.in_bps == pytest.approx(80.0)
    # Запись в БД не удалась — откатываем состояние.
    tracker.restore_device("r1", snapshot)

    retry = tracker.update("r1", iface(in_octets_64=1_600), at(60))
    assert retry.in_bps == pytest.approx(80.0)
    tracker.restore_device("r1", None)
    after_restore_none = tracker.update("r1", iface(in_octets_64=2_200), at(120))
    assert after_restore_none.in_bps is None
