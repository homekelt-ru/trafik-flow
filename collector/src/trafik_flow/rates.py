"""Расчёт скоростей по счётчикам SNMP с обработкой сбросов и переполнений."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from .models import InterfaceSnapshot, Sample

_COUNTER32_LIMIT = 1 << 32
_COUNTER32_HALF = 1 << 31


@dataclass(frozen=True)
class _Baseline:
    value: int
    source: str


@dataclass
class _InterfaceState:
    at: datetime
    counters: dict[str, _Baseline]


@dataclass(frozen=True)
class _CounterReading:
    value: int
    source: str
    bits: int


def counter_delta(previous: int, current: int, bits: int) -> int | None:
    """Вернуть прирост счётчика или None при сбросе.

    Для 32-битных счётчиков учитывается однократное переполнение: если
    предыдущее значение близко к максимуму, а текущее резко меньше, разница
    считается через перенос через 2^32. Для 64-битных счётчиков уменьшение
    всегда трактуется как сброс (перезагрузка или очистка счётчика).
    """
    if current >= previous:
        return current - previous
    if bits == 32 and previous - current > _COUNTER32_HALF:
        return _COUNTER32_LIMIT - previous + current
    return None


class RateTracker:
    """Хранит предыдущие счётчики по устройствам и интерфейсам.

    Состояние живёт в памяти процесса коллектора. После его перезапуска
    первый замер каждого интерфейса не имеет скоростей (in_bps/out_bps = None),
    начиная со второго замера скорости рассчитываются штатно.
    """

    def __init__(self) -> None:
        self._states: dict[str, dict[int, _InterfaceState]] = {}

    def update(
        self,
        device_name: str,
        interface: InterfaceSnapshot,
        timestamp: datetime,
    ) -> Sample:
        device_states = self._states.setdefault(device_name, {})
        previous = device_states.get(interface.if_index)

        readings = self._readings(interface)

        elapsed: float | None = None
        if previous is not None:
            delta_seconds = (timestamp - previous.at).total_seconds()
            if delta_seconds > 0:
                elapsed = delta_seconds

        def rate(name: str, bits_for_octets: bool = False) -> tuple[int | None, float | None]:
            reading = readings.get(name)
            if reading is None or previous is None or elapsed is None:
                return None, None
            baseline = previous.counters.get(name)
            if baseline is None or baseline.source != reading.source:
                return None, None
            delta = counter_delta(baseline.value, reading.value, reading.bits)
            if delta is None:
                # Сброс или переполнение: новое значение станет базой для следующего замера.
                return None, None
            if bits_for_octets:
                return delta, delta * 8.0 / elapsed
            return delta, delta / elapsed

        _, in_bps = rate("in_octets", bits_for_octets=True)
        _, out_bps = rate("out_octets", bits_for_octets=True)
        in_errors_delta, in_errors_ps = rate("in_errors")
        out_errors_delta, out_errors_ps = rate("out_errors")
        in_discards_delta, in_discards_ps = rate("in_discards")
        out_discards_delta, out_discards_ps = rate("out_discards")

        speed = interface.speed_bps if interface.speed_bps and interface.speed_bps > 0 else None
        utilization_in = in_bps / speed * 100.0 if speed and in_bps is not None else None
        utilization_out = out_bps / speed * 100.0 if speed and out_bps is not None else None

        new_counters: dict[str, _Baseline] = {}
        for name, reading in readings.items():
            new_counters[name] = _Baseline(value=reading.value, source=reading.source)
        device_states[interface.if_index] = _InterfaceState(at=timestamp, counters=new_counters)

        return Sample(
            timestamp=timestamp,
            if_index=interface.if_index,
            in_octets=readings["in_octets"].value if "in_octets" in readings else None,
            out_octets=readings["out_octets"].value if "out_octets" in readings else None,
            in_bps=in_bps,
            out_bps=out_bps,
            in_errors=readings["in_errors"].value if "in_errors" in readings else None,
            out_errors=readings["out_errors"].value if "out_errors" in readings else None,
            in_discards=readings["in_discards"].value if "in_discards" in readings else None,
            out_discards=readings["out_discards"].value if "out_discards" in readings else None,
            in_errors_delta=in_errors_delta,
            out_errors_delta=out_errors_delta,
            in_discards_delta=in_discards_delta,
            out_discards_delta=out_discards_delta,
            in_errors_ps=in_errors_ps,
            out_errors_ps=out_errors_ps,
            in_discards_ps=in_discards_ps,
            out_discards_ps=out_discards_ps,
            oper_status=interface.oper_status,
            utilization_in_pct=utilization_in,
            utilization_out_pct=utilization_out,
        )

    def prune(self, device_name: str, valid_if_indices: set[int]) -> None:
        """Забыть состояние интерфейсов, которые больше не опрашиваются."""
        device_states = self._states.get(device_name)
        if device_states is None:
            return
        for if_index in list(device_states):
            if if_index not in valid_if_indices:
                del device_states[if_index]
        if not device_states:
            del self._states[device_name]

    def reset_device(self, device_name: str) -> None:
        self._states.pop(device_name, None)

    def snapshot_device(self, device_name: str) -> dict[int, _InterfaceState] | None:
        """Копия состояния устройства, чтобы откатить его при ошибке записи в БД."""
        states = self._states.get(device_name)
        if states is None:
            return None
        return {
            if_index: _InterfaceState(at=state.at, counters=dict(state.counters))
            for if_index, state in states.items()
        }

    def restore_device(
        self, device_name: str, snapshot: dict[int, _InterfaceState] | None
    ) -> None:
        if snapshot is None:
            self._states.pop(device_name, None)
            return
        self._states[device_name] = {
            if_index: _InterfaceState(at=state.at, counters=dict(state.counters))
            for if_index, state in snapshot.items()
        }

    @staticmethod
    def _readings(interface: InterfaceSnapshot) -> dict[str, _CounterReading]:
        readings: dict[str, _CounterReading] = {}

        # Предпочитаем 64-битные счётчики; 32-битные используем только как fallback.
        if interface.in_octets_64 is not None:
            readings["in_octets"] = _CounterReading(interface.in_octets_64, "in:64", 64)
        elif interface.in_octets_32 is not None:
            readings["in_octets"] = _CounterReading(interface.in_octets_32, "in:32", 32)

        if interface.out_octets_64 is not None:
            readings["out_octets"] = _CounterReading(interface.out_octets_64, "out:64", 64)
        elif interface.out_octets_32 is not None:
            readings["out_octets"] = _CounterReading(interface.out_octets_32, "out:32", 32)

        if interface.in_errors is not None:
            readings["in_errors"] = _CounterReading(interface.in_errors, "in:32", 32)
        if interface.out_errors is not None:
            readings["out_errors"] = _CounterReading(interface.out_errors, "out:32", 32)
        if interface.in_discards is not None:
            readings["in_discards"] = _CounterReading(interface.in_discards, "in:32", 32)
        if interface.out_discards is not None:
            readings["out_discards"] = _CounterReading(interface.out_discards, "out:32", 32)

        return readings
