"""Общие модели данных коллектора."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime


@dataclass(frozen=True)
class InterfaceSnapshot:
    """Сырые данные интерфейса, полученные за один SNMP-опрос."""

    if_index: int
    name: str
    description: str = ""
    alias: str = ""
    speed_bps: int | None = None
    oper_status: int | None = None
    in_octets_32: int | None = None
    out_octets_32: int | None = None
    in_octets_64: int | None = None
    out_octets_64: int | None = None
    in_errors: int | None = None
    out_errors: int | None = None
    in_discards: int | None = None
    out_discards: int | None = None


@dataclass(frozen=True)
class Sample:
    """Рассчитанные показатели интерфейса для записи в TimescaleDB."""

    timestamp: datetime
    if_index: int
    in_octets: int | None = None
    out_octets: int | None = None
    in_bps: float | None = None
    out_bps: float | None = None
    in_errors: int | None = None
    out_errors: int | None = None
    in_discards: int | None = None
    out_discards: int | None = None
    in_errors_delta: int | None = None
    out_errors_delta: int | None = None
    in_discards_delta: int | None = None
    out_discards_delta: int | None = None
    in_errors_ps: float | None = None
    out_errors_ps: float | None = None
    in_discards_ps: float | None = None
    out_discards_ps: float | None = None
    oper_status: int | None = None
    utilization_in_pct: float | None = None
    utilization_out_pct: float | None = None

    def as_db_tuple(self) -> tuple[object, ...]:
        """Порядок значений должен совпадать с INSERT в repository.py."""
        return (
            self.timestamp,
            self.if_index,
            self.in_octets,
            self.out_octets,
            self.in_bps,
            self.out_bps,
            self.in_errors,
            self.out_errors,
            self.in_discards,
            self.out_discards,
            self.in_errors_delta,
            self.out_errors_delta,
            self.in_discards_delta,
            self.out_discards_delta,
            self.in_errors_ps,
            self.out_errors_ps,
            self.in_discards_ps,
            self.out_discards_ps,
            self.oper_status,
            self.utilization_in_pct,
            self.utilization_out_pct,
        )


@dataclass(frozen=True)
class FetchResult:
    """Результат SNMP-опроса устройства."""

    interfaces: tuple[InterfaceSnapshot, ...]
    warnings: tuple[str, ...] = ()
