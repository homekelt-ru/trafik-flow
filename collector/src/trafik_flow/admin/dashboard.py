"""Подготовка данных для встроенных страниц аналитики (обзор, трафик, потоки)."""

from __future__ import annotations

import asyncio
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from ..charts import (
    CHART_COLORS,
    ChartSeries,
    bar_chart,
    downsample,
    format_bits,
    format_bytes,
    format_number,
    format_percent,
    line_chart,
)
from ..flows import PROTOCOL_NAMES, FlowExporterStatus
from ..repository import Repository

# Статический набор служб, которые умеет классифицировать flow_service_name().
# Список в фильтре не требует отдельного сканирования flow_records за период.
_KNOWN_SERVICE_NAMES: tuple[str, ...] = tuple(
    sorted(
        {
            "BGP",
            "DHCP",
            "DNS",
            "FTP",
            "GRE",
            "HTTP",
            "HTTPS",
            "IMAP",
            "IPsec",
            "MySQL",
            "NTP",
            "OpenVPN",
            "POP3",
            "PostgreSQL",
            "RDP",
            "Redis",
            "SIP",
            "SMTP",
            "SNMP",
            "SSH",
            "SMB",
            "Telnet",
            "WireGuard",
            "Другое (TCP)",
            "Другое (UDP)",
            *(set(PROTOCOL_NAMES.values()) - {"TCP", "UDP"}),
        }
    )
)

PERIODS: tuple[tuple[str, str, int], ...] = (
    ("15m", "15 минут", 15 * 60),
    ("1h", "1 час", 3600),
    ("6h", "6 часов", 6 * 3600),
    ("24h", "24 часа", 24 * 3600),
    ("7d", "7 дней", 7 * 86400),
    ("30d", "30 дней", 30 * 86400),
)
_DEFAULT_PERIOD = "6h"
_PERIOD_BY_KEY = {key: (label, seconds) for key, label, seconds in PERIODS}


def parse_period(raw: str | None) -> tuple[str, str, int]:
    key = raw if raw in _PERIOD_BY_KEY else _DEFAULT_PERIOD
    label, seconds = _PERIOD_BY_KEY[key]
    return key, label, seconds


def period_options(active: str) -> list[dict[str, object]]:
    return [
        {"key": key, "label": label, "active": key == active}
        for key, label, _ in PERIODS
    ]


def _flow_bucket_seconds(period_seconds: int, ip_filters: bool = False) -> int:
    """Разрешение графика должно совпадать с гранулярностью источника.

    Без IP-фильтров график читает flow_stats_5m (до 36 ч) или flow_stats_1h.
    С IP-фильтром источник — pairs_5m/1h/1d, поэтому и шаг графика
    увеличивается до 1 часа/1 суток, иначе часовой объём дал бы ложный пик
    в одной 5-минутной точке.
    """
    if ip_filters:
        if period_seconds <= 3600:
            return 300
        if period_seconds <= 36 * 3600:
            return 3600
        return 86400
    if period_seconds <= 86400:
        return 300
    return 3600


def _floor_utc(value: datetime, step_seconds: int) -> datetime:
    timestamp = int(value.timestamp())
    return datetime.fromtimestamp(
        timestamp - timestamp % step_seconds, tz=timezone.utc
    )


def _time_buckets(since: datetime, until: datetime, bucket_seconds: int) -> list[datetime]:
    """Полная сетка временных корзин, включая интервалы без записей."""
    start = int(since.timestamp())
    end = int(until.timestamp())
    start -= start % bucket_seconds
    end -= end % bucket_seconds
    return [
        datetime.fromtimestamp(ts, tz=timezone.utc)
        for ts in range(start, end + 1, bucket_seconds)
    ]


def _clean_filter_text(value: str | None, max_length: int) -> str:
    if not value:
        return ""
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        return ""
    return value.strip()[:max_length]


def _clean_ip_filter(value: str | None) -> str:
    return _clean_filter_text(value, 64)


async def build_flow_context(
    repository: Repository,
    period_raw: str | None,
    *,
    flow_port: str,
    src_ip: str | None = None,
    dst_ip: str | None = None,
    service: str | None = None,
) -> dict[str, Any]:
    period, period_label, seconds = parse_period(period_raw)
    now = datetime.now(timezone.utc)
    filters = {
        "src_ip": _clean_ip_filter(src_ip),
        "dst_ip": _clean_ip_filter(dst_ip),
        "service": _clean_filter_text(service, 128),
    }
    has_ip_filters = bool(filters["src_ip"] or filters["dst_ip"])
    bucket_seconds = _flow_bucket_seconds(seconds, has_ip_filters)
    # Все панели должны читать один и тот же интервал: выравниваем левую
    # границу по гранулярности самых крупных таблиц периода.
    if seconds <= 3600:
        align_seconds = 300
    elif seconds <= 36 * 3600:
        align_seconds = 3600
    else:
        align_seconds = 86400
    since = _floor_utc(now - timedelta(seconds=seconds), align_seconds)
    filter_kwargs = {
        "src_ip": filters["src_ip"] or None,
        "dst_ip": filters["dst_ip"] or None,
        "service": filters["service"] or None,
    }
    has_filters = any(filters.values())

    (
        summary,
        timeseries,
        protocols,
        services,
        sources,
        destinations,
        conversations,
        ports,
        exporters,
    ) = await asyncio.gather(
        repository.get_flow_summary(since, until=now, **filter_kwargs),
        repository.get_flow_timeseries(since, bucket_seconds, until=now, **filter_kwargs),
        repository.get_flow_protocols(since, until=now, **filter_kwargs),
        repository.get_flow_services(since, until=now, **filter_kwargs),
        repository.get_top_flow_sources(since, 15, until=now, **filter_kwargs),
        repository.get_top_flow_destinations(since, 15, until=now, **filter_kwargs),
        repository.get_top_flow_conversations(since, 50, until=now, **filter_kwargs),
        repository.get_top_flow_ports(since, 20, until=now, **filter_kwargs),
        repository.list_flow_exporters(),
    )

    total_bytes = summary["bytes"]
    has_data = total_bytes > 0 or summary["packets"] > 0 or summary["flows"] > 0
    service_option_set = {
        *_KNOWN_SERVICE_NAMES,
        *(row["name"] for row in services if row["name"]),
    }
    # Редкие протоколы без имени классифицируются как proto-N; добавляем их
    # из уже полученной сводки по протоколам, не сканируя flow_records снова.
    for protocol_row in protocols:
        protocol_number = int(protocol_row["protocol"])
        if protocol_number not in PROTOCOL_NAMES and protocol_number not in (6, 17):
            service_option_set.add(f"proto-{protocol_number}")
    if filters["service"]:
        service_option_set.add(filters["service"])
    service_options = sorted(service_option_set)
    has_period_data = has_data
    if has_filters and not has_data:
        period_summary = await repository.get_flow_summary(since, until=now)
        has_period_data = (
            period_summary["bytes"] > 0
            or period_summary["packets"] > 0
            or period_summary["flows"] > 0
        )
    protocol_rows = []
    for row in protocols:
        share = (row["bytes"] / total_bytes * 100.0) if total_bytes else 0.0
        protocol_rows.append(
            {
                **row,
                "share_pct": share,
                "bytes_text": format_bytes(row["bytes"]),
                "packets_text": format_number(row["packets"]),
                "flows_text": format_number(row["flows"]),
            }
        )

    service_rows = []
    for row in services:
        share = (row["bytes"] / total_bytes * 100.0) if total_bytes else 0.0
        service_rows.append(
            {
                **row,
                "share_pct": share,
                "bytes_text": format_bytes(row["bytes"]),
                "packets_text": format_number(row["packets"]),
                "flows_text": format_number(row["flows"]),
            }
        )
    service_chart = bar_chart(
        [
            (
                row["name"],
                row["bytes"],
                f"{format_bytes(row['bytes'])} · {row['share_pct']:.1f}%",
            )
            for row in service_rows[:12]
        ],
        empty_text="Пока нет данных по службам",
        color=CHART_COLORS[5],
    )

    # Временной ряд по протоколам: топ-4 протокола + «Другие».
    buckets = _time_buckets(since, now, bucket_seconds)
    protocol_totals: dict[int, int] = defaultdict(int)
    for point in timeseries:
        protocol_totals[point["protocol"]] += point["bytes"]
    top_protocols = [
        proto
        for proto, _ in sorted(
            protocol_totals.items(), key=lambda item: item[1], reverse=True
        )[:4]
    ]
    names = {row["protocol"]: row["name"] for row in protocols}
    matrix: dict[int, dict[datetime, int]] = {proto: defaultdict(int) for proto in top_protocols}
    other: dict[datetime, int] = defaultdict(int)
    for point in timeseries:
        moment = point["time"]
        if point["protocol"] in matrix:
            matrix[point["protocol"]][moment] += point["bytes"]
        else:
            other[moment] += point["bytes"]

    series: list[ChartSeries] = []
    for index, proto in enumerate(top_protocols):
        points = [
            (moment, matrix[proto].get(moment, 0) * 8.0 / bucket_seconds)
            for moment in buckets
        ]
        series.append(
            ChartSeries(
                name=names.get(proto, f"proto-{proto}"),
                points=points,
                color=CHART_COLORS[index % len(CHART_COLORS)],
            )
        )
    if other:
        points = [
            (moment, other.get(moment, 0) * 8.0 / bucket_seconds) for moment in buckets
        ]
        series.append(
            ChartSeries(
                name="Другие",
                points=points,
                color=CHART_COLORS[len(series) % len(CHART_COLORS)],
            )
        )
    flow_chart = line_chart(
        series,
        empty_text="Потоков за выбранный период нет. Настройте экспорт NetFlow/IPFIX на роутере.",
    )

    source_rows = [
        {
            **row,
            "bytes_text": format_bytes(row["bytes"]),
            "packets_text": format_number(row["packets"]),
            "flows_text": format_number(row["flows"]),
        }
        for row in sources
    ]
    destination_rows = [
        {
            **row,
            "bytes_text": format_bytes(row["bytes"]),
            "packets_text": format_number(row["packets"]),
            "flows_text": format_number(row["flows"]),
        }
        for row in destinations
    ]
    source_chart = bar_chart(
        [
            (row["ip"], row["bytes"], format_bytes(row["bytes"]))
            for row in source_rows
        ],
        empty_text="Пока нет данных об источниках",
    )
    destination_chart = bar_chart(
        [
            (row["ip"], row["bytes"], format_bytes(row["bytes"]))
            for row in destination_rows
        ],
        empty_text="Пока нет данных о назначениях",
        color=CHART_COLORS[1],
    )
    protocol_chart = bar_chart(
        [
            (
                row["name"],
                row["bytes"],
                f"{format_bytes(row['bytes'])} · {row['share_pct']:.1f}%",
            )
            for row in protocol_rows[:12]
        ],
        empty_text="Пока нет данных по протоколам",
        color=CHART_COLORS[2],
    )
    port_chart = bar_chart(
        [
            (
                f"{row['dst_port'] if row['dst_port'] is not None else '—'}/{row['protocol_name']}",
                row["bytes"],
                format_bytes(row["bytes"]),
            )
            for row in ports
        ],
        empty_text="Пока нет данных по портам",
        color=CHART_COLORS[4],
    )

    conversation_rows = [
        {
            **row,
            "bytes_text": format_bytes(row["bytes"]),
            "packets_text": format_number(row["packets"]),
            "flows_text": format_number(row["flows"]),
        }
        for row in conversations
    ]
    port_rows = [
        {
            **row,
            "bytes_text": format_bytes(row["bytes"]),
            "packets_text": format_number(row["packets"]),
        }
        for row in ports
    ]
    exporter_rows = [_exporter_row(item) for item in exporters]

    return {
        "period": period,
        "period_label": period_label,
        "periods": period_options(period),
        "since": since,
        "bucket_seconds": bucket_seconds,
        "filters": filters,
        "has_filters": has_filters,
        "has_period_data": has_period_data,
        "service_options": service_options,
        "summary": {
            "bytes_text": format_bytes(summary["bytes"]),
            "packets_text": format_number(summary["packets"]),
            "flows_text": format_number(summary["flows"]),
            "sources": format_number(summary["sources"]),
            "destinations": format_number(summary["destinations"]),
            "protocols": format_number(summary["protocols"]),
            "exporters": format_number(summary["exporters"]),
        },
        "has_data": has_data,
        "flow_chart": flow_chart,
        "service_chart": service_chart,
        "service_rows": service_rows,
        "protocol_chart": protocol_chart,
        "protocol_rows": protocol_rows,
        "source_chart": source_chart,
        "source_rows": source_rows,
        "destination_chart": destination_chart,
        "destination_rows": destination_rows,
        "port_chart": port_chart,
        "port_rows": port_rows,
        "conversation_rows": conversation_rows,
        "exporters": exporter_rows,
        "exporters_limited": len(exporter_rows) >= 500,
        "flow_port": flow_port,
    }


def _exporter_row(item: FlowExporterStatus) -> dict[str, Any]:
    return {
        "exporter": item.exporter,
        "exporter_id": item.exporter_id,
        "protocol_label": {
            5: "NetFlow v5",
            9: "NetFlow v9",
            10: "IPFIX",
        }.get(item.protocol_version or 0, "flow"),
        "first_seen_at": item.first_seen_at,
        "last_seen_at": item.last_seen_at,
        "packets_text": format_number(item.packets_received),
        "flows_text": format_number(item.flows_received),
        "errors_text": format_number(item.parse_errors),
        "dropped_text": format_number(item.dropped_packets + item.dropped_records),
        "last_error": item.last_error,
    }


async def build_traffic_context(
    repository: Repository,
    interface_id_raw: str | None,
    period_raw: str | None,
) -> dict[str, Any]:
    period, period_label, seconds = parse_period(period_raw)
    now = datetime.now(timezone.utc)
    since = now - timedelta(seconds=seconds)
    interfaces = await repository.get_traffic_interfaces()

    selected_id: int | None = None
    if interface_id_raw:
        try:
            parsed = int(interface_id_raw)
        except ValueError:
            parsed = None
        if parsed is not None and any(item["id"] == parsed for item in interfaces):
            selected_id = parsed
    if selected_id is None and interfaces:
        selected_id = int(interfaces[0]["id"])
    selected = next((item for item in interfaces if item["id"] == selected_id), None)

    chart = line_chart([])
    summary: dict[str, Any] | None = None
    points_count = 0
    hourly = seconds > 86400
    if selected is not None:
        points = await repository.get_interface_traffic(
            selected["id"], since, hourly=hourly, until=now
        )
        points_count = len(points)
        in_points = [(item["time"], item["in_bps"]) for item in points]
        out_points = [(item["time"], item["out_bps"]) for item in points]
        in_points = downsample(in_points)
        out_points = downsample(out_points)
        chart = line_chart(
            [
                ChartSeries("Входящий", in_points, CHART_COLORS[0]),
                ChartSeries("Исходящий", out_points, CHART_COLORS[1]),
            ],
            empty_text="Замеров за выбранный период нет. Дождитесь двух циклов опроса.",
        )
        if points:
            in_values = [item["in_bps"] for item in points if item["in_bps"] is not None]
            out_values = [item["out_bps"] for item in points if item["out_bps"] is not None]
            latest = points[-1]
            max_in = max((item["max_in_bps"] for item in points if item["max_in_bps"] is not None), default=None)
            max_out = max((item["max_out_bps"] for item in points if item["max_out_bps"] is not None), default=None)
            summary = {
                "latest_in": format_bits(latest.get("in_bps")),
                "latest_out": format_bits(latest.get("out_bps")),
                "avg_in": format_bits(sum(in_values) / len(in_values)) if in_values else "—",
                "avg_out": format_bits(sum(out_values) / len(out_values)) if out_values else "—",
                "max_in": format_bits(max_in),
                "max_out": format_bits(max_out),
                "latest_util_in": format_percent(latest.get("util_in_pct")),
                "latest_util_out": format_percent(latest.get("util_out_pct")),
                "errors": format_number(sum(item["errors"] for item in points)),
                "discards": format_number(sum(item["discards"] for item in points)),
                "latest_time": latest["time"],
            }

    selected_interfaces = []
    for item in interfaces:
        label = f"{item['device_name']} · {item['name']}"
        if item.get("alias"):
            label += f" ({item['alias']})"
        selected_interfaces.append({**item, "label": label})

    return {
        "period": period,
        "period_label": period_label,
        "periods": period_options(period),
        "since": since,
        "hourly": hourly,
        "interfaces": selected_interfaces,
        "selected": selected,
        "selected_id": selected_id,
        "chart": chart,
        "summary": summary,
        "points_count": points_count,
    }
