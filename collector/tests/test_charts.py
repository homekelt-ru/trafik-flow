from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from trafik_flow.admin.dashboard import build_flow_context, build_traffic_context
from trafik_flow.charts import (
    ChartSeries,
    bar_chart,
    downsample,
    format_bits,
    format_bytes,
    format_number,
    format_percent,
    line_chart,
)
from trafik_flow.flows import FlowExporterStatus

T0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)


def test_format_helpers() -> None:
    assert format_bytes(0) == "0 Б"
    assert format_bytes(1536) == "1.5 КиБ"
    assert format_bytes(None) == "—"
    assert format_bits(0) == "0 бит/с"
    assert format_bits(1_500_000) == "1.5 Мбит/с"
    assert format_number(1234567) == "1\u00a0234\u00a0567"
    assert format_percent(12.34) == "12.3%"
    assert format_percent(None) == "—"


def test_line_chart_renders_svg_and_escapes_labels() -> None:
    points = [(T0 + timedelta(minutes=i), 1000.0 * (i + 1)) for i in range(5)]
    chart = line_chart(
        [
            ChartSeries("TCP <script>", points, "#1f5fa8"),
            ChartSeries("UDP", [(moment, 500.0) for moment, _ in points], "#0e7c5b"),
        ]
    )
    text = str(chart)
    assert "<svg" in text and "path" in text
    assert "&lt;script&gt;" in text
    assert "<script>" not in text
    assert "style=" not in text
    assert "TCP" in text and "UDP" in text
    assert "UTC" in text
    assert "Нет данных" in str(line_chart([]))
    assert text.count("UTC") == 1
    assert " UTC</text>" in text
    single = str(line_chart([ChartSeries("one", [(T0, 123.0)])]))
    assert "<circle" in single and "<path" not in single


def test_bar_chart_and_downsample() -> None:
    chart = str(
        bar_chart(
            [("10.0.0.1 <b>", 100, "100 Б"), ("10.0.0.2", 50, "50 Б")],
            empty_text="пусто",
        )
    )
    assert "<svg" in chart
    assert "&lt;b&gt;" in chart
    assert "<b>" not in chart
    assert "style=" not in chart
    assert "пусто" in str(bar_chart([], empty_text="пусто"))
    long_chart = str(
        bar_chart([("SIP-" + "x" * 20000, 1, "1 Б")], width=480)
    )
    assert "…" in long_chart
    assert len(long_chart) < 2000
    points = [(T0 + timedelta(seconds=i), float(i)) for i in range(100)]
    reduced = downsample(points, max_points=10)
    assert len(reduced) == 10
    assert reduced[0][0] == T0


class _FakeFlowRepo:
    async def get_flow_summary(
        self,
        since: datetime,
        *,
        until: datetime | None = None,
        **filters: Any,
    ) -> dict[str, int]:
        return {
            "bytes": 2048,
            "packets": 20,
            "flows": 3,
            "sources": 2,
            "destinations": 2,
            "protocols": 2,
            "exporters": 1,
        }

    async def get_flow_timeseries(
        self,
        since: datetime,
        bucket_seconds: int,
        *,
        until: datetime | None = None,
        **filters: Any,
    ) -> list[dict[str, Any]]:
        # Есть пропуск во второй корзине — график должен достроить нулевую точку.
        now = datetime.now(timezone.utc)
        base = (now - timedelta(minutes=5)).replace(second=0, microsecond=0)
        return [
            {"time": base, "protocol": 6, "bytes": 1024, "packets": 10},
            {"time": base, "protocol": 17, "bytes": 512, "packets": 5},
            {
                "time": base + timedelta(minutes=2),
                "protocol": 6,
                "bytes": 512,
                "packets": 5,
            },
        ]

    async def get_flow_protocols(
        self,
        since: datetime,
        *,
        until: datetime | None = None,
        **filters: Any,
    ) -> list[dict[str, Any]]:
        return [
            {
                "protocol": 6,
                "name": "TCP",
                "bytes": 1536,
                "packets": 15,
                "flows": 2,
                "sources": 1,
                "destinations": 2,
            },
            {
                "protocol": 17,
                "name": "UDP",
                "bytes": 512,
                "packets": 5,
                "flows": 1,
                "sources": 1,
                "destinations": 1,
            },
            {
                "protocol": 99,
                "name": "proto-99",
                "bytes": 1,
                "packets": 1,
                "flows": 1,
                "sources": 1,
                "destinations": 1,
            },
        ]

    async def get_flow_services(
        self,
        since: datetime,
        *,
        until: datetime | None = None,
        limit: int = 50,
        **filters: Any,
    ) -> list[dict[str, Any]]:
        return [
            {
                "name": "HTTPS",
                "bytes": 1536,
                "packets": 15,
                "flows": 2,
                "sources": 1,
                "destinations": 2,
            },
            {
                "name": "SIP",
                "bytes": 512,
                "packets": 5,
                "flows": 1,
                "sources": 1,
                "destinations": 1,
            },
        ]

    async def get_flow_service_options(
        self,
        since: datetime,
        *,
        until: datetime | None = None,
        **filters: Any,
    ) -> list[str]:
        return ["HTTPS", "SIP", "Другое (TCP)"]

    async def get_top_flow_sources(
        self,
        since: datetime,
        limit: int = 15,
        *,
        until: datetime | None = None,
        **filters: Any,
    ) -> list[dict[str, Any]]:
        return [{"ip": "10.0.0.1", "bytes": 2048, "packets": 20, "flows": 3, "destinations": 2}]

    async def get_top_flow_destinations(
        self,
        since: datetime,
        limit: int = 15,
        *,
        until: datetime | None = None,
        **filters: Any,
    ) -> list[dict[str, Any]]:
        return [{"ip": "10.0.0.2", "bytes": 2048, "packets": 20, "flows": 3, "sources": 1}]

    async def get_top_flow_conversations(
        self,
        since: datetime,
        limit: int = 50,
        *,
        until: datetime | None = None,
        **filters: Any,
    ) -> list[dict[str, Any]]:
        return [
            {
                "src_ip": "10.0.0.1",
                "dst_ip": "10.0.0.2",
                "protocol": 6,
                "protocol_name": "TCP",
                "service": "HTTPS",
                "src_port": 12345,
                "dst_port": 443,
                "bytes": 2048,
                "packets": 20,
                "flows": 3,
            }
        ]

    async def get_top_flow_ports(
        self,
        since: datetime,
        limit: int = 20,
        *,
        until: datetime | None = None,
        **filters: Any,
    ) -> list[dict[str, Any]]:
        return [
            {
                "dst_port": 443,
                "protocol": 6,
                "protocol_name": "TCP",
                "service": "HTTPS",
                "bytes": 2048,
                "packets": 20,
                "sources": 1,
            }
        ]

    async def list_flow_exporters(self) -> list[FlowExporterStatus]:
        return [
            FlowExporterStatus(
                exporter="192.0.2.1",
                exporter_id=42,
                protocol_version=9,
                first_seen_at=T0,
                last_seen_at=T0,
                packets_received=10,
                flows_received=20,
                parse_errors=0,
                dropped_packets=0,
                dropped_records=0,
                last_error=None,
            )
        ]


async def test_build_flow_context() -> None:
    context = await build_flow_context(_FakeFlowRepo(), "1h", flow_port="2055")  # type: ignore[arg-type]
    assert context["period"] == "1h"
    assert context["has_data"] is True
    assert context["summary"]["bytes_text"] == "2.0 КиБ"
    assert context["protocol_rows"][0]["name"] == "TCP"
    assert context["protocol_rows"][0]["share_pct"] == 75.0
    assert context["service_rows"][0]["name"] == "HTTPS"
    assert context["service_rows"][0]["share_pct"] == 75.0
    assert "HTTPS" in str(context["service_chart"])
    assert "SIP" in context["service_options"]
    assert "TCP" not in context["service_options"]
    assert "UDP" not in context["service_options"]
    assert "proto-99" in context["service_options"]
    assert context["filters"] == {"src_ip": "", "dst_ip": "", "service": ""}
    assert context["has_filters"] is False
    flow_chart = str(context["flow_chart"])
    assert "TCP" in flow_chart
    # Пропущенные 5-минутные корзины заполнены нулём: путь содержит все точки
    # часового периода, а не только две присутствующие.
    assert flow_chart.count(" L ") >= 20
    assert "<svg" in str(context["source_chart"])
    assert context["exporters"][0]["protocol_label"] == "NetFlow v9"
    assert context["conversation_rows"][0]["dst_port"] == 443
    assert context["conversation_rows"][0]["service"] == "HTTPS"
    assert context["port_rows"][0]["service"] == "HTTPS"

    filtered = await build_flow_context(
        _FakeFlowRepo(),  # type: ignore[arg-type]
        "1h",
        flow_port="2055",
        src_ip=" 10.0.0. ",
        dst_ip="10.0.0.2",
        service="IMAP",
    )
    assert filtered["filters"] == {
        "src_ip": "10.0.0.",
        "dst_ip": "10.0.0.2",
        "service": "IMAP",
    }
    assert filtered["has_filters"] is True
    assert "IMAP" in filtered["service_options"]

    # С IP-фильтром график использует гранулярность pairs-агрегата.
    filtered_6h = await build_flow_context(
        _FakeFlowRepo(),  # type: ignore[arg-type]
        "6h",
        flow_port="2055",
        src_ip="10.0.0.1",
    )
    assert filtered_6h["bucket_seconds"] == 3600
    assert filtered_6h["since"].minute == 0
    assert filtered_6h["since"].second == 0
    filtered_30d = await build_flow_context(
        _FakeFlowRepo(),  # type: ignore[arg-type]
        "30d",
        flow_port="2055",
        src_ip="10.0.0.1",
    )
    assert filtered_30d["bucket_seconds"] == 86400
    assert filtered_30d["since"].hour == 0


class _FakeTrafficRepo:
    async def get_traffic_interfaces(self) -> list[dict[str, Any]]:
        return [
            {
                "id": 1,
                "device_id": 1,
                "device_name": "r1",
                "if_index": 1,
                "name": "ether1",
                "description": "uplink",
                "alias": "to-core",
                "speed_bps": 1_000_000_000,
                "oper_status": 1,
            }
        ]

    async def get_interface_traffic(
        self,
        interface_id: int,
        since: datetime,
        *,
        hourly: bool = False,
        until: datetime | None = None,
    ) -> list[dict[str, Any]]:
        return [
            {
                "time": T0,
                "in_bps": 1000.0,
                "out_bps": 500.0,
                "max_in_bps": 1000.0,
                "max_out_bps": 500.0,
                "util_in_pct": 0.0001,
                "util_out_pct": 0.00005,
                "errors": 1,
                "discards": 0,
                "oper_status": 1,
            },
            {
                "time": T0 + timedelta(seconds=60),
                "in_bps": 3000.0,
                "out_bps": 1500.0,
                "max_in_bps": 3000.0,
                "max_out_bps": 1500.0,
                "util_in_pct": 0.0003,
                "util_out_pct": 0.00015,
                "errors": 2,
                "discards": 1,
                "oper_status": 1,
            },
        ]


class _ZeroBytesFlowRepo(_FakeFlowRepo):
    async def get_flow_summary(
        self,
        since: datetime,
        *,
        until: datetime | None = None,
        **filters: Any,
    ) -> dict[str, int]:
        return {
            "bytes": 0,
            "packets": 5,
            "flows": 1,
            "sources": 1,
            "destinations": 1,
            "protocols": 1,
            "exporters": 1,
        }

    async def get_flow_timeseries(
        self,
        since: datetime,
        bucket_seconds: int,
        *,
        until: datetime | None = None,
        **filters: Any,
    ) -> list[dict[str, Any]]:
        return [{"time": datetime.now(timezone.utc), "protocol": 6, "bytes": 0, "packets": 5}]

    async def get_flow_protocols(
        self,
        since: datetime,
        *,
        until: datetime | None = None,
        **filters: Any,
    ) -> list[dict[str, Any]]:
        return [
            {
                "protocol": 6,
                "name": "TCP",
                "bytes": 0,
                "packets": 5,
                "flows": 1,
                "sources": 1,
                "destinations": 1,
            }
        ]

    async def get_top_flow_sources(
        self,
        since: datetime,
        limit: int = 15,
        *,
        until: datetime | None = None,
        **filters: Any,
    ) -> list[dict[str, Any]]:
        return [{"ip": "10.0.0.1", "bytes": 0, "packets": 5, "flows": 1, "destinations": 1}]

    async def get_top_flow_destinations(
        self,
        since: datetime,
        limit: int = 15,
        *,
        until: datetime | None = None,
        **filters: Any,
    ) -> list[dict[str, Any]]:
        return [{"ip": "10.0.0.2", "bytes": 0, "packets": 5, "flows": 1, "sources": 1}]


async def test_flow_context_has_data_with_zero_bytes() -> None:
    context = await build_flow_context(_ZeroBytesFlowRepo(), "1h", flow_port="2055")  # type: ignore[arg-type]
    assert context["has_data"] is True
    assert context["summary"]["bytes_text"] == "0 Б"
    assert context["summary"]["flows_text"] == "1"


async def test_build_traffic_context() -> None:
    context = await build_traffic_context(_FakeTrafficRepo(), None, "1h")  # type: ignore[arg-type]
    assert context["selected"]["name"] == "ether1"
    assert context["summary"]["latest_in"] == "3.0 Кбит/с"
    assert context["summary"]["avg_out"] == "1.0 Кбит/с"
    assert context["summary"]["errors"] == "3"
    assert "Входящий" in str(context["chart"])
    assert "Исходящий" in str(context["chart"])

    empty = await build_traffic_context(_FakeTrafficRepo(), None, "7d")  # type: ignore[arg-type]
    assert empty["hourly"] is True
    assert empty["points_count"] == 2
