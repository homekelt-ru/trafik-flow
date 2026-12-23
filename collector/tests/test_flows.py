from __future__ import annotations

import asyncio
import socket
import struct
from datetime import datetime, timedelta, timezone

import pytest
from support import InMemoryRepository, make_cipher

from trafik_flow.config import ConfigError, FlowSettings
from trafik_flow.flow_receiver import FlowReceiver
from trafik_flow.flows import FlowDecoder, FlowParseError, protocol_name

T0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
EXPORT_TIME = datetime(2027, 1, 15, 8, 0, 0, tzinfo=timezone.utc)


def _v9_packet(
    *,
    template_fields: list[tuple[int, int]],
    records: list[dict[int, bytes]],
    template_id: int = 256,
    source_id: int = 42,
    sys_uptime: int = 100_000,
    unix_secs: int = 1_800_000_000,
    include_template: bool = True,
) -> bytes:
    header = struct.pack(
        "!HHIIII", 9, len(records) or 1, sys_uptime, unix_secs, 1, source_id
    )
    parts = [header]
    if include_template:
        template_body = struct.pack("!HH", template_id, len(template_fields))
        for field_type, length in template_fields:
            template_body += struct.pack("!HH", field_type, length)
        parts.append(struct.pack("!HH", 0, 4 + len(template_body)) + template_body)
    if records:
        data_body = bytearray()
        for record in records:
            for field_type, length in template_fields:
                raw = record.get(field_type, b"\x00" * length)
                assert len(raw) == length
                data_body.extend(raw)
        while len(data_body) % 4:
            data_body.append(0)
        parts.append(struct.pack("!HH", template_id, 4 + len(data_body)) + bytes(data_body))
    return b"".join(parts)


def _ipfix_packet(
    *,
    template_fields: list[tuple[int, int, bool]],
    records: list[dict[int, bytes]],
    template_id: int = 256,
    domain_id: int = 7,
    export_time: int = 1_800_000_000,
) -> bytes:
    template_body = struct.pack("!HH", template_id, len(template_fields))
    for ie, length, enterprise in template_fields:
        raw_id = ie | (0x8000 if enterprise else 0)
        template_body += struct.pack("!HH", raw_id, length)
        if enterprise:
            template_body += struct.pack("!I", 12345)
    while len(template_body) % 4:
        template_body += b"\x00"
    template_set = struct.pack("!HH", 2, 4 + len(template_body)) + template_body

    data_body = bytearray()
    for record in records:
        for ie, length, enterprise in template_fields:
            raw = record.get((ie, enterprise), record.get(ie, b""))
            if length == 0xFFFF:
                if len(raw) < 255:
                    data_body.append(len(raw))
                else:
                    data_body.append(255)
                    data_body.extend(len(raw).to_bytes(2, "big"))
            data_body.extend(raw)
    while len(data_body) % 4:
        data_body.append(0)
    data_set = struct.pack("!HH", template_id, 4 + len(data_body)) + bytes(data_body)
    message_length = 16 + len(template_set) + len(data_set)
    header = struct.pack("!HHIII", 10, message_length, export_time, 1, domain_id)
    return header + template_set + data_set


def _v5_packet(*, src: bytes, dst: bytes, octets: int, packets: int) -> bytes:
    header = struct.pack(
        "!HHIIIIBBH",
        5,
        1,
        10_000,
        1_800_000_000,
        0,
        1,
        0,
        0,
        0,
    )
    record = struct.pack(
        "!4s4s4sHHIIIIHHBBBBHHBBH",
        src,
        dst,
        b"\x00\x00\x00\x00",
        3,
        4,
        packets,
        octets,
        9_000,
        9_500,
        12345,
        443,
        0,
        0x18,
        6,
        0,
        0,
        0,
        0,
        0,
        0,
    )
    return header + record


def test_protocol_names() -> None:
    assert protocol_name(6) == "TCP"
    assert protocol_name(17) == "UDP"
    assert protocol_name(58) == "ICMPv6"
    assert protocol_name(253) == "proto-253"


def test_netflow_v9_template_and_data_across_datagrams() -> None:
    decoder = FlowDecoder()
    fields = [
        (1, 4),
        (2, 4),
        (4, 1),
        (7, 2),
        (8, 4),
        (10, 2),
        (11, 2),
        (12, 4),
        (14, 2),
        (21, 4),
        (22, 4),
    ]
    template = _v9_packet(template_fields=fields, records=[], include_template=True)
    decoded_template = decoder.decode_datagram(template, "192.0.2.1")
    assert decoded_template.version == 9
    assert decoded_template.exporter == "192.0.2.1"
    assert decoded_template.exporter_id == 42
    assert decoded_template.records == ()
    assert decoded_template.templates_defined == 1

    data = _v9_packet(
        template_fields=fields,
        records=[
            {
                1: (1500).to_bytes(4, "big"),
                2: (3).to_bytes(4, "big"),
                4: b"\x06",
                7: (12345).to_bytes(2, "big"),
                8: bytes([192, 0, 2, 10]),
                10: (3).to_bytes(2, "big"),
                11: (443).to_bytes(2, "big"),
                12: bytes([198, 51, 100, 20]),
                14: (4).to_bytes(2, "big"),
                21: (99_000).to_bytes(4, "big"),
                22: (98_000).to_bytes(4, "big"),
            }
        ],
        include_template=False,
    )
    decoded = decoder.decode_datagram(data, "192.0.2.1")
    assert len(decoded.records) == 1
    record = decoded.records[0]
    assert record.exporter == "192.0.2.1"
    assert record.exporter_id == 42
    assert record.src_ip == "192.0.2.10"
    assert record.dst_ip == "198.51.100.20"
    assert record.protocol == 6
    assert record.src_port == 12345
    assert record.dst_port == 443
    assert record.input_if == 3
    assert record.output_if == 4
    assert record.bytes == 1500
    assert record.packets == 3
    assert record.timestamp == EXPORT_TIME - timedelta(seconds=1)


def test_netflow_v9_reference_datagram_without_template_cache() -> None:
    """Независимая эталонная датаграмма: заголовок RFC 3954 — ровно 20 байт.

    Байты собраны вручную, без тестового конструктора, чтобы ошибка в
    структуре заголовка не воспроизводилась в тесте.
    """
    # Header: version=9, count=2, sysUpTime=1000, unixSecs=1700000000,
    # sequence=7, sourceId=5 (0x0005).
    header = bytes.fromhex("0009 0002 000003e8 6553f100 00000007 00000005".replace(" ", ""))
    assert len(header) == 20
    # Template FlowSet: set_id=0, length=4+4+5*4=28; template_id=256,
    # fields: IN_BYTES(1,4), IN_PKTS(2,4), PROTOCOL(4,1), IPV4_SRC(8,4), IPV4_DST(12,4).
    template = bytes.fromhex(
        "0000 001c 0100 0005 0001 0004 0002 0004 0004 0001 0008 0004 000c 0004".replace(" ", "")
    )
    # Data FlowSet: set_id=256, length=4+17+3 padding=24; 3 bytes padding.
    # bytes=0x64 (100), packets=0x0a (10), proto=6, src=10.1.2.3, dst=10.4.5.6.
    data = bytes.fromhex(
        "0100 0018 00000064 0000000a 06 0a010203 0a040506 000000".replace(" ", "")
    )
    decoded = FlowDecoder().decode_datagram(header + template + data, "192.0.2.99")
    assert decoded.exporter_id == 5
    assert decoded.exported_at == datetime.fromtimestamp(1_700_000_000, tz=timezone.utc)
    assert len(decoded.records) == 1
    record = decoded.records[0]
    assert (record.src_ip, record.dst_ip, record.protocol) == ("10.1.2.3", "10.4.5.6", 6)
    assert (record.bytes, record.packets) == (100, 10)


def test_netflow_v9_combined_packet_ipv6_and_unknown_template() -> None:
    decoder = FlowDecoder()
    fields = [(1, 4), (2, 4), (4, 1), (27, 16), (28, 16)]
    src6 = bytes.fromhex("20010db8000000000000000000000001")
    dst6 = bytes.fromhex("20010db8000000000000000000000002")
    packet = _v9_packet(
        template_fields=fields,
        records=[
            {
                1: (64).to_bytes(4, "big"),
                2: (1).to_bytes(4, "big"),
                4: b"\x11",
                27: src6,
                28: dst6,
            }
        ],
    )
    decoded = decoder.decode_datagram(packet, "2001:db8::1")
    assert len(decoded.records) == 1
    record = decoded.records[0]
    assert record.src_ip == "2001:db8::1"
    assert record.dst_ip == "2001:db8::2"
    assert record.protocol == 17
    assert record.exporter == "2001:db8::1"

    # Данные без предварительно полученного шаблона пропускаются без ошибки.
    data_only = _v9_packet(
        template_fields=fields,
        records=[{1: (64).to_bytes(4, "big"), 2: (1).to_bytes(4, "big"), 4: b"\x11", 27: src6, 28: dst6}],
        template_id=999,
        include_template=False,
    )
    assert decoder.decode_datagram(data_only, "198.51.100.1").records == ()


def test_netflow_v9_template_expiry_and_errors() -> None:
    now = [0.0]
    decoder = FlowDecoder(template_ttl_seconds=10, clock=lambda: now[0])
    fields = [(1, 4), (2, 4), (4, 1), (8, 4), (12, 4)]
    record = {
        1: (10).to_bytes(4, "big"),
        2: (1).to_bytes(4, "big"),
        4: b"\x06",
        8: bytes([10, 0, 0, 1]),
        12: bytes([10, 0, 0, 2]),
    }
    decoder.decode_datagram(_v9_packet(template_fields=fields, records=[]), "192.0.2.1")
    now[0] = 11.0
    expired = decoder.decode_datagram(
        _v9_packet(template_fields=fields, records=[record], include_template=False),
        "192.0.2.1",
    )
    assert expired.records == ()

    with pytest.raises(FlowParseError, match="слишком короткая"):
        decoder.decode_datagram(b"\x00", "192.0.2.1")
    with pytest.raises(FlowParseError, match="неподдерживаемая версия"):
        decoder.decode_datagram(struct.pack("!H", 7) + b"\x00" * 30, "192.0.2.1")
    with pytest.raises(FlowParseError, match="обрезана"):
        decoder.decode_datagram(struct.pack("!HHIIIIBBH", 5, 1, 0, 0, 0, 0, 0, 0, 0) + b"\x00" * 10, "192.0.2.1")
    with pytest.raises(FlowParseError, match="адрес экспортёра"):
        decoder.decode_datagram(_v5_packet(src=b"\x01\x02\x03\x04", dst=b"\x05\x06\x07\x08", octets=1, packets=1), "bad-ip")


def test_netflow_v5() -> None:
    decoder = FlowDecoder()
    packet = _v5_packet(
        src=bytes([192, 0, 2, 5]),
        dst=bytes([203, 0, 113, 9]),
        octets=4321,
        packets=7,
    )
    decoded = decoder.decode_datagram(packet, "192.0.2.1")
    assert decoded.version == 5
    assert len(decoded.records) == 1
    record = decoded.records[0]
    assert record.src_ip == "192.0.2.5"
    assert record.dst_ip == "203.0.113.9"
    assert record.bytes == 4321
    assert record.packets == 7
    assert record.protocol == 6
    assert record.src_port == 12345
    assert record.dst_port == 443
    assert record.timestamp == EXPORT_TIME - timedelta(milliseconds=500)


def test_ipfix_ipv4_variable_length_and_timestamps() -> None:
    decoder = FlowDecoder()
    fields = [
        (1, 8, False),
        (2, 8, False),
        (4, 1, False),
        (7, 2, False),
        (8, 0xFFFF, False),
        (11, 2, False),
        (12, 4, False),
        (10, 4, False),
        (14, 4, False),
        (152, 8, False),
        (153, 8, False),
        (61, 1, False),
    ]
    end_ms = int(datetime(2027, 1, 15, 9, 0, 0, tzinfo=timezone.utc).timestamp() * 1000)
    start_ms = end_ms - 5000
    packet = _ipfix_packet(
        template_fields=fields,
        records=[
            {
                1: (9000).to_bytes(8, "big"),
                2: (12).to_bytes(8, "big"),
                4: b"\x06",
                7: (55555).to_bytes(2, "big"),
                8: bytes([192, 0, 2, 7]),
                11: (443).to_bytes(2, "big"),
                12: bytes([198, 51, 100, 8]),
                10: (11).to_bytes(4, "big"),
                14: (12).to_bytes(4, "big"),
                152: start_ms.to_bytes(8, "big"),
                153: end_ms.to_bytes(8, "big"),
                61: b"\x01",
            }
        ],
        domain_id=77,
    )
    decoded = decoder.decode_datagram(packet, "192.0.2.50")
    assert decoded.version == 10
    assert decoded.exporter_id == 77
    assert len(decoded.records) == 1
    record = decoded.records[0]
    assert record.src_ip == "192.0.2.7"
    assert record.dst_ip == "198.51.100.8"
    assert record.protocol == 6
    assert record.src_port == 55555
    assert record.dst_port == 443
    assert record.input_if == 11
    assert record.output_if == 12
    assert record.bytes == 9000
    assert record.packets == 12
    assert record.direction == 1
    assert record.timestamp == datetime(2027, 1, 15, 9, 0, 0, tzinfo=timezone.utc)

    # IPv6 + enterprise-поле: парсер корректно пропускает IEEE-номер предприятия.
    fields6 = [(1, 4, False), (2, 4, False), (4, 1, False), (27, 16, False), (28, 16, False), (82, 4, True)]
    packet6 = _ipfix_packet(
        template_fields=fields6,
        records=[
            {
                1: (100).to_bytes(4, "big"),
                2: (1).to_bytes(4, "big"),
                4: b"\x11",
                27: bytes.fromhex("20010db8000000000000000000000003"),
                28: bytes.fromhex("20010db8000000000000000000000004"),
                82: b"\x00\x00\x00\x01",
            }
        ],
    )
    decoded6 = decoder.decode_datagram(packet6, "192.0.2.50")
    assert decoded6.records[0].src_ip == "2001:db8::3"
    assert decoded6.records[0].dst_ip == "2001:db8::4"

    with pytest.raises(FlowParseError, match="IPFIX"):
        decoder.decode_datagram(struct.pack("!HHIII", 10, 20, 1, 1, 1) + b"\x00", "192.0.2.50")


def test_netflow_v9_skips_invalid_record_and_keeps_valid() -> None:
    decoder = FlowDecoder()
    fields = [(1, 8), (2, 4), (4, 1), (7, 4), (8, 4), (12, 4)]
    packet = _v9_packet(
        template_fields=fields,
        records=[
            {
                1: (1 << 63).to_bytes(8, "big"),  # больше BIGINT
                2: (1).to_bytes(4, "big"),
                4: b"\x06",
                7: (80).to_bytes(4, "big"),
                8: bytes([10, 0, 0, 1]),
                12: bytes([10, 0, 0, 2]),
            },
            {
                1: (100).to_bytes(8, "big"),
                2: (2).to_bytes(4, "big"),
                4: b"\x11",
                7: (70000).to_bytes(4, "big"),  # порт вне диапазона
                8: bytes([10, 0, 0, 3]),
                12: bytes([10, 0, 0, 4]),
            },
            {
                1: (300).to_bytes(8, "big"),
                2: (3).to_bytes(4, "big"),
                4: b"\x06",
                7: (443).to_bytes(4, "big"),
                8: bytes([10, 0, 0, 5]),
                12: bytes([10, 0, 0, 6]),
            },
        ],
    )
    decoded = decoder.decode_datagram(packet, "192.0.2.1")
    assert len(decoded.records) == 1
    record = decoded.records[0]
    assert record.src_ip == "10.0.0.5"
    assert record.bytes == 300
    assert record.src_port == 443


def test_ipfix_enterprise_fields_do_not_override_standard_ies() -> None:
    decoder = FlowDecoder()
    fields = [
        (1, 4, False),
        (2, 4, False),
        (4, 1, False),
        (8, 4, False),
        (12, 4, False),
        (1, 8, True),
        (8, 4, True),
    ]
    packet = _ipfix_packet(
        template_fields=fields,
        records=[
            {
                (1, False): (100).to_bytes(4, "big"),
                (2, False): (1).to_bytes(4, "big"),
                (4, False): b"\x06",
                (8, False): bytes([10, 0, 0, 1]),
                (12, False): bytes([10, 0, 0, 2]),
                (1, True): (123456789).to_bytes(8, "big"),
                (8, True): bytes([9, 9, 9, 9]),
            }
        ],
    )
    decoded = decoder.decode_datagram(packet, "192.0.2.1")
    assert len(decoded.records) == 1
    record = decoded.records[0]
    assert record.src_ip == "10.0.0.1"
    assert record.dst_ip == "10.0.0.2"
    assert record.bytes == 100


def test_ipfix_total_counters_and_independent_transport_sessions() -> None:
    decoder = FlowDecoder()
    total_fields = [(85, 8, False), (86, 8, False), (4, 1, False), (8, 4, False), (12, 4, False)]
    total_packet = _ipfix_packet(
        template_fields=total_fields,
        records=[
            {
                85: (777).to_bytes(8, "big"),
                86: (11).to_bytes(8, "big"),
                4: b"\x11",
                8: bytes([10, 1, 0, 1]),
                12: bytes([10, 1, 0, 2]),
            }
        ],
    )
    decoded = decoder.decode_datagram(total_packet, "192.0.2.1", exporter_port=5000)
    assert len(decoded.records) == 1
    assert decoded.records[0].bytes == 777
    assert decoded.records[0].packets == 11

    # Две транспортные сессии с одного IP и одинаковыми domain/template ID,
    # но разными UDP-портами, не должны перезаписывать шаблоны друг друга.
    fields_a = [(1, 4, False), (2, 4, False), (4, 1, False), (8, 4, False), (12, 4, False)]
    fields_b = [(1, 4, False), (2, 4, False), (4, 1, False), (27, 16, False), (28, 16, False)]
    template_a = _ipfix_packet(template_fields=fields_a, records=[])
    template_b = _ipfix_packet(template_fields=fields_b, records=[])
    decoder.decode_datagram(template_a, "192.0.2.1", exporter_port=1111)
    decoder.decode_datagram(template_b, "192.0.2.1", exporter_port=2222)

    data_a = _ipfix_packet(
        template_fields=fields_a,
        records=[
            {
                1: (10).to_bytes(4, "big"),
                2: (1).to_bytes(4, "big"),
                4: b"\x06",
                8: bytes([10, 0, 0, 1]),
                12: bytes([10, 0, 0, 2]),
            }
        ],
    )
    data_b = _ipfix_packet(
        template_fields=fields_b,
        records=[
            {
                1: (20).to_bytes(4, "big"),
                2: (2).to_bytes(4, "big"),
                4: b"\x11",
                27: bytes.fromhex("20010db8000000000000000000000001"),
                28: bytes.fromhex("20010db8000000000000000000000002"),
            }
        ],
    )
    # data-пакет содержит свой шаблон; убираем его из проверки кеша: передаём
    # только data-набор из уже собранного пакета.
    def data_only(packet: bytes) -> bytes:
        version, _length, export_time, sequence, domain = struct.unpack_from(
            "!HHIII", packet, 0
        )
        offset = 16
        set_id, set_len = struct.unpack_from("!HH", packet, offset)
        assert set_id == 2
        offset += set_len
        data_body = packet[offset:]
        header = struct.pack(
            "!HHIII", version, 16 + len(data_body), export_time, sequence, domain
        )
        return header + data_body

    assert decoder.decode_datagram(
        data_only(data_a), "192.0.2.1", exporter_port=1111
    ).records[0].src_ip == "10.0.0.1"
    record_b = decoder.decode_datagram(
        data_only(data_b), "192.0.2.1", exporter_port=2222
    ).records[0]
    assert record_b.src_ip == "2001:db8::1"
    # На чужом порту шаблон не должен применяться.
    assert decoder.decode_datagram(
        data_only(data_a), "192.0.2.1", exporter_port=3333
    ).records == ()


def test_decoder_template_cache_is_bounded() -> None:
    decoder = FlowDecoder(max_templates=2)
    fields = [(1, 4), (2, 4), (4, 1), (8, 4), (12, 4)]
    record = {
        1: (10).to_bytes(4, "big"),
        2: (1).to_bytes(4, "big"),
        4: b"\x06",
        8: bytes([10, 0, 0, 1]),
        12: bytes([10, 0, 0, 2]),
    }
    for template_id in (256, 257, 258):
        decoder.decode_datagram(
            _v9_packet(
                template_fields=fields, records=[], template_id=template_id
            ),
            "192.0.2.1",
        )
    # Первый шаблон вытеснен, поэтому данные по нему не разбираются.
    assert (
        decoder.decode_datagram(
            _v9_packet(
                template_fields=fields,
                records=[record],
                template_id=256,
                include_template=False,
            ),
            "192.0.2.1",
        ).records
        == ()
    )
    assert len(
        decoder.decode_datagram(
            _v9_packet(
                template_fields=fields,
                records=[record],
                template_id=258,
                include_template=False,
            ),
            "192.0.2.1",
        ).records
    ) == 1


def test_flow_settings_from_env() -> None:
    settings = FlowSettings.from_env({})
    assert settings.listen_port == 2055
    assert settings.listen_host == "0.0.0.0"
    assert settings.aggregation_seconds == 10
    assert settings.max_exporters == 2048
    assert settings.exporter_retention_days == 30
    custom = FlowSettings.from_env(
        {
            "FLOW_LISTEN_HOST": "127.0.0.1",
            "FLOW_LISTEN_PORT": "3055",
            "FLOW_FLUSH_INTERVAL_SECONDS": "1.5",
            "FLOW_AGGREGATION_SECONDS": "30",
            "FLOW_QUEUE_SIZE": "500",
            "FLOW_MAX_PENDING_RECORDS": "1000",
            "FLOW_TEMPLATE_TTL_SECONDS": "60",
            "FLOW_MAX_EXPORTERS": "10",
            "FLOW_EXPORTER_RETENTION_DAYS": "7",
        }
    )
    assert custom.listen_host == "127.0.0.1"
    assert custom.listen_port == 3055
    assert custom.flush_interval_seconds == 1.5
    assert custom.aggregation_seconds == 30
    assert custom.queue_size == 500
    assert custom.max_pending_records == 1000
    assert custom.template_ttl_seconds == 60
    assert custom.max_exporters == 10
    assert custom.exporter_retention_days == 7
    for env, name in (
        ({"FLOW_LISTEN_PORT": "70000"}, "FLOW_LISTEN_PORT"),
        ({"FLOW_LISTEN_PORT": "abc"}, "FLOW_LISTEN_PORT"),
        ({"FLOW_FLUSH_INTERVAL_SECONDS": "0"}, "FLOW_FLUSH_INTERVAL_SECONDS"),
        ({"FLOW_AGGREGATION_SECONDS": "0"}, "FLOW_AGGREGATION_SECONDS"),
        ({"FLOW_QUEUE_SIZE": "0"}, "FLOW_QUEUE_SIZE"),
    ):
        with pytest.raises(ConfigError, match=name):
            FlowSettings.from_env(env)


async def test_flow_receiver_receives_aggregates_and_reports_errors() -> None:
    repo = InMemoryRepository(make_cipher())
    ticks = iter([T0 + timedelta(seconds=i) for i in range(1000)])
    settings = FlowSettings(
        listen_host="127.0.0.1",
        listen_port=0,
        flush_interval_seconds=0.05,
        aggregation_seconds=10,
    )
    receiver = FlowReceiver(
        settings,
        repo,  # type: ignore[arg-type]
        clock=lambda: next(ticks),
    )
    stop = asyncio.Event()
    task = asyncio.create_task(receiver.run(stop))
    try:
        for _ in range(100):
            if receiver.bound_address is not None:
                break
            await asyncio.sleep(0.01)
        assert receiver.bound_address is not None
        host, port = receiver.bound_address
        assert host == "127.0.0.1" and port > 0

        fields = [(1, 4), (2, 4), (4, 1), (7, 2), (8, 4), (11, 2), (12, 4)]
        record = {
            1: (600).to_bytes(4, "big"),
            2: (2).to_bytes(4, "big"),
            4: b"\x06",
            7: (1234).to_bytes(2, "big"),
            8: bytes([10, 0, 0, 1]),
            11: (80).to_bytes(2, "big"),
            12: bytes([10, 0, 0, 2]),
        }
        packet = _v9_packet(template_fields=fields, records=[record, record])
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setblocking(False)
        loop = asyncio.get_running_loop()
        await loop.sock_sendto(sock, packet, ("127.0.0.1", port))
        await loop.sock_sendto(sock, packet, ("127.0.0.1", port))
        await loop.sock_sendto(sock, b"bad", ("127.0.0.1", port))
        sock.close()

        for _ in range(100):
            if repo.flow_batches:
                break
            await asyncio.sleep(0.02)
        assert repo.flow_batches, "ожидался сброс накопленных потоков в репозиторий"
        flows = [flow for batch in repo.flow_batches for flow in batch[0]]
        total_bytes = sum(flow.bytes for flow in flows)
        total_packets = sum(flow.packets for flow in flows)
        total_flows = sum(flow.flows for flow in flows)
        assert total_bytes == 600 * 4
        assert total_packets == 2 * 4
        assert total_flows == 4
        valid = repo.flow_exporters[("127.0.0.1", 42)]
        assert valid.packets_received == 2
        assert valid.flows_received == 4
        assert valid.protocol_version == 9
        broken = repo.flow_exporters[("127.0.0.1", 0)]
        assert broken.parse_errors >= 1
        assert broken.last_error and "Ошибка разбора" in broken.last_error
    finally:
        stop.set()
        await asyncio.wait_for(task, timeout=3)


async def test_flow_receiver_stop_drains_queue_and_retries_db_error() -> None:
    repo = InMemoryRepository(make_cipher())
    receiver = FlowReceiver(
        FlowSettings(
            listen_host="127.0.0.1",
            listen_port=0,
            flush_interval_seconds=60.0,
        ),
        repo,  # type: ignore[arg-type]
    )
    packet = _v5_packet(
        src=bytes([10, 0, 0, 1]),
        dst=bytes([10, 0, 0, 2]),
        octets=250,
        packets=2,
    )
    receiver._queue.put_nowait((packet, "127.0.0.1", 5000))  # type: ignore[attr-defined]
    repo.save_flow_error = RuntimeError("db temporarily down")
    stop = asyncio.Event()
    stop.set()
    await asyncio.wait_for(receiver.run(stop), timeout=3)
    assert repo.flow_batches == []
    # Данные не потеряны: после восстановления БД их можно сбросить повторно.
    repo.save_flow_error = None
    assert await receiver.flush() is True
    flows = [flow for batch in repo.flow_batches for flow in batch[0]]
    assert sum(flow.bytes for flow in flows) == 250
    assert sum(flow.packets for flow in flows) == 2


async def test_flow_receiver_keeps_buffer_when_db_fails() -> None:
    repo = InMemoryRepository(make_cipher())
    settings = FlowSettings(
        listen_host="127.0.0.1",
        listen_port=0,
        flush_interval_seconds=0.05,
    )
    receiver = FlowReceiver(settings, repo)  # type: ignore[arg-type]
    stop = asyncio.Event()
    task = asyncio.create_task(receiver.run(stop))
    try:
        for _ in range(100):
            if receiver.bound_address is not None:
                break
            await asyncio.sleep(0.01)
        assert receiver.bound_address is not None
        port = receiver.bound_address[1]
        repo.save_flow_error = RuntimeError("db down")
        packet = _v5_packet(
            src=bytes([10, 0, 0, 1]),
            dst=bytes([10, 0, 0, 2]),
            octets=100,
            packets=1,
        )
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setblocking(False)
        loop = asyncio.get_running_loop()
        await loop.sock_sendto(sock, packet, ("127.0.0.1", port))
        await asyncio.sleep(0.15)
        assert repo.flow_batches == []
        repo.save_flow_error = None
        for _ in range(100):
            if repo.flow_batches:
                break
            await asyncio.sleep(0.02)
        assert repo.flow_batches
        flows = [flow for batch in repo.flow_batches for flow in batch[0]]
        assert sum(flow.bytes for flow in flows) == 100
        sock.close()
    finally:
        stop.set()
        await asyncio.wait_for(task, timeout=3)
