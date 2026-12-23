from __future__ import annotations

from typing import Any

import pytest
from pysnmp.hlapi.v3arch.asyncio import (
    USM_AUTH_HMAC96_MD5,
    USM_AUTH_HMAC96_SHA,
    USM_AUTH_HMAC192_SHA256,
    USM_PRIV_CBC56_DES,
    USM_PRIV_CBC168_3DES,
    USM_PRIV_CFB128_AES,
    USM_PRIV_CFB192_AES_BLUMENTHAL,
    USM_PRIV_CFB256_AES_BLUMENTHAL,
    USM_PRIV_NONE,
    CommunityData,
    UsmUserData,
)
from pysnmp.proto.rfc1902 import Counter32, Counter64, Gauge32, Integer, OctetString
from trafik_flow.config import SnmpV2cConfig, SnmpV3Config
from trafik_flow.snmp import (
    ColumnSpec,
    SnmpError,
    build_auth_data,
    build_context_data,
    build_interfaces,
    collect_columns,
    extract_if_index,
)


def make_v3(**kwargs: Any) -> SnmpV3Config:
    data: dict[str, Any] = {
        "version": "v3",
        "username": "monitor",
        "security_level": "authPriv",
        "auth_protocol": "SHA256",
        "auth_password": "auth-pass-123",
        "priv_protocol": "AES256",
        "priv_password": "priv-pass-123",
    }
    data.update(kwargs)
    return SnmpV3Config.model_validate(data)


def test_v2c_auth_data_is_community_v2c() -> None:
    auth = build_auth_data(SnmpV2cConfig(version="v2c", community="public-ro"))
    assert isinstance(auth, CommunityData)
    assert auth.communityName == "public-ro"
    assert auth.message_processing_model == 1


def test_v3_auth_priv_protocol_mapping() -> None:
    auth = build_auth_data(make_v3())
    assert isinstance(auth, UsmUserData)
    assert auth.userName == "monitor"
    assert auth.authentication_key == "auth-pass-123"
    assert auth.privacy_key == "priv-pass-123"
    assert auth.authentication_protocol == USM_AUTH_HMAC192_SHA256
    assert auth.privacy_protocol == USM_PRIV_CFB256_AES_BLUMENTHAL
    assert auth.security_level == "authPriv"


@pytest.mark.parametrize(
    ("protocol", "expected"),
    [
        ("MD5", USM_AUTH_HMAC96_MD5),
        ("SHA", USM_AUTH_HMAC96_SHA),
        ("SHA256", USM_AUTH_HMAC192_SHA256),
    ],
)
def test_v3_auth_no_priv(protocol: str, expected: Any) -> None:
    auth = build_auth_data(
        make_v3(
            security_level="authNoPriv",
            auth_protocol=protocol,
            priv_protocol=None,
            priv_password=None,
        )
    )
    assert auth.authentication_protocol == expected
    assert auth.security_level == "authNoPriv"
    assert auth.privacy_protocol == USM_PRIV_NONE
    assert auth.privacy_key is None


@pytest.mark.parametrize(
    ("protocol", "expected"),
    [
        ("DES", USM_PRIV_CBC56_DES),
        ("3DES", USM_PRIV_CBC168_3DES),
        ("AES128", USM_PRIV_CFB128_AES),
        ("AES192", USM_PRIV_CFB192_AES_BLUMENTHAL),
        ("AES256", USM_PRIV_CFB256_AES_BLUMENTHAL),
    ],
)
def test_v3_privacy_protocol_mapping(protocol: str, expected: Any) -> None:
    auth = build_auth_data(make_v3(priv_protocol=protocol))
    assert auth.privacy_protocol == expected


def test_v3_no_auth_no_priv() -> None:
    auth = build_auth_data(
        make_v3(
            security_level="noAuthNoPriv",
            auth_protocol=None,
            auth_password=None,
            priv_protocol=None,
            priv_password=None,
        )
    )
    assert isinstance(auth, UsmUserData)
    assert auth.userName == "monitor"
    assert auth.security_level == "noAuthNoPriv"
    assert auth.authentication_key is None
    assert auth.privacy_key is None


def test_build_interfaces_with_fallbacks_and_types() -> None:
    columns: dict[str, dict[int, Any]] = {
        # Ключи намеренно в произвольном порядке: результат должен быть отсортирован.
        "if_oper_status": {2: Integer(2), 1: Integer(1), 3: Integer(1)},
        "if_name": {1: OctetString(b"ether1"), 2: OctetString(b"sfp-sfpplus1")},
        "if_alias": {1: OctetString(b"uplink")},
        "if_descr": {
            1: OctetString(b"ether1"),
            2: OctetString(b"sfp-sfpplus1"),
            3: OctetString(b""),
        },
        "if_high_speed": {1: Gauge32(1000), 2: Gauge32(0)},
        "if_speed": {1: Gauge32(1_000_000_000), 2: Gauge32(2_500_000_000), 3: Gauge32(0)},
        "in_octets_32": {1: Counter32(1000), 2: Counter32(2000)},
        "out_octets_32": {1: Counter32(1100)},
        "in_octets_64": {1: Counter64(1234567890123)},
        "out_octets_64": {1: Counter64(9876543210)},
        "in_errors": {1: Counter32(7)},
        "out_errors": {1: Counter32(8)},
        "in_discards": {1: Counter32(9)},
        "out_discards": {1: Counter32(10)},
    }

    interfaces = build_interfaces(columns)
    assert [item.if_index for item in interfaces] == [1, 2, 3]
    first, second, third = interfaces

    assert first.name == "ether1"
    assert first.description == "ether1"
    assert first.alias == "uplink"
    assert first.speed_bps == 1_000_000_000
    assert first.oper_status == 1
    assert first.in_octets_32 == 1000
    assert first.out_octets_32 == 1100
    assert first.in_octets_64 == 1234567890123
    assert first.out_octets_64 == 9876543210
    assert first.in_errors == 7
    assert first.out_errors == 8
    assert first.in_discards == 9
    assert first.out_discards == 10

    assert second.name == "sfp-sfpplus1"
    assert second.alias == ""
    # ifHighSpeed = 0 → используем ifSpeed (2.5 Gbps), а не нулевую скорость.
    assert second.speed_bps == 2_500_000_000
    assert second.oper_status == 2
    assert second.in_octets_64 is None
    assert second.in_errors is None

    # Нет имени и описания — синтетическое имя; нет скорости — None.
    assert third.name == "if3"
    assert third.description == ""
    assert third.speed_bps is None
    assert third.oper_status == 1


def test_build_interfaces_empty() -> None:
    assert build_interfaces({}) == []


def test_build_interfaces_decodes_text_with_replacement() -> None:
    interfaces = build_interfaces(
        {"if_descr": {1: OctetString(b"port-\xff\x00")}, "if_oper_status": {1: Integer(1)}}
    )
    assert interfaces[0].name == "port-\ufffd"
    assert interfaces[0].description == "port-\ufffd"


@pytest.mark.parametrize(
    ("oid", "expected"),
    [
        ((1, 3, 6, 1, 2, 1, 2, 2, 1, 2, 7), 7),
        ((1, 3, 6, 1, 2, 1, 2, 2, 1, 2, 0), 0),
        ((1, 3, 6, 1, 2, 1, 2, 2, 1, 2), None),
        ((1, 3, 6, 1, 2, 1, 2, 2, 1, 2, 7, 1), None),
        ((1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 1, 3), 3),
        ((1, 3, 6, 1, 2, 1, 2, 2, 1, 3, 1), None),
    ],
)
def test_extract_if_index(oid: tuple[int, ...], expected: int | None) -> None:
    base = "1.3.6.1.2.1.2.2.1.2"
    if oid[:10] == (1, 3, 6, 1, 2, 1, 31, 1, 1, 1):
        base = "1.3.6.1.2.1.31.1.1.1.1"
    assert extract_if_index(oid, base) == expected


async def test_collect_columns_optional_failure_becomes_warning() -> None:
    specs = (
        ColumnSpec("required", "1.1", optional=False),
        ColumnSpec("optional", "1.2", optional=True),
        ColumnSpec("other", "1.3", optional=True),
    )
    calls: list[str] = []

    async def fake_walk(
        engine: Any, auth: Any, target: Any, oid: str, context: Any
    ) -> dict[int, Any]:
        calls.append(oid)
        if oid == "1.2":
            raise SnmpError("SNMP: timeout")
        return {1: oid}

    columns, warnings = await collect_columns(None, None, None, specs, walk=fake_walk)  # type: ignore[arg-type]
    assert calls == ["1.1", "1.2", "1.3"]
    assert columns == {"required": {1: "1.1"}, "optional": {}, "other": {1: "1.3"}}
    assert len(warnings) == 1
    assert "optional" in warnings[0] and "timeout" in warnings[0]


def test_v3_context_name_is_passed_to_context_data() -> None:
    context = build_context_data(make_v3(context_name="public"))
    assert vars(context).get("contextName") == "public"
    default_context = build_context_data(make_v3())
    assert not vars(default_context).get("contextName")
    community_context = build_context_data(SnmpV2cConfig(version="v2c", community="c"))
    assert not vars(community_context).get("contextName")


async def test_collect_columns_required_failure_aborts() -> None:
    specs = (
        ColumnSpec("required", "1.1", optional=False),
        ColumnSpec("optional", "1.2", optional=True),
    )

    async def fake_walk(
        engine: Any, auth: Any, target: Any, oid: str, context: Any
    ) -> dict[int, Any]:
        raise SnmpError("SNMP: no response")

    with pytest.raises(SnmpError, match="no response"):
        await collect_columns(None, None, None, specs, walk=fake_walk)  # type: ignore[arg-type]
