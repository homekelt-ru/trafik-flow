"""Общие тестовые помощники: шифрование, in-memory репозиторий, фейки."""

from __future__ import annotations

import inspect
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from trafik_flow.config import DeviceConfig
from trafik_flow.crypto import SecretCipher
from trafik_flow.device_store import (
    DeviceStatus,
    DuplicateDeviceError,
    StoredDevice,
    VersionConflictError,
    config_to_columns,
)
from trafik_flow.flows import FlowExporterDelta, FlowExporterStatus, FlowRecord
from trafik_flow.models import FetchResult

TEST_SECRETS_KEY = "ab" * 32
_BASE_TIME = datetime(2026, 1, 1, 9, 0, 0, tzinfo=timezone.utc)


def make_cipher(key: str = TEST_SECRETS_KEY) -> SecretCipher:
    return SecretCipher(key)


def make_device(name: str = "r1", **kwargs: Any) -> DeviceConfig:
    data: dict[str, Any] = {
        "name": name,
        "host": "192.0.2.1",
        "snmp": {"version": "v2c", "community": "test-community"},
    }
    data.update(kwargs)
    return DeviceConfig.model_validate(data)


def stored_from_config(
    cipher: SecretCipher,
    config: DeviceConfig,
    *,
    device_id: int = 1,
    enabled: bool = True,
    updated_at: datetime | None = None,
) -> StoredDevice:
    columns = config_to_columns(config, cipher)
    return StoredDevice(
        id=device_id,
        name=columns["name"],
        host=columns["host"],
        port=columns["port"],
        enabled=enabled,
        snmp_version=columns["snmp_version"],
        community_enc=columns["community_enc"],
        v3_username=columns["v3_username"],
        v3_context_name=columns["v3_context_name"],
        v3_security_level=columns["v3_security_level"],
        v3_auth_protocol=columns["v3_auth_protocol"],
        v3_auth_password_enc=columns["v3_auth_password_enc"],
        v3_priv_protocol=columns["v3_priv_protocol"],
        v3_priv_password_enc=columns["v3_priv_password_enc"],
        poll_interval_seconds=columns["poll_interval_seconds"],
        timeout_seconds=columns["timeout_seconds"],
        retries=columns["retries"],
        include_patterns=tuple(columns["include_patterns"]),
        exclude_patterns=tuple(columns["exclude_patterns"]),
        updated_at=updated_at or _BASE_TIME,
    )


def make_v3_device(
    cipher: SecretCipher,
    name: str = "cisco",
    *,
    device_id: int = 1,
    updated_at: datetime | None = None,
    enabled: bool = True,
    **snmp_overrides: Any,
) -> StoredDevice:
    snmp: dict[str, Any] = {
        "version": "v3",
        "username": "monitor",
        "security_level": "authPriv",
        "auth_protocol": "SHA256",
        "auth_password": "auth-pass-123",
        "priv_protocol": "AES128",
        "priv_password": "priv-pass-123",
    }
    snmp.update(snmp_overrides)
    config = make_device(name, host="192.0.2.20", snmp=snmp)
    return stored_from_config(
        cipher, config, device_id=device_id, enabled=enabled, updated_at=updated_at
    )


class FakeClock:
    def __init__(self, now: datetime) -> None:
        self.now = now

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now = self.now + timedelta(seconds=seconds)


class FakeSnmp:
    def __init__(
        self,
        handler: Callable[[DeviceConfig, int], FetchResult | Exception]
        | dict[str, list[FetchResult | Exception]],
    ) -> None:
        self.handler = handler
        self.calls: list[tuple[str, float, int]] = []
        self.counts: dict[str, int] = {}

    async def fetch(self, device: DeviceConfig, *, timeout: float, retries: int) -> FetchResult:
        self.calls.append((device.name, timeout, retries))
        count = self.counts.get(device.name, 0) + 1
        self.counts[device.name] = count
        if callable(self.handler):
            outcome = self.handler(device, count)
            if inspect.isawaitable(outcome):
                outcome = await outcome
        else:
            sequence = self.handler[device.name]
            outcome = sequence[min(count - 1, len(sequence) - 1)]
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


class InMemoryRepository:
    """Репозиторий в памяти с тем же контрактом, что и SQL-репозиторий."""

    def __init__(self, cipher: SecretCipher, devices: list[StoredDevice] | None = None) -> None:
        self.cipher = cipher
        self._devices: dict[int, StoredDevice] = {}
        self._next_id = 1
        self._tick = 0
        self.statuses: dict[int, DeviceStatus] = {}
        self.settings: dict[str, str] = {}
        for stored in devices or []:
            self._devices[stored.id] = stored
            self._next_id = max(self._next_id, stored.id + 1)

        self.list_error: Exception | None = None
        self.save_success_error: Exception | None = None
        self.save_failure_error: Exception | None = None
        self.heartbeat_error: Exception | None = None
        self.ping_error: Exception | None = None

        self.successes: list[dict[str, Any]] = []
        self.failures: list[dict[str, Any]] = []
        self.heartbeats: list[datetime] = []
        self.list_calls = 0
        self.flow_batches: list[tuple[list[FlowRecord], list[FlowExporterDelta]]] = []
        self.flow_exporters: dict[tuple[str, int], FlowExporterStatus] = {}
        self.save_flow_error: Exception | None = None

    def _next_time(self) -> datetime:
        self._tick += 1
        return _BASE_TIME + timedelta(seconds=self._tick)

    def add_device(self, stored: StoredDevice) -> StoredDevice:
        self._devices[stored.id] = stored
        self._next_id = max(self._next_id, stored.id + 1)
        return stored

    # --- методы репозитория ---

    async def ping(self) -> None:
        if self.ping_error is not None:
            raise self.ping_error

    async def get_setting(self, key: str) -> str | None:
        return self.settings.get(key)

    async def set_setting(self, key: str, value: str) -> None:
        self.settings[key] = value

    async def list_stored_devices(self, *, enabled_only: bool = False) -> list[StoredDevice]:
        self.list_calls += 1
        if self.list_error is not None:
            raise self.list_error
        devices = sorted(self._devices.values(), key=lambda item: (item.name, item.id))
        if enabled_only:
            devices = [item for item in devices if item.enabled]
        return devices

    async def get_stored_device(self, device_id: int) -> StoredDevice | None:
        return self._devices.get(device_id)

    async def create_device(self, config: DeviceConfig, *, enabled: bool = True) -> int:
        if any(item.name == config.name for item in self._devices.values()):
            raise DuplicateDeviceError(f"Устройство с именем «{config.name}» уже существует")
        device_id = self._next_id
        self._next_id += 1
        self._devices[device_id] = stored_from_config(
            self.cipher, config, device_id=device_id, enabled=enabled, updated_at=self._next_time()
        )
        return device_id

    async def update_device(
        self,
        device_id: int,
        config: DeviceConfig,
        *,
        enabled: bool,
        expected_updated_at: datetime | None = None,
    ) -> bool:
        stored = self._devices.get(device_id)
        if stored is None:
            return False
        if expected_updated_at is not None and stored.updated_at != expected_updated_at:
            raise VersionConflictError("Устройство уже изменено в другой сессии или вкладке")
        if any(
            item.id != device_id and item.name == config.name for item in self._devices.values()
        ):
            raise DuplicateDeviceError(f"Устройство с именем «{config.name}» уже существует")
        self._devices[device_id] = stored_from_config(
            self.cipher, config, device_id=device_id, enabled=enabled, updated_at=self._next_time()
        )
        return True

    async def import_legacy_devices(self, devices: list[DeviceConfig]) -> int:
        imported = 0
        by_name = {item.name: item for item in self._devices.values()}
        for config in devices:
            existing = by_name.get(config.name)
            if existing is None:
                device_id = self._next_id
                self._next_id += 1
                self._devices[device_id] = stored_from_config(
                    self.cipher,
                    config,
                    device_id=device_id,
                    enabled=True,
                    updated_at=self._next_time(),
                )
                imported += 1
            elif existing.snmp_version is None:
                self._devices[existing.id] = stored_from_config(
                    self.cipher,
                    config,
                    device_id=existing.id,
                    enabled=True,
                    updated_at=self._next_time(),
                )
                imported += 1
        return imported

    async def set_device_enabled(self, device_id: int, enabled: bool) -> bool:
        stored = self._devices.get(device_id)
        if stored is None:
            return False
        self._devices[device_id] = replace(stored, enabled=enabled, updated_at=self._next_time())
        return True

    async def delete_device(self, device_id: int) -> bool:
        self.statuses.pop(device_id, None)
        return self._devices.pop(device_id, None) is not None

    async def get_device_statuses(self) -> dict[int, DeviceStatus]:
        return dict(self.statuses)

    def _is_current(self, device_id: int, expected_updated_at: datetime | None) -> bool:
        if expected_updated_at is None:
            return True
        stored = self._devices.get(device_id)
        return (
            stored is not None
            and stored.enabled
            and stored.updated_at == expected_updated_at
        )

    async def save_poll_success(
        self,
        *,
        device_id: int,
        interfaces: list[Any],
        samples: list[Any],
        polled_at: datetime,
        duration_ms: int,
        expected_updated_at: datetime | None = None,
    ) -> bool:
        if not self._is_current(device_id, expected_updated_at):
            return False
        if self.save_success_error is not None:
            error = self.save_success_error
            self.save_success_error = None
            raise error
        self.successes.append(
            {
                "device_id": device_id,
                "interfaces": interfaces,
                "samples": samples,
                "polled_at": polled_at,
                "duration_ms": duration_ms,
            }
        )
        self.statuses[device_id] = DeviceStatus(
            last_attempt_at=polled_at,
            last_success_at=polled_at,
            last_error=None,
            last_duration_ms=duration_ms,
        )
        return True

    async def save_poll_failure(
        self,
        *,
        device_id: int,
        failed_at: datetime,
        error: str,
        duration_ms: int | None,
        expected_updated_at: datetime | None = None,
    ) -> bool:
        if not self._is_current(device_id, expected_updated_at):
            return False
        if self.save_failure_error is not None:
            raise self.save_failure_error
        self.failures.append(
            {
                "device_id": device_id,
                "failed_at": failed_at,
                "error": error,
                "duration_ms": duration_ms,
            }
        )
        previous = self.statuses.get(device_id, DeviceStatus())
        self.statuses[device_id] = DeviceStatus(
            last_attempt_at=failed_at,
            last_success_at=previous.last_success_at,
            last_error=error,
            last_duration_ms=duration_ms,
        )
        return True

    async def heartbeat(self, at: datetime) -> None:
        self.heartbeats.append(at)
        if self.heartbeat_error is not None:
            raise self.heartbeat_error

    async def save_flow_batch(
        self,
        flows: list[FlowRecord],
        exporters: list[FlowExporterDelta],
    ) -> None:
        if self.save_flow_error is not None:
            raise self.save_flow_error
        self.flow_batches.append((list(flows), list(exporters)))
        for item in exporters:
            key = (item.exporter, item.exporter_id)
            previous = self.flow_exporters.get(key)
            if previous is None:
                self.flow_exporters[key] = FlowExporterStatus(
                    exporter=item.exporter,
                    exporter_id=item.exporter_id,
                    protocol_version=item.protocol_version,
                    first_seen_at=item.last_seen_at,
                    last_seen_at=item.last_seen_at,
                    packets_received=item.packets_received,
                    flows_received=item.flows_received,
                    parse_errors=item.parse_errors,
                    dropped_packets=item.dropped_packets,
                    dropped_records=item.dropped_records,
                    last_error=item.last_error,
                )
            else:
                self.flow_exporters[key] = replace(
                    previous,
                    protocol_version=item.protocol_version or previous.protocol_version,
                    last_seen_at=max(previous.last_seen_at, item.last_seen_at),
                    packets_received=previous.packets_received + item.packets_received,
                    flows_received=previous.flows_received + item.flows_received,
                    parse_errors=previous.parse_errors + item.parse_errors,
                    dropped_packets=previous.dropped_packets + item.dropped_packets,
                    dropped_records=previous.dropped_records + item.dropped_records,
                    last_error=item.last_error or previous.last_error,
                )

    async def list_flow_exporters(self, limit: int = 500) -> list[FlowExporterStatus]:
        return sorted(
            self.flow_exporters.values(),
            key=lambda item: (item.last_seen_at, item.exporter),
            reverse=True,
        )[:limit]

    async def prune_flow_exporters(self, older_than: datetime) -> int:
        stale = [
            key
            for key, item in self.flow_exporters.items()
            if item.last_seen_at < older_than
        ]
        for key in stale:
            self.flow_exporters.pop(key, None)
        return len(stale)

    async def get_interface_loads(self, limit: int = 200) -> list[dict[str, Any]]:
        return []

    async def get_interface_load_count(self) -> int:
        return 0

    async def get_traffic_interfaces(self) -> list[dict[str, Any]]:
        return []

    async def get_interface_traffic(
        self,
        interface_id: int,
        since: datetime,
        *,
        hourly: bool = False,
        until: datetime | None = None,
    ) -> list[dict[str, Any]]:
        return []

    async def get_flow_summary(
        self,
        since: datetime,
        *,
        until: datetime | None = None,
        **filters: Any,
    ) -> dict[str, int]:
        return {
            "bytes": 0,
            "packets": 0,
            "flows": 0,
            "sources": 0,
            "destinations": 0,
            "protocols": 0,
            "exporters": 0,
        }

    async def get_flow_timeseries(
        self,
        since: datetime,
        bucket_seconds: int,
        *,
        until: datetime | None = None,
        **filters: Any,
    ) -> list[dict[str, Any]]:
        return []

    async def get_flow_protocols(
        self,
        since: datetime,
        *,
        until: datetime | None = None,
        **filters: Any,
    ) -> list[dict[str, Any]]:
        return []

    async def get_flow_services(
        self,
        since: datetime,
        *,
        until: datetime | None = None,
        limit: int = 50,
        **filters: Any,
    ) -> list[dict[str, Any]]:
        return []

    async def get_flow_service_options(
        self, since: datetime, *, until: datetime | None = None
    ) -> list[str]:
        return []

    async def get_top_flow_sources(
        self,
        since: datetime,
        limit: int = 15,
        *,
        until: datetime | None = None,
        **filters: Any,
    ) -> list[dict[str, Any]]:
        return []

    async def get_top_flow_destinations(
        self,
        since: datetime,
        limit: int = 15,
        *,
        until: datetime | None = None,
        **filters: Any,
    ) -> list[dict[str, Any]]:
        return []

    async def get_top_flow_conversations(
        self,
        since: datetime,
        limit: int = 50,
        *,
        until: datetime | None = None,
        **filters: Any,
    ) -> list[dict[str, Any]]:
        return []

    async def get_top_flow_ports(
        self,
        since: datetime,
        limit: int = 20,
        *,
        until: datetime | None = None,
        **filters: Any,
    ) -> list[dict[str, Any]]:
        return []
