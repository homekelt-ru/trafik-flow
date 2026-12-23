from __future__ import annotations

from pathlib import Path

import pytest
from trafik_flow.bootstrap import LEGACY_IMPORT_MARKER, import_legacy_config
from trafik_flow.config import ConfigError, DeviceConfig


class BootstrapRepository:
    def __init__(self) -> None:
        self.settings: dict[str, str] = {}
        self.imported: list[list[DeviceConfig]] = []

    async def get_setting(self, key: str) -> str | None:
        return self.settings.get(key)

    async def set_setting(self, key: str, value: str) -> None:
        self.settings[key] = value

    async def import_legacy_devices(self, devices: list[DeviceConfig]) -> int:
        self.imported.append(list(devices))
        return len(devices)


def write_config(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "collector.yaml"
    path.write_text(text, encoding="utf-8")
    return path


async def test_missing_legacy_config_marks_import_done(tmp_path: Path) -> None:
    repo = BootstrapRepository()
    imported = await import_legacy_config(repo, tmp_path / "nope.yaml", {})  # type: ignore[arg-type]
    assert imported == 0
    assert repo.imported == []
    assert repo.settings[LEGACY_IMPORT_MARKER] == "no-legacy-config"

    # Повторный вызов ничего не делает, даже если файл появился позже.
    path = write_config(
        tmp_path,
        "devices:\n  - name: r1\n    host: 192.0.2.1\n    snmp: {version: v2c, community: c}\n",
    )
    assert await import_legacy_config(repo, path, {}) == 0  # type: ignore[arg-type]
    assert repo.imported == []


async def test_legacy_devices_imported_once_with_effective_defaults(tmp_path: Path) -> None:
    path = write_config(
        tmp_path,
        """
poll_interval_seconds: 30
timeout_seconds: 4
retries: 1
devices:
  - name: r1
    host: 192.0.2.1
    poll_interval_seconds: 15
    snmp: {version: v2c, community: "${C}"}
  - name: r2
    host: 192.0.2.2
    snmp: {version: v2c, community: "${C}"}
""",
    )
    repo = BootstrapRepository()
    imported = await import_legacy_config(repo, path, {"C": "community"})  # type: ignore[arg-type]

    assert imported == 2
    assert len(repo.imported) == 1
    devices = repo.imported[0]
    assert [device.name for device in devices] == ["r1", "r2"]
    # Индивидуальный интервал сохранён, остальные параметры унаследованы от YAML.
    assert devices[0].poll_interval_seconds == 15
    assert devices[0].timeout_seconds == 4
    assert devices[0].retries == 1
    assert devices[1].poll_interval_seconds == 30
    assert devices[1].timeout_seconds == 4
    assert devices[1].retries == 1
    assert LEGACY_IMPORT_MARKER in repo.settings
    assert repo.settings[LEGACY_IMPORT_MARKER].startswith("imported=2")

    # Повторный запуск коллектора не импортирует устройства заново.
    assert await import_legacy_config(repo, path, {"C": "community"}) == 0  # type: ignore[arg-type]
    assert len(repo.imported) == 1


async def test_empty_legacy_config_marks_import_done(tmp_path: Path) -> None:
    path = write_config(tmp_path, "devices: []\n")
    repo = BootstrapRepository()
    assert await import_legacy_config(repo, path, {}) == 0  # type: ignore[arg-type]
    assert repo.imported == [[]]
    assert repo.settings[LEGACY_IMPORT_MARKER].startswith("imported=0")


async def test_invalid_legacy_config_raises_without_marker(tmp_path: Path) -> None:
    path = write_config(
        tmp_path,
        'devices:\n  - name: r1\n    host: 192.0.2.1\n    snmp: {version: v2c, community: "${MISSING}"}\n',
    )
    repo = BootstrapRepository()
    with pytest.raises(ConfigError, match="MISSING"):
        await import_legacy_config(repo, path, {})  # type: ignore[arg-type]
    assert repo.settings == {}
    assert repo.imported == []
