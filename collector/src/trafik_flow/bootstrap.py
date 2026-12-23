"""Однократный импорт устройств из legacy YAML-конфигурации в БД."""

from __future__ import annotations

import logging
import os
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path

from .config import load_config
from .repository import Repository

logger = logging.getLogger(__name__)

LEGACY_IMPORT_MARKER = "legacy_config_imported"


async def import_legacy_config(
    repository: Repository,
    config_path: str | os.PathLike[str],
    env: Mapping[str, str] | None = None,
) -> int:
    """Перенести устройства из YAML в БД ровно один раз.

    Если файла нет, установка считается «админка с нуля»: отметка ставится,
    устройства добавляются через веб-интерфейс. Если файл есть, но YAML
    некорректен, выбрасывается ConfigError и импорт можно исправить и повторить.
    """
    if await repository.get_setting(LEGACY_IMPORT_MARKER) is not None:
        return 0

    path = Path(config_path)
    if not path.is_file():
        await repository.set_setting(LEGACY_IMPORT_MARKER, "no-legacy-config")
        logger.info(
            "Legacy-конфигурация %s не найдена; устройства настраиваются в админ-панели",
            path,
        )
        return 0

    config = load_config(path, env)
    # Фиксируем эффективные значения верхнего уровня как индивидуальные
    # настройки устройств, чтобы после импорта поведение не изменилось.
    devices = [
        device.model_copy(
            update={
                "poll_interval_seconds": config.poll_interval_for(device),
                "timeout_seconds": config.timeout_for(device),
                "retries": config.retries_for(device),
            }
        )
        for device in config.devices
    ]
    imported = await repository.import_legacy_devices(devices)
    marker = f"imported={imported} at={datetime.now(timezone.utc).isoformat()}"
    await repository.set_setting(LEGACY_IMPORT_MARKER, marker)
    logger.info("Импорт из %s завершён: перенесено устройств — %d", path, imported)
    return imported
