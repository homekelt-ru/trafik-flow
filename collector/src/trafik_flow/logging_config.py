"""Настройка логирования коллектора."""

from __future__ import annotations

import logging
import os


def configure_logging(level: str | os.PathLike[str] | None = None) -> int:
    raw = str(level if level is not None else os.environ.get("LOG_LEVEL", "INFO")).strip().upper()
    numeric = getattr(logging, raw, None)
    if not isinstance(numeric, int):
        numeric = logging.INFO
    logging.basicConfig(
        level=numeric,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    # Сторонние библиотеки не должны засорять журнал INFO-сообщениями.
    logging.getLogger("pysnmp").setLevel(max(numeric, logging.WARNING))
    return numeric
