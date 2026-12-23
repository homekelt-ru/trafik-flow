"""Настройки админ-панели из переменных окружения."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field

from ..config import ConfigError

_TRUE_VALUES = {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class AdminSettings:
    username: str
    password: str = field(repr=False)
    session_secret: str = field(repr=False)
    cookie_secure: bool = False

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "AdminSettings":
        environment = os.environ if env is None else env

        def required(name: str) -> str:
            value = environment.get(name, "")
            if not value:
                raise ConfigError(f"не задана переменная окружения {name}")
            return value

        username = required("ADMIN_USERNAME").strip()
        if not username:
            raise ConfigError("ADMIN_USERNAME не может быть пустым")
        password = required("ADMIN_PASSWORD")
        session_secret = required("ADMIN_SESSION_SECRET")
        if len(session_secret) < 32:
            raise ConfigError("ADMIN_SESSION_SECRET должен быть не короче 32 символов")
        cookie_secure = environment.get("ADMIN_COOKIE_SECURE", "false").strip().lower() in _TRUE_VALUES
        return cls(
            username=username,
            password=password,
            session_secret=session_secret,
            cookie_secure=cookie_secure,
        )
