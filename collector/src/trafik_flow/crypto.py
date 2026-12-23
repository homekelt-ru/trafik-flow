"""Шифрование SNMP-секретов, которые хранятся в базе данных."""

from __future__ import annotations

import base64
import os
import re
from collections.abc import Mapping

from cryptography.fernet import Fernet, InvalidToken

from .config import ConfigError

_KEY_PATTERN = re.compile(r"[0-9a-fA-F]{64}")


class SecretError(Exception):
    """Не удалось расшифровать секрет (например, изменён SECRETS_KEY)."""


class SecretCipher:
    """Симметричное шифрование строк через Fernet.

    Ключ задаётся переменной окружения SECRETS_KEY: 64 шестнадцатеричных
    символа (32 байта). Один и тот же ключ используется коллектором и админкой.
    """

    def __init__(self, key_hex: str) -> None:
        key_hex = key_hex.strip()
        if not _KEY_PATTERN.fullmatch(key_hex):
            raise ConfigError("SECRETS_KEY должен состоять из 64 шестнадцатеричных символов")
        self._fernet = Fernet(base64.urlsafe_b64encode(bytes.fromhex(key_hex)))

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "SecretCipher":
        environment = os.environ if env is None else env
        value = environment.get("SECRETS_KEY", "")
        if not value:
            raise ConfigError("не задана переменная окружения SECRETS_KEY")
        return cls(value)

    def encrypt(self, value: str) -> str:
        if not value:
            raise ValueError("нельзя зашифровать пустую строку")
        return self._fernet.encrypt(value.encode("utf-8")).decode("ascii")

    def decrypt(self, token: str) -> str:
        if not token:
            raise SecretError("пустой зашифрованный секрет")
        try:
            return self._fernet.decrypt(token.encode("ascii")).decode("utf-8")
        except (InvalidToken, ValueError, UnicodeError) as exc:
            raise SecretError("не удалось расшифровать секрет (проверьте SECRETS_KEY)") from exc
