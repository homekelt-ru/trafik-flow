from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from trafik_flow.config import ConfigError, DatabaseSettings
from trafik_flow.healthcheck import check_heartbeat, max_age_from_env
from trafik_flow.repository import Repository

SETTINGS = DatabaseSettings(host="localhost", port=5432, name="t", user="u", password="p")


def test_max_age_from_env() -> None:
    assert max_age_from_env({}) == 300
    assert max_age_from_env({"HEALTHCHECK_MAX_AGE_SECONDS": "600"}) == 600
    assert max_age_from_env({"HEALTHCHECK_MAX_AGE_SECONDS": "10"}) == 10
    with pytest.raises(ConfigError, match="HEALTHCHECK_MAX_AGE_SECONDS"):
        max_age_from_env({"HEALTHCHECK_MAX_AGE_SECONDS": "9"})
    with pytest.raises(ConfigError, match="HEALTHCHECK_MAX_AGE_SECONDS"):
        max_age_from_env({"HEALTHCHECK_MAX_AGE_SECONDS": "abc"})


async def test_check_heartbeat_ok(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_get(self: Repository) -> datetime:
        return datetime.now(timezone.utc) - timedelta(seconds=5)

    monkeypatch.setattr(Repository, "get_last_heartbeat", fake_get)
    ok, message = await check_heartbeat(SETTINGS, 300)
    assert ok is True
    assert "heartbeat" in message


async def test_check_heartbeat_stale(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_get(self: Repository) -> datetime:
        return datetime.now(timezone.utc) - timedelta(seconds=400)

    monkeypatch.setattr(Repository, "get_last_heartbeat", fake_get)
    ok, message = await check_heartbeat(SETTINGS, 300)
    assert ok is False
    assert "устарел" in message


async def test_check_heartbeat_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_get(self: Repository) -> None:
        return None

    monkeypatch.setattr(Repository, "get_last_heartbeat", fake_get)
    ok, message = await check_heartbeat(SETTINGS, 300)
    assert ok is False
    assert "не записан" in message


async def test_check_heartbeat_database_error(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_get(self: Repository) -> datetime:
        raise RuntimeError("connection refused")

    monkeypatch.setattr(Repository, "get_last_heartbeat", fake_get)
    ok, message = await check_heartbeat(SETTINGS, 300)
    assert ok is False
    assert "connection refused" in message


async def test_check_heartbeat_handles_naive_datetime(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_get(self: Repository) -> datetime:
        return (datetime.now(timezone.utc) - timedelta(seconds=1)).replace(tzinfo=None)

    monkeypatch.setattr(Repository, "get_last_heartbeat", fake_get)
    ok, _ = await check_heartbeat(SETTINGS, 300)
    assert ok is True
