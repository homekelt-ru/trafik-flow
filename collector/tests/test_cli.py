from __future__ import annotations

import pytest
from trafik_flow import healthcheck, policies
from trafik_flow.main import main as collector_main


def test_collector_cli_requires_secrets_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DB_PASSWORD", "secret")
    monkeypatch.delenv("SECRETS_KEY", raising=False)
    assert collector_main(["--once"]) == 2


def test_collector_cli_rejects_invalid_secrets_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DB_PASSWORD", "secret")
    monkeypatch.setenv("SECRETS_KEY", "not-a-hex-key")
    assert collector_main(["--once"]) == 2


def test_policies_cli_returns_config_error_without_db_password(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DB_PASSWORD", raising=False)
    assert policies.main() == 2


def test_healthcheck_cli_returns_config_error_without_db_password(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("DB_PASSWORD", raising=False)
    assert healthcheck.main() == 2


def test_healthcheck_cli_reports_failed_check(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DB_PASSWORD", "secret")

    async def fake_check(settings: object, max_age: int) -> tuple[bool, str]:
        return False, "stale"

    monkeypatch.setattr(healthcheck, "check_heartbeat", fake_check)
    assert healthcheck.main() == 1
