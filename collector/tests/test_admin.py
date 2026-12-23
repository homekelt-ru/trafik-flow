from __future__ import annotations

import asyncio
import re
from dataclasses import replace
from typing import Any

import pytest
from fastapi.testclient import TestClient
from support import (
    InMemoryRepository,
    make_cipher,
    make_device,
    make_v3_device,
    stored_from_config,
)
from trafik_flow.admin.app import create_app
from trafik_flow.admin.settings import AdminSettings
from trafik_flow.config import ConfigError
from trafik_flow.device_store import AggregateCleanupError
from trafik_flow.models import FetchResult, InterfaceSnapshot
from trafik_flow.snmp import SnmpError

ADMIN = AdminSettings(
    username="admin",
    password="admin-pass-123",
    session_secret="s" * 48,
    cookie_secure=False,
)


def csrf_from_html(html: str) -> str:
    match = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert match is not None, "В форме нет csrf_token"
    return match.group(1)


def edit_version(client: TestClient, device_id: int) -> str:
    page = client.get(f"/devices/{device_id}/edit")
    assert page.status_code == 200
    match = re.search(r'name="version" value="([^"]+)"', page.text)
    assert match is not None, "В форме редактирования нет версии"
    return match.group(1)


def make_client(repo: InMemoryRepository, tester: Any = None) -> TestClient:
    app = create_app(ADMIN, repo, repo.cipher, tester=tester)  # type: ignore[arg-type]
    return TestClient(app, follow_redirects=False)


def login(client: TestClient) -> str:
    page = client.get("/login")
    assert page.status_code == 200
    token = csrf_from_html(page.text)
    response = client.post(
        "/login",
        data={
            "csrf_token": token,
            "username": ADMIN.username,
            "password": ADMIN.password,
            "next": "/devices",
        },
    )
    assert response.status_code == 303
    assert response.headers["location"] == "/devices"
    devices = client.get("/devices")
    assert devices.status_code == 200
    return csrf_from_html(devices.text)


def v2c_payload(token: str, **overrides: Any) -> dict[str, str]:
    data = {
        "csrf_token": token,
        "name": "mikrotik-edge",
        "host": "192.0.2.10",
        "port": "161",
        "enabled": "1",
        "snmp_version": "v2c",
        "community": "secret-community",
        "v3_username": "",
        "v3_context_name": "",
        "v3_security_level": "authPriv",
        "auth_protocol": "SHA256",
        "auth_password": "",
        "priv_protocol": "AES128",
        "priv_password": "",
        "poll_interval_seconds": "",
        "timeout_seconds": "",
        "retries": "",
        "include_patterns": "",
        "exclude_patterns": "",
    }
    data.update(overrides)
    return data


def v3_payload(token: str, **overrides: Any) -> dict[str, str]:
    data = v2c_payload(
        token,
        name="cisco-core",
        host="192.0.2.20",
        snmp_version="v3",
        community="",
        v3_username="monitor",
        v3_context_name="",
        v3_security_level="authPriv",
        auth_protocol="SHA256",
        auth_password="auth-pass-123",
        priv_protocol="AES256",
        priv_password="priv-pass-123",
    )
    data.update(overrides)
    return data


def test_admin_settings_from_env() -> None:
    settings = AdminSettings.from_env(
        {
            "ADMIN_USERNAME": "root",
            "ADMIN_PASSWORD": "secret-password",
            "ADMIN_SESSION_SECRET": "x" * 40,
            "ADMIN_COOKIE_SECURE": "true",
        }
    )
    assert settings.username == "root"
    assert settings.cookie_secure is True
    assert "secret-password" not in repr(settings)
    assert "x" * 40 not in repr(settings)

    with pytest.raises(ConfigError, match="ADMIN_PASSWORD"):
        AdminSettings.from_env({"ADMIN_USERNAME": "a", "ADMIN_SESSION_SECRET": "x" * 40})
    with pytest.raises(ConfigError, match="ADMIN_SESSION_SECRET"):
        AdminSettings.from_env(
            {"ADMIN_USERNAME": "a", "ADMIN_PASSWORD": "p", "ADMIN_SESSION_SECRET": "short"}
        )


def test_requires_login_and_healthz_is_public() -> None:
    cipher = make_cipher()
    repo = InMemoryRepository(cipher)
    client = make_client(repo)
    for path in ("/devices", "/devices/new", "/"):
        response = client.get(path)
        assert response.status_code == 303
        assert response.headers["location"].startswith("/login?next=")
    response = client.post("/devices/1/delete", data={})
    assert response.status_code == 303
    assert response.headers["location"] == "/login?next=/devices"

    health = client.get("/healthz")
    assert health.status_code == 200
    assert health.json() == {"status": "ok"}
    repo.ping_error = RuntimeError("db down")
    assert client.get("/healthz").status_code == 503


def test_dashboard_pages_require_login_and_render() -> None:
    cipher = make_cipher()
    repo = InMemoryRepository(cipher)
    client = make_client(repo)
    for path in ("/overview", "/traffic", "/flows", "/flows?period=24h"):
        response = client.get(path)
        assert response.status_code == 303
        assert response.headers["location"].startswith("/login?next=")

    login(client)
    overview = client.get("/overview")
    assert overview.status_code == 200
    assert "Обзор" in overview.text
    assert "Устройства" in overview.text

    traffic = client.get("/traffic")
    assert traffic.status_code == 200
    assert "Интерфейсы" in traffic.text

    flows = client.get("/flows")
    assert flows.status_code == 200
    assert "Анализ потоков" in flows.text
    assert "NetFlow v5, NetFlow v9 и IPFIX" in flows.text
    assert "Экспортёры NetFlow / IPFIX" in flows.text
    flows_with_period = client.get("/flows?period=24h")
    assert flows_with_period.status_code == 200
    assert "за 24 часа" in flows_with_period.text

    filtered = client.get(
        "/flows?period=24h&src_ip=10.0.0.&dst_ip=10.0.0.2&service=HTTPS"
    )
    assert filtered.status_code == 200
    assert 'name="src_ip" value="10.0.0."' in filtered.text
    assert 'name="dst_ip" value="10.0.0.2"' in filtered.text
    assert "Активные фильтры" in filtered.text
    assert "Служба: HTTPS" in filtered.text
    assert "<option value=\"HTTPS\" selected>" in filtered.text
    # В пустой БД нельзя утверждать, что данные за период есть, но не подошли под фильтр.
    assert "Данные за выбранный период" not in filtered.text

    # NUL и управляющие символы в query-параметрах не должны приводить к 500.
    bad = client.get("/flows?period=24h&src_ip=%00&dst_ip=%00&service=%00")
    assert bad.status_code == 200
    assert "Активные фильтры" not in bad.text


def test_login_wrong_credentials_and_success_logout() -> None:
    cipher = make_cipher()
    repo = InMemoryRepository(cipher)
    client = make_client(repo)
    page = client.get("/login")
    token = csrf_from_html(page.text)
    bad = client.post(
        "/login",
        data={
            "csrf_token": token,
            "username": "admin",
            "password": "wrong-password",
            "next": "/devices",
        },
    )
    assert bad.status_code == 401
    assert "Неверный логин или пароль" in bad.text
    assert client.get("/devices").status_code == 303

    token = login(client)
    assert client.get("/").status_code == 303
    logout = client.post("/logout", data={"csrf_token": token})
    assert logout.status_code == 303
    assert logout.headers["location"] == "/login"
    assert client.get("/devices").status_code == 303


def test_login_next_url_cannot_redirect_to_external_site() -> None:
    cipher = make_cipher()
    repo = InMemoryRepository(cipher)
    client = make_client(repo)
    page = client.get("/login")
    token = csrf_from_html(page.text)
    response = client.post(
        "/login",
        data={
            "csrf_token": token,
            "username": "admin",
            "password": ADMIN.password,
            "next": "//evil.example/phish",
        },
    )
    assert response.status_code == 303
    assert response.headers["location"] == "/devices"


def test_security_headers_present() -> None:
    cipher = make_cipher()
    client = make_client(InMemoryRepository(cipher))
    response = client.get("/login")
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    csp = response.headers["Content-Security-Policy"]
    assert "default-src 'self'" in csp
    assert "frame-ancestors 'none'" in csp
    assert response.headers["Cache-Control"] == "no-store"


def test_login_page_has_no_inline_script_or_style() -> None:
    cipher = make_cipher()
    client = make_client(InMemoryRepository(cipher))
    html = client.get("/login").text
    assert "<script>" not in html
    assert "style=" not in html
    assert 'href="/static/admin.css"' in html
    assert 'src="/static/admin.js"' in html


def test_create_v2c_device_encrypts_secret_and_lists_it() -> None:
    cipher = make_cipher()
    repo = InMemoryRepository(cipher)
    client = make_client(repo)
    token = login(client)

    form_page = client.get("/devices/new")
    assert form_page.status_code == 200
    assert "Новое устройство" in form_page.text

    response = client.post(
        "/devices/new",
        data=v2c_payload(
            token,
            port="1161",
            community="super-secret-community",
            poll_interval_seconds="30",
            include_patterns="^ether\n^sfp\n",
            exclude_patterns="mgmt",
        ),
    )
    assert response.status_code == 303
    assert response.headers["location"] == "/devices"

    stored = repo._devices[1]
    assert stored.name == "mikrotik-edge"
    assert stored.host == "192.0.2.10"
    assert stored.port == 1161
    assert stored.enabled is True
    assert stored.poll_interval_seconds == 30
    assert stored.include_patterns == ("^ether", "^sfp")
    assert stored.exclude_patterns == ("mgmt",)
    assert stored.community_enc is not None
    assert "super-secret-community" not in stored.community_enc
    assert cipher.decrypt(stored.community_enc) == "super-secret-community"

    page = client.get("/devices")
    assert page.status_code == 200
    assert "mikrotik-edge" in page.text
    assert "192.0.2.10" in page.text
    assert "1161" in page.text
    assert "SNMP v2c" in page.text
    assert "Ожидает первого опроса" in page.text
    assert "super-secret-community" not in page.text


def test_create_v3_device_validation_and_success() -> None:
    cipher = make_cipher()
    repo = InMemoryRepository(cipher)
    client = make_client(repo)
    token = login(client)

    invalid = client.post(
        "/devices/new",
        data=v3_payload(
            token,
            v3_username="",
            auth_password="short",
            priv_password="",
            v3_context_name="x" * 40,
        ),
    )
    assert invalid.status_code == 422
    assert "Укажите имя пользователя SNMPv3" in invalid.text
    assert "Пароль аутентификации — не короче 8 символов" in invalid.text
    assert "Укажите пароль шифрования" in invalid.text
    assert "Имя контекста — не длиннее 32 символов" in invalid.text
    assert "short" not in invalid.text
    assert repo._devices == {}

    response = client.post(
        "/devices/new",
        data=v3_payload(
            token,
            v3_context_name="public",
            auth_protocol="SHA",
            priv_protocol="AES128",
            auth_password="auth-secret-1",
            priv_password="priv-secret-1",
            retries="0",
        ),
    )
    assert response.status_code == 303
    stored = repo._devices[1]
    assert stored.snmp_version == "v3"
    assert stored.v3_username == "monitor"
    assert stored.v3_context_name == "public"
    assert stored.v3_auth_protocol == "SHA"
    assert stored.v3_priv_protocol == "AES128"
    assert stored.retries == 0
    assert stored.community_enc is None
    assert cipher.decrypt(stored.v3_auth_password_enc) == "auth-secret-1"
    assert cipher.decrypt(stored.v3_priv_password_enc) == "priv-secret-1"
    assert "auth-secret-1" not in (client.get("/devices").text)


def test_create_duplicate_name_shows_error() -> None:
    cipher = make_cipher()
    existing = stored_from_config(cipher, make_device("mikrotik-edge"), device_id=1)
    repo = InMemoryRepository(cipher, [existing])
    client = make_client(repo)
    token = login(client)
    response = client.post("/devices/new", data=v2c_payload(token))
    assert response.status_code == 422
    assert "Устройство с таким именем уже существует" in response.text
    assert len(repo._devices) == 1


def test_validation_errors_and_secrets_not_echoed() -> None:
    cipher = make_cipher()
    repo = InMemoryRepository(cipher)
    client = make_client(repo)
    token = login(client)
    response = client.post(
        "/devices/new",
        data=v2c_payload(
            token,
            name="",
            host="http://192.0.2.10",
            port="70000",
            community="do-not-echo-this-secret",
            poll_interval_seconds="abc",
            timeout_seconds="0",
            retries="11",
            include_patterns="[",
        ),
    )
    assert response.status_code == 422
    text = response.text
    assert "Укажите имя устройства" in text
    assert "Укажите адрес без http:// или https://" in text
    assert "Порт — целое число от 1 до 65535" in text
    assert "Интервал опроса: укажите число" in text
    assert "Таймаут SNMP: число должно быть больше нуля" in text
    assert "Повторы SNMP — целое число от 0 до 10" in text
    assert "Включаемые интерфейсы: некорректное выражение" in text
    assert "do-not-echo-this-secret" not in text
    assert repo._devices == {}


def test_edit_page_does_not_expose_secrets() -> None:
    cipher = make_cipher()
    stored = stored_from_config(
        cipher, make_device("mikrotik-edge", port=1161, snmp={"version": "v2c", "community": "secret-community"}), device_id=1
    )
    repo = InMemoryRepository(cipher, [stored])
    client = make_client(repo)
    login(client)
    page = client.get("/devices/1/edit")
    assert page.status_code == 200
    assert "Настройки устройства" in page.text
    assert "mikrotik-edge" in page.text
    assert "value=\"1161\"" in page.text
    assert "secret-community" not in page.text
    assert "сохранён" in page.text


def test_edit_without_endpoint_change_keeps_existing_secret() -> None:
    cipher = make_cipher()
    stored = stored_from_config(
        cipher,
        make_device(
            "mikrotik-edge",
            host="192.0.2.10",
            snmp={"version": "v2c", "community": "old-secret-community"},
        ),
        device_id=1,
    )
    repo = InMemoryRepository(cipher, [stored])
    client = make_client(repo)
    token = login(client)
    version = edit_version(client, 1)

    response = client.post(
        "/devices/1/edit",
        data=v2c_payload(
            token,
            version=version,
            name="mikrotik-edge",
            host="192.0.2.10",
            port="161",
            community="",
            poll_interval_seconds="45",
            include_patterns="^ether",
        ),
    )
    assert response.status_code == 303
    updated = repo._devices[1]
    assert updated.host == "192.0.2.10"
    assert updated.poll_interval_seconds == 45
    assert updated.include_patterns == ("^ether",)
    assert cipher.decrypt(updated.community_enc) == "old-secret-community"


@pytest.mark.parametrize(
    "endpoint_override",
    [{"host": "192.0.2.99"}, {"port": "1161"}],
    ids=["host", "port"],
)
def test_endpoint_change_requires_new_community(endpoint_override: dict[str, str]) -> None:
    cipher = make_cipher()
    stored = stored_from_config(
        cipher,
        make_device(
            "mikrotik-edge",
            host="192.0.2.10",
            port=161,
            snmp={"version": "v2c", "community": "old-secret-community"},
        ),
        device_id=1,
    )
    repo = InMemoryRepository(cipher, [stored])
    client = make_client(repo)
    token = login(client)
    version = edit_version(client, 1)

    invalid = client.post(
        "/devices/1/edit",
        data=v2c_payload(
            token,
            version=version,
            name="mikrotik-edge",
            community="",
            **endpoint_override,
        ),
    )
    assert invalid.status_code == 422
    assert "Адрес или UDP-порт устройства изменены — введите community заново" in invalid.text
    assert repo._devices[1].host == "192.0.2.10"
    assert repo._devices[1].port == 161
    assert cipher.decrypt(repo._devices[1].community_enc) == "old-secret-community"

    valid = client.post(
        "/devices/1/edit",
        data=v2c_payload(
            token,
            version=version,
            name="mikrotik-edge",
            community="new-community-for-new-endpoint",
            **endpoint_override,
        ),
    )
    assert valid.status_code == 303
    updated = repo._devices[1]
    assert cipher.decrypt(updated.community_enc) == "new-community-for-new-endpoint"
    assert updated.host == endpoint_override.get("host", "192.0.2.10")
    assert updated.port == int(endpoint_override.get("port", "161"))


def test_edit_v3_keeps_passwords_and_can_replace_them() -> None:
    cipher = make_cipher()
    stored = make_v3_device(cipher, device_id=1)
    repo = InMemoryRepository(cipher, [stored])
    client = make_client(repo)
    token = login(client)
    version = edit_version(client, 1)

    unchanged = client.post(
        "/devices/1/edit",
        data=v3_payload(
            token,
            version=version,
            name="cisco-core",
            v3_username="monitor2",
            auth_password="",
            priv_password="",
        ),
    )
    assert unchanged.status_code == 303
    updated = repo._devices[1]
    assert updated.v3_username == "monitor2"
    assert cipher.decrypt(updated.v3_auth_password_enc) == "auth-pass-123"
    assert cipher.decrypt(updated.v3_priv_password_enc) == "priv-pass-123"

    version = edit_version(client, 1)
    changed = client.post(
        "/devices/1/edit",
        data=v3_payload(
            token,
            version=version,
            name="cisco-core",
            v3_username="monitor2",
            auth_password="new-auth-pass-1",
            priv_password="new-priv-pass-1",
        ),
    )
    assert changed.status_code == 303
    updated = repo._devices[1]
    assert cipher.decrypt(updated.v3_auth_password_enc) == "new-auth-pass-1"
    assert cipher.decrypt(updated.v3_priv_password_enc) == "new-priv-pass-1"


def test_v3_endpoint_change_requires_passwords() -> None:
    cipher = make_cipher()
    repo = InMemoryRepository(cipher, [make_v3_device(cipher, device_id=1)])
    client = make_client(repo)
    token = login(client)
    version = edit_version(client, 1)

    invalid = client.post(
        "/devices/1/edit",
        data=v3_payload(
            token,
            version=version,
            name="cisco-core",
            host="192.0.2.99",
            auth_password="",
            priv_password="",
        ),
    )
    assert invalid.status_code == 422
    assert "введите пароль аутентификации заново" in invalid.text
    assert "введите пароль шифрования заново" in invalid.text
    assert repo._devices[1].host == "192.0.2.20"
    assert cipher.decrypt(repo._devices[1].v3_auth_password_enc) == "auth-pass-123"

    valid = client.post(
        "/devices/1/edit",
        data=v3_payload(
            token,
            version=version,
            name="cisco-core",
            host="192.0.2.99",
            auth_password="new-auth-pass-1",
            priv_password="new-priv-pass-1",
        ),
    )
    assert valid.status_code == 303
    updated = repo._devices[1]
    assert updated.host == "192.0.2.99"
    assert cipher.decrypt(updated.v3_auth_password_enc) == "new-auth-pass-1"
    assert cipher.decrypt(updated.v3_priv_password_enc) == "new-priv-pass-1"


def test_switch_v2c_to_v3_requires_new_secrets() -> None:
    cipher = make_cipher()
    stored = stored_from_config(cipher, make_device("switch"), device_id=1)
    repo = InMemoryRepository(cipher, [stored])
    client = make_client(repo)
    token = login(client)
    version = edit_version(client, 1)

    invalid = client.post(
        "/devices/1/edit",
        data=v3_payload(
            token,
            version=version,
            name="switch",
            v3_username="monitor",
            auth_password="",
            priv_password="",
        ),
    )
    assert invalid.status_code == 422
    assert "Укажите пароль аутентификации" in invalid.text
    assert "Укажите пароль шифрования" in invalid.text
    assert repo._devices[1].snmp_version == "v2c"

    valid = client.post(
        "/devices/1/edit",
        data=v3_payload(token, version=version, name="switch"),
    )
    assert valid.status_code == 303
    switched = repo._devices[1]
    assert switched.snmp_version == "v3"
    assert switched.community_enc is None
    assert cipher.decrypt(switched.v3_auth_password_enc) == "auth-pass-123"


def test_switch_v3_to_v2c_requires_community() -> None:
    cipher = make_cipher()
    repo = InMemoryRepository(cipher, [make_v3_device(cipher, device_id=1)])
    client = make_client(repo)
    token = login(client)
    version = edit_version(client, 1)
    invalid = client.post(
        "/devices/1/edit",
        data=v2c_payload(token, version=version, name="cisco", community=""),
    )
    assert invalid.status_code == 422
    assert "Укажите SNMP community" in invalid.text
    valid = client.post(
        "/devices/1/edit",
        data=v2c_payload(token, version=version, name="cisco", community="new-community"),
    )
    assert valid.status_code == 303
    assert cipher.decrypt(repo._devices[1].community_enc) == "new-community"
    assert repo._devices[1].v3_username is None


def test_toggle_device_enabled() -> None:
    cipher = make_cipher()
    repo = InMemoryRepository(cipher, [stored_from_config(cipher, make_device("r1"), device_id=1)])
    client = make_client(repo)
    token = login(client)

    response = client.post("/devices/1/toggle", data={"csrf_token": token})
    assert response.status_code == 303
    assert repo._devices[1].enabled is False
    page = client.get("/devices")
    assert "Опрос отключён" in page.text

    token = csrf_from_html(page.text)
    response = client.post("/devices/1/toggle", data={"csrf_token": token})
    assert response.status_code == 303
    assert repo._devices[1].enabled is True


def test_test_connection_success_and_failure() -> None:
    cipher = make_cipher()
    stored = stored_from_config(
        cipher,
        make_device("r1", interfaces={"include": ["^ether"]}),
        device_id=1,
    )
    repo = InMemoryRepository(cipher, [stored])

    async def success(config: Any) -> FetchResult:
        return FetchResult(
            interfaces=(
                InterfaceSnapshot(if_index=1, name="ether1"),
                InterfaceSnapshot(if_index=2, name="GigabitEthernet0/1"),
            )
        )

    client = make_client(repo, tester=success)
    token = login(client)
    response = client.post(
        "/devices/1/test", data={"csrf_token": token}, follow_redirects=True
    )
    assert response.status_code == 200
    assert "подключение успешно" in response.text
    assert "интерфейсов получено 2" in response.text
    assert "после фильтра 1" in response.text

    async def failure(config: Any) -> FetchResult:
        raise SnmpError("SNMP: No SNMP response received before timeout")

    failing_client = make_client(repo, tester=failure)
    token = login(failing_client)
    response = failing_client.post(
        "/devices/1/test", data={"csrf_token": token}, follow_redirects=True
    )
    assert response.status_code == 200
    assert "не удалось подключиться" in response.text
    assert "timeout" in response.text


def test_test_connection_with_broken_config_reports_error() -> None:
    cipher = make_cipher()
    stored = stored_from_config(cipher, make_device("r1"), device_id=1)
    broken = replace(stored, community_enc="garbage")
    repo = InMemoryRepository(cipher, [broken])
    called = False

    async def tester(config: Any) -> FetchResult:
        nonlocal called
        called = True
        return FetchResult(interfaces=())

    client = make_client(repo, tester=tester)
    token = login(client)
    page = client.get("/devices")
    assert "Ошибка настроек" in page.text
    assert "расшифровать" in page.text
    token = csrf_from_html(page.text)
    response = client.post(
        "/devices/1/test", data={"csrf_token": token}, follow_redirects=True
    )
    assert response.status_code == 200
    assert "Проверка «r1» не выполнена" in response.text
    assert called is False


def test_delete_device() -> None:
    cipher = make_cipher()
    repo = InMemoryRepository(
        cipher,
        [
            stored_from_config(cipher, make_device("first"), device_id=1),
            stored_from_config(cipher, make_device("second"), device_id=2),
        ],
    )
    client = make_client(repo)
    token = login(client)
    response = client.post(
        "/devices/1/delete", data={"csrf_token": token}, follow_redirects=True
    )
    assert response.status_code == 200
    assert "и вся его история удалены" in response.text
    assert set(repo._devices) == {2}


def test_csrf_required_for_state_changing_requests() -> None:
    cipher = make_cipher()
    repo = InMemoryRepository(cipher, [stored_from_config(cipher, make_device("r1"), device_id=1)])
    client = make_client(repo)
    login(client)

    create = client.post("/devices/new", data=v2c_payload("wrong-token", name="new-device"))
    assert create.status_code == 400
    assert "Сессия устарела" in create.text
    assert len(repo._devices) == 1

    delete = client.post("/devices/1/delete", data={})
    assert delete.status_code == 400
    assert 1 in repo._devices


def test_nonexistent_device_returns_404_page() -> None:
    cipher = make_cipher()
    repo = InMemoryRepository(cipher)
    client = make_client(repo)
    token = login(client)
    for path in ("/devices/999/edit",):
        response = client.get(path)
        assert response.status_code == 404
        assert "Устройство не найдено" in response.text
        assert "К списку устройств" in response.text
    response = client.post("/devices/999/delete", data={"csrf_token": token})
    assert response.status_code == 404
    assert "Устройство не найдено" in response.text


def test_unknown_page_shows_html_404() -> None:
    cipher = make_cipher()
    client = make_client(InMemoryRepository(cipher))
    response = client.get("/no-such-page")
    assert response.status_code == 404
    assert "Страница не найдена" in response.text


def test_unexpected_repository_error_returns_html_500() -> None:
    cipher = make_cipher()
    repo = InMemoryRepository(cipher)
    app = create_app(ADMIN, repo, cipher)  # type: ignore[arg-type]
    client = TestClient(app, follow_redirects=False, raise_server_exceptions=False)
    page = client.get("/login")
    token = csrf_from_html(page.text)
    login_response = client.post(
        "/login",
        data={
            "csrf_token": token,
            "username": ADMIN.username,
            "password": ADMIN.password,
            "next": "/devices",
        },
    )
    assert login_response.status_code == 303

    repo.list_error = RuntimeError("database is down")
    response = client.get("/devices")
    assert response.status_code == 500
    assert "Внутренняя ошибка" in response.text
    assert "database is down" not in response.text


def test_saving_stale_edit_form_returns_conflict() -> None:
    cipher = make_cipher()
    stored = stored_from_config(cipher, make_device("mikrotik-edge"), device_id=1)
    repo = InMemoryRepository(cipher, [stored])
    client = make_client(repo)
    token = login(client)
    old_version = edit_version(client, 1)

    # Другая вкладка уже изменила устройство.
    asyncio.run(
        repo.update_device(
            1,
            make_device("mikrotik-edge", host="192.0.2.77"),
            enabled=True,
        )
    )
    response = client.post(
        "/devices/1/edit",
        data=v2c_payload(
            token,
            version=old_version,
            name="mikrotik-edge",
            host="192.0.2.77",
            community="",
        ),
    )
    assert response.status_code == 409
    assert "Устройство уже изменено в другой вкладке" in response.text
    # Изменение из другой вкладки не перезаписано.
    assert repo._devices[1].host == "192.0.2.77"


def test_stale_form_cannot_re_enable_device_disabled_elsewhere() -> None:
    cipher = make_cipher()
    stored = stored_from_config(
        cipher, make_device("mikrotik-edge", host="192.0.2.10"), device_id=1
    )
    repo = InMemoryRepository(cipher, [stored])
    client = make_client(repo)
    token = login(client)
    old_version = edit_version(client, 1)

    # Устройство отключили в другой вкладке.
    asyncio.run(repo.set_device_enabled(1, False))
    response = client.post(
        "/devices/1/edit",
        data=v2c_payload(
            token,
            version=old_version,
            name="mikrotik-edge",
            host="192.0.2.10",
            community="",
            enabled="1",
        ),
    )
    assert response.status_code == 409
    assert repo._devices[1].enabled is False


def test_edit_without_version_is_rejected() -> None:
    cipher = make_cipher()
    repo = InMemoryRepository(cipher, [stored_from_config(cipher, make_device("r1"), device_id=1)])
    client = make_client(repo)
    token = login(client)
    response = client.post(
        "/devices/1/edit",
        data=v2c_payload(token, name="r1", community=""),
    )
    assert response.status_code == 400
    assert "Форма устарела" in response.text


def test_non_ascii_csrf_token_returns_400_instead_of_500() -> None:
    cipher = make_cipher()
    repo = InMemoryRepository(cipher)
    client = make_client(repo)
    login(client)
    response = client.post(
        "/devices/new",
        data=v2c_payload("токен-с-кириллицей", name="new-device"),
    )
    assert response.status_code == 400
    assert "Сессия устарела" in response.text
    assert repo._devices == {}


def test_password_change_invalidates_existing_sessions() -> None:
    cipher = make_cipher()
    repo = InMemoryRepository(cipher)
    old_client = make_client(repo)
    login(old_client)
    old_cookie = old_client.cookies.get("trafik_admin_session")
    assert old_cookie

    changed_admin = replace(ADMIN, password="new-admin-password")
    new_app = create_app(changed_admin, repo, cipher)  # type: ignore[arg-type]
    new_client = TestClient(new_app, follow_redirects=False)
    # Старая подписанная cookie с прежней подписью учётных данных не действует.
    with_cookie = new_client.get(
        "/devices", headers={"Cookie": f"trafik_admin_session={old_cookie}"}
    )
    assert with_cookie.status_code == 303
    assert with_cookie.headers["location"].startswith("/login")

    page = new_client.get("/login")
    token = csrf_from_html(page.text)
    relogin = new_client.post(
        "/login",
        data={
            "csrf_token": token,
            "username": changed_admin.username,
            "password": changed_admin.password,
            "next": "/devices",
        },
    )
    assert relogin.status_code == 303
    assert new_client.get("/devices").status_code == 200


def test_delete_reports_aggregate_cleanup_failure_honestly() -> None:
    cipher = make_cipher()
    repo = InMemoryRepository(cipher, [stored_from_config(cipher, make_device("r1"), device_id=1)])
    client = make_client(repo)
    token = login(client)

    async def failing_delete(device_id: int) -> bool:
        raise AggregateCleanupError("aggregate cleanup failed")

    repo.delete_device = failing_delete  # type: ignore[method-assign]
    response = client.post(
        "/devices/1/delete", data={"csrf_token": token}, follow_redirects=True
    )
    assert response.status_code == 200
    assert "не удалось автоматически очистить материализованные часовые агрегаты" in response.text
    assert "вся его история удалены" not in response.text

