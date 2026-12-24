"""Веб-админка Trafik Flow: управление подключениями устройств."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import logging
import os
import secrets
import time
from collections.abc import Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.sessions import SessionMiddleware

from ..charts import format_bits, format_bytes, format_number, format_percent
from ..config import AppConfig, ConfigError, DatabaseSettings, DeviceConfig
from ..crypto import SecretCipher
from ..device_store import (
    AggregateCleanupError,
    DeviceConfigError,
    DeviceStatus,
    DuplicateDeviceError,
    StoredDevice,
    VersionConflictError,
    stored_to_config,
)
from ..logging_config import configure_logging
from ..models import FetchResult
from ..repository import Repository
from ..snmp import PysnmpBackend
from .dashboard import build_flow_context, build_traffic_context
from .forms import (
    SECURITY_LEVELS,
    edit_form_values,
    new_form_values,
    parse_device_form,
    reusable_secrets,
)
from .settings import AdminSettings

logger = logging.getLogger(__name__)

_BASE_DIR = Path(__file__).resolve().parent
_TEMPLATES_DIR = _BASE_DIR / "templates"
_STATIC_DIR = _BASE_DIR / "static"

SnmpTester = Callable[[DeviceConfig], Awaitable[FetchResult]]

_SECURITY_LABELS = {
    "noAuthNoPriv": "noAuthNoPriv",
    "authNoPriv": "authNoPriv",
    "authPriv": "authPriv",
}


class NotAuthenticated(Exception):
    def __init__(self, next_url: str) -> None:
        self.next_url = next_url


class CSRFError(Exception):
    pass


def _format_error(exc: BaseException) -> str:
    text = str(exc).strip() or exc.__class__.__name__
    return f"{type(exc).__name__}: {text}"[:500]


def _auth_signature(admin_settings: AdminSettings) -> str:
    """Подпись учётных данных админки, привязанная к секрету сессии.

    Хранится в сессии и проверяется на каждом запросе: после смены
    ADMIN_PASSWORD или ADMIN_USERNAME старые cookie перестают действовать,
    даже если ADMIN_SESSION_SECRET не менялся.
    """
    payload = f"{admin_settings.username}\0{admin_settings.password}".encode("utf-8")
    return hmac.new(
        admin_settings.session_secret.encode("utf-8"), payload, hashlib.sha256
    ).hexdigest()


def _format_datetime_utc(value: datetime | None) -> str:
    if value is None:
        return "—"
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).strftime("%d.%m.%Y %H:%M UTC")


def _safe_next(value: str | None) -> str:
    if not value or "\\" in value or any(ord(char) < 32 for char in value):
        return "/devices"
    if value == "/" or value == "/devices" or value.startswith(("/devices/", "/devices?")):
        return value
    return "/devices"


def _snmp_label(stored: StoredDevice) -> str:
    if stored.snmp_version == "v2c":
        return "SNMP v2c"
    if stored.snmp_version == "v3":
        level = _SECURITY_LABELS.get(stored.v3_security_level or "", stored.v3_security_level or "")
        return f"SNMP v3 · {level}" if level else "SNMP v3"
    return "SNMP не настроен"


async def _default_tester(config: DeviceConfig) -> FetchResult:
    """Проверить подключение теми же настройками по умолчанию, что и коллектор."""
    defaults = AppConfig()
    backend = PysnmpBackend()
    try:
        return await backend.fetch(
            config,
            timeout=defaults.timeout_for(config),
            retries=defaults.retries_for(config),
        )
    finally:
        backend.close()


def create_app(
    admin_settings: AdminSettings,
    repository: Repository,
    cipher: SecretCipher,
    tester: SnmpTester | None = None,
) -> FastAPI:
    snmp_tester: SnmpTester = tester or _default_tester
    required_signature = _auth_signature(admin_settings)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):  # type: ignore[no-untyped-def]
        try:
            yield
        finally:
            close = getattr(repository, "close", None)
            if callable(close):
                try:
                    await close()
                except Exception as exc:  # pragma: no cover - закрытие пула при остановке
                    logger.warning("Не удалось закрыть подключения к БД: %s", _format_error(exc))

    app = FastAPI(
        title="Trafik Flow Admin",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.add_middleware(
        SessionMiddleware,
        secret_key=admin_settings.session_secret,
        session_cookie="trafik_admin_session",
        max_age=12 * 3600,
        same_site="lax",
        https_only=admin_settings.cookie_secure,
    )

    app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")

    templates = Jinja2Templates(directory=str(_TEMPLATES_DIR))
    templates.env.filters["datetime_utc"] = _format_datetime_utc
    templates.env.filters["format_bytes"] = format_bytes
    templates.env.filters["format_bits"] = format_bits
    templates.env.filters["format_number"] = format_number
    templates.env.filters["format_percent"] = format_percent
    templates.env.globals.update(
        snmp_versions=("v2c", "v3"),
        security_levels=SECURITY_LEVELS,
        auth_protocols=("SHA256", "SHA", "SHA384", "SHA512", "SHA224", "MD5"),
        priv_protocols=("AES128", "AES256", "AES192", "3DES", "DES"),
    )

    @app.middleware("http")
    async def security_headers(request: Request, call_next):  # type: ignore[no-untyped-def]
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self'; "
            "script-src 'self'; font-src 'self'; form-action 'self'; "
            "frame-ancestors 'none'; base-uri 'self'",
        )
        if response.headers.get("content-type", "").startswith("text/html"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    def csrf_token(request: Request) -> str:
        token = request.session.get("csrf")
        if not token:
            token = secrets.token_urlsafe(32)
            request.session["csrf"] = token
        return str(token)

    def verify_csrf(request: Request, token: str | None) -> None:
        expected = request.session.get("csrf")
        if not isinstance(expected, str) or not isinstance(token, str) or not expected or not token:
            raise CSRFError
        # compare_digest для str не поддерживает не-ASCII символы — сравниваем байты.
        if not hmac.compare_digest(expected.encode("utf-8"), token.encode("utf-8")):
            raise CSRFError

    def flash(request: Request, level: str, text: str) -> None:
        request.session["flash"] = {"level": level, "text": text[:1000]}

    def render(
        request: Request,
        template_name: str,
        context: dict[str, object] | None = None,
        *,
        status_code: int = 200,
    ) -> HTMLResponse:
        payload: dict[str, object] = dict(context or {})
        payload.setdefault("user", request.session.get("user"))
        payload.setdefault("flash", request.session.pop("flash", None))
        payload.setdefault("csrf_token", csrf_token(request))
        return templates.TemplateResponse(
            request, template_name, payload, status_code=status_code
        )

    def render_error(request: Request, status_code: int, detail: str) -> HTMLResponse:
        titles = {
            400: "Некорректный запрос",
            404: "Страница не найдена",
            405: "Действие недоступно",
            500: "Внутренняя ошибка",
            503: "Сервис временно недоступен",
        }
        try:
            user = request.session.get("user")
        except AssertionError:
            user = None
        return templates.TemplateResponse(
            request,
            "error.html",
            {
                "status_code": status_code,
                "title": titles.get(status_code, "Ошибка"),
                "detail": detail,
                "user": user,
            },
            status_code=status_code,
        )

    @app.exception_handler(NotAuthenticated)
    async def handle_not_authenticated(
        request: Request, exc: NotAuthenticated
    ) -> RedirectResponse:
        return RedirectResponse(
            f"/login?next={quote(exc.next_url, safe='/')}", status_code=303
        )

    @app.exception_handler(CSRFError)
    async def handle_csrf_error(request: Request, exc: CSRFError) -> HTMLResponse:
        return render_error(
            request,
            400,
            "Сессия устарела. Обновите страницу и повторите действие.",
        )

    @app.exception_handler(StarletteHTTPException)
    async def handle_http_error(
        request: Request, exc: StarletteHTTPException
    ) -> HTMLResponse:
        detail = exc.detail if isinstance(exc.detail, str) else "Ошибка запроса"
        if exc.status_code == 404 and detail == "Not Found":
            detail = "Такой страницы нет. Проверьте адрес или вернитесь к списку устройств."
        return render_error(request, exc.status_code, detail)

    @app.exception_handler(Exception)
    async def handle_unexpected_error(request: Request, exc: Exception) -> HTMLResponse:
        logger.error(
            "Необработанная ошибка админ-панели: %s %s: %s: %s",
            request.method,
            request.url.path,
            type(exc).__name__,
            exc,
            exc_info=(type(exc), exc, exc.__traceback__),
        )
        return render_error(
            request,
            500,
            "Не удалось выполнить действие. Подробности записаны в лог администратора; "
            "попробуйте обновить страницу.",
        )

    def require_user(request: Request) -> str:
        user = request.session.get("user")
        signature = request.session.get("auth_sig")
        valid = (
            isinstance(user, str)
            and isinstance(signature, str)
            and hmac.compare_digest(
                user.encode("utf-8"), admin_settings.username.encode("utf-8")
            )
            and hmac.compare_digest(
                signature.encode("utf-8"), required_signature.encode("utf-8")
            )
        )
        if not valid:
            request.session.clear()
            target = "/devices"
            if request.method == "GET":
                target = request.url.path
                if request.url.query:
                    target = f"{target}?{request.url.query}"
            raise NotAuthenticated(_safe_next(target))
        return str(user)

    # --- Аутентификация ---

    @app.get("/login", response_class=HTMLResponse)
    async def login_form(request: Request, next: str = "/devices") -> HTMLResponse:
        if request.session.get("user"):
            return RedirectResponse("/devices", status_code=303)
        return render(
            request,
            "login.html",
            {"next": _safe_next(next), "login_error": None, "username": ""},
        )

    @app.post("/login", response_class=HTMLResponse)
    async def login_submit(request: Request) -> HTMLResponse:
        form = await request.form()
        verify_csrf(request, str(form.get("csrf_token", "")))
        username = str(form.get("username", "")).strip()
        password = str(form.get("password", ""))
        next_url = _safe_next(str(form.get("next", "/devices")))

        user_ok = hmac.compare_digest(username.encode(), admin_settings.username.encode())
        password_ok = hmac.compare_digest(password.encode(), admin_settings.password.encode())
        if not (user_ok and password_ok):
            await asyncio.sleep(0.4)
            request.session.clear()
            return render(
                request,
                "login.html",
                {
                    "next": next_url,
                    "login_error": "Неверный логин или пароль.",
                    "username": username,
                },
                status_code=401,
            )

        request.session.clear()
        request.session["user"] = admin_settings.username
        request.session["auth_sig"] = required_signature
        request.session["csrf"] = secrets.token_urlsafe(32)
        flash(request, "ok", "Вы вошли в админ-панель.")
        return RedirectResponse(next_url, status_code=303)

    @app.post("/logout")
    async def logout(request: Request) -> RedirectResponse:
        form = await request.form()
        verify_csrf(request, str(form.get("csrf_token", "")))
        request.session.clear()
        return RedirectResponse("/login", status_code=303)

    # --- Служебное ---

    @app.get("/healthz")
    async def healthz() -> JSONResponse:
        try:
            await repository.ping()
        except Exception as exc:
            logger.warning("Healthcheck админки: БД недоступна: %s", _format_error(exc))
            return JSONResponse({"status": "unavailable"}, status_code=503)
        return JSONResponse({"status": "ok"})

    @app.get("/")
    async def index(user: str = Depends(require_user)) -> RedirectResponse:
        return RedirectResponse("/devices", status_code=303)

    @app.get("/flows", response_class=HTMLResponse)
    async def flows_page(
        request: Request,
        period: str | None = None,
        src_ip: str | None = None,
        dst_ip: str | None = None,
        service: str | None = None,
        user: str = Depends(require_user),
    ) -> HTMLResponse:
        context = await build_flow_context(
            repository,
            period,
            flow_port=os.environ.get("FLOW_PORT", "2055"),
            src_ip=src_ip,
            dst_ip=dst_ip,
            service=service,
        )
        return render(request, "flows.html", context)

    # --- Список устройств ---

    async def _device_rows() -> tuple[list[dict[str, object]], dict[str, int]]:
        stored_devices = await repository.list_stored_devices()
        statuses = await repository.get_device_statuses()
        rows: list[dict[str, object]] = []
        counts = {"total": len(stored_devices), "online": 0, "error": 0, "disabled": 0, "pending": 0}
        for stored in stored_devices:
            status = statuses.get(stored.id, DeviceStatus())
            config: DeviceConfig | None = None
            config_error: str | None = None
            try:
                config = stored_to_config(stored, cipher)
            except DeviceConfigError as exc:
                config_error = str(exc)

            if not stored.enabled:
                state = "disabled"
            elif config_error is not None or status.last_error:
                state = "error"
            elif status.last_success_at is not None:
                state = "online"
            else:
                state = "pending"
            counts[state] += 1
            rows.append(
                {
                    "id": stored.id,
                    "name": stored.name,
                    "host": stored.host,
                    "port": stored.port,
                    "enabled": stored.enabled,
                    "snmp_version": stored.snmp_version,
                    "snmp_label": _snmp_label(stored),
                    "state": state,
                    "status": status,
                    "config": config,
                    "config_error": config_error,
                    "poll_interval_seconds": stored.poll_interval_seconds,
                    "include_patterns": stored.include_patterns,
                    "exclude_patterns": stored.exclude_patterns,
                    "updated_at": stored.updated_at,
                }
            )
        return rows, counts

    @app.get("/devices", response_class=HTMLResponse)
    async def devices_list(
        request: Request, user: str = Depends(require_user)
    ) -> HTMLResponse:
        rows, counts = await _device_rows()
        return render(
            request,
            "devices.html",
            {"devices": rows, "counts": counts},
        )

    # --- Встроенные дашборды ---

    @app.get("/overview", response_class=HTMLResponse)
    async def overview_page(
        request: Request, user: str = Depends(require_user)
    ) -> HTMLResponse:
        rows, counts = await _device_rows()
        loads = await repository.get_interface_loads()
        load_total = await repository.get_interface_load_count()
        return render(
            request,
            "overview.html",
            {
                "devices": rows,
                "counts": counts,
                "loads": loads,
                "load_total": load_total,
                "load_limit": 200,
            },
        )

    @app.get("/traffic", response_class=HTMLResponse)
    async def traffic_page(
        request: Request,
        interface_id: str | None = None,
        period: str | None = None,
        user: str = Depends(require_user),
    ) -> HTMLResponse:
        context = await build_traffic_context(repository, interface_id, period)
        return render(request, "traffic.html", context)

    # --- Создание и редактирование ---

    def _render_form(
        request: Request,
        *,
        values: dict[str, str],
        errors: dict[str, str],
        existing_secrets: dict[str, bool],
        device_id: int | None = None,
        stored: StoredDevice | None = None,
        version: str = "",
        status_code: int = 200,
    ) -> HTMLResponse:
        is_edit = device_id is not None
        return render(
            request,
            "device_form.html",
            {
                "values": values,
                "errors": errors,
                "existing_secrets": existing_secrets,
                "is_edit": is_edit,
                "device_id": device_id,
                "stored": stored,
                "version": version,
                "form_action": f"/devices/{device_id}/edit" if is_edit else "/devices/new",
            },
            status_code=status_code,
        )

    @app.get("/devices/new", response_class=HTMLResponse)
    async def device_new_form(
        request: Request, user: str = Depends(require_user)
    ) -> HTMLResponse:
        return _render_form(
            request,
            values=new_form_values(),
            errors={},
            existing_secrets={field: False for field in ("community", "auth_password", "priv_password")},
        )

    @app.post("/devices/new", response_class=HTMLResponse)
    async def device_create(
        request: Request, user: str = Depends(require_user)
    ) -> HTMLResponse:
        form = await request.form()
        verify_csrf(request, str(form.get("csrf_token", "")))
        config, values, errors, enabled = parse_device_form(form, cipher, None)
        flags = {field: False for field in ("community", "auth_password", "priv_password")}
        if config is None:
            return _render_form(
                request,
                values=values,
                errors=errors,
                existing_secrets=flags,
                status_code=422,
            )
        try:
            await repository.create_device(config, enabled=enabled)
        except DuplicateDeviceError:
            errors["name"] = "Устройство с таким именем уже существует"
            return _render_form(
                request,
                values=values,
                errors=errors,
                existing_secrets=flags,
                status_code=422,
            )
        except Exception as exc:
            logger.error("Не удалось создать устройство %s: %s", config.name, _format_error(exc))
            errors["_form"] = "Не удалось сохранить устройство. Проверьте подключение к базе данных."
            return _render_form(
                request,
                values=values,
                errors=errors,
                existing_secrets=flags,
                status_code=503,
            )

        flash(
            request,
            "ok",
            f"Устройство «{config.name}» добавлено. Коллектор начнёт опрос в течение нескольких секунд.",
        )
        return RedirectResponse("/devices", status_code=303)

    @app.get("/devices/{device_id}/edit", response_class=HTMLResponse)
    async def device_edit_form(
        request: Request, device_id: int, user: str = Depends(require_user)
    ) -> HTMLResponse:
        stored = await repository.get_stored_device(device_id)
        if stored is None:
            raise HTTPException(status_code=404, detail="Устройство не найдено")
        return _render_form(
            request,
            values=edit_form_values(stored),
            errors={},
            existing_secrets=reusable_secrets(cipher, stored),
            device_id=stored.id,
            stored=stored,
            version=stored.updated_at.isoformat(),
        )

    @app.post("/devices/{device_id}/edit", response_class=HTMLResponse)
    async def device_update(
        request: Request, device_id: int, user: str = Depends(require_user)
    ) -> HTMLResponse:
        stored = await repository.get_stored_device(device_id)
        if stored is None:
            raise HTTPException(status_code=404, detail="Устройство не найдено")
        form = await request.form()
        verify_csrf(request, str(form.get("csrf_token", "")))
        raw_version = str(form.get("version", "")).strip()
        try:
            expected_updated_at = datetime.fromisoformat(raw_version)
            if expected_updated_at.tzinfo is None:
                raise ValueError
        except ValueError as exc:
            raise HTTPException(
                status_code=400,
                detail="Форма устарела: обновите страницу и повторите изменение.",
            ) from exc

        flags = reusable_secrets(cipher, stored)
        config, values, errors, enabled = parse_device_form(form, cipher, stored)
        if config is None:
            return _render_form(
                request,
                values=values,
                errors=errors,
                existing_secrets=flags,
                device_id=stored.id,
                stored=stored,
                version=raw_version,
                status_code=422,
            )
        try:
            updated = await repository.update_device(
                stored.id,
                config,
                enabled=enabled,
                expected_updated_at=expected_updated_at,
            )
        except VersionConflictError:
            errors["_form"] = (
                "Устройство уже изменено в другой вкладке или другим администратором. "
                "Изменения не сохранены: обновите страницу, проверьте актуальные настройки "
                "и повторите редактирование."
            )
            return _render_form(
                request,
                values=values,
                errors=errors,
                existing_secrets=flags,
                device_id=stored.id,
                stored=stored,
                version=raw_version,
                status_code=409,
            )
        except DuplicateDeviceError:
            errors["name"] = "Устройство с таким именем уже существует"
            return _render_form(
                request,
                values=values,
                errors=errors,
                existing_secrets=flags,
                device_id=stored.id,
                stored=stored,
                version=raw_version,
                status_code=422,
            )
        except Exception as exc:
            logger.error("Не удалось обновить устройство %s: %s", stored.id, _format_error(exc))
            errors["_form"] = "Не удалось сохранить изменения. Проверьте подключение к базе данных."
            return _render_form(
                request,
                values=values,
                errors=errors,
                existing_secrets=flags,
                device_id=stored.id,
                stored=stored,
                version=raw_version,
                status_code=503,
            )
        if not updated:
            raise HTTPException(status_code=404, detail="Устройство не найдено")
        flash(
            request,
            "ok",
            f"Изменения устройства «{config.name}» сохранены. Коллектор применит их в течение нескольких секунд.",
        )
        return RedirectResponse("/devices", status_code=303)

    # --- Действия над устройством ---

    @app.post("/devices/{device_id}/toggle")
    async def device_toggle(
        request: Request, device_id: int, user: str = Depends(require_user)
    ) -> RedirectResponse:
        form = await request.form()
        verify_csrf(request, str(form.get("csrf_token", "")))
        stored = await repository.get_stored_device(device_id)
        if stored is None:
            raise HTTPException(status_code=404, detail="Устройство не найдено")
        new_enabled = not stored.enabled
        await repository.set_device_enabled(device_id, new_enabled)
        if new_enabled:
            flash(
                request,
                "ok",
                f"Устройство «{stored.name}» включено. Коллектор возобновит опрос в течение нескольких секунд.",
            )
        else:
            flash(request, "ok", f"Устройство «{stored.name}» отключено. Опрос остановлен.")
        return RedirectResponse("/devices", status_code=303)

    @app.post("/devices/{device_id}/test")
    async def device_test(
        request: Request, device_id: int, user: str = Depends(require_user)
    ) -> RedirectResponse:
        form = await request.form()
        verify_csrf(request, str(form.get("csrf_token", "")))
        stored = await repository.get_stored_device(device_id)
        if stored is None:
            raise HTTPException(status_code=404, detail="Устройство не найдено")
        try:
            config = stored_to_config(stored, cipher)
        except DeviceConfigError as exc:
            flash(request, "error", f"Проверка «{stored.name}» не выполнена: {exc}")
            return RedirectResponse("/devices", status_code=303)

        started = time.monotonic()
        try:
            result = await snmp_tester(config)
        except Exception as exc:
            flash(
                request,
                "error",
                f"{config.name}: не удалось подключиться — {_format_error(exc)}",
            )
            return RedirectResponse("/devices", status_code=303)

        elapsed_ms = int((time.monotonic() - started) * 1000)
        matched = sum(
            1
            for interface in result.interfaces
            if config.interfaces.matches(interface.name, interface.description, interface.alias)
        )
        text = (
            f"{config.name}: подключение успешно — интерфейсов получено {len(result.interfaces)}, "
            f"после фильтра {matched}, время {elapsed_ms} мс."
        )
        if result.warnings:
            text += f" Необязательных столбцов не получено: {len(result.warnings)}."
        flash(request, "ok", text)
        return RedirectResponse("/devices", status_code=303)

    @app.post("/devices/{device_id}/delete")
    async def device_delete(
        request: Request, device_id: int, user: str = Depends(require_user)
    ) -> RedirectResponse:
        form = await request.form()
        verify_csrf(request, str(form.get("csrf_token", "")))
        stored = await repository.get_stored_device(device_id)
        if stored is None:
            raise HTTPException(status_code=404, detail="Устройство не найдено")
        try:
            deleted = await repository.delete_device(device_id)
        except AggregateCleanupError:
            flash(
                request,
                "error",
                f"Устройство «{stored.name}» и сырые данные удалены, но не удалось "
                "автоматически очистить материализованные часовые агрегаты. "
                "Они будут удалены при ближайшем пересчёте агрегатов или по истечении "
                "срока хранения.",
            )
            return RedirectResponse("/devices", status_code=303)
        if not deleted:
            raise HTTPException(status_code=404, detail="Устройство не найдено")
        flash(
            request,
            "ok",
            f"Устройство «{stored.name}» и вся его история удалены.",
        )
        return RedirectResponse("/devices", status_code=303)

    app.state.admin_settings = admin_settings
    app.state.repository = repository
    app.state.cipher = cipher
    app.state.tester = snmp_tester
    return app


def main() -> int:
    configure_logging()
    try:
        database = DatabaseSettings.from_env()
        cipher = SecretCipher.from_env()
        admin_settings = AdminSettings.from_env()
        raw_port = os.environ.get("ADMIN_LISTEN_PORT", "8080")
        port = int(raw_port)
        if not 1 <= port <= 65535:
            raise ValueError
    except ConfigError as exc:
        logger.error("Ошибка конфигурации админ-панели: %s", exc)
        return 2
    except ValueError:
        logger.error("ADMIN_LISTEN_PORT должен быть целым числом от 1 до 65535")
        return 2

    log_level = os.environ.get("LOG_LEVEL", "INFO").strip().lower()
    if log_level not in {"critical", "error", "warning", "info", "debug", "trace"}:
        log_level = "info"

    app = create_app(
        admin_settings, Repository(database, cipher, pool_max_size=10), cipher
    )
    import uvicorn

    uvicorn.run(
        app,
        host="0.0.0.0",
        port=port,
        log_level=log_level,
        proxy_headers=True,
        access_log=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
