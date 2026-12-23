from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(
    sys.platform != "linux", reason="install.sh рассчитан на Linux"
)

PROJECT_ROOT = Path(__file__).resolve().parents[2]
REQUIRED_SECRETS = (
    "POSTGRES_PASSWORD",
    "GRAFANA_DB_PASSWORD",
    "GRAFANA_ADMIN_PASSWORD",
    "ADMIN_PASSWORD",
    "ADMIN_SESSION_SECRET",
    "SECRETS_KEY",
)


def read_env(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line or line.lstrip().startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key] = value
    return values


def fake_bin_dir(install_dir: Path) -> Path:
    return install_dir.parent / "bin"


def write_executable(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    path.chmod(0o755)


def fake_ss_free(install_dir: Path) -> None:
    # Успешный запуск ss без вывода означает, что слушателей на порту нет.
    write_executable(fake_bin_dir(install_dir) / "ss", "#!/bin/sh\nexit 0\n")


def fake_ss_busy_for(install_dir: Path, port: str) -> None:
    write_executable(
        fake_bin_dir(install_dir) / "ss",
        "#!/bin/sh\n"
        f'case "$*" in *":{port}"*) echo "LISTEN 0 0 0.0.0.0:{port} 0.0.0.0:*";; esac\n'
        "exit 0\n",
    )


@pytest.fixture
def install_dir(tmp_path: Path) -> Path:
    if shutil.which("bash") is None or shutil.which("openssl") is None:
        pytest.skip("нужны bash и openssl")
    script = PROJECT_ROOT / "install.sh"
    assert script.is_file()
    assert os.access(script, os.X_OK), "install.sh должен быть исполняемым"
    target = tmp_path / "app"
    target.mkdir()
    for name in ("install.sh", ".env.example", "compose.yaml"):
        shutil.copy2(PROJECT_ROOT / name, target / name)

    fake_bin = fake_bin_dir(target)
    fake_bin.mkdir()
    fake_ss_free(target)
    return target


def run_install(
    install_dir: Path, *args: str, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    run_env = os.environ.copy()
    run_env["PATH"] = f"{fake_bin_dir(install_dir)}:{run_env.get('PATH', '')}"
    if env:
        run_env.update(env)
    return subprocess.run(
        ["bash", "./install.sh", *args],
        cwd=install_dir,
        env=run_env,
        text=True,
        capture_output=True,
        timeout=60,
    )


def temp_env_files(install_dir: Path) -> list[str]:
    return [
        item.name
        for item in install_dir.iterdir()
        if item.name not in (".env", ".env.example")
        and (item.name.startswith(".env.") or ".tmp." in item.name)
    ]


def test_install_script_generates_env_without_printing_secrets(install_dir: Path) -> None:
    result = run_install(
        install_dir,
        "--no-start",
        "--non-interactive",
        "--admin-port",
        "18081",
        "--grafana-port",
        "13000",
    )
    assert result.returncode == 0, result.stderr
    env_path = install_dir / ".env"
    assert env_path.is_file()
    assert stat.S_IMODE(env_path.stat().st_mode) == 0o600
    assert temp_env_files(install_dir) == []

    values = read_env(env_path)
    assert values["ADMIN_PORT"] == "18081"
    assert values["GRAFANA_PORT"] == "13000"
    assert values["ADMIN_USERNAME"] == "admin"
    assert values["GRAFANA_ADMIN_USER"] == "admin"
    assert "replace-with-" not in env_path.read_text(encoding="utf-8")

    secrets_values: set[str] = set()
    for key in REQUIRED_SECRETS:
        value = values[key]
        expected_len = 64 if key in ("ADMIN_SESSION_SECRET", "SECRETS_KEY") else 48
        assert len(value) == expected_len, key
        assert all(char in "0123456789abcdef" for char in value), key
        assert value not in result.stdout and value not in result.stderr
        secrets_values.add(value)
    assert len(secrets_values) == len(REQUIRED_SECRETS)

    assert "18081" in result.stdout and "13000" in result.stdout
    assert "ADMIN_PASSWORD" in result.stdout


def test_install_script_rerun_keeps_existing_passwords_and_ports(install_dir: Path) -> None:
    first = run_install(
        install_dir,
        "--no-start",
        "--non-interactive",
        "--admin-port",
        "18083",
        "--grafana-port",
        "13003",
    )
    assert first.returncode == 0, first.stderr
    env_path = install_dir / ".env"
    before = env_path.read_bytes()

    second = run_install(
        install_dir,
        "--no-start",
        "--non-interactive",
        "--admin-port",
        "19999",
        "--grafana-port",
        "19998",
    )
    assert second.returncode == 0, second.stderr
    assert env_path.read_bytes() == before
    assert "уже существует" in second.stderr
    assert "не меняют существующий .env" in second.stderr


def test_install_script_rejects_placeholder_env(install_dir: Path) -> None:
    shutil.copy2(PROJECT_ROOT / ".env.example", install_dir / ".env")
    before = (install_dir / ".env").read_bytes()
    result = run_install(install_dir, "--no-start", "--non-interactive")
    assert result.returncode != 0
    assert "заглушки" in result.stderr
    assert (install_dir / ".env").read_bytes() == before


def test_install_script_upgrades_old_env_adding_only_missing_values(install_dir: Path) -> None:
    old_env = install_dir / ".env"
    old_env.write_text(
        "POSTGRES_DB=trafik\n"
        "POSTGRES_USER=trafik\n"
        "POSTGRES_PASSWORD=old-db-password\n"
        "GRAFANA_DB_PASSWORD=old-grafana-ro-password\n"
        "GRAFANA_ADMIN_USER=admin\n"
        "GRAFANA_ADMIN_PASSWORD=old-grafana-admin-password\n"
        "GRAFANA_PORT=13004\n"
        "RAW_RETENTION_DAYS=30\n",
        encoding="utf-8",
    )
    old_env.chmod(0o644)
    result = run_install(install_dir, "--no-start", "--non-interactive")
    assert result.returncode == 0, result.stderr

    values = read_env(old_env)
    assert values["POSTGRES_PASSWORD"] == "old-db-password"
    assert values["GRAFANA_ADMIN_PASSWORD"] == "old-grafana-admin-password"
    assert values["GRAFANA_PORT"] == "13004"
    assert values["RAW_RETENTION_DAYS"] == "30"
    assert values["ADMIN_PORT"] == "8081"
    assert values["ADMIN_USERNAME"] == "admin"
    assert values["ADMIN_COOKIE_SECURE"] == "false"
    for key in ("ADMIN_PASSWORD", "ADMIN_SESSION_SECRET", "SECRETS_KEY"):
        token = values[key]
        assert len(token) == (64 if key != "ADMIN_PASSWORD" else 48)
        assert token not in result.stdout and token not in result.stderr
    assert stat.S_IMODE(old_env.stat().st_mode) == 0o600
    assert temp_env_files(install_dir) == []


def test_install_script_upgrade_adds_missing_grafana_port(install_dir: Path) -> None:
    old_env = install_dir / ".env"
    old_env.write_text(
        "POSTGRES_DB=trafik\n"
        "POSTGRES_USER=trafik\n"
        "POSTGRES_PASSWORD=old-db-password\n"
        "GRAFANA_DB_PASSWORD=old-grafana-ro-password\n"
        "GRAFANA_ADMIN_USER=admin\n"
        "GRAFANA_ADMIN_PASSWORD=old-grafana-admin-password\n"
        "ADMIN_PORT=18095\n",
        encoding="utf-8",
    )
    result = run_install(install_dir, "--no-start", "--non-interactive")
    assert result.returncode == 0, result.stderr
    values = read_env(old_env)
    assert values["ADMIN_PORT"] == "18095"
    assert values["GRAFANA_PORT"] == "3000"
    assert values["GRAFANA_PORT"] in (install_dir / ".env").read_text(encoding="utf-8")


def test_install_script_does_not_modify_original_env_on_port_check_failure(
    install_dir: Path,
) -> None:
    old_env = install_dir / ".env"
    original = (
        "POSTGRES_DB=trafik\n"
        "POSTGRES_USER=trafik\n"
        "POSTGRES_PASSWORD=old-db-password\n"
        "GRAFANA_DB_PASSWORD=old-grafana-ro-password\n"
        "GRAFANA_ADMIN_USER=admin\n"
        "GRAFANA_ADMIN_PASSWORD=old-grafana-admin-password\n"
        "GRAFANA_PORT=13006\n"
    )
    old_env.write_text(original, encoding="utf-8")
    old_env.chmod(0o644)
    # Свободного ADMIN_PORT по умолчанию (8081) нет — обновление должно прерваться,
    # не записав новые секреты в исходный файл.
    fake_ss_busy_for(install_dir, "8081")
    failed = run_install(install_dir, "--no-start", "--non-interactive")
    assert failed.returncode != 0
    assert "уже занят" in failed.stderr
    assert old_env.read_text(encoding="utf-8") == original
    assert stat.S_IMODE(old_env.stat().st_mode) == 0o644
    assert temp_env_files(install_dir) == []

    fake_ss_free(install_dir)
    ok = run_install(install_dir, "--no-start", "--non-interactive")
    assert ok.returncode == 0, ok.stderr
    assert stat.S_IMODE(old_env.stat().st_mode) == 0o600
    values = read_env(old_env)
    assert values["POSTGRES_PASSWORD"] == "old-db-password"
    assert len(values["ADMIN_PASSWORD"]) == 48
    assert len(values["SECRETS_KEY"]) == 64


def test_install_script_rejects_symlink_and_directory_env(tmp_path: Path, install_dir: Path) -> None:
    outside = tmp_path / "outside.txt"
    outside.write_text("do not touch\n", encoding="utf-8")
    env_link = install_dir / ".env"
    env_link.symlink_to(outside)
    linked = run_install(install_dir, "--no-start", "--non-interactive")
    assert linked.returncode != 0
    assert "символической ссылкой" in linked.stderr
    assert outside.read_text(encoding="utf-8") == "do not touch\n"
    assert env_link.is_symlink()
    assert temp_env_files(install_dir) == []

    env_link.unlink()
    env_link.mkdir()
    directory = run_install(install_dir, "--no-start", "--non-interactive")
    assert directory.returncode != 0
    assert "не является обычным файлом" in directory.stderr
    assert env_link.is_dir()


def test_install_script_does_not_pass_secrets_as_command_arguments(install_dir: Path) -> None:
    real_bins = {name: shutil.which(name) for name in ("sed", "awk", "grep")}
    assert all(real_bins.values())
    arg_log = install_dir.parent / "args.log"
    for name, real in real_bins.items():
        write_executable(
            fake_bin_dir(install_dir) / name,
            "#!/bin/sh\n"
            f'printf "{name} %s\\n" "$*" >> "$FAKE_ARG_LOG"\n'
            f'exec "{real}" "$@"\n',
        )
    result = run_install(
        install_dir,
        "--no-start",
        "--non-interactive",
        "--admin-port",
        "18084",
        "--grafana-port",
        "13002",
        env={"FAKE_ARG_LOG": str(arg_log)},
    )
    assert result.returncode == 0, result.stderr
    logged = arg_log.read_text(encoding="utf-8") if arg_log.exists() else ""
    assert logged, "ожидались вызовы awk/grep для проверки, что тест действительно перехватывает аргументы"
    values = read_env(install_dir / ".env")
    for key in REQUIRED_SECRETS:
        assert values[key] not in logged, f"секрет {key} попал в аргументы внешней команды"
    assert not any(line.startswith("sed ") for line in logged.splitlines())


def test_install_script_fails_if_openssl_fails_or_returns_bad_value(install_dir: Path) -> None:
    write_executable(fake_bin_dir(install_dir) / "openssl", "#!/bin/sh\nexit 1\n")
    failed = run_install(
        install_dir,
        "--no-start",
        "--non-interactive",
        "--admin-port",
        "18091",
        "--grafana-port",
        "13009",
    )
    assert failed.returncode != 0
    assert "openssl" in failed.stderr
    assert not (install_dir / ".env").exists()
    assert temp_env_files(install_dir) == []

    write_executable(
        fake_bin_dir(install_dir) / "openssl", "#!/bin/sh\nprintf 'abc\\n'\nexit 0\n"
    )
    bad_value = run_install(
        install_dir,
        "--no-start",
        "--non-interactive",
        "--admin-port",
        "18091",
        "--grafana-port",
        "13009",
    )
    assert bad_value.returncode != 0
    assert "неожиданного формата" in bad_value.stderr
    assert not (install_dir / ".env").exists()
    assert temp_env_files(install_dir) == []


def test_install_script_rejects_same_invalid_and_busy_ports(install_dir: Path) -> None:
    same = run_install(
        install_dir, "--no-start", "--non-interactive", "--admin-port", "18085", "--grafana-port", "18085"
    )
    assert same.returncode != 0
    assert "должны различаться" in same.stderr
    assert not (install_dir / ".env").exists()

    invalid = run_install(
        install_dir, "--no-start", "--non-interactive", "--admin-port", "abc", "--grafana-port", "13005"
    )
    assert invalid.returncode != 0
    assert "некорректный порт" in invalid.stderr
    assert not (install_dir / ".env").exists()

    fake_ss_busy_for(install_dir, "18088")
    busy = run_install(
        install_dir, "--no-start", "--non-interactive", "--admin-port", "18088", "--grafana-port", "13005"
    )
    assert busy.returncode != 0
    assert "уже занят" in busy.stderr
    assert not (install_dir / ".env").exists()


def test_install_script_reports_broken_port_check(install_dir: Path) -> None:
    write_executable(fake_bin_dir(install_dir) / "ss", "#!/bin/sh\nexit 2\n")
    result = run_install(
        install_dir,
        "--no-start",
        "--non-interactive",
        "--admin-port",
        "18086",
        "--grafana-port",
        "13007",
    )
    assert result.returncode != 0
    assert "не удалось проверить занятость порта" in result.stderr
    assert not (install_dir / ".env").exists()


def test_install_script_clears_conflicting_environment_before_compose(install_dir: Path) -> None:
    env_log = install_dir.parent / "docker-env.log"
    write_executable(
        fake_bin_dir(install_dir) / "docker",
        "#!/bin/sh\n"
        'if [ "$1" = "info" ]; then exit 0; fi\n'
        'if [ "$1" = "compose" ]; then\n'
        '  case "$2" in\n'
        "    version) exit 0 ;;\n"
        '    up) env > "$FAKE_DOCKER_ENV_LOG"; exit 0 ;;\n'
        "    ps) exit 0 ;;\n"
        "  esac\n"
        "fi\n"
        "exit 0\n",
    )
    write_executable(fake_bin_dir(install_dir) / "curl", "#!/bin/sh\nexit 0\n")

    conflicting = {
        "ADMIN_PASSWORD": "from-shell-admin",
        "POSTGRES_PASSWORD": "from-shell-db",
        "GRAFANA_ADMIN_PASSWORD": "from-shell-grafana",
        "SECRETS_KEY": "from-shell-secrets-key",
        "ADMIN_PORT": "19999",
        "GRAFANA_PORT": "19998",
        "RAW_RETENTION_DAYS": "999",
        "COMPOSE_FILE": "/tmp/evil-compose.yaml",
        "COMPOSE_PROJECT_NAME": "evil",
        "FAKE_DOCKER_ENV_LOG": str(env_log),
    }
    result = run_install(
        install_dir,
        "--non-interactive",
        "--admin-port",
        "18092",
        "--grafana-port",
        "13011",
        env=conflicting,
    )
    assert result.returncode == 0, result.stderr
    assert "Trafik Flow настроен" in result.stdout
    assert env_log.is_file()
    logged_keys = {
        line.split("=", 1)[0]
        for line in env_log.read_text(encoding="utf-8").splitlines()
        if "=" in line
    }
    for key in (
        "ADMIN_PASSWORD",
        "POSTGRES_PASSWORD",
        "GRAFANA_ADMIN_PASSWORD",
        "SECRETS_KEY",
        "ADMIN_PORT",
        "GRAFANA_PORT",
        "RAW_RETENTION_DAYS",
        "COMPOSE_FILE",
        "COMPOSE_PROJECT_NAME",
    ):
        assert key not in logged_keys, f"{key} не должна попадать в окружение docker compose"
    values = read_env(install_dir / ".env")
    assert values["ADMIN_PORT"] == "18092"
    assert values["ADMIN_PASSWORD"] != "from-shell-admin"
    assert values["ADMIN_PASSWORD"] not in result.stdout + result.stderr
