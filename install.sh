#!/usr/bin/env bash
# Установочный скрипт Trafik Flow.
#
# Что делает:
#   1. Создаёт .env из .env.example и автоматически генерирует все пароли и ключи
#      (БД, админ-панель, SECRETS_KEY, ADMIN_SESSION_SECRET).
#   2. Спрашивает TCP-порт админ-панели и UDP-порт NetFlow/IPFIX
#      (можно задать параметрами).
#   3. Запускает docker compose up -d --build и ждёт готовности админ-панели.
#
# Повторный запуск безопасен: существующий .env не перезаписывается, пароли не
# меняются; недостающие новые переменные (например, при обновлении) добавляются.

set -euo pipefail
umask 077

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

ADMIN_PORT_ARG=""
FLOW_PORT_ARG=""
NON_INTERACTIVE=0
NO_START=0
INSTALL_DOCKER=0
DOCKER_CMD=(docker)
TEMP_PATHS=()

die() {
  printf 'Ошибка: %s\n' "$*" >&2
  exit 1
}

info() {
  printf '%s\n' "$*" >&2
}

cleanup_temps() {
  local path
  for path in "${TEMP_PATHS[@]}"; do
    if [[ -n "$path" && -e "$path" ]]; then
      rm -f -- "$path" 2>/dev/null || true
    fi
  done
}

trap cleanup_temps EXIT

usage() {
  cat <<'EOF'
Установка Trafik Flow: генерация .env со случайными паролями и запуск сервисов.

Использование:
  ./install.sh [параметры]

Параметры:
  --admin-port PORT       TCP-порт веб-панели на хосте (по умолчанию 8081)
  --flow-port PORT        UDP-порт приёма NetFlow/IPFIX на хосте (по умолчанию 2055)
  --non-interactive       не задавать вопросы, использовать значения по умолчанию
  --no-start              только подготовить .env, не запускать Docker
  --install-docker        установить Docker Engine и Compose, если их нет
                          (используется официальный скрипт https://get.docker.com)
  -h, --help              показать эту справку

Без --non-interactive скрипт предложит выбрать порты (Enter — значения по умолчанию).
Пароли и ключи генерируются случайно (openssl rand -hex) и сохраняются в .env
с правами 600; на экран и в аргументы внешних команд они не передаются.

Повторный запуск не меняет существующий .env и пароли. Если .env ещё нет,
будут созданы все пароли и ключи; если .env уже есть, но в нём не хватает
новых переменных (например, после обновления), они будут добавлены.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --admin-port)
      [[ $# -ge 2 ]] || die "для --admin-port нужно указать номер порта"
      ADMIN_PORT_ARG="$2"
      shift 2
      ;;
    --admin-port=*)
      ADMIN_PORT_ARG="${1#*=}"
      shift
      ;;
    --flow-port)
      [[ $# -ge 2 ]] || die "для --flow-port нужно указать номер порта"
      FLOW_PORT_ARG="$2"
      shift 2
      ;;
    --flow-port=*)
      FLOW_PORT_ARG="${1#*=}"
      shift
      ;;
    --non-interactive)
      NON_INTERACTIVE=1
      shift
      ;;
    --no-start)
      NO_START=1
      shift
      ;;
    --install-docker)
      INSTALL_DOCKER=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      printf 'Неизвестный параметр: %s\n\n' "$1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

[[ -f .env.example && ! -L .env.example ]] || die "не найден обычный файл .env.example. Запустите скрипт из каталога проекта Trafik Flow"
[[ -f compose.yaml && ! -L compose.yaml ]] || die "не найден обычный файл compose.yaml. Запустите скрипт из каталога проекта Trafik Flow"

# --- Вспомогательные функции ---

# .env должен быть обычным файлом или отсутствовать: симлинки и каталоги отклоняем,
# чтобы под root не изменить случайный файл по ссылке.
assert_env_file_safe() {
  if [[ -L .env ]]; then
    die ".env является символической ссылкой. Скрипт не изменяет symlink: замените .env обычным файлом или удалите ссылку"
  fi
  if [[ -e .env && ! -f .env ]]; then
    die ".env существует, но не является обычным файлом. Удалите его или замените обычным файлом"
  fi
}

get_env_value() {
  local file="$1" key="$2" default="${3:-}"
  local value
  value="$(awk -v key="$key" '
    index($0, key "=") == 1 { print substr($0, length(key) + 2); exit }
  ' "$file" 2>/dev/null || true)"
  if [[ -n "$value" ]]; then
    printf '%s\n' "$value"
  else
    printf '%s\n' "$default"
  fi
}

# Перезаписывает файл через приватный временный файл. Значение key никогда не
# передаётся аргументом внешним командам (только встроенный printf в файл).
set_env_value() {
  local file="$1" key="$2" value="$3"
  local tmp line found=0
  tmp="$(mktemp "${file}.tmp.XXXXXX")" || die "не удалось создать временный файл для .env"
  TEMP_PATHS+=("$tmp")
  while IFS= read -r line || [[ -n "$line" ]]; do
    if [[ "$line" == "${key}="* ]]; then
      printf '%s=%s\n' "$key" "$value"
      found=1
    else
      printf '%s\n' "$line"
    fi
  done <"$file" >"$tmp"
  if [[ "$found" -eq 0 ]]; then
    printf '%s=%s\n' "$key" "$value" >>"$tmp"
  fi
  mv -f -- "$tmp" "$file"
}

chown_to_sudo_user() {
  local file="$1"
  if [[ "$(id -u)" -eq 0 && -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
    local group
    group="$(id -gn "$SUDO_USER" 2>/dev/null || printf '%s' "$SUDO_USER")"
    chown "${SUDO_USER}:${group}" "$file" 2>/dev/null || true
  fi
}

finalize_env_permissions() {
  local file="$1"
  chmod 600 "$file"
  chown_to_sudo_user "$file"
}

validate_port() {
  local value="$1"
  [[ "$value" =~ ^[0-9]{1,5}$ ]] || return 1
  (( 10#$value >= 1 && 10#$value <= 65535 ))
}

# Возвращает 0, если порт занят, 1 — если свободен. Отсутствие ss или ошибка
# проверки — это ошибка установки, а не «порт свободен».
port_is_in_use() {
  local port="$1" protocol="${2:-tcp}" output flag="-ltnH"
  if [[ "$protocol" == "udp" ]]; then
    flag="-lunH"
  fi
  command -v ss >/dev/null 2>&1 || die "не найдена утилита ss (пакет iproute2) — она нужна для проверки занятости портов. Установите iproute2 (apt-get install -y iproute2) и повторите запуск"
  if ! output="$(ss "$flag" "sport = :${port}" 2>/dev/null)"; then
    die "не удалось проверить занятость порта ${port} с помощью ss"
  fi
  [[ -n "$output" ]]
}

port_matches_any() {
  local port="$1"
  shift
  local other
  for other in "$@"; do
    if [[ -n "$other" && "$port" -eq "$other" ]]; then
      return 0
    fi
  done
  return 1
}

# Выбирает порт: параметр → интерактивный вопрос → значение по умолчанию.
# В stdout печатается только итоговый номер порта, все сообщения — в stderr.
# Аргументы: label default provided protocol [other_port ...]
resolve_port() {
  local label="$1" default="$2" provided="$3" protocol="$4"
  shift 4
  local port=""

  if [[ -n "$provided" ]]; then
    validate_port "$provided" || die "некорректный порт для «${label}»: ${provided}. Нужно целое число от 1 до 65535"
    port=$((10#$provided))
    if port_matches_any "$port" "$@"; then
      die "порты сервисов должны различаться (${port} уже выбран для другого сервиса)"
    fi
    if port_is_in_use "$port" "$protocol"; then
      die "порт ${port} для «${label}» уже занят. Укажите другой через параметр или измените .env"
    fi
    printf '%s\n' "$port"
    return 0
  fi

  if [[ "$NON_INTERACTIVE" -eq 1 || ! -t 0 ]]; then
    port=$((10#$default))
    if port_matches_any "$port" "$@"; then
      die "порты сервисов должны различаться (${port} уже выбран для другого сервиса)"
    fi
    if port_is_in_use "$port" "$protocol"; then
      die "порт ${port} для «${label}» уже занят. Укажите другой через параметр или измените .env"
    fi
    printf '%s\n' "$port"
    return 0
  fi

  local input normalized
  while true; do
    if ! read -r -p "${label} [${default}]: " input; then
      input=""
    fi
    [[ -z "$input" ]] && input="$default"
    if ! validate_port "$input"; then
      info "Порт должен быть целым числом от 1 до 65535. Попробуйте ещё раз."
      continue
    fi
    normalized=$((10#$input))
    if port_matches_any "$normalized" "$@"; then
      info "Этот порт уже выбран для другого сервиса. Укажите другой."
      continue
    fi
    if port_is_in_use "$normalized" "$protocol"; then
      info "Порт ${normalized} уже занят. Укажите другой."
      continue
    fi
    printf '%s\n' "$normalized"
    return 0
  done
}

# Печатает случайное hex-значение в stdout; при ошибке openssl завершает скрипт.
generate_secret() {
  local bytes="$1" value
  value="$(openssl rand -hex "$bytes" 2>/dev/null)" || die "не удалось сгенерировать случайное значение (openssl rand -hex ${bytes})"
  if [[ ! "$value" =~ ^[0-9a-f]+$ || "${#value}" -ne $((bytes * 2)) ]]; then
    die "openssl rand вернул значение неожиданного формата — установка остановлена"
  fi
  printf '%s\n' "$value"
}

# --- Существующий .env ---

prepare_existing_env() {
  assert_env_file_safe
  info "Файл .env уже существует — использую сохранённые в нём пароли, ключи и порты."

  if grep -Eq '^(POSTGRES_PASSWORD|ADMIN_PASSWORD|ADMIN_SESSION_SECRET|SECRETS_KEY)=replace-with-' .env; then
    die "в .env остались значения-заглушки (replace-with-...). Для чистой установки удалите .env и запустите скрипт снова. Если база уже создана с этими паролями, сначала смените пароли в БД или пересоздайте volume"
  fi

  # Все изменения делаем в приватной копии; исходный .env не трогаем до успешного завершения проверок.
  local tmp
  tmp="$(mktemp "${SCRIPT_DIR}/.env.new.XXXXXX")" || die "не удалось создать временный файл для .env"
  TEMP_PATHS+=("$tmp")
  cp .env "$tmp"
  chmod 600 "$tmp"

  local changed=0
  local added=()
  local key value line

  # Удаляем переменные удалённого компонента Grafana из старого .env.
  local had_grafana=0
  local filtered
  filtered="$(mktemp "${SCRIPT_DIR}/.env.filter.XXXXXX")" || die "не удалось создать временный файл для .env"
  TEMP_PATHS+=("$filtered")
  while IFS= read -r line || [[ -n "$line" ]]; do
    if [[ "$line" == GRAFANA_* ]]; then
      had_grafana=1
      continue
    fi
    printf '%s\n' "$line"
  done <"$tmp" >"$filtered"
  chmod 600 "$filtered"
  mv -f -- "$filtered" "$tmp"
  if [[ "$had_grafana" -eq 1 ]]; then
    added+=("удалены устаревшие переменные GRAFANA_*")
    changed=1
  fi

  set_default_if_missing() {
    local name="$1" fallback="$2"
    if [[ -z "$(get_env_value "$tmp" "$name")" ]]; then
      set_env_value "$tmp" "$name" "$fallback"
      added+=("${name}=${fallback}")
      changed=1
    fi
  }

  set_default_if_missing POSTGRES_DB trafik
  set_default_if_missing POSTGRES_USER trafik
  set_default_if_missing ADMIN_USERNAME admin
  set_default_if_missing ADMIN_COOKIE_SECURE false
  set_default_if_missing RAW_RETENTION_DAYS 30
  set_default_if_missing HOURLY_RETENTION_DAYS 730
  set_default_if_missing FLOW_RETENTION_DAYS 30
  set_default_if_missing COMPRESSION_AFTER_DAYS 7
  set_default_if_missing HEALTHCHECK_MAX_AGE_SECONDS 300
  set_default_if_missing FLOW_FLUSH_INTERVAL_SECONDS 5
  set_default_if_missing FLOW_AGGREGATION_SECONDS 10
  set_default_if_missing FLOW_MAX_EXPORTERS 2048
  set_default_if_missing FLOW_EXPORTER_RETENTION_DAYS 30

  for key in POSTGRES_PASSWORD ADMIN_PASSWORD; do
    if [[ -z "$(get_env_value "$tmp" "$key")" ]]; then
      value="$(generate_secret 24)" || exit 1
      set_env_value "$tmp" "$key" "$value"
      added+=("$key")
      changed=1
    fi
  done
  for key in ADMIN_SESSION_SECRET SECRETS_KEY; do
    if [[ -z "$(get_env_value "$tmp" "$key")" ]]; then
      value="$(generate_secret 32)" || exit 1
      set_env_value "$tmp" "$key" "$value"
      added+=("$key")
      changed=1
    fi
  done

  local admin_port flow_port
  admin_port="$(get_env_value "$tmp" ADMIN_PORT)"
  if [[ -z "$admin_port" ]]; then
    admin_port="$(resolve_port "Порт веб-панели" 8081 "$ADMIN_PORT_ARG" tcp)" || exit 1
    set_env_value "$tmp" ADMIN_PORT "$admin_port"
    added+=("ADMIN_PORT=${admin_port}")
    changed=1
  elif ! validate_port "$admin_port"; then
    die "некорректный ADMIN_PORT=${admin_port} в .env (нужно 1..65535)"
  else
    admin_port=$((10#$admin_port))
  fi

  flow_port="$(get_env_value "$tmp" FLOW_PORT)"
  if [[ -z "$flow_port" ]]; then
    flow_port="$(resolve_port "Порт NetFlow/IPFIX (UDP)" 2055 "$FLOW_PORT_ARG" udp "$admin_port")" || exit 1
    set_env_value "$tmp" FLOW_PORT "$flow_port"
    added+=("FLOW_PORT=${flow_port}")
    changed=1
  elif ! validate_port "$flow_port"; then
    die "некорректный FLOW_PORT=${flow_port} в .env (нужно 1..65535)"
  else
    flow_port=$((10#$flow_port))
    if [[ "$flow_port" -eq "$admin_port" ]]; then
      die "ADMIN_PORT и FLOW_PORT должны различаться (сейчас оба ${flow_port})"
    fi
  fi

  # Атомарная замена только после всех проверок; права и владелец
  # выставляются на приватном временном файле до mv.
  assert_env_file_safe
  finalize_env_permissions "$tmp"
  mv -f -- "$tmp" .env

  if [[ "$changed" -eq 1 ]]; then
    info "Файл .env дополнен (существующие пароли и порты не изменены):"
    for key in "${added[@]}"; do
      info "  добавлено: ${key}"
    done
  fi

  ADMIN_PORT="$admin_port"
  FLOW_PORT="$flow_port"
}

# --- Новый .env ---

create_new_env() {
  command -v openssl >/dev/null 2>&1 || die "не найден openssl. Установите его (например, apt-get install -y openssl) и повторите запуск"

  info "Файл .env не найден — создаю и генерирую пароли и ключи..."
  ADMIN_PORT="$(resolve_port "Порт веб-панели" 8081 "$ADMIN_PORT_ARG" tcp)" || exit 1
  FLOW_PORT="$(resolve_port "Порт NetFlow/IPFIX (UDP)" 2055 "$FLOW_PORT_ARG" udp "$ADMIN_PORT")" || exit 1

  # Сначала генерируем все секреты с проверкой каждого вызова openssl.
  local postgres_password admin_password
  local admin_session_secret secrets_key
  postgres_password="$(generate_secret 24)" || exit 1
  admin_password="$(generate_secret 24)" || exit 1
  admin_session_secret="$(generate_secret 32)" || exit 1
  secrets_key="$(generate_secret 32)" || exit 1

  local tmp
  tmp="$(mktemp "${SCRIPT_DIR}/.env.new.XXXXXX")" || die "не удалось создать временный файл для .env"
  TEMP_PATHS+=("$tmp")
  cp .env.example "$tmp"
  chmod 600 "$tmp"

  set_env_value "$tmp" POSTGRES_DB trafik
  set_env_value "$tmp" POSTGRES_USER trafik
  set_env_value "$tmp" POSTGRES_PASSWORD "$postgres_password"
  set_env_value "$tmp" ADMIN_USERNAME admin
  set_env_value "$tmp" ADMIN_PASSWORD "$admin_password"
  set_env_value "$tmp" ADMIN_PORT "$ADMIN_PORT"
  set_env_value "$tmp" ADMIN_SESSION_SECRET "$admin_session_secret"
  set_env_value "$tmp" ADMIN_COOKIE_SECURE false
  set_env_value "$tmp" SECRETS_KEY "$secrets_key"
  set_env_value "$tmp" FLOW_PORT "$FLOW_PORT"

  finalize_env_permissions "$tmp"
  mv -f -- "$tmp" .env
  info "Файл .env создан: пароли, ключи и порты сохранены, права доступа 600."
}

# --- Docker ---

docker_info_ok() {
  "${DOCKER_CMD[@]}" info >/dev/null 2>&1
}

select_docker() {
  if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    if docker info >/dev/null 2>&1; then
      DOCKER_CMD=(docker)
      return 0
    fi
    if [[ "$(id -u)" -ne 0 ]] && command -v sudo >/dev/null 2>&1 && sudo -n docker info >/dev/null 2>&1; then
      DOCKER_CMD=(sudo docker)
      return 0
    fi
    die "Docker установлен, но недоступен текущему пользователю. Перезайдите в систему (после добавления в группу docker) или запустите скрипт через sudo"
  fi

  if [[ "$INSTALL_DOCKER" -eq 1 ]]; then
    info "Docker не найден — устанавливаю Docker Engine и Compose (get.docker.com)..."
    command -v curl >/dev/null 2>&1 || die "для установки Docker нужен curl (apt-get install -y curl)"
    if [[ "$(id -u)" -eq 0 ]]; then
      curl -fsSL https://get.docker.com | sh || die "не удалось установить Docker"
      systemctl enable --now docker >/dev/null 2>&1 || true
      DOCKER_CMD=(docker)
    else
      command -v sudo >/dev/null 2>&1 || die "для установки Docker нужны права root или sudo"
      curl -fsSL https://get.docker.com | sudo sh || die "не удалось установить Docker"
      sudo systemctl enable --now docker >/dev/null 2>&1 || true
      sudo usermod -aG docker "${USER:-$(id -un)}" >/dev/null 2>&1 || true
      DOCKER_CMD=(sudo docker)
    fi
    local attempt
    for attempt in $(seq 1 30); do
      if docker_info_ok; then
        if ! "${DOCKER_CMD[@]}" compose version >/dev/null 2>&1; then
          die "Docker установлен, но плагин Docker Compose недоступен. Установите docker-compose-plugin"
        fi
        return 0
      fi
      sleep 1
    done
    die "Docker установлен, но демон не запустился. Проверьте 'systemctl status docker' и повторите запуск"
  fi

  die "Docker не найден. Установите Docker Engine и плагин Compose (см. INSTALL.md) или запустите ./install.sh --install-docker"
}

# Переменные окружения оболочки имеют приоритет над .env в Docker Compose,
# поэтому перед запуском убираем все переменные, которые подставляет compose.yaml.
run_compose() {
  (
    unset POSTGRES_DB POSTGRES_USER POSTGRES_PASSWORD \
      ADMIN_USERNAME ADMIN_PASSWORD ADMIN_PORT ADMIN_SESSION_SECRET \
      ADMIN_COOKIE_SECURE SECRETS_KEY \
      FLOW_PORT FLOW_FLUSH_INTERVAL_SECONDS FLOW_AGGREGATION_SECONDS \
      FLOW_QUEUE_SIZE FLOW_MAX_PENDING_RECORDS FLOW_TEMPLATE_TTL_SECONDS \
      FLOW_MAX_EXPORTERS FLOW_EXPORTER_RETENTION_DAYS \
      RAW_RETENTION_DAYS HOURLY_RETENTION_DAYS FLOW_RETENTION_DAYS \
      COMPRESSION_AFTER_DAYS HEALTHCHECK_MAX_AGE_SECONDS LOG_LEVEL \
      COMPOSE_FILE COMPOSE_ENV_FILES COMPOSE_PROJECT_NAME COMPOSE_PROFILES \
      COMPOSE_PATH_SEPARATOR
    exec "${DOCKER_CMD[@]}" compose "$@"
  )
}

cleanup_legacy_grafana_volume() {
  # Старый volume Grafana больше не используется; удаляем его, если он есть.
  if "${DOCKER_CMD[@]}" volume inspect trafik-flow_grafana_data >/dev/null 2>&1; then
    if "${DOCKER_CMD[@]}" volume rm trafik-flow_grafana_data >/dev/null 2>&1; then
      info "Удалён устаревший volume Grafana trafik-flow_grafana_data."
    fi
  fi
}

wait_for_admin() {
  local port="$1"
  command -v curl >/dev/null 2>&1 || {
    info "curl не найден — пропускаю ожидание готовности админ-панели."
    return 0
  }
  printf 'Ожидание готовности админ-панели' >&2
  local attempt
  for attempt in $(seq 1 60); do
    if curl -fsS --max-time 2 "http://127.0.0.1:${port}/healthz" >/dev/null 2>&1; then
      printf ' готово\n' >&2
      return 0
    fi
    printf '.' >&2
    sleep 2
  done
  printf '\n' >&2
  return 1
}

print_access_info() {
  local admin_user
  admin_user="$(get_env_value .env ADMIN_USERNAME admin)"
  cat <<EOF

Trafik Flow настроен.

  Веб-панель:   http://<IP-сервера>:${ADMIN_PORT}
    логин: ${admin_user}
    пароль: посмотрите в .env командой  grep '^ADMIN_PASSWORD=' .env

  NetFlow/IPFIX: udp://<IP-сервера>:${FLOW_PORT}
    укажите этот адрес как target Traffic Flow / NetFlow на роутере

  Пароли и ключи хранятся только в .env (права 600) и не выводятся на экран.
  Откройте веб-панель, войдите и добавьте первое устройство.
EOF
}

# --- Основной сценарий ---

assert_env_file_safe

if [[ -f .env ]]; then
  if [[ -n "$ADMIN_PORT_ARG" || -n "$FLOW_PORT_ARG" ]]; then
    info "Параметры --admin-port/--flow-port не меняют существующий .env: они применяются только к отсутствующим портам и при создании нового .env."
  fi
  prepare_existing_env
else
  create_new_env
fi

if [[ "$NO_START" -eq 1 ]]; then
  info "Параметр --no-start: .env подготовлен, сервисы не запускались."
  print_access_info
  exit 0
fi

select_docker

info "Сборка образов и запуск сервисов..."
if ! run_compose up -d --build --remove-orphans; then
  die "не удалось запустить сервисы. Проверьте вывод выше и логи: ${DOCKER_CMD[*]} compose logs"
fi
cleanup_legacy_grafana_volume

if ! wait_for_admin "$ADMIN_PORT"; then
  run_compose ps >&2 || true
  die "админ-панель не ответила за 120 секунд. Проверьте '${DOCKER_CMD[*]} compose ps' и логи '${DOCKER_CMD[*]} compose logs migrate admin'"
fi

run_compose ps || true
print_access_info
