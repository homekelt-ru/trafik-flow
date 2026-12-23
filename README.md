# Trafik Flow

Проект сбора статистики трафика с интерфейсов **MikroTik RouterOS** и **Cisco IOS / IOS-XE / NX-OS** по SNMP v2c/v3. Работает в Docker Compose: Python-коллектор опрашивает устройства, TimescaleDB хранит временные ряды, Grafana строит графики.

> **Пошаговая установка с нуля** (Docker, пароли, выбор порта Grafana, настройка SNMP и первый запуск) — в файле [INSTALL.md](INSTALL.md).

## Возможности

- SNMP v2c и SNMP v3 (`noAuthNoPriv`, `authNoPriv`, `authPriv`).
- Автообнаружение интерфейсов по стандартным MIB `IF-MIB`, фильтрация по имени, описанию и alias.
- Входящий и исходящий трафик, загрузка интерфейса, ошибки и отбросы.
- Расчёт скорости по 64-битным счётчикам с fallback на 32-битные, обработка переполнения и сброса счётчиков.
- История: сырые замеры (60 секунд по умолчанию) — 30 дней, часовые агрегаты — 2 года. Сроки задаются в `.env`.
- Два готовых дашборда Grafana, провижининг датасорса и дашбордов при первом запуске.
- Изоляция сбоев: недоступность одного устройства не останавливает опрос остальных; ошибки опроса видны на дашборде.
- Секреты не хранятся в git и не попадают в логи.

## Архитектура

```text
MikroTik / Cisco (SNMP, UDP 161)
              │  IF-MIB: ifHCInOctets, ifHCOutOctets, ifName, ifOperStatus, ...
              ▼
   collector (Python 3.12 + pysnmp)
              │  раз в poll_interval_seconds
              ▼
   TimescaleDB (PostgreSQL 16 + TimescaleDB)
              │  роль grafana_ro только на чтение
              ▼
   Grafana (провижининг датасорса и дашбордов)
```

Сервисы Docker Compose:

| Сервис | Назначение |
| --- | --- |
| `db` | TimescaleDB, постоянный volume `db_data` |
| `migrate` | Одноразовый сервис: миграции Alembic и применение политик хранения/сжатия |
| `collector` | Опрос устройств и запись статистики |
| `grafana` | Дашборды, публикуется на порту `GRAFANA_PORT` (по умолчанию `3000`) |

## Быстрый старт

Требования: Docker Engine с Docker Compose v2, сетевой доступ по UDP к SNMP-порту устройств (обычно 161) и включённый на устройствах SNMP. Подробная установка Docker и настройка сервера — в [INSTALL.md](INSTALL.md).

```bash
cp .env.example .env
cp config/secrets.env.example config/secrets.env
cp config/collector.example.yaml config/collector.yaml
```

1. В `.env` замените пароли (`POSTGRES_PASSWORD`, `GRAFANA_DB_PASSWORD`, `GRAFANA_ADMIN_PASSWORD`). Удобно генерировать их в hex-виде, чтобы не было проблем с экранированием:
   ```bash
   openssl rand -hex 24
   ```
   Там же при необходимости вручную задайте порт Grafana на хосте — `GRAFANA_PORT` (по умолчанию `3000`, например `GRAFANA_PORT=8080`).
2. В `config/secrets.env` укажите SNMP community/логины и пароли.
3. В `config/collector.yaml` укажите адреса устройств, при необходимости SNMP-порт устройства (`port`, по умолчанию `161`), и фильтры интерфейсов.

Запуск:

```bash
docker compose up -d --build
docker compose ps
docker compose logs -f collector
```

Grafana: `http://<IP-сервера>:<GRAFANA_PORT>` (по умолчанию <http://localhost:3000>), логин `GRAFANA_ADMIN_USER` / пароль `GRAFANA_ADMIN_PASSWORD` из `.env`. В папке **Trafik Flow** появятся дашборды:

- **Trafik Flow — обзор**: состояние устройств, ошибки опроса, текущая загрузка интерфейсов.
- **Trafik Flow — трафик и интерфейсы**: выбор устройства и интерфейса, текущие показатели, трафик, загрузка, ошибки и длинная история.

Первый замер после запуска коллектора не содержит скоростей (нужны два замера для расчёта дельты), поэтому графики заполняются после второго цикла опроса.

Пошаговая установка — в [INSTALL.md](INSTALL.md), подробная настройка SNMP, описание параметров и эксплуатация — в [docs/setup.md](docs/setup.md).

## Как считается трафик

- Скорость: `(дельта счётчика в байтах × 8) / фактическое время между замерами`, результат в бит/с.
- Предпочитаются 64-битные счётчики `ifHCInOctets` / `ifHCOutOctets`; если их нет — используются 32-битные `ifInOctets` / `ifOutOctets`.
- Уменьшение 64-битного счётчика считается сбросом (перезагрузка, очистка): замер сохраняется, скорость за этот интервал не рассчитывается, новое значение становится базой.
- Для 32-битных счётчиков учитывается однократное переполнение; сброс также не даёт отрицательных значений.
- Загрузка: `скорость / скорость интерфейса × 100%`. Скорость интерфейса берётся из `ifHighSpeed` (Мбит/с), при отсутствии — из `ifSpeed` (бит/с).
- Ошибки и отбросы хранятся и как сырые счётчики, и как прирост за интервал, и как скорость (пакетов/с).

## Конфигурация

Кратко о файлах:

- `.env` — инфраструктурные настройки и пароли БД/Grafana (не коммитится).
- `config/secrets.env` — секреты SNMP (не коммитится). Передаётся только контейнеру `collector`.
- `config/collector.yaml` — устройства и параметры опроса, включая UDP-порт SNMP каждого устройства (`port`, по умолчанию `161`) (не коммитится; шаблон — `config/collector.example.yaml`).

В `config/collector.yaml` можно ссылаться на любые переменные окружения из `config/secrets.env` через `${ИМЯ}`. Полный справочник параметров — в [docs/setup.md](docs/setup.md#3-справочник-по-конфигурации).

## Эксплуатация

```bash
# Логи
docker compose logs -f collector
docker compose logs -f grafana

# Проверить конфигурацию и опросить все устройства один раз
docker compose run --rm collector trafik-collector --once --log-level DEBUG

# Применить изменённые сроки хранения/сжатия из .env
docker compose run --rm migrate

# Пересоздать коллектор после изменения config/secrets.env или config/collector.yaml
docker compose up -d --force-recreate collector

# Остановить без удаления данных
docker compose down
```

Полное удаление данных (осторожно): `docker compose down -v`.

## Разработка и тесты

```bash
cd collector
python3 -m venv .venv
. .venv/bin/activate
pip install -e '.[dev]'

# Модульные тесты (без БД и сети)
pytest

# Интеграционные тесты с настоящей TimescaleDB
# ВНИМАНИЕ: очищают схему public в указанной тестовой БД.
docker run -d --rm --name trafik-test-db \
  -e POSTGRES_USER=trafik -e POSTGRES_PASSWORD=test -e POSTGRES_DB=trafik_test \
  -p 55432:5432 timescale/timescaledb:2.32.3-pg16

TEST_DATABASE_URL=postgresql://trafik:test@127.0.0.1:55432/trafik_test pytest -m integration
```

Интеграционные тесты применяют миграции Alembic, проверяют запись устройств/интерфейсов/замеров, обработку ошибок, heartbeat, непрерывный агрегат `samples_hourly`, политики хранения и совместную работу коллектора с репозиторием.

## Структура проекта

```text
.
├── INSTALL.md                   # пошаговая установка
├── README.md
├── compose.yaml
├── .env.example
├── config/
│   ├── collector.example.yaml
│   └── secrets.env.example
├── collector/
│   ├── Dockerfile
│   ├── pyproject.toml
│   ├── alembic.ini
│   ├── migrations/              # миграции схемы TimescaleDB
│   ├── src/trafik_flow/         # коллектор, SNMP, расчёт скоростей, репозиторий
│   └── tests/                   # модульные и интеграционные тесты
├── db/init/10-grafana-readonly.sh
├── docs/
│   └── setup.md                 # справочник по настройке и эксплуатации
└── grafana/
    ├── dashboards/              # overview.json, interfaces.json
    └── provisioning/            # датасорс и провайдер дашбордов
```

## Ограничения первой версии

- Нет алертинга, отчётов/экспорта CSV и управления устройствами через UI — устройства редактируются в `config/collector.yaml`.
- Сбор только по SNMP IF-MIB: без NetFlow, sFlow и DPI.
- Устройства опрашиваются последовательно по столбцам IF-MIB; для большого числа интерфейсов на устройство может потребоваться несколько секунд.
- При недоступной БД коллектор не накапливает данные в памяти: цикл пропускается, при восстановлении БД скорость считается от последнего сохранённого замера.
