# Настройка и эксплуатация Trafik Flow

Пошаговая установка на чистый сервер (Docker, пароли, выбор порта Grafana, первый запуск) описана в [INSTALL.md](../INSTALL.md). Ниже — справочник по настройке SNMP, параметрам и эксплуатации.

## 1. Требования и сеть

- Docker Engine 24+ и Docker Compose v2.
- Образы: `timescale/timescaledb:2.32.3-pg16`, `grafana/grafana-oss:12.4.3`, Python-коллектор собирается из `collector/Dockerfile`.
- Сетевая доступность UDP-порта SNMP (по умолчанию 161, для устройства может быть задан свой `port`) от контейнера `collector` до устройств. Если используется обычная bridge-сеть Compose, запросы приходят с IP хоста Docker (через NAT); на оборудовании нужно разрешить этот адрес или всю сеть, из которой работает Docker-хост.
- Свободный TCP-порт на хосте для Grafana (по умолчанию 3000, задаётся `GRAFANA_PORT` в `.env`).
- Часы хоста и устройств должны быть синхронизированы (NTP): время замеров берётся с хоста коллектора, время в Grafana — из браузера и БД.

Проверка, что контейнеры видят друг друга и устройства:

```bash
docker compose ps
docker compose logs -f collector
```

## 2. Настройка SNMP на оборудовании

Коллектору достаточно доступа **только на чтение**. Отдельная учётная запись/community для мониторинга обязательна.

### MikroTik RouterOS

Включите SNMP и создайте read-only community, доступное только с адреса коллектора (пример для RouterOS 7; синтаксис зависит от версии — сверьтесь с документацией MikroTik):

```text
/snmp set enabled=yes
/snmp community add name=trafik-ro addresses=192.0.2.50/32 read-access=yes write-access=no security=none
```

Для SNMPv3 настройте пользователя в меню `/snmp` вашей версии RouterOS и укажите его в секции `snmp` конфигурации как `version: v3`. Если версия RouterOS не поддерживает выбранные SHA256/AES256, используйте `SHA` и `AES128`.

### Cisco IOS / IOS-XE

Пример для SNMPv2c с ACL:

```text
ip access-list standard SNMP-TRAFIK
 permit 192.0.2.50
snmp-server community <RO_COMMUNITY> RO SNMP-TRAFIK
```

Пример для SNMPv3 `authPriv` (если платформа поддерживает SHA256/AES256; для старых версий IOS используйте `auth sha` и `priv aes 128`):

```text
snmp-server group TRAFIK-MON v3 priv
snmp-server user trafik-monitor TRAFIK-MON v3 auth sha256 <AUTH_PASSWORD> priv aes 256 <PRIV_PASSWORD>
```

Пароли SNMPv3 должны быть не короче 8 символов. Для NX-OS используется собственная модель конфигурации SNMPv3 — включите группу/пользователя с доступом к MIB-II (`1.3.6.1.2.1.2` и `1.3.6.1.2.1.31.1.1`) и укажите те же параметры в `collector.yaml`.

### Проверка без Grafana

Самый простой способ проверить доступ и конфигурацию — разовый опрос с подробными логами:

```bash
docker compose run --rm collector trafik-collector --once --log-level DEBUG
```

В логах будут строки `Опрос выполнен: device=... interfaces=...` либо предупреждение с причиной ошибки SNMP.

## 3. Справочник по конфигурации

Файл `config/collector.yaml` (шаблон — `config/collector.example.yaml`). Секреты в нём не хранятся: используются ссылки `${ИМЯ}` на переменные из `config/secrets.env`.

### Верхний уровень

| Параметр | По умолчанию | Описание |
| --- | --- | --- |
| `poll_interval_seconds` | `60` | Интервал опроса устройств, у которых не задан собственный интервал. |
| `timeout_seconds` | `3` | Таймаут одного SNMP-запроса, секунды. |
| `retries` | `2` | Число повторных передач SNMP-запроса. Полное ожидание одного запроса: `timeout_seconds × (retries + 1)`. |
| `max_concurrent_devices` | `10` | Максимум одновременно опрашиваемых устройств (1–100). |
| `devices` | `[]` | Список устройств. Пустой список допустим: коллектор работает и обновляет heartbeat. |

### Устройство

| Параметр | По умолчанию | Описание |
| --- | --- | --- |
| `name` | — | Уникальное имя устройства (до 128 символов). Используется в БД и дашбордах. |
| `host` | — | IP-адрес или DNS-имя без схемы (`192.0.2.10`, `router.example.com`). |
| `port` | `161` | UDP-порт SNMP **на устройстве**. Указывается вручную, если SNMP доступен на нестандартном порту (например, `1161`). |
| `poll_interval_seconds` | значение верхнего уровня | Индивидуальный интервал опроса. |
| `timeout_seconds` | значение верхнего уровня | Индивидуальный таймаут. |
| `retries` | значение верхнего уровня | Индивидуальное число повторов (0–10). |
| `snmp` | — | Настройки SNMP, см. ниже. |
| `interfaces` | все интерфейсы | Фильтр обнаруживаемых интерфейсов. |

### SNMP v2c

```yaml
snmp:
  version: v2c
  community: ${MIKROTIK_COMMUNITY}
```

### SNMP v3

| Параметр | По умолчанию | Описание |
| --- | --- | --- |
| `version` | — | `v3` |
| `username` | — | Имя пользователя USM. |
| `context_name` | пусто | Необязательное имя контекста (до 32 символов); на Cisco обычно пустое. |
| `security_level` | `authPriv` | `noAuthNoPriv`, `authNoPriv` или `authPriv`. |
| `auth_protocol` | — | `MD5`, `SHA` (SHA-1), `SHA224`, `SHA256`, `SHA384`, `SHA512`. Обязателен для `authNoPriv`/`authPriv`. |
| `auth_password` | — | Пароль аутентификации, не короче 8 символов. |
| `priv_protocol` | — | `DES`, `3DES`, `AES128`, `AES192`, `AES256`. Обязателен для `authPriv`. |
| `priv_password` | — | Пароль шифрования, не короче 8 символов. |

Особенности:

- Для `noAuthNoPriv` поля `auth_*` и `priv_*` задавать нельзя; для `authNoPriv` нельзя задавать `priv_*` — конфигурация с лишними полями отклоняется при старте.
- `AES192` и `AES256` используют вариант Blumenthal (OID Cisco/Blumenthal), совместимый с Cisco и большинством реализаций USM. `AES128` — стандартный RFC 3826.
- Регистр в названиях протоколов не важен; принимаются алиасы `aes` → `AES128`, `sha-256` → `SHA256` и т. п.

Пример:

```yaml
snmp:
  version: v3
  username: ${CISCO_SNMP_USER}
  security_level: authPriv
  auth_protocol: SHA256
  auth_password: ${CISCO_SNMP_AUTH_PASSWORD}
  priv_protocol: AES256
  priv_password: ${CISCO_SNMP_PRIV_PASSWORD}
```

### Фильтр интерфейсов

```yaml
interfaces:
  include:
    - '^(GigabitEthernet|TenGigabitEthernet|Port-channel)'
  exclude:
    - 'mgmt'
```

- Регулярные выражения Python, поиск без учёта регистра.
- Шаблон проверяется по имени (`ifName`), описанию (`ifDescr`) и alias (`ifAlias`).
- Пустой или отсутствующий `include` означает «все интерфейсы». `exclude` имеет приоритет.
- Некорректное регулярное выражение вызывает ошибку конфигурации при старте.
- Если под фильтр не подошёл ни один интерфейс, опрос считается успешным, но коллектор пишет предупреждение в лог.

### Подстановка секретов

- Синтаксис: `${ИМЯ_ПЕРЕМЕННОЙ}`. Значение берётся из окружения контейнера `collector`, куда переменные попадают из `config/secrets.env`.
- Если переменная не задана, коллектор завершится с ошибкой конфигурации, не раскрывая значения секретов.
- Чтобы добавить новую переменную, просто добавьте строку `MY_SECRET=...` в `config/secrets.env` и ссылку `${MY_SECRET}` в `collector.yaml`.
- После изменения `config/secrets.env` контейнер нужно **пересоздать**: `docker compose up -d --force-recreate collector` (`docker compose restart` не перечитывает env-файл).

## 4. Переменные окружения

Файл `.env` (шаблон — `.env.example`):

| Переменная | По умолчанию | Назначение |
| --- | --- | --- |
| `POSTGRES_DB` | `trafik` | Имя БД. |
| `POSTGRES_USER` | `trafik` | Владелец БД и пользователь миграций/коллектора. |
| `POSTGRES_PASSWORD` | обязательно | Пароль пользователя БД. |
| `GRAFANA_DB_PASSWORD` | обязательно | Пароль роли `grafana_ro` (создаётся при первой инициализации БД). |
| `GRAFANA_ADMIN_USER` | `admin` | Администратор Grafana. |
| `GRAFANA_ADMIN_PASSWORD` | обязательно | Пароль администратора Grafana. |
| `GRAFANA_PORT` | `3000` | Публикуемый TCP-порт Grafana на хосте. Можно указать любой свободный порт вручную, например `8080`; после изменения выполните `docker compose up -d`. |
| `RAW_RETENTION_DAYS` | `30` | Сколько дней хранить сырые замеры. |
| `HOURLY_RETENTION_DAYS` | `730` | Сколько дней хранить часовые агрегаты. |
| `COMPRESSION_AFTER_DAYS` | `7` | Через сколько дней сжимать старые чанки `samples`. |
| `HEALTHCHECK_MAX_AGE_SECONDS` | `300` | Допустимый возраст heartbeat для healthcheck коллектора (не меньше 10). |
| `LOG_LEVEL` | `INFO` | Уровень логирования коллектора (`DEBUG`, `INFO`, `WARNING`, `ERROR`). |

Пароли БД и Grafana рекомендуется генерировать в hex-виде (`openssl rand -hex 24`): provisioning Grafana подставляет значения из окружения, и символ `$` в пароле может быть обработан как переменная.

## 5. Запуск и первая проверка

```bash
cp .env.example .env
cp config/secrets.env.example config/secrets.env
cp config/collector.example.yaml config/collector.yaml
# отредактируйте три файла
docker compose up -d --build
docker compose ps
```

Порядок запуска: `db` (healthcheck) → `migrate` (миграции и политики, завершается с кодом 0) → `collector` и `grafana`. Если `migrate` завершился ошибкой, `collector` и `grafana` не запустятся; смотрите `docker compose logs migrate`.

Ожидаемые записи в логах коллектора:

```text
Коллектор запущен: devices=N poll_interval=60.0s max_concurrent=10
Опрос выполнен: device=mikrotik-edge interfaces=2 duration_ms=...
```

При ошибке:

```text
SNMP-опрос не удался: device=cisco-core error=SnmpError: SNMP: No SNMP response received before timeout
```

Эта ошибка также появится в таблице устройств на дашборде «Обзор» и в счётчике «Устройств с ошибками опроса».

Healthcheck контейнера `collector` проверяет, что heartbeat в БД обновляется не реже `HEALTHCHECK_MAX_AGE_SECONDS`. Heartbeat пишется каждые 30 секунд, даже если опрос устройств не выполнялся.

## 6. Хранение данных

Таблицы:

- `devices` — устройства из конфигурации; удалённые из конфига устройства получают `enabled = false`, история сохраняется.
- `interfaces` — обнаруженные интерфейсы; `present = false` у интерфейсов, пропавших при последнем опросе.
- `samples` — гипертаблица TimescaleDB с замерами (первичный ключ `(time, interface_id)`):
  - `in_octets`, `out_octets` — выбранные счётчики октетов (64- или 32-битные);
  - `in_bps`, `out_bps` — скорость, бит/с;
  - `in_errors`, `out_errors`, `in_discards`, `out_discards` — сырые счётчики;
  - `*_delta` — прирост за интервал, `*_ps` — прирост в секунду;
  - `oper_status`, `utilization_in_pct`, `utilization_out_pct`.
- `samples_hourly` — непрерывный агрегат (continuous aggregate) с часовыми средними и максимумами скорости/загрузки и суммами ошибок/отбросов. Политика обновления: каждые 30 минут, окно от 3 дней назад до 1 часа назад; свежие данные доступны через real-time aggregation.
- `collector_state` — последняя попытка/успех опроса, текст последней ошибки, длительность.
- `collector_heartbeat` — одна строка с временем последнего heartbeat коллектора.

Политики хранения и сжатия создаются командой `trafik-apply-policies`, которую выполняет сервис `migrate`. Значения берутся из `.env`; команда идемпотентна и пересоздаёт политики при каждом запуске.

Чтобы изменить сроки хранения/сжатия:

1. Измените `RAW_RETENTION_DAYS`, `HOURLY_RETENTION_DAYS` и/или `COMPRESSION_AFTER_DAYS` в `.env`.
2. Примените изменения:
   ```bash
   docker compose run --rm migrate
   ```
3. Проверить активные политики:
   ```bash
   docker compose exec db psql -U trafik -d trafik -c \
     "SELECT proc_name, config FROM timescaledb_information.jobs WHERE proc_name LIKE 'policy_%' ORDER BY proc_name;"
   ```

Уменьшение срока хранения приведёт к удалению более старых данных при следующем запуске политики TimescaleDB. Сжатие доступно в TimescaleDB Community Edition (используемый образ `timescale/timescaledb`).

### Резервное копирование

```bash
docker compose exec -T db sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc' > trafik-backup.dump
```

Восстановление выполняйте в отдельную базу/стенд с учётом особенностей TimescaleDB (см. документацию TimescaleDB по `pg_dump`/`pg_restore` и `timescaledb_pre_restore`/`timescaledb_post_restore`). Перед обновлением образов БД сделайте резервную копию.

## 7. Обновление и обслуживание

```bash
# Обновление кода и образов (миграции выполнятся сервисом migrate)
docker compose up -d --build

# Если нужно принудительно повторить миграции и применить политики
docker compose run --rm migrate

# Изменён collector.yaml или secrets.env
docker compose up -d --force-recreate collector

# Логи
docker compose logs -f collector
docker compose logs -f db
docker compose logs -f grafana
```

Важно:

- Пароли `POSTGRES_PASSWORD` и `GRAFANA_DB_PASSWORD` применяются при **первой** инициализации volume `db_data`. Если изменить их в `.env` позже, существующая БД не изменит пароли — нужно сменить пароль в БД (`ALTER ROLE ... PASSWORD ...`) или пересоздать volume (потеря данных).
- `config/collector.yaml` читается при старте коллектора; для применения изменений достаточно пересоздать/перезапустить контейнер. Ссылки на новые переменные из `secrets.env` требуют пересоздания контейнера.
- При удалении устройства из `collector.yaml` его история остаётся в БД; устройство скрывается с дашбордов (`enabled = false`). Чтобы удалить данные полностью, удалите устройство из `devices` вручную (каскадно удалятся интерфейсы, замеры и состояние).

## 8. Диагностика

| Симптом | Вероятная причина | Что делать |
| --- | --- | --- |
| `No SNMP response received before timeout` | Нет доступа UDP/161, неверный host/port, ACL/community, SNMP выключен | Проверьте доступ с хоста Docker и ACL на устройстве; запустите `--once --log-level DEBUG`. |
| `No SNMP response...` только для SNMPv3 | Неверный пользователь, протокол, пароль или имя контекста | Сверьте настройки USM на устройстве и в `collector.yaml`; для нестандартного контекста задайте `context_name`. |
| В логах `Необязательный столбец не получен` | Устройство не поддерживает часть IF-MIB (например, `ifAlias` или `ifHighSpeed`) | Не критично: столбец пропущен, остальные данные собраны. При необходимости обновите ПО устройства. |
| Нет графиков по интерфейсу | Первый замер ещё не имеет скоростей; интерфейс не прошёл фильтр; выбрано устройство без интерфейсов | Дождитесь второго опроса; проверьте `interfaces.include/exclude` и логи; на дашборде выберите устройство и интерфейс. |
| На дашборде нет текущей загрузки | Последний замер старше 15 минут или устройство не опрашивается | Проверьте `docker compose ps`, логи коллектора, heartbeat. |
| `permission denied for table ...` в Grafana | Роль `grafana_ro` создана, но гранты не применены к новым объектам | Выполните `docker compose run --rm migrate` (команда `trafik-apply-policies` выдаёт SELECT на все таблицы `public`). |
| `migrate` падает с ошибкой `extension "timescaledb" is not available` | Используется обычный образ PostgreSQL вместо TimescaleDB | Используйте `timescale/timescaledb:...` и не меняйте образ на `postgres`. |
| `collector` в статусе `unhealthy` | Нет свежего heartbeat: коллектор не запущен, потерял БД или завис на длинном опросе | `docker compose logs collector`; при очень долгих опросах увеличьте `HEALTHCHECK_MAX_AGE_SECONDS`. |
| Grafana не видит новые устройства | Кэш переменных/дашборда или устройство ещё не опрошено | Обновите дашборд; проверьте, что коллектор пересоздан после правки конфига. |
| `database is locked`/нет подключения к БД | `db` ещё запускается или недоступна | `docker compose ps`, `docker compose logs db`; collector переподключится на следующем цикле. |

Уровень логирования коллектора задаётся переменной `LOG_LEVEL` (или флагом `--log-level`). Для отладки без постоянного цикла используйте `--once`.

## 9. Безопасность

- Давайте коллектору только read-only SNMP-доступ (community RO / USM-пользователь без записи) и ограничивайте его адресом Docker-хоста.
- Grafana подключается к БД ролью `grafana_ro` только на чтение; порт БД наружу не публикуется.
- Файлы `.env` и `config/secrets.env` не коммитятся (см. `.gitignore`). Ограничьте права: `chmod 600 .env config/secrets.env`.
- Grafana по умолчанию слушает `0.0.0.0:3000`. В продакшене закройте порт firewall или поставьте перед Grafana reverse proxy с HTTPS и ограничением доступа.
- Публикация Grafana без TLS допустима только в доверенной сети.

## 10. Разработка и проверки

Структура Python-пакета `collector/src/trafik_flow`:

- `config.py` — pydantic-модели конфигурации, интерполяция `${VAR}`, настройки БД и retention.
- `snmp.py` — pysnmp-бэкенд, обход столбцов IF-MIB, сборка интерфейсов, обработка необязательных столбцов.
- `rates.py` — `RateTracker`: расчёт скоростей, обработка сбросов/переполнения, fallback 64→32 бита.
- `repository.py` — SQL-операции через psycopg 3 (устройства, интерфейсы, замеры, состояние, heartbeat).
- `collector.py` — планировщик, изоляция ошибок, откат состояния при ошибке записи в БД.
- `policies.py` — применение retention/compression-политик (`trafik-apply-policies`).
- `healthcheck.py` — проверка свежести heartbeat (`trafik-healthcheck`).
- `main.py` — CLI коллектора (`trafik-collector`, `--once`, `--log-level`).

Тесты находятся в `collector/tests`:

```bash
cd collector
python3 -m venv .venv
. .venv/bin/activate
pip install -e '.[dev]'
pytest                 # модульные тесты, без БД и сети
```

Интеграционные тесты требуют TimescaleDB и очищают схему `public` в указанной тестовой БД:

```bash
docker run -d --rm --name trafik-test-db \
  -e POSTGRES_USER=trafik -e POSTGRES_PASSWORD=test -e POSTGRES_DB=trafik_test \
  -p 55432:5432 timescale/timescaledb:2.32.3-pg16

TEST_DATABASE_URL=postgresql://trafik:test@127.0.0.1:55432/trafik_test pytest -m integration
```

Проверка миграций вручную (из каталога `collector`):

```bash
DB_HOST=127.0.0.1 DB_PORT=5432 DB_NAME=trafik DB_USER=trafik DB_PASSWORD=... alembic upgrade head
DB_HOST=127.0.0.1 DB_PORT=5432 DB_NAME=trafik DB_USER=trafik DB_PASSWORD=... trafik-apply-policies
```
