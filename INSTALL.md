# Установка Trafik Flow

Пошаговая инструкция для чистого сервера Linux (проверено на Ubuntu 22.04/24.04 и Debian 12). Для работы нужны Docker Engine с плагином Docker Compose, сетевой доступ к SNMP-портам MikroTik/Cisco и свободный порт на хосте для Grafana.

## 1. Что понадобится

- Сервер с Linux, 2 ГБ RAM и запасом диска от 10 ГБ (размер растёт с числом интерфейсов и сроком хранения).
- Установленный Docker Engine и `docker compose` (плагин v2).
- Доступ к GitHub и Docker Hub для скачивания репозитория и образов, к PyPI — для сборки образа коллектора.
- Включённый SNMP на MikroTik и Cisco и доступ с сервера по UDP к SNMP-порту устройств (по умолчанию 161, порт можно задать свой).
- По желанию — домен или статический IP сервера, если Grafana будет доступна из других сетей.

## 2. Установите Docker

Если Docker и плагин Compose уже установлены (`docker --version` и `docker compose version` работают), переходите к шагу 3.

Установка на Ubuntu/Debian официальным скриптом Docker:

```bash
sudo apt-get update
sudo apt-get install -y ca-certificates curl git
curl -fsSL https://get.docker.com | sudo sh
sudo systemctl enable --now docker
```

Чтобы работать с Docker без `sudo`, добавьте пользователя в группу `docker` и перезайдите в систему (или выполните `newgrp docker` в текущем терминале):

```bash
sudo usermod -aG docker "$USER"
newgrp docker
```

Проверка:

```bash
docker --version
docker compose version
docker run --rm hello-world
```

Если политика безопасности не разрешает установку скриптом, установите Docker Engine и Compose по официальной инструкции для вашего дистрибутива: <https://docs.docker.com/engine/install/>.

## 3. Скачайте проект

```bash
sudo mkdir -p /opt/trafik-flow
sudo chown "$USER":"$USER" /opt/trafik-flow
git clone https://github.com/homekelt-ru/trafik-flow.git /opt/trafik-flow
cd /opt/trafik-flow
```

Если каталог уже склонирован, просто перейдите в него: `cd /opt/trafik-flow`.

## 4. Создайте файлы конфигурации

```bash
cp .env.example .env
cp config/secrets.env.example config/secrets.env
cp config/collector.example.yaml config/collector.yaml
chmod 600 .env config/secrets.env
```

- `.env` — порт Grafana, пароли БД/Grafana и сроки хранения.
- `config/secrets.env` — секреты SNMP (community, логины и пароли).
- `config/collector.yaml` — список устройств, их адреса, SNMP-порты и фильтры интерфейсов.

Файлы `.env`, `config/secrets.env` и `config/collector.yaml` не коммитятся в git.

## 5. Настройте `.env` и выберите порт Grafana

Сгенерируйте три пароля в hex-виде (без символов, которые требуют экранирования) и подставьте их в `.env`:

```bash
for key in POSTGRES_PASSWORD GRAFANA_DB_PASSWORD GRAFANA_ADMIN_PASSWORD; do
  value=$(openssl rand -hex 24)
  sed -i "s|^${key}=.*|${key}=${value}|" .env
done
```

Либо впишите пароли вручную в `.env`. Не используйте в паролях символ `$`: provisioning Grafana трактует его как переменную окружения.

### Порт Grafana вручную

Порт задаётся переменной `GRAFANA_PORT` в `.env`:

```dotenv
GRAFANA_PORT=8080
```

- По умолчанию используется `3000`. Можно указать любой свободный TCP-порт от 1024 до 65535, например `8080`, `3001`, `9090`.
- Grafana будет доступна по адресу `http://<IP-сервера>:<GRAFANA_PORT>`.
- Внутри контейнера Grafana всегда слушает `3000`; наружу публикуется выбранный вами порт.
- Проверить, что порт свободен на хосте:
  ```bash
  ss -ltn | grep ':8080'
  ```
  Пустой вывод означает, что порт не занят.
- Если порт уже используется другим сервисом, выберите другой. При ошибке `port is already allocated` при запуске измените `GRAFANA_PORT` и повторите `docker compose up -d`.
- Если порт меняется после первого запуска, примените изменение командой `docker compose up -d` (Compose пересоздаст контейнер Grafana с новой публикацией порта).
- При включённом firewall откройте выбранный порт только для доверенных адресов, например для UFW:
  ```bash
  sudo ufw allow 8080/tcp
  ```

Пример `.env` после редактирования:

```dotenv
POSTGRES_DB=trafik
POSTGRES_USER=trafik
POSTGRES_PASSWORD=<сгенерированный пароль>
GRAFANA_DB_PASSWORD=<сгенерированный пароль>
GRAFANA_ADMIN_USER=admin
GRAFANA_ADMIN_PASSWORD=<сгенерированный пароль>
GRAFANA_PORT=8080
RAW_RETENTION_DAYS=30
HOURLY_RETENTION_DAYS=730
COMPRESSION_AFTER_DAYS=7
HEALTHCHECK_MAX_AGE_SECONDS=300
```

## 6. Настройте SNMP

На оборудовании включите SNMP и создайте доступ **только на чтение** для адреса сервера Trafik Flow. Команды для MikroTik RouterOS и Cisco IOS/IOS-XE приведены в разделе [«Настройка SNMP на оборудовании»](docs/setup.md#2-настройка-snmp-на-оборудовании).

### 6.1. Секреты SNMP

Откройте `config/secrets.env` и укажите значения, на которые будут ссылаться `${...}` в `config/collector.yaml`:

```dotenv
# SNMP v2c community для MikroTik (только чтение)
MIKROTIK_COMMUNITY=your-readonly-community

# SNMP v3 для Cisco
CISCO_SNMP_USER=monitor
CISCO_SNMP_AUTH_PASSWORD=your-auth-password
CISCO_SNMP_PRIV_PASSWORD=your-priv-password
```

Пароли SNMPv3 должны быть не короче 8 символов. Имена переменных могут быть любыми — главное, чтобы они совпадали со ссылками `${ИМЯ}` в `collector.yaml`.

### 6.2. Устройства и порт SNMP в `config/collector.yaml`

Для каждого устройства задаются:

- `host` — IP-адрес или DNS-имя устройства (без `http://`);
- `port` — **UDP-порт SNMP на устройстве**. По умолчанию `161`; если SNMP на устройстве доступен на другом порту (например, опубликован через NAT или настроен нестандартно), укажите его вручную, например `port: 1161`;
- `snmp` — версия и параметры доступа;
- `interfaces` — необязательный фильтр интерфейсов.

Пример `config/collector.yaml` для двух устройств:

```yaml
poll_interval_seconds: 60
timeout_seconds: 3
retries: 2
max_concurrent_devices: 10

devices:
  - name: mikrotik-edge
    host: 192.0.2.10
    port: 161                 # UDP-порт SNMP; можно указать свой
    snmp:
      version: v2c
      community: ${MIKROTIK_COMMUNITY}
    interfaces:
      include:
        - '^(ether|sfp|bonding|wlan)'

  - name: cisco-core
    host: 192.0.2.20
    port: 161                 # например, 1161, если SNMP доступен на другом порту
    snmp:
      version: v3
      username: ${CISCO_SNMP_USER}
      security_level: authPriv
      auth_protocol: SHA256
      auth_password: ${CISCO_SNMP_AUTH_PASSWORD}
      priv_protocol: AES256
      priv_password: ${CISCO_SNMP_PRIV_PASSWORD}
    interfaces:
      include:
        - '^(GigabitEthernet|TenGigabitEthernet|Port-channel|Gi|Te)'
```

Замените `192.0.2.10` и `192.0.2.20` на реальные адреса. Для старых версий IOS, не поддерживающих SHA256/AES256, используйте `SHA` и `AES128`. Полный справочник параметров — в [docs/setup.md](docs/setup.md#3-справочник-по-конфигурации).

Порт `port` в `collector.yaml` — это порт **на устройстве**, а не порт на сервере Trafik Flow. Открывать этот порт на сервере для входящих подключений не нужно: коллектор сам подключается к устройству по UDP.

## 7. Запустите проект

```bash
docker compose up -d --build
docker compose ps
```

Первая сборка образа коллектора занимает 1–2 минуты. Порядок запуска:

1. `db` — TimescaleDB, ждёт успешного healthcheck.
2. `migrate` — применяет миграции и политики хранения, затем завершается с кодом `0` (статус `exited (0)` — это нормально).
3. `collector` и `grafana` — запускаются после успешного завершения `migrate`.

Проверьте логи:

```bash
docker compose logs migrate
docker compose logs -f collector
```

Ожидаемые строки в логе коллектора:

```text
Коллектор запущен: devices=2 poll_interval=60.0s max_concurrent=10
Опрос выполнен: device=mikrotik-edge interfaces=3 duration_ms=...
Опрос выполнен: device=cisco-core interfaces=8 duration_ms=...
```

Для разовой проверки конфигурации и доступа к устройствам:

```bash
docker compose run --rm collector trafik-collector --once --log-level DEBUG
```

## 8. Откройте Grafana

Перейдите по адресу:

```text
http://<IP-сервера>:<GRAFANA_PORT>
```

Например, при `GRAFANA_PORT=8080`: `http://192.168.1.50:8080`.

Логин и пароль — `GRAFANA_ADMIN_USER` и `GRAFANA_ADMIN_PASSWORD` из `.env`. В папке **Trafik Flow** будут два дашборда:

- **Trafik Flow — обзор** — устройства, ошибки опроса и текущая загрузка интерфейсов;
- **Trafik Flow — трафик и интерфейсы** — выбор устройства и интерфейса, трафик, загрузка, ошибки и длинная история.

Первый замер после запуска не содержит скоростей: для расчёта скорости нужны два замера. При интервале опроса 60 секунд подождите 1–2 минуты и обновите дашборд.

## 9. Сеть и firewall

| Направление | Порт | Назначение |
| --- | --- | --- |
| Входящий TCP | `GRAFANA_PORT` (например, 8080) | Доступ к веб-интерфейсу Grafana |
| Исходящий UDP | Порт SNMP устройств: `port` из `collector.yaml` (обычно 161) | Опрос MikroTik и Cisco |
| Не публикуется | 5432 | TimescaleDB доступна только внутри Docker-сети |

- Ограничьте входящий доступ к Grafana доверенной сетью или адресами администраторов. Docker может обходить правила UFW, поэтому используйте также firewall облака/площадки или reverse proxy.
- Если устройства находятся за межсетевым экраном, разрешите с сервера Trafik Flow исходящие UDP-пакеты на SNMP-порт устройств.
- Для работы Grafana в браузере клиентский компьютер должен иметь доступ к `GRAFANA_PORT` на сервере.

## 10. Обновление, остановка и удаление

```bash
# Обновление кода и образов
cd /opt/trafik-flow
git pull
docker compose up -d --build

# Изменение config/secrets.env или config/collector.yaml
docker compose up -d --force-recreate collector

# Изменение сроков хранения в .env
docker compose run --rm migrate

# Остановить, данные сохраняются
docker compose down

# Остановить и удалить все данные (осторожно!)
docker compose down -v
```

Если изменение `.env` касается только `GRAFANA_PORT`, достаточно `docker compose up -d`.

Резервное копирование и подробная эксплуатация описаны в [docs/setup.md](docs/setup.md).

## 11. Частые проблемы при установке

| Симптом | Причина и решение |
| --- | --- |
| `permission denied` при выполнении `docker` | Пользователь не в группе `docker`. Выполните `sudo usermod -aG docker "$USER"`, перезайдите в систему. |
| `port is already allocated` / `address already in use` | Порт `GRAFANA_PORT` занят. Проверьте `ss -ltn \| grep ':<порт>'` и укажите другой свободный порт в `.env`, затем `docker compose up -d`. |
| `migrate` завершился с ошибкой | Посмотрите `docker compose logs migrate`. Часто причина — незаполненные пароли в `.env` или запуск с обычным образом PostgreSQL вместо `timescale/timescaledb`. |
| `collector` пишет `No SNMP response received before timeout` | Проверьте `host` и `port` устройства, доступность UDP-порта с сервера, включён ли SNMP и разрешён ли адрес сервера в ACL/community. |
| В логах `SNMP: ... timeout`, но SNMPv2c работает | Проверьте пользователя, уровень безопасности, протоколы и пароли SNMPv3; для старых устройств используйте `SHA` и `AES128`. |
| Дашборд пустой | Устройства ещё не опрошены (нужно два замера для скоростей) или не прошли фильтр `interfaces`. Проверьте `docker compose logs collector` и `docker compose run --rm collector trafik-collector --once --log-level DEBUG`. |
| Нет доступа к Grafana с другого компьютера | Порт закрыт firewall/security group или выбран другой `GRAFANA_PORT`. Проверьте `docker compose ps` и правила firewall. |
| `collector` в статусе `unhealthy` | Нет свежего heartbeat: смотрите `docker compose logs collector`; при очень долгих опросах увеличьте `HEALTHCHECK_MAX_AGE_SECONDS` в `.env`. |
