#!/bin/bash
set -euo pipefail

# Создаёт роль только для чтения, от имени которой Grafana подключается к БД.
# Скрипт выполняется официальным entrypoint PostgreSQL один раз, при первом
# создании кластера (пустой volume db_data).

: "${GRAFANA_DB_PASSWORD:?Не задана переменная GRAFANA_DB_PASSWORD}"

psql -v ON_ERROR_STOP=1 \
    --username "$POSTGRES_USER" \
    --dbname "$POSTGRES_DB" \
    --set=grafana_password="$GRAFANA_DB_PASSWORD" \
    --set=db_name="$POSTGRES_DB" <<'EOSQL'
CREATE ROLE grafana_ro LOGIN PASSWORD :'grafana_password';
GRANT CONNECT ON DATABASE :"db_name" TO grafana_ro;
GRANT USAGE ON SCHEMA public TO grafana_ro;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO grafana_ro;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO grafana_ro;
EOSQL
