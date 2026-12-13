#!/bin/sh
# Runs once, as the PostgreSQL superuser, when the data volume is created.
# payproof_migrator owns the schema and runs Flyway; payproof_app is what the
# application uses at runtime (grants in V2__app_role_grants.sql).
set -eu

read_secret() {
    # $1: environment variable (tests), $2: secret file (compose)
    eval "value=\${$1:-}"
    if [ -n "$value" ]; then printf '%s' "$value"; else cat "$2"; fi
}

MIGRATOR_PASSWORD=$(read_secret PAYPROOF_MIGRATOR_PASSWORD /run/secrets/db_migrator_password)
APP_PASSWORD=$(read_secret PAYPROOF_APP_PASSWORD /run/secrets/db_app_password)

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
    -v migrator_password="$MIGRATOR_PASSWORD" -v app_password="$APP_PASSWORD" <<'SQL'
CREATE ROLE payproof_migrator LOGIN PASSWORD :'migrator_password';
CREATE ROLE payproof_app LOGIN PASSWORD :'app_password' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
REVOKE ALL ON DATABASE :"DBNAME" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"DBNAME" TO payproof_migrator, payproof_app;
CREATE SCHEMA payproof AUTHORIZATION payproof_migrator;
ALTER ROLE payproof_app SET search_path = payproof;
ALTER ROLE payproof_migrator SET search_path = payproof;
SQL
