#!/usr/bin/env sh
set -eu

# Idempotently provision the non-superuser `app_user` login role for production
# PostgreSQL deployments using a secret password supplied via APP_USER_PASSWORD.
# Enforces Invariant #2 (NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS) and
# uses psql format(%L) quoting so arbitrary password characters cannot inject SQL.

if [ -z "${APP_USER_PASSWORD:-}" ]; then
  echo "provision-app-user: APP_USER_PASSWORD is required" >&2
  exit 1
fi

psql -v ON_ERROR_STOP=1 -q \
  --host "${PGHOST:-postgres}" \
  --port "${PGPORT:-5432}" \
  --username "${PGUSER:-postgres}" \
  --dbname "${PGDATABASE:-quarantine_platform}" \
  -v app_pw="$APP_USER_PASSWORD" <<'SQL'
SELECT CASE
  WHEN EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_user') THEN
    format('ALTER ROLE app_user WITH LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS', :'app_pw')
  ELSE
    format('CREATE ROLE app_user WITH LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS', :'app_pw')
END \gexec
SQL
