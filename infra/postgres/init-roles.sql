-- Local development role bootstrap for PostgreSQL.
-- Migrations (goose) run as the table owner (postgres / migration role).
-- Application & integration-test queries MUST connect as non-superuser app_user (NOBYPASSRLS).

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_user') THEN
        CREATE ROLE app_user LOGIN PASSWORD 'app_user_dev_password' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
END
$$;
