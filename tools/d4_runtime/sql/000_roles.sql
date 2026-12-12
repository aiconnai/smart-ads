-- smart_ads D4 ProtectedRuntime: cluster-level roles. NON-PRODUCTION until accepted.
-- Run once per cluster as a role with CREATEROLE. Plain SQL, no extensions.
-- All three roles are NOLOGIN group roles. Grant them to your own login roles:
--   GRANT smart_ads_d4_runtime TO <runtime login role>;   -- the only role the adapter uses
--   GRANT smart_ads_d4_admin   TO <provisioning login role>;
-- smart_ads_d4_owner owns every object and must never be granted to a login role.
DO $roles$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'smart_ads_d4_owner') THEN
    CREATE ROLE smart_ads_d4_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'smart_ads_d4_runtime') THEN
    CREATE ROLE smart_ads_d4_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'smart_ads_d4_admin') THEN
    CREATE ROLE smart_ads_d4_admin NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
  END IF;
END
$roles$;
