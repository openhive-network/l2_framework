-- 5M authority test installer: the l2_framework app in schema/context 'l2'
-- (temporal authority tables + update_authorities + the verifier).
-- Run as haf_admin. The driver is invoked separately (run_l2.sql) so its internal
-- COMMITs (via hive.app_next_iteration) run at top level; then check the synced
-- tables against the stored 5M reference with check_5m_reference.sql.
\set ON_ERROR_STOP on
SET client_min_messages TO WARNING;

-- ===================== l2_framework app (schema/context 'l2') =====================
-- search_path = just 'l2' so the app's `SHOW search_path` install logic names the
-- context/schema 'l2'. hive.* calls in the app sql are schema-qualified.
CREATE SCHEMA IF NOT EXISTS l2;
SET search_path TO l2;
\i /tmp/l2sql/l2_framework_app.sql
\i /tmp/l2sql/authority_tracking.sql
\i /tmp/l2sql/authority_verifier.sql

\echo '=== install complete ==='
