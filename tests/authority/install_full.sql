-- Full-chain authority test installer: the l2_framework app (schema/context l2),
-- whose context is created with fast MASSIVE_PROCESSING stages. Run as haf_admin,
-- then sync with run_l2_full.sql. The stored reference (check_5m_reference.sql)
-- covers block 5,000,000 only; there is no full-chain reference.
\set ON_ERROR_STOP on
SET client_min_messages TO WARNING;

-- l2_framework app (schema/context l2)
CREATE SCHEMA IF NOT EXISTS l2;
SET search_path TO l2;
\i /tmp/l2sql/l2_framework_app.sql
\i /tmp/l2sql/authority_tracking.sql
\i /tmp/l2sql/authority_verifier.sql
\echo '=== full-chain install complete ==='
