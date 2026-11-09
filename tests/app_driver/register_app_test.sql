-- l2.register_app resolves each _depends_on context to the registered application
-- that holds it, so a dependency registered under a name other than its context
-- (hivemind registers as 'hivemind' with context 'hivemind_app') still gates the app.
--
-- Stub applications get a context in their own schema each; every case runs in a
-- transaction that is rolled back. Run after the l2_framework is installed (schema l2):
--   psql "$DB" -v ON_ERROR_STOP=on -f tests/app_driver/register_app_test.sql
-- Each check RAISEs EXCEPTION on failure.

SET client_min_messages = warning;

CREATE FUNCTION pg_temp.stub_context(_context TEXT) RETURNS VOID
LANGUAGE plpgsql AS $$
BEGIN
  EXECUTE format('CREATE SCHEMA %I', _context);
  PERFORM hive.app_create_context(_name => _context, _schema => _context, _is_forking => FALSE);
END
$$;

-- a stub application registered straight with hive.app_register, under _name
CREATE FUNCTION pg_temp.stub_app(_name TEXT, _context TEXT) RETURNS VOID
LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_temp.stub_context(_context);
  PERFORM hive.app_register(_name, ARRAY[_context]::hive.contexts_group);
END
$$;

-- lite_account and lite_posts, registered as those consumers do
CREATE FUNCTION pg_temp.lite_apps() RETURNS VOID
LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_temp.stub_context('lite_account');
  PERFORM l2.register_app('lite_account', ARRAY['l2']::hive.context_name[]);
  PERFORM pg_temp.stub_context('lite_posts');
  PERFORM l2.register_app('lite_posts', ARRAY['l2', 'lite_account']::hive.context_name[]);
END
$$;

CREATE FUNCTION pg_temp.dependencies(_app TEXT) RETURNS TEXT[]
LANGUAGE sql AS $$
  SELECT COALESCE(array_agg(depends_on::TEXT ORDER BY depends_on::TEXT), ARRAY[]::TEXT[])
  FROM hafd.application_dependencies WHERE application = _app
$$;

CREATE FUNCTION pg_temp.expect_dependencies(_app TEXT, _expected TEXT[]) RETURNS VOID
LANGUAGE plpgsql AS $$
BEGIN
  IF pg_temp.dependencies(_app) IS DISTINCT FROM _expected THEN
    RAISE EXCEPTION '% depends on %, expected %', _app, pg_temp.dependencies(_app), _expected;
  END IF;
END
$$;

-- dependencies registered under their context names keep their dependency rows
BEGIN;
SELECT pg_temp.lite_apps();
SELECT pg_temp.expect_dependencies('lite_account', ARRAY['l2']);
SELECT pg_temp.expect_dependencies('lite_posts', ARRAY['l2', 'lite_account']);
ROLLBACK;

-- hivemind after its registry rename: application 'hivemind', context 'hivemind_app'
BEGIN;
SELECT pg_temp.lite_apps();
SELECT pg_temp.stub_app('hivemind', 'hivemind_app');
SELECT pg_temp.stub_context('lite_social');
SELECT l2.register_app('lite_social',
  ARRAY['l2', 'lite_account', 'lite_posts', 'hivemind_app']::hive.context_name[]);
SELECT pg_temp.expect_dependencies('lite_social', ARRAY['hivemind', 'l2', 'lite_account', 'lite_posts']);
ROLLBACK;

-- an older hivemind, registered under its context name
BEGIN;
SELECT pg_temp.lite_apps();
SELECT pg_temp.stub_app('hivemind_app', 'hivemind_app');
SELECT pg_temp.stub_context('lite_social');
SELECT l2.register_app('lite_social',
  ARRAY['l2', 'lite_account', 'lite_posts', 'hivemind_app']::hive.context_name[]);
SELECT pg_temp.expect_dependencies('lite_social', ARRAY['hivemind_app', 'l2', 'lite_account', 'lite_posts']);
ROLLBACK;

-- a context no registered application holds is named in the error
BEGIN;
SELECT pg_temp.lite_apps();
SELECT pg_temp.stub_context('hivemind_app');
SELECT pg_temp.stub_context('lite_social');
DO $$
BEGIN
  PERFORM l2.register_app('lite_social',
    ARRAY['l2', 'lite_account', 'lite_posts', 'hivemind_app']::hive.context_name[]);
  RAISE EXCEPTION 'register_app accepted a dependency on unregistered context hivemind_app';
EXCEPTION WHEN raise_exception THEN
  IF SQLERRM NOT LIKE '%no registered application holds context hivemind_app%' THEN
    RAISE;
  END IF;
END
$$;
ROLLBACK;

RESET client_min_messages;
\echo 'register_app_test: all checks passed'
