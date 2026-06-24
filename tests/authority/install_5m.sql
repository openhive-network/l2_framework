-- 5M authority-diff test installer.
-- Sets up BOTH:
--   (a) ground-truth context 'keyauth_gt' importing the legacy KEYAUTH state
--       provider (hafd.keyauth_gt_keyauth_a / _keyauth_k / _accountauth_a /
--       _authority_definition), plus a driver procedure that advances it and calls
--       hive.update_state_provider_keyauth per batch.
--   (b) the l2_framework app in schema/context 'l2' (temporal authority tables +
--       update_authorities + diff_vs_keyauth).
-- Run as haf_admin. Drivers are invoked separately (run_gt.sql / run_l2.sql) so
-- their internal COMMITs (via hive.app_next_iteration) run at top level.
\set ON_ERROR_STOP on
SET client_min_messages TO WARNING;

-- ===================== ground truth: KEYAUTH state provider =====================
CREATE SCHEMA IF NOT EXISTS keyauth_gt;
DO $$
BEGIN
  IF NOT hive.app_context_exists('keyauth_gt') THEN
    PERFORM hive.app_create_context(
      _name       => 'keyauth_gt',
      _schema     => 'keyauth_gt',
      _is_forking => true
    );
  END IF;
END
$$;

SELECT hive.app_state_provider_import('KEYAUTH', 'keyauth_gt');

-- Advance keyauth_gt to _maxBlock, driving the provider per batch. Mirrors the
-- reputation_tracker main loop: app_next_iteration commits the previous batch at
-- the top of each iteration, so the final processed batch is committed before the
-- loop exits on the limit check.
CREATE OR REPLACE PROCEDURE public.keyauth_gt_main(_ctx hive.context_name, _maxBlock INT)
LANGUAGE plpgsql AS $$
DECLARE
  _r hive.blocks_range := (0, 0);
BEGIN
  LOOP
    CALL hive.app_next_iteration(_ctx, _r, _override_max_batch => NULL, _limit => _maxBlock);

    IF _r IS NULL THEN
      IF _maxBlock IS NOT NULL AND hive.app_get_current_block_num(_ctx) >= _maxBlock THEN
        ROLLBACK;
        RETURN;
      END IF;
      CONTINUE;  -- waiting for next block (hived is stopped, won't happen)
    END IF;

    PERFORM hive.update_state_provider_keyauth(_r.first_block, _r.last_block, _ctx);
  END LOOP;
END
$$;

-- ===================== l2_framework app (schema/context 'l2') =====================
-- search_path = just 'l2' so the app's `SHOW search_path` install logic names the
-- context/schema 'l2'. hive.* calls in the app sql are schema-qualified.
CREATE SCHEMA IF NOT EXISTS l2;
SET search_path TO l2;
\i /tmp/l2sql/l2_framework_app.sql
\i /tmp/l2sql/authority_tracking.sql
\i /tmp/l2sql/authority_verifier.sql

SET search_path TO l2, hive, hafd, public;
\i /tmp/l2sql/diff_vs_keyauth.sql

\echo '=== install complete ==='
