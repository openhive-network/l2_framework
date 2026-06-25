-- Full-chain authority-diff installer (keyauth_gt ground truth + l2_framework),
-- both contexts created with fast MASSIVE_PROCESSING stages. Run as haf_admin.
\set ON_ERROR_STOP on
SET client_min_messages TO WARNING;

-- ground truth: KEYAUTH state provider in context keyauth_gt
CREATE SCHEMA IF NOT EXISTS keyauth_gt;
DO $$
DECLARE __stages hive.application_stages;
BEGIN
  IF NOT hive.app_context_exists('keyauth_gt') THEN
    __stages := ARRAY[ hive.stage('MASSIVE_PROCESSING', 101, 10000, '10 seconds'),
                       hive.live_stage() ]::hive.application_stages;
    PERFORM hive.app_create_context(
      _name => 'keyauth_gt', _schema => 'keyauth_gt',
      _is_forking => true, _stages => __stages);
  END IF;
END $$;
SELECT hive.app_state_provider_import('KEYAUTH', 'keyauth_gt');

CREATE OR REPLACE PROCEDURE public.keyauth_gt_main(_ctx hive.context_name, _maxBlock INT)
LANGUAGE plpgsql AS $$
DECLARE _r hive.blocks_range := (0, 0);
BEGIN
  LOOP
    CALL hive.app_next_iteration(_ctx, _r, _override_max_batch => NULL, _limit => _maxBlock);
    IF _r IS NULL THEN
      IF _maxBlock IS NOT NULL AND hive.app_get_current_block_num(_ctx) >= _maxBlock THEN
        ROLLBACK; RETURN;
      END IF;
      CONTINUE;
    END IF;
    PERFORM hive.update_state_provider_keyauth(_r.first_block, _r.last_block, _ctx);
  END LOOP;
END $$;

-- l2_framework app (schema/context l2)
CREATE SCHEMA IF NOT EXISTS l2;
SET search_path TO l2;
\i /tmp/l2sql/l2_framework_app.sql
\i /tmp/l2sql/authority_tracking.sql
\i /tmp/l2sql/authority_verifier.sql
SET search_path TO l2, hive, hafd, public;
\i /tmp/l2sql/diff_vs_keyauth.sql
\echo '=== full-chain install complete ==='
