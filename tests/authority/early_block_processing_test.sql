-- The l2 context processes blocks while hived replays with
-- psql-massive-index-policy=keep-monotonic: the install opts it into HAF early block
-- processing, HAF then lets it run before is_instance_ready(), and process_blocks
-- reaches every hafd table it reads through an index the policy keeps.
--
-- The massive sync is simulated inside a transaction that is rolled back, so the
-- dropped HAF indexes come back. process_blocks must not scan a table whose indexes
-- are all deferred, and must read only its block range of hafd.operations (and of any
-- other table that lost an index): 5000 operations outside the range are planted,
-- and sequential scans are disabled so that a planner which still has a kept index
-- for the query uses it even on these tiny tables. A plan that needs a deferred index
-- (e.g. operations by op_type_id) falls back to a scan that reads the planted rows.
-- Run after the l2_framework is installed (schema l2):
--   psql "$DB" -v ON_ERROR_STOP=on -f tests/authority/early_block_processing_test.sql
-- Skipped, with a message, on a HAF without early block processing.

SELECT EXISTS (
  SELECT 1 FROM pg_proc p JOIN pg_namespace n ON p.pronamespace = n.oid
  WHERE n.nspname = 'hive' AND p.proname = 'app_context_set_early_block_processing'
) AS haf_has_early_block_processing \gset

\if :haf_has_early_block_processing

DO $$
BEGIN
  IF NOT (SELECT early_block_processing FROM hafd.contexts WHERE name = 'l2') THEN
    RAISE EXCEPTION 'the install did not opt the l2 context into early block processing';
  END IF;
END
$$;

BEGIN;
SET LOCAL search_path TO l2, hive, hafd, public;
SET LOCAL client_min_messages = warning;

TRUNCATE l2.authority_threshold, l2.authority_key, l2.authority_account;
UPDATE hafd.contexts SET current_block_num = 90001000, irreversible_block = 90001000 WHERE name = 'l2';
INSERT INTO hafd.accounts (id, name) VALUES (900040, 't_early_wit') ON CONFLICT (id) DO NOTHING;
INSERT INTO hafd.operation_types (id, name, is_virtual)
VALUES (11, 'hive::protocol::witness_update_operation', FALSE)
ON CONFLICT DO NOTHING;
INSERT INTO hafd.operations (id, trx_in_block, op_type_id, op_pos, body_value)
SELECT hafd.operation_id(90000010, 0), 0, ot.id, 0,
       '{"owner": "t_early_wit", "url": "http://url.html",
         "block_signing_key": "STM65wH1LZ7BfSHcK69SShnqCAH5xdoSZpGkUjmzHJ5GCuxEK9V5G",
         "props": {"account_creation_fee": {"amount": "10000", "precision": 3, "nai": "@@000000021"},
                   "maximum_block_size": 131072, "hbd_interest_rate": 1000},
         "fee": {"amount": "0", "precision": 3, "nai": "@@000000021"}}'::jsonb
FROM hafd.operation_types ot WHERE ot.name = 'hive::protocol::witness_update_operation';
INSERT INTO hafd.operations (id, trx_in_block, op_type_id, op_pos, body_value)
SELECT hafd.operation_id(89000000 + g, 0), 0, ot.id, 0, '{}'::jsonb
FROM generate_series(1, 5000) g
JOIN hafd.operation_types ot ON ot.name = 'hive::protocol::witness_update_operation';

-- hived's keep-monotonic massive sync: the deferred indexes are dropped
SELECT hive.initialize_extension_data();
SELECT hive.disable_fk_of_irreversible();
SELECT hive.disable_indexes_of_irreversible('keep-monotonic');
RESET client_min_messages;

-- the hafd tables that lost an index or PK/UNIQUE constraint, and whether they lost all
CREATE TEMP TABLE __deferred ON COMMIT DROP AS
SELECT ic.table_name::regclass AS oid, bool_and(ic.massive_sync_class = 'defer') AS all_deferred
FROM hafd.indexes_constraints ic
WHERE ic.contexts @> ARRAY[0] AND NOT ic.is_foreign_key
GROUP BY ic.table_name HAVING bool_or(ic.massive_sync_class = 'defer');

-- those tables and their remaining indexes
CREATE TEMP TABLE __watched ON COMMIT DROP AS
SELECT d.oid, d.oid::regclass::TEXT AS name, d.all_deferred FROM __deferred d
UNION ALL
SELECT i.indexrelid, i.indexrelid::regclass::TEXT, d.all_deferred
FROM pg_index i JOIN __deferred d ON d.oid = i.indrelid;

-- scans of a relation, and the rows (heap tuples or index entries) they read
CREATE FUNCTION pg_temp.reads(_oid OID, OUT scans BIGINT, OUT rows_read BIGINT)
LANGUAGE sql AS $f$
  SELECT pg_stat_get_xact_numscans(_oid),
         pg_stat_get_xact_tuples_returned(_oid) + pg_stat_get_xact_tuples_fetched(_oid)
$f$;

CREATE TEMP TABLE __before ON COMMIT DROP AS
SELECT w.oid, r.scans, r.rows_read FROM __watched w, pg_temp.reads(w.oid) r;

SET LOCAL enable_seqscan = off;

DO $$
DECLARE
  K1 BYTEA := '\x029db013797711c88cccca3692407f9ff9b9ce7221aaa2d797f1692be2215d0a5f';
  _scanned TEXT;
  _rows_read BIGINT;
BEGIN
  IF hive.is_instance_ready() THEN
    RAISE EXCEPTION 'the simulated keep-monotonic massive sync left HAF ready (no deferred index dropped?)';
  END IF;
  IF hive.are_core_indexes_created('hafd.operations', 'hive_operations_op_type_id_block_num') THEN
    RAISE EXCEPTION 'hive_operations_op_type_id_block_num survived the keep-monotonic drop';
  END IF;
  IF NOT hive.is_instance_ready_for_contexts(ARRAY['l2']::hive.contexts_group) THEN
    RAISE EXCEPTION 'HAF would not deliver blocks to l2 during the keep-monotonic massive sync';
  END IF;

  CALL l2.process_blocks((90000001, 90000100)::hive.blocks_range);

  SELECT string_agg(w.name, ', ' ORDER BY w.name) FILTER (WHERE w.all_deferred AND r.scans > b.scans),
         COALESCE(sum(r.rows_read - b.rows_read) FILTER (WHERE NOT w.all_deferred), 0)
  INTO _scanned, _rows_read
  FROM __watched w JOIN __before b ON b.oid = w.oid, pg_temp.reads(w.oid) r;
  IF _scanned IS NOT NULL THEN
    RAISE EXCEPTION 'process_blocks scanned %, whose indexes the keep-monotonic massive sync all defers', _scanned;
  END IF;
  IF _rows_read >= 1000 THEN
    RAISE EXCEPTION 'process_blocks read % rows of hafd tables that lost a deferred index, not only its block range '
                    '(it needs an index the keep-monotonic massive sync defers)', _rows_read;
  END IF;

  ASSERT     l2.check_authority('t_early_wit', 'witness_signing', ARRAY[K1], 90000010),
    'witness_update processed during the massive sync';
  ASSERT NOT l2.check_authority('t_early_wit', 'witness_signing', ARRAY[K1], 90000005),
    'no signing key before the witness_update';

  RAISE NOTICE 'early block processing: ALL CHECKS PASSED';
END
$$;

ROLLBACK;

\else
\echo 'SKIP: HAF has no hive.app_context_set_early_block_processing()'
\endif
