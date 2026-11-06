-- l2_framework — application install: HAF context + temporal authority tables + main loop.
--
-- This app maintains time-travel-capable L1 authority tables (the intended
-- replacement for HFM's current-only keyauth state provider) that consumer L2
-- apps query, AS OF a block, to verify second-layer transaction signatures.
--
-- Installed into the schema given by the current search_path (set by the install
-- script). Mirrors the HAF-app conventions used by reputation_tracker.

-- ---------------------------------------------------------------------------
-- Role enum: the L1 authority roles we track. (Custom L2 roles are added later;
-- we deliberately define our own type rather than depend on hafd.key_type, since
-- this app is meant to supersede that subsystem.) witness_signing is a witness's
-- block-signing key, stored as a 1-of-1 key authority (see authority_tracking.sql).
-- ---------------------------------------------------------------------------
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'authority_role') THEN
    CREATE TYPE authority_role AS ENUM ('owner', 'active', 'posting', 'memo', 'witness_signing');
  END IF;
END
$$;
-- Upgrade path for databases installed before witness_signing existed (a no-op on a
-- fresh install). Top-level, not in the DO block, so the value is committed before
-- the files installed after this one use it. Their witness_signing history is only
-- filled by a resync from genesis.
ALTER TYPE authority_role ADD VALUE IF NOT EXISTS 'witness_signing';

-- ---------------------------------------------------------------------------
-- Context + tables
-- ---------------------------------------------------------------------------
DO $$
DECLARE
  __schema_name VARCHAR;
  __is_forking BOOLEAN;
  __synchronization_stages hive.application_stages;
BEGIN
  SHOW SEARCH_PATH INTO __schema_name;

  __synchronization_stages := ARRAY[
      hive.stage( 'MASSIVE_PROCESSING', 101, 10000, '10 seconds' ),
      hive.live_stage()
  ]::hive.application_stages;

  __is_forking := COALESCE(current_setting('custom.is_forking', true), 'true')::BOOLEAN;

  IF hive.app_context_exists(__schema_name) THEN
    RAISE NOTICE 'Context % already exists; tables already created, skipping install.', __schema_name;
    RETURN;
  END IF;

  RAISE NOTICE 'l2_framework will be installed in schema/context %', __schema_name;

  PERFORM hive.app_create_context(
    _name => __schema_name,
    _schema => __schema_name,
    _is_forking => __is_forking,
    _stages => __synchronization_stages
  );

  ----------------------------- CONTROL / VERSION -----------------------------
  CREATE TABLE IF NOT EXISTS app_status (
    continue_processing BOOLEAN NOT NULL
  );
  INSERT INTO app_status (continue_processing) VALUES (TRUE);

  CREATE TABLE IF NOT EXISTS version (
    git_hash TEXT
  );

  ------------------------- TEMPORAL AUTHORITY TABLES -------------------------
  -- Block-versioned, closed-open intervals [valid_from, valid_to). A row is
  -- effective at block N iff valid_from <= N AND (valid_to IS NULL OR N < valid_to).
  -- Current rows have valid_to = NULL. account_id references hive.accounts_view.id.

  -- weight_threshold per (account, role)
  CREATE TABLE IF NOT EXISTS authority_threshold (
    account_id        INT               NOT NULL,
    role              authority_role    NOT NULL,
    weight_threshold  INT               NOT NULL,
    valid_from        INT               NOT NULL,
    valid_to          INT,
    CONSTRAINT pk_authority_threshold PRIMARY KEY (account_id, role, valid_from)
  );
  PERFORM hive.app_register_table( __schema_name, 'authority_threshold', __schema_name );

  -- direct key members of an authority
  CREATE TABLE IF NOT EXISTS authority_key (
    account_id   INT             NOT NULL,
    role         authority_role  NOT NULL,
    public_key   BYTEA           NOT NULL,   -- 33-byte compressed secp256k1 pubkey
    weight       INT             NOT NULL,
    valid_from   INT             NOT NULL,
    valid_to     INT,
    CONSTRAINT pk_authority_key PRIMARY KEY (account_id, role, public_key, valid_from)
  );
  PERFORM hive.app_register_table( __schema_name, 'authority_key', __schema_name );

  -- account members (account -> account redirection, same role)
  CREATE TABLE IF NOT EXISTS authority_account (
    account_id      INT             NOT NULL,   -- authority owner
    role            authority_role  NOT NULL,
    ref_account_id  INT             NOT NULL,   -- referenced account
    weight          INT             NOT NULL,
    valid_from      INT             NOT NULL,
    valid_to        INT,
    CONSTRAINT pk_authority_account PRIMARY KEY (account_id, role, ref_account_id, valid_from)
  );
  PERFORM hive.app_register_table( __schema_name, 'authority_account', __schema_name );

  RAISE NOTICE 'l2_framework tables created in schema %', __schema_name;
END
$$;

-- Block processing (process_blocks -> update_authorities, authority_tracking.sql)
-- reads hafd.operations by block range (pk_hive_operations,
-- hive_operations_block_num_id_idx, hive_operations_block_num_trx_in_block_idx),
-- hafd.accounts by name and id, and hafd.blocks_reversible/operations_reversible/
-- accounts_reversible through the context views: all indexes HAF keeps through a
-- keep-monotonic massive sync. It filters operations by type after the block-range
-- scan, so it does not need the deferred hive_operations_op_type_id_block_num, and
-- hafd.operation_types is not an irreversible table, so its indexes are never
-- dropped. The context can therefore process blocks while hived still replays.
-- Outside the creation block so a reinstall or upgrade opts in as well.
DO $$
DECLARE
  __schema_name VARCHAR;
BEGIN
  SHOW SEARCH_PATH INTO __schema_name;
  IF EXISTS (
    SELECT 1 FROM pg_proc p
    JOIN pg_namespace n ON p.pronamespace = n.oid
    WHERE n.nspname = 'hive' AND p.proname = 'app_context_set_early_block_processing'
  ) THEN
    PERFORM hive.app_context_set_early_block_processing(ARRAY[__schema_name]::hive.contexts_group);
  ELSE
    RAISE NOTICE 'HAF has no hive.app_context_set_early_block_processing() — % processes blocks once HAF is ready', __schema_name;
  END IF;
END
$$;

-- "Currently effective" convenience indexes (partial, current rows only) +
-- as-of-block lookup support. Created here so they exist before live sync.
CREATE INDEX IF NOT EXISTS idx_authority_key_lookup
  ON authority_key (account_id, role, valid_from, valid_to);
CREATE INDEX IF NOT EXISTS idx_authority_key_pubkey
  ON authority_key (public_key);
CREATE INDEX IF NOT EXISTS idx_authority_account_lookup
  ON authority_account (account_id, role, valid_from, valid_to);
CREATE INDEX IF NOT EXISTS idx_authority_threshold_lookup
  ON authority_threshold (account_id, role, valid_from, valid_to);

-- ---------------------------------------------------------------------------
-- Control functions (lifecycle), mirroring the HAF-app convention.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION continueProcessing()
RETURNS BOOLEAN LANGUAGE plpgsql STABLE AS $$
BEGIN
  RETURN continue_processing FROM app_status LIMIT 1;
END
$$;

CREATE OR REPLACE FUNCTION allowProcessing()
RETURNS VOID LANGUAGE plpgsql VOLATILE AS $$
BEGIN
  UPDATE app_status SET continue_processing = TRUE;
END
$$;

CREATE OR REPLACE FUNCTION stopProcessing()
RETURNS VOID LANGUAGE plpgsql VOLATILE AS $$
BEGIN
  UPDATE app_status SET continue_processing = FALSE;
END
$$;

CREATE OR REPLACE FUNCTION get_version()
RETURNS TEXT LANGUAGE plpgsql STABLE AS $$
BEGIN
  RETURN git_hash FROM version LIMIT 1;
END
$$;

CREATE OR REPLACE FUNCTION set_version(_git_hash TEXT)
RETURNS VOID LANGUAGE plpgsql VOLATILE AS $$
BEGIN
  DELETE FROM version;
  INSERT INTO version (git_hash) VALUES (_git_hash);
END
$$;

CREATE OR REPLACE FUNCTION continueProcessingLoop(
    _context        hive.context_name,
    _max_block      INT,
    _blocks_range   hive.blocks_range
)
RETURNS BOOLEAN LANGUAGE plpgsql AS $$
BEGIN
  IF _blocks_range IS NULL AND _max_block IS NOT NULL THEN
    IF hive.app_get_current_block_num(_context) >= _max_block THEN
      RAISE NOTICE 'Block limit reached at %.', hive.app_get_current_block_num(_context);
      RETURN FALSE;
    END IF;
  END IF;

  IF NOT continueProcessing() THEN
    RAISE NOTICE 'Stop requested at block %.', hive.app_get_current_block_num(_context);
    RETURN FALSE;
  END IF;

  RETURN TRUE;
END
$$;

-- ---------------------------------------------------------------------------
-- Per-range work: keep the temporal authority tables current. This is the procedure
-- the HAF application registry (haf#341) records for the `l2` app, so a generic
-- block-processing driver can move it; main() below dispatches to it too.
-- search_path pinned (no transaction control here) so it runs from a driver session.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE PROCEDURE process_blocks(_block_range hive.blocks_range)
LANGUAGE plpgsql
SET search_path TO l2, hive, hafd, public
AS $$
BEGIN
  PERFORM update_authorities(_block_range.first_block, _block_range.last_block);
END
$$;

-- ---------------------------------------------------------------------------
-- Main loop. The framework app's only per-batch job is to keep the temporal
-- authority tables current (via update_authorities, see authority_tracking.sql).
-- Consumer apps (e.g. l2_notes) run their own loops and query these tables.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE PROCEDURE main(
    IN _context    hive.context_name,
    IN _max_block  INT = NULL
)
LANGUAGE plpgsql AS $$
DECLARE
  __blocks_range hive.blocks_range := (0, 0);
BEGIN
  PERFORM allowProcessing();
  RAISE NOTICE 'l2_framework entering main loop; last processed block: %',
    hive.app_get_current_block_num(_context);

  LOOP
    CALL hive.app_next_iteration(_context, __blocks_range, _override_max_batch => NULL, _limit => _max_block);

    IF NOT continueProcessingLoop(_context, _max_block, __blocks_range) THEN
      ROLLBACK;
      RETURN;
    END IF;

    IF __blocks_range IS NULL THEN
      RAISE INFO 'Waiting for next block...';
      CONTINUE;
    END IF;

    CALL process_blocks(__blocks_range);
  END LOOP;

  ASSERT FALSE, 'unreachable';
END
$$;
