-- l2_notes — a minimal example/test consumer of the l2_framework.
--
-- A tiny per-account key/value note store driven by L2 transactions carried in
-- custom_json operations with id "l2_notes". The framework (l2.process_* / l2.app_main)
-- does all the heavy lifting -- envelope/digest/expiration/dedup/recover/authorize,
-- multi-part reassembly, receipts, pruning, the loop. A consumer only declares the
-- authority each operation needs (l2_op_authority) and what to do with a validated
-- operation (l2_apply).
--
-- Operations:
--   set    { account, key, value }   requires (account, posting)
--   delete { account, key }          requires (account, active)
--
-- Installed into its own schema/context (default: l2_notes).

-- ---------------------------------------------------------------------------
-- Context + tables
-- ---------------------------------------------------------------------------
DO $$
DECLARE
  __schema VARCHAR;
  __is_forking BOOLEAN;
BEGIN
  SHOW SEARCH_PATH INTO __schema;
  __is_forking := COALESCE(current_setting('custom.is_forking', true), 'true')::BOOLEAN;

  IF hive.app_context_exists(__schema) THEN
    RAISE NOTICE 'Context % already exists; skipping install.', __schema;
    RETURN;
  END IF;

  PERFORM hive.app_create_context(
    _name => __schema, _schema => __schema, _is_forking => __is_forking
  );

  -- the note store: one (account, key) -> value
  CREATE TABLE IF NOT EXISTS notes (
    account_id    INT  NOT NULL,    -- hive.accounts_view.id of the note owner
    key           TEXT NOT NULL,
    value         TEXT NOT NULL,
    updated_block INT  NOT NULL,
    CONSTRAINT pk_notes PRIMARY KEY (account_id, key)
  );
  PERFORM hive.app_register_table(__schema, 'notes', __schema);

  -- standardized dedup + receipt + multi-part buffer tables provided by the framework
  PERFORM l2.setup_app_tables(__schema);

  -- index to find our custom_jsons quickly
  PERFORM hive.create_custom_json_type_index(ARRAY['l2_notes']);
END
$$;

-- ---------------------------------------------------------------------------
-- App callbacks — the only business logic.
-- ---------------------------------------------------------------------------

-- The authority each operation requires. Zero rows => no L2 signature needed; RAISE
-- for an operation this app does not understand (the framework records 'rejected').
CREATE OR REPLACE FUNCTION l2_op_authority(_op JSONB)
RETURNS TABLE(account TEXT, role TEXT, alt_group INT)
LANGUAGE plpgsql
STABLE
SET search_path TO l2_notes, l2, hive, hafd, public
AS $$
BEGIN
  -- a single required (account, role); NULL alt_group = its own required group
  IF _op->>'method' = 'set' THEN
    RETURN QUERY SELECT _op->'params'->>'account', 'posting'::TEXT, NULL::INT;
  ELSIF _op->>'method' = 'delete' THEN
    RETURN QUERY SELECT _op->'params'->>'account', 'active'::TEXT, NULL::INT;
  ELSE
    RAISE EXCEPTION 'unknown l2_notes method: %', _op->>'method';
  END IF;
END
$$;

-- Apply one already-authorized operation to the note store.
-- New apps should prefer the three-argument form
--   l2_apply(_op JSONB, _block_num INT, _signer_keys BYTEA[])
-- which also receives the transaction's recovered signer keys (in signature order).
-- l2_op_authority still decides WHETHER an op is authorized; signer_keys only says
-- WHO signed it. l2_notes needs neither, and keeps the two-argument form so that the
-- framework's fallback for it stays tested.
CREATE OR REPLACE FUNCTION l2_apply(_op JSONB, _block_num INT)
RETURNS VOID
LANGUAGE plpgsql
VOLATILE
SET search_path TO l2_notes, hive, hafd, public
AS $$
DECLARE
  __account_id INT := (SELECT id FROM hive.accounts_view WHERE name = _op->'params'->>'account');
BEGIN
  IF _op->>'method' = 'set' THEN
    INSERT INTO notes(account_id, key, value, updated_block)
      VALUES (__account_id, _op->'params'->>'key', _op->'params'->>'value', _block_num)
    ON CONFLICT (account_id, key) DO UPDATE
      SET value = EXCLUDED.value, updated_block = EXCLUDED.updated_block;
  ELSIF _op->>'method' = 'delete' THEN
    DELETE FROM notes WHERE account_id = __account_id AND key = _op->'params'->>'key';
  END IF;
END
$$;

-- ---------------------------------------------------------------------------
-- Main loop — just the generic framework driver (sets the consumer schema first on
-- the path so the framework resolves this app's callbacks/tables/context views).
-- ---------------------------------------------------------------------------
-- No SET search_path: this procedure (and l2.app_main it calls) must stay non-atomic so
-- app_next_iteration can commit. The caller sets search_path to this app's schema first.
CREATE OR REPLACE PROCEDURE main(IN _context hive.context_name, IN _max_block INT = NULL)
LANGUAGE plpgsql
AS $$
BEGIN
  CALL l2.app_main(_context, _max_block);
END
$$;

-- Register with the HAF application registry (haf#341): gated on the framework app
-- `l2`; per-range procedure = the generated <schema>.process_blocks (a plain
-- l2.process_block_range over the range). Idempotent.
SELECT l2.register_app(current_schema()::hive.context_name, ARRAY['l2']::hive.context_name[]);
