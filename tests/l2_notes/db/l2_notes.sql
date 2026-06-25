-- l2_notes — a minimal example/test consumer of the l2_framework.
--
-- A tiny per-account key/value note store driven by L2 transactions carried in
-- custom_json operations with id "l2_notes". It depends on the l2_framework app
-- (schema l2) for signature/authority verification and the envelope/receipt
-- helpers, demonstrating the cross-app dependency (a consumer at block N asks the
-- framework to verify authority AS OF block N).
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

  CREATE TABLE IF NOT EXISTS app_status (continue_processing BOOLEAN NOT NULL);
  INSERT INTO app_status (continue_processing) VALUES (TRUE);

  -- the note store: one (account, key) -> value
  CREATE TABLE IF NOT EXISTS notes (
    account_id    INT  NOT NULL,    -- hive.accounts_view.id of the note owner
    key           TEXT NOT NULL,
    value         TEXT NOT NULL,
    updated_block INT  NOT NULL,
    CONSTRAINT pk_notes PRIMARY KEY (account_id, key)
  );
  PERFORM hive.app_register_table(__schema, 'notes', __schema);

  -- standardized dedup + receipt tables provided by the framework
  PERFORM l2.setup_app_tables(__schema);

  -- index to find our custom_jsons quickly
  PERFORM hive.create_custom_json_type_index(ARRAY['l2_notes']);
END
$$;

CREATE OR REPLACE FUNCTION continueProcessing()
RETURNS BOOLEAN LANGUAGE plpgsql STABLE AS $$
BEGIN RETURN continue_processing FROM app_status LIMIT 1; END $$;

CREATE OR REPLACE FUNCTION stopProcessing()
RETURNS VOID LANGUAGE plpgsql VOLATILE AS $$
BEGIN UPDATE app_status SET continue_processing = FALSE; END $$;

-- ---------------------------------------------------------------------------
-- Process a single L2 transaction (one custom_json op). Writes exactly one
-- receipt. Authority is checked for every inner op before any effect is applied
-- (all-or-nothing within this single-app transaction, doc 3 atomicity).
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION process_l2_tx(_op_id BIGINT, _block_num INT, _l2tx JSONB)
RETURNS VOID
LANGUAGE plpgsql
VOLATILE
AS $$
DECLARE
  __env        l2.envelope;
  -- Use the context's blocks_view (reversible-aware): hafd.blocks only holds
  -- irreversible blocks, so it is NULL while processing still-reversible blocks,
  -- which would silently disable the expiration check.
  __block_time TIMESTAMP := (SELECT created_at FROM blocks_view WHERE num = _block_num);
  __digest     BYTEA;
  __keys       BYTEA[];
  __op         JSONB;
  __method     TEXT;
  __account    TEXT;
  __role       l2.authority_role;
  __account_id INT;
BEGIN
  -- 1. parse / validate envelope (raises on structural problems)
  BEGIN
    __env := l2.parse_envelope(_l2tx, 'l2_notes');
  EXCEPTION WHEN OTHERS THEN
    INSERT INTO l2_receipts(l1_op_id, block_num, digest, status, error)
      VALUES (_op_id, _block_num, NULL, 'malformed', SQLERRM);
    RETURN;
  END;

  __digest := hive.l2_transaction_digest(__env.signed_fields, NULL);

  -- 2. expiration
  IF NOT l2.check_expiration(__env.expiration, __block_time) THEN
    INSERT INTO l2_receipts(l1_op_id, block_num, digest, status, error)
      VALUES (_op_id, _block_num, __digest, 'expired', NULL);
    RETURN;
  END IF;

  -- 3. uniqueness (claim the digest; retained until its expiration)
  INSERT INTO l2_seen_digests(digest, expiration) VALUES (__digest, __env.expiration)
    ON CONFLICT (digest) DO NOTHING;
  IF NOT FOUND THEN
    INSERT INTO l2_receipts(l1_op_id, block_num, digest, status, error)
      VALUES (_op_id, _block_num, __digest, 'duplicate', NULL);
    RETURN;
  END IF;

  -- 4. recover signer keys
  __keys := l2.recovered_keys(__env.signed_fields, __env.signatures);

  -- 5. authorize every op (against authority AS OF this block) before applying any
  FOR __op IN SELECT * FROM jsonb_array_elements(__env.operations)
  LOOP
    __method  := __op->>'method';
    __account := __op->'params'->>'account';
    IF __method = 'set' THEN
      __role := 'posting';
    ELSIF __method = 'delete' THEN
      __role := 'active';
    ELSE
      INSERT INTO l2_receipts(l1_op_id, block_num, digest, status, error)
        VALUES (_op_id, _block_num, __digest, 'rejected', format('unknown method %s', __method));
      RETURN;
    END IF;

    IF NOT l2.resolve_authority(__account, __role, __keys, _block_num) THEN
      INSERT INTO l2_receipts(l1_op_id, block_num, digest, status, error)
        VALUES (_op_id, _block_num, __digest, 'auth_failed',
                format('%s requires %s/%s', __method, __account, __role));
      RETURN;
    END IF;
  END LOOP;

  -- 6. apply every op (all authorized)
  FOR __op IN SELECT * FROM jsonb_array_elements(__env.operations)
  LOOP
    __method  := __op->>'method';
    __account := __op->'params'->>'account';
    SELECT id INTO __account_id FROM hive.accounts_view WHERE name = __account;

    IF __method = 'set' THEN
      INSERT INTO notes(account_id, key, value, updated_block)
        VALUES (__account_id, __op->'params'->>'key', __op->'params'->>'value', _block_num)
      ON CONFLICT (account_id, key) DO UPDATE
        SET value = EXCLUDED.value, updated_block = EXCLUDED.updated_block;
    ELSIF __method = 'delete' THEN
      DELETE FROM notes WHERE account_id = __account_id AND key = __op->'params'->>'key';
    END IF;
  END LOOP;

  INSERT INTO l2_receipts(l1_op_id, block_num, digest, status, error)
    VALUES (_op_id, _block_num, __digest, 'applied', NULL);
END
$$;

-- ---------------------------------------------------------------------------
-- Process an assembled multi-part transaction (l2.multipart_ingest returned the
-- complete operation set). Differs from process_l2_tx in completion semantics: a
-- multi-part transaction whose collected signatures do not yet satisfy authority is
-- PENDING — it is left buffered (no receipt) and retried as later parts/signatures
-- arrive, until it is authorized (applied) or its expiration prunes it (expired).
-- This is what makes on-chain signature collection / online multisig (doc §5.2)
-- work. _id is the multipart id; the buffer is cleared on any terminal outcome.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION process_multipart_tx(_op_id BIGINT, _block_num INT, _l2tx JSONB, _id TEXT)
RETURNS VOID
LANGUAGE plpgsql
VOLATILE
AS $$
DECLARE
  __env        l2.envelope;
  __block_time TIMESTAMP := (SELECT created_at FROM blocks_view WHERE num = _block_num);
  __digest     BYTEA;
  __keys       BYTEA[];
  __op         JSONB;
  __method     TEXT;
  __account    TEXT;
  __role       l2.authority_role;
  __account_id INT;
BEGIN
  BEGIN
    __env := l2.parse_envelope(_l2tx, 'l2_notes');
  EXCEPTION WHEN OTHERS THEN
    -- a malformed assembled transaction can never become valid; record + clear
    INSERT INTO l2_receipts(l1_op_id, block_num, digest, status, error)
      VALUES (_op_id, _block_num, NULL, 'malformed', SQLERRM);
    PERFORM l2.multipart_clear('l2_notes', _id);
    RETURN;
  END;

  __digest := hive.l2_transaction_digest(__env.signed_fields, NULL);

  IF NOT l2.check_expiration(__env.expiration, __block_time) THEN
    INSERT INTO l2_receipts(l1_op_id, block_num, digest, status, error)
      VALUES (_op_id, _block_num, __digest, 'expired', NULL);
    PERFORM l2.multipart_clear('l2_notes', _id);
    RETURN;
  END IF;

  __keys := l2.recovered_keys(__env.signed_fields, __env.signatures);

  -- authorize every op against current authority; a shortfall is PENDING, not failure
  FOR __op IN SELECT * FROM jsonb_array_elements(__env.operations)
  LOOP
    __method  := __op->>'method';
    __account := __op->'params'->>'account';
    IF __method = 'set' THEN
      __role := 'posting';
    ELSIF __method = 'delete' THEN
      __role := 'active';
    ELSE
      INSERT INTO l2_receipts(l1_op_id, block_num, digest, status, error)
        VALUES (_op_id, _block_num, __digest, 'rejected', format('unknown method %s', __method));
      PERFORM l2.multipart_clear('l2_notes', _id);
      RETURN;
    END IF;

    IF NOT l2.resolve_authority(__account, __role, __keys, _block_num) THEN
      RETURN;   -- pending: keep the buffer, wait for more signatures (or expiration)
    END IF;
  END LOOP;

  -- authorized: claim the digest (dedup) only now, then apply
  INSERT INTO l2_seen_digests(digest, expiration) VALUES (__digest, __env.expiration)
    ON CONFLICT (digest) DO NOTHING;
  IF NOT FOUND THEN
    INSERT INTO l2_receipts(l1_op_id, block_num, digest, status, error)
      VALUES (_op_id, _block_num, __digest, 'duplicate', NULL);
    PERFORM l2.multipart_clear('l2_notes', _id);
    RETURN;
  END IF;

  FOR __op IN SELECT * FROM jsonb_array_elements(__env.operations)
  LOOP
    __method  := __op->>'method';
    __account := __op->'params'->>'account';
    SELECT id INTO __account_id FROM hive.accounts_view WHERE name = __account;
    IF __method = 'set' THEN
      INSERT INTO notes(account_id, key, value, updated_block)
        VALUES (__account_id, __op->'params'->>'key', __op->'params'->>'value', _block_num)
      ON CONFLICT (account_id, key) DO UPDATE
        SET value = EXCLUDED.value, updated_block = EXCLUDED.updated_block;
    ELSIF __method = 'delete' THEN
      DELETE FROM notes WHERE account_id = __account_id AND key = __op->'params'->>'key';
    END IF;
  END LOOP;

  INSERT INTO l2_receipts(l1_op_id, block_num, digest, status, error)
    VALUES (_op_id, _block_num, __digest, 'applied', NULL);
  PERFORM l2.multipart_clear('l2_notes', _id);
END
$$;

-- ---------------------------------------------------------------------------
-- Process all l2_notes transactions in a block range, strictly in op-id order
-- (authority is evaluated as of each op's block, so order matters).
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION process_block_range(_first_block INT, _last_block INT)
RETURNS VOID
LANGUAGE plpgsql
VOLATILE
AS $$
DECLARE
  __cj_type_id SMALLINT := (SELECT id FROM hafd.custom_json_types WHERE custom_json_id = 'l2_notes');
  __block_time TIMESTAMP;
  __op         RECORD;
BEGIN
  IF __cj_type_id IS NULL THEN
    RETURN;   -- no l2_notes custom_json has appeared on-chain yet
  END IF;

  -- prune dedup entries + incomplete multipart sets that have expired as of the end
  -- of this range (blocks_view is reversible-aware; hafd.blocks would be NULL here).
  __block_time := (SELECT created_at FROM blocks_view WHERE num = _last_block);
  DELETE FROM l2_seen_digests WHERE expiration <= __block_time;
  PERFORM l2.prune_multipart('l2_notes', __block_time);

  FOR __op IN
    SELECT ov.id, ov.block_num, (ov.body_value->>'json')::jsonb AS l2tx,
           b.created_at AS block_time
    FROM operations_view ov
    JOIN blocks_view b ON b.num = ov.block_num
    WHERE ov.block_num BETWEEN _first_block AND _last_block
      AND ov.custom_json_type_id = __cj_type_id
    ORDER BY ov.id
  LOOP
    IF __op.l2tx ? 'multipart' THEN
      -- a part of a multi-part transaction: buffer it, and if the operation set is
      -- now complete, attempt the assembled transaction (pending until authorized).
      DECLARE __full JSONB;
      BEGIN
        __full := l2.multipart_ingest('l2_notes', __op.l2tx, __op.id, __op.block_time);
        IF __full IS NOT NULL THEN
          PERFORM process_multipart_tx(__op.id, __op.block_num, __full, __op.l2tx->'multipart'->>'id');
        END IF;
      END;
    ELSE
      PERFORM process_l2_tx(__op.id, __op.block_num, __op.l2tx);
    END IF;
  END LOOP;
END
$$;

-- ---------------------------------------------------------------------------
-- Main loop.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE PROCEDURE main(IN _context hive.context_name, IN _max_block INT = NULL)
LANGUAGE plpgsql AS $$
DECLARE
  __blocks_range hive.blocks_range := (0, 0);
BEGIN
  RAISE NOTICE 'l2_notes entering main loop; last processed block: %',
    hive.app_get_current_block_num(_context);
  LOOP
    CALL hive.app_next_iteration(_context, __blocks_range, _override_max_batch => NULL, _limit => _max_block);

    IF __blocks_range IS NULL THEN
      -- no new blocks yet: stop if we hit the limit or were asked to stop, else wait
      IF _max_block IS NOT NULL AND hive.app_get_current_block_num(_context) >= _max_block THEN
        RETURN;
      END IF;
      IF NOT continueProcessing() THEN
        RETURN;
      END IF;
      CONTINUE;
    END IF;

    PERFORM process_block_range(__blocks_range.first_block, __blocks_range.last_block);
  END LOOP;
END
$$;
