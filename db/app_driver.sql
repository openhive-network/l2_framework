-- l2_framework — generic consumer-app driver.
--
-- A consumer app should only have to say (a) what authority each operation needs and
-- (b) what to do with a fully validated operation. Everything else -- envelope parse,
-- digest, expiration, uniqueness/dedup, signer recovery, authorization, multi-part
-- reassembly, receipts, pruning, and the main loop -- lives here.
--
-- A consumer provides two callbacks in its own schema:
--   <app>.l2_op_authority(op JSONB) RETURNS TABLE(account TEXT, role TEXT, alt_group INT)
--       -- the authority requirements of one operation (zero rows = needs no L2
--          signature). `account` is a DID (or bare L1 name) and `role` is free-form
--          TEXT, so an op may require an app-defined role (e.g. a lite account's
--          'battle' role). Requirements are an AND of OR-groups: rows sharing an
--          alt_group are alternatives (any one suffices -- e.g. the set of roles
--          allowed to edit an authority); a NULL alt_group is its own required group.
--          So all-required is the default (distinct/NULL groups) and "X OR Y" uses a
--          shared alt_group. RAISE for an unknown/invalid operation (-> 'rejected').
--   <app>.l2_apply(op JSONB, block_num INT) RETURNS VOID
--       -- apply one already-authorized operation to the app's own tables.
-- and runs its loop with:  CALL l2.app_main('<app>'::hive.context_name, <max_block>);
--
-- These functions deliberately do NOT pin search_path: they are always called with the
-- consumer schema first on the path (l2.app_main is reached via the consumer's main,
-- which sets it), so the consumer's context views (operations_view/blocks_view), its
-- l2_* tables, and its l2_op_authority/l2_apply resolve unqualified -- no per-call
-- dynamic SQL. Framework objects are schema-qualified (l2./hive./hafd.).

-- Process one L2 transaction. _multipart_id NULL => a whole single-op-carrying tx
-- (authorization shortfall is terminal 'auth_failed'); non-NULL => an assembled
-- multi-part tx (a shortfall is PENDING -- left buffered, retried as more
-- parts/signatures arrive -- and any terminal outcome clears the buffer).
CREATE OR REPLACE FUNCTION l2.process_l2_transaction(
    _app         TEXT,
    _op_id       BIGINT,
    _block_num   INT,
    _block_time  TIMESTAMP,
    _l2tx        JSONB,
    _multipart_id TEXT DEFAULT NULL
)
RETURNS VOID
LANGUAGE plpgsql
VOLATILE
AS $$
DECLARE
  __env        l2.envelope;
  __digest     BYTEA;
  __keys       BYTEA[];
  __op         JSONB;
  __authorized BOOLEAN := TRUE;
  __terminal   BOOLEAN := (_multipart_id IS NULL);
BEGIN
  -- 1. parse / validate the envelope
  BEGIN
    __env := l2.parse_envelope(_l2tx, _app);
  EXCEPTION WHEN OTHERS THEN
    INSERT INTO l2_receipts(l1_op_id, block_num, digest, status, error)
      VALUES (_op_id, _block_num, NULL, 'malformed', SQLERRM);
    IF _multipart_id IS NOT NULL THEN DELETE FROM l2_multipart_parts WHERE multipart_id = _multipart_id; END IF;
    RETURN;
  END;

  __digest := hive.l2_transaction_digest(__env.signed_fields, NULL);

  -- 2. expiration
  IF NOT l2.check_expiration(__env.expiration, _block_time) THEN
    INSERT INTO l2_receipts(l1_op_id, block_num, digest, status, error)
      VALUES (_op_id, _block_num, __digest, 'expired', NULL);
    IF _multipart_id IS NOT NULL THEN DELETE FROM l2_multipart_parts WHERE multipart_id = _multipart_id; END IF;
    RETURN;
  END IF;

  -- 3. recover signer keys
  __keys := l2.recovered_keys(__env.signed_fields, __env.signatures);

  -- 4. authorize every op against authority AS OF this block, via the app callback.
  --    Requirements form an AND of OR-groups: l2_op_authority rows that share an
  --    alt_group are alternatives (any one satisfies the group -- e.g. the roles allowed
  --    to edit an authority); a NULL alt_group is its own singleton group; ALL groups
  --    must be satisfied. So the common single-requirement / all-required cases just use
  --    NULL, while an op can also accept "role X OR role Y" via a shared alt_group.
  BEGIN
    FOR __op IN SELECT * FROM jsonb_array_elements(__env.operations) LOOP
      SELECT COALESCE(bool_and(__grp_ok), TRUE) INTO __authorized
      FROM (
        SELECT bool_or(l2.resolve_authority(req.account, req.role, __keys, _block_num)) AS __grp_ok
        FROM (
          -- NULL alt_group -> a unique (negative) group id, so it stands alone
          SELECT account, role, COALESCE(alt_group, -(row_number() OVER ())::int) AS __g
          FROM l2_op_authority(__op)
        ) req
        GROUP BY req.__g
      ) groups;
      IF NOT __authorized THEN EXIT; END IF;
    END LOOP;
  EXCEPTION WHEN OTHERS THEN
    -- l2_op_authority raised: an unknown / invalid operation -> terminal reject
    INSERT INTO l2_receipts(l1_op_id, block_num, digest, status, error)
      VALUES (_op_id, _block_num, __digest, 'rejected', SQLERRM);
    IF _multipart_id IS NOT NULL THEN DELETE FROM l2_multipart_parts WHERE multipart_id = _multipart_id; END IF;
    RETURN;
  END;

  IF NOT __authorized THEN
    IF __terminal THEN
      INSERT INTO l2_receipts(l1_op_id, block_num, digest, status, error)
        VALUES (_op_id, _block_num, __digest, 'auth_failed', NULL);
    END IF;
    RETURN;   -- multi-part: pending; keep the buffer for more signatures/parts
  END IF;

  -- 5. uniqueness: claim the digest only once authorized (so a pending multi-part tx
  --    can be retried), retained until its expiration.
  INSERT INTO l2_seen_digests(digest, expiration) VALUES (__digest, __env.expiration)
    ON CONFLICT (digest) DO NOTHING;
  IF NOT FOUND THEN
    INSERT INTO l2_receipts(l1_op_id, block_num, digest, status, error)
      VALUES (_op_id, _block_num, __digest, 'duplicate', NULL);
    IF _multipart_id IS NOT NULL THEN DELETE FROM l2_multipart_parts WHERE multipart_id = _multipart_id; END IF;
    RETURN;
  END IF;

  -- 6. apply every op via the app callback. All-or-nothing: a raise from l2_apply (an
  --    operation the app accepts syntactically but rejects on application -- e.g. a
  --    duplicate/invalid name) rolls back this op's partial writes via plpgsql's
  --    implicit savepoint and yields a terminal 'rejected' receipt (spec §A.6 step 8),
  --    rather than aborting the whole block batch.
  BEGIN
    FOR __op IN SELECT * FROM jsonb_array_elements(__env.operations) LOOP
      PERFORM l2_apply(__op, _block_num);
    END LOOP;
  EXCEPTION WHEN OTHERS THEN
    INSERT INTO l2_receipts(l1_op_id, block_num, digest, status, error)
      VALUES (_op_id, _block_num, __digest, 'rejected', SQLERRM);
    IF _multipart_id IS NOT NULL THEN DELETE FROM l2_multipart_parts WHERE multipart_id = _multipart_id; END IF;
    RETURN;
  END;

  INSERT INTO l2_receipts(l1_op_id, block_num, digest, status, error)
    VALUES (_op_id, _block_num, __digest, 'applied', NULL);
  IF _multipart_id IS NOT NULL THEN DELETE FROM l2_multipart_parts WHERE multipart_id = _multipart_id; END IF;
END
$$;

-- Process every L2 custom_json for `_app` in [_first,_last] in op-id order, routing
-- multi-part parts through reassembly; prune expired dedup entries + multi-part sets.
CREATE OR REPLACE FUNCTION l2.process_block_range(_app TEXT, _first_block INT, _last_block INT)
RETURNS VOID
LANGUAGE plpgsql
VOLATILE
AS $$
DECLARE
  __cj_type_id SMALLINT := (SELECT id FROM hafd.custom_json_types WHERE custom_json_id = _app);
  __block_time TIMESTAMP;
  __op         RECORD;
  __full       JSONB;
BEGIN
  IF __cj_type_id IS NULL THEN
    RETURN;   -- no such custom_json has appeared on-chain yet
  END IF;

  __block_time := (SELECT created_at FROM blocks_view WHERE num = _last_block);
  DELETE FROM l2_seen_digests WHERE expiration <= __block_time;
  PERFORM l2.prune_multipart(_app, __block_time);

  FOR __op IN
    SELECT ov.id, ov.block_num, (ov.body_value->>'json')::jsonb AS l2tx, b.created_at AS block_time
    FROM operations_view ov
    JOIN blocks_view b ON b.num = ov.block_num
    WHERE ov.block_num BETWEEN _first_block AND _last_block
      AND ov.custom_json_type_id = __cj_type_id
    ORDER BY ov.id
  LOOP
    IF __op.l2tx ? 'multipart' THEN
      __full := l2.multipart_ingest(_app, __op.l2tx, __op.id, __op.block_time);
      IF __full IS NOT NULL THEN
        PERFORM l2.process_l2_transaction(_app, __op.id, __op.block_num, __op.block_time,
                                          __full, __op.l2tx->'multipart'->>'id');
      END IF;
    ELSE
      PERFORM l2.process_l2_transaction(_app, __op.id, __op.block_num, __op.block_time, __op.l2tx, NULL);
    END IF;
  END LOOP;
END
$$;

-- The consumer main loop. Drives _context and processes each batch, but never advances
-- past any of its dependency contexts `_depends_on` -- so an op processed here always
-- sees the state those upstream apps produced for the same block (e.g. authority
-- changes tracked by the l2_framework app, and account state from a lite-account app).
-- _depends_on defaults to {l2} (the authority app); pass {l2, <lite-account app>, ...}
-- for an app that also depends on others, or {} to disable gating.
--
-- (Stopgap: gating the block limit to the minimum processed block across dependencies.
-- The loop / cross-app coordination mechanism is expected to change. Gating via _limit
-- avoids holding an idle-in-transaction wait.)
-- NOTE: no SET search_path here -- a procedure with a SET clause runs atomically and
-- could not perform the transaction control app_next_iteration needs. It inherits the
-- caller's path (the consumer schema), so process_block_range resolves the consumer's
-- context views / l2_* tables / callbacks; framework objects are schema-qualified.
CREATE OR REPLACE PROCEDURE l2.app_main(
    _context    hive.context_name,
    _max_block  INT DEFAULT NULL,
    _depends_on hive.context_name[] DEFAULT ARRAY['l2']::hive.context_name[]
)
LANGUAGE plpgsql
AS $$
DECLARE
  __range    hive.blocks_range := (0, 0);
  __dep_head INT;
  __limit    INT;
BEGIN
  RAISE NOTICE 'l2 app % entering main loop (depends on %); last processed block: %',
    _context, _depends_on, hive.app_get_current_block_num(_context);
  LOOP
    -- furthest block every dependency has finished (NULL if there are no dependencies)
    SELECT MIN(hive.app_get_current_block_num(d)) INTO __dep_head
    FROM unnest(COALESCE(_depends_on, ARRAY[]::hive.context_name[])) AS d;
    -- LEAST() ignores NULLs: with no deps -> _max_block (ungated); with deps and no
    -- _max_block -> __dep_head (gated to head); otherwise the smaller of the two.
    __limit := LEAST(_max_block, __dep_head);

    CALL hive.app_next_iteration(_context, __range, _override_max_batch => NULL, _limit => __limit);

    IF __range IS NULL THEN
      -- nothing to do: either we reached the requested limit, or we are waiting for new
      -- blocks / for a dependency context to advance.
      IF _max_block IS NOT NULL AND hive.app_get_current_block_num(_context) >= _max_block THEN
        RETURN;
      END IF;
      CONTINUE;
    END IF;

    PERFORM l2.process_block_range(_context::text, __range.first_block, __range.last_block);
  END LOOP;
END
$$;
