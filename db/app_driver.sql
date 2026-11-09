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
--   <app>.l2_apply(op JSONB, block_num INT, signer_keys BYTEA[]) RETURNS VOID
--       -- apply one already-authorized operation to the app's own tables. signer_keys
--          is l2.recovered_keys of the transaction (33-byte compressed keys, one per
--          signature, in signature order): l2_op_authority decides WHETHER the tx is
--          authorized; signer_keys only tells the app WHO signed it (e.g. "a posting
--          key may remove only itself"). The two-argument form
--          l2_apply(op JSONB, block_num INT) is still accepted for apps that do not
--          care; the three-argument form wins when both exist.
-- registers itself at install with l2.register_app('<app>', ARRAY['l2', ...]) and
-- either runs the classic loop, CALL l2.app_main('<app>'::hive.context_name, <max_block>),
-- or is moved by the generic HAF block-processing driver (haf_app_driver.py --app <app>).
--
-- These functions deliberately do NOT pin search_path: they are always called with the
-- consumer schema first on the path (l2.app_main is reached via the consumer's main,
-- which sets it), so the consumer's context views (operations_view/blocks_view), its
-- l2_* tables, and its l2_op_authority/l2_apply resolve unqualified -- no per-call
-- dynamic SQL. Framework objects are schema-qualified (l2./hive./hafd.).

-- Whether the l2_apply the driver's unqualified call resolves to (the consumer schema
-- is first on search_path) is the three-argument (op, block_num, signer_keys) form.
CREATE OR REPLACE FUNCTION l2.app_apply_takes_signers()
RETURNS BOOLEAN
LANGUAGE sql
STABLE
AS $$
  SELECT to_regprocedure('l2_apply(jsonb, integer, bytea[])') IS NOT NULL
$$;

-- Process one L2 transaction. _multipart_id NULL => a whole single-op-carrying tx
-- (authorization shortfall is terminal 'auth_failed'); non-NULL => an assembled
-- multi-part tx (a shortfall is PENDING -- left buffered, retried as more
-- parts/signatures arrive -- and any terminal outcome clears the buffer).
-- _apply_with_signers: whether the app's l2_apply is the three-argument
-- (op, block_num, signer_keys) form; NULL resolves it here (l2.process_block_range
-- resolves it once per range and passes it in).
DROP FUNCTION IF EXISTS l2.process_l2_transaction(TEXT, BIGINT, INT, TIMESTAMP, JSONB, TEXT);
CREATE OR REPLACE FUNCTION l2.process_l2_transaction(
    _app         TEXT,
    _op_id       BIGINT,
    _block_num   INT,
    _block_time  TIMESTAMP,
    _l2tx        JSONB,
    _multipart_id TEXT DEFAULT NULL,
    _apply_with_signers BOOLEAN DEFAULT NULL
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
  __with_signers BOOLEAN := COALESCE(_apply_with_signers, l2.app_apply_takes_signers());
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
      IF __with_signers THEN
        PERFORM l2_apply(__op, _block_num, __keys);
      ELSE
        PERFORM l2_apply(__op, _block_num);
      END IF;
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
-- `_app` is the on-chain identity: the custom_json id AND the envelope's in-body `app`.
-- `_schema` is where this installation keeps its l2_* tables (l2.setup_app_tables); it
-- defaults to `_app` for the common case where the schema is named after the app. An
-- installation listening on a different custom_json id (e.g. a test namespace
-- `lite_account_test` installed in schema `lite_account`) MUST pass its schema.
CREATE OR REPLACE FUNCTION l2.process_block_range(_app TEXT, _first_block INT, _last_block INT, _schema TEXT DEFAULT NULL)
RETURNS VOID
LANGUAGE plpgsql
VOLATILE
AS $$
DECLARE
  __schema     TEXT     := COALESCE(_schema, _app);
  __cj_type_id SMALLINT := (SELECT id FROM hafd.custom_json_types WHERE custom_json_id = _app);
  __block_time TIMESTAMP;
  __op         RECORD;
  __full       JSONB;
  __with_signers BOOLEAN := l2.app_apply_takes_signers();
BEGIN
  IF __cj_type_id IS NULL THEN
    RETURN;   -- no such custom_json has appeared on-chain yet
  END IF;

  __block_time := (SELECT created_at FROM blocks_view WHERE num = _last_block);
  DELETE FROM l2_seen_digests WHERE expiration <= __block_time;
  PERFORM l2.prune_multipart(__schema, __block_time);

  FOR __op IN
    SELECT ov.id, ov.block_num, (ov.body_value->>'json')::jsonb AS l2tx, b.created_at AS block_time
    FROM operations_view ov
    -- The range predicate is repeated on the blocks side: through the context view's
    -- UNION the planner does not derive it from the join, and without it a range that
    -- contains an op sorted all of hafd.blocks (65 s on mainnet) to find one created_at.
    JOIN blocks_view b ON b.num = ov.block_num AND b.num BETWEEN _first_block AND _last_block
    WHERE ov.block_num BETWEEN _first_block AND _last_block
      AND ov.custom_json_type_id = __cj_type_id
    ORDER BY ov.id
  LOOP
    IF __op.l2tx ? 'multipart' THEN
      __full := l2.multipart_ingest(__schema, __op.l2tx, __op.id, __op.block_time);
      IF __full IS NOT NULL THEN
        PERFORM l2.process_l2_transaction(_app, __op.id, __op.block_num, __op.block_time,
                                          __full, __op.l2tx->'multipart'->>'id', __with_signers);
      END IF;
    ELSE
      PERFORM l2.process_l2_transaction(_app, __op.id, __op.block_num, __op.block_time, __op.l2tx, NULL,
                                        __with_signers);
    END IF;
  END LOOP;
END
$$;

-- The consumer main loop -- the classic eternal `CALL main()` form, and (with
-- _max_block) the bounded form the tests drive. Drives _context and CALLs the
-- consumer's process_blocks(hive.blocks_range) for each delivered range: the same
-- per-range procedure the HAF application registry records for the app, so this loop
-- and a generic block-processing driver (haf_app_driver.py --app <context>) share one
-- body. Dependency gating is the registry's job -- hive.app_next_iteration caps every
-- range at the lowest block the app's registered dependencies have committed -- so the
-- app must be registered (l2.register_app, from its install) before it is driven.
--
-- NOTE: no SET search_path here -- a procedure with a SET clause runs atomically and
-- could not perform the transaction control app_next_iteration needs. It inherits the
-- caller's path (the consumer schema first), so current_schema() is the consumer.
CREATE OR REPLACE PROCEDURE l2.app_main(
    _context    hive.context_name,
    _max_block  INT DEFAULT NULL
)
LANGUAGE plpgsql
AS $$
DECLARE
  __range  hive.blocks_range := (0, 0);
  __schema TEXT := current_schema();
BEGIN
  IF NOT EXISTS (SELECT 1 FROM hafd.applications WHERE name = _context::TEXT) THEN
    RAISE EXCEPTION 'l2.app_main: application % is not registered (l2.register_app runs from the app install)', _context;
  END IF;
  IF to_regprocedure(format('%I.process_blocks(hive.blocks_range)', __schema)) IS NULL THEN
    RAISE EXCEPTION 'l2.app_main: %.process_blocks(hive.blocks_range) not found (search_path must put the app schema first; l2.register_app creates it)', __schema;
  END IF;

  RAISE NOTICE 'l2 app % entering main loop; last processed block: %',
    _context, hive.app_get_current_block_num(_context);

  LOOP
    CALL hive.app_next_iteration(_context, __range, _override_max_batch => NULL, _limit => _max_block);

    IF __range IS NULL THEN
      -- nothing to do: the requested limit is reached, or we are waiting for new blocks /
      -- for a dependency to advance
      IF _max_block IS NOT NULL AND hive.app_get_current_block_num(_context) >= _max_block THEN
        RETURN;
      END IF;
      CONTINUE;
    END IF;

    EXECUTE format('CALL %I.process_blocks($1)', __schema) USING __range;
  END LOOP;
END
$$;

-- Register a consumer app with the HAF application registry (haf#341) so that
--   (a) hive.app_next_iteration gates it on its dependencies, and
--   (b) a generic block-processing driver (haf_app_driver.py --app <context>) can move
--       it: the driver reads hafd.applications and CALLs the registered
--       process_procedure(hive.blocks_range) for each delivered range (as does l2.app_main).
--
-- _process_procedure: '<schema>.<proc>' taking (hive.blocks_range). NULL (the default)
--   means <schema>.process_blocks: generated here as the plain "l2.process_block_range
--   over the range" body UNLESS the consumer already defined one (an app with extra
--   per-range work -- e.g. an indexing pass before the L2 ops -- defines its own
--   process_blocks before calling this; it is never overwritten). Generated or not,
--   process_blocks should pin search_path to the consumer schema so it runs correctly
--   from a driver session (which has no app-specific search_path).
-- _depends_on: contexts of the applications this app must never run ahead of; each is
--   resolved to the registered application that holds it (an application need not be
--   named after its context, e.g. hivemind registers as 'hivemind' with context
--   'hivemind_app'). A context no registered application holds is an error.
-- _app_id: the custom_json id the generated process_blocks listens on. When NULL, a
--   zero-argument <schema>.custom_json_id() present at registration is called on every
--   range (so a reinstall under another id needs no re-registration); without it the id
--   is the context name. An app whose custom_json id differs from its context name must
--   therefore define custom_json_id() or pass _app_id. Unused when process_blocks is
--   the consumer's own.
-- Idempotent; run it from the install script (after the framework is installed and the
-- dependencies are registered).
DROP FUNCTION IF EXISTS l2.register_app(hive.context_name, hive.context_name[], TEXT, TEXT);
CREATE OR REPLACE FUNCTION l2.register_app(
    _context           hive.context_name,
    _depends_on        hive.context_name[] DEFAULT ARRAY['l2']::hive.context_name[],
    _process_procedure TEXT DEFAULT NULL,
    _schema            TEXT DEFAULT NULL,
    _app_id            TEXT DEFAULT NULL
)
RETURNS VOID
LANGUAGE plpgsql
AS $$
DECLARE
  __schema  TEXT := COALESCE(_schema, _context::TEXT);
  __proc    TEXT := _process_procedure;
  __id_expr TEXT;
  __id_src  TEXT;
  __dep     TEXT;
  __dep_app TEXT;
BEGIN
  IF __proc IS NULL THEN
    __proc := format('%I.process_blocks', __schema);
    IF to_regprocedure(__proc || '(hive.blocks_range)') IS NULL THEN
      IF _app_id IS NOT NULL THEN
        __id_expr := quote_literal(_app_id);
        __id_src  := format('_app_id %L', _app_id);
      ELSIF to_regprocedure(format('%I.custom_json_id()', __schema)) IS NOT NULL THEN
        __id_expr := format('%I.custom_json_id()::TEXT', __schema);
        __id_src  := format('%I.custom_json_id(), resolved per range', __schema);
      ELSE
        __id_expr := quote_literal(_context::TEXT);
        __id_src  := format('the context name %L', _context::TEXT);
      END IF;
      EXECUTE format($p$
        CREATE PROCEDURE %I.process_blocks(_block_range hive.blocks_range)
        LANGUAGE plpgsql
        SET search_path TO %I, l2, hive, hafd, public
        AS $b$
        BEGIN
          PERFORM l2.process_block_range(%s, _block_range.first_block, _block_range.last_block, %L);
        END
        $b$
      $p$, __schema, __schema, __id_expr, __schema);
      RAISE NOTICE 'l2.register_app: created %(hive.blocks_range); custom_json id from %', __proc, __id_src;
    ELSIF _app_id IS NOT NULL THEN
      RAISE NOTICE 'l2.register_app: %(hive.blocks_range) already exists; _app_id % is not used', __proc, _app_id;
    END IF;
  END IF;

  PERFORM hive.app_register(_context::TEXT, ARRAY[_context::TEXT]::hive.contexts_group, __proc);
  -- (plain TEXT loop var: a hive.context_name local would be NULL-initialised, which
  -- that NOT NULL domain rejects on block entry)
  FOR __dep IN SELECT d::TEXT FROM unnest(COALESCE(_depends_on, ARRAY[]::hive.context_name[])) AS d LOOP
    SELECT a.name INTO __dep_app FROM hafd.applications a WHERE a.contexts @> ARRAY[__dep];
    IF __dep_app IS NULL THEN
      RAISE EXCEPTION 'l2.register_app: no registered application holds context %; install it first', __dep;
    END IF;
    PERFORM hive.app_add_dependency(_context::TEXT, __dep_app);
  END LOOP;
  RAISE NOTICE 'l2.register_app: % registered (process procedure %, depends on %)',
    _context, __proc, _depends_on;
END
$$;
