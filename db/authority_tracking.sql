-- l2_framework — temporal L1 authority tracking.
--
-- Maintains the block-versioned authority_threshold / authority_key /
-- authority_account tables (see l2_framework_app.sql) so the verifier can resolve
-- an account's authority AS OF any block. This is the time-travel replacement for
-- HFM's current-only keyauth state provider (which deletes+replaces in place);
-- readability is an explicit goal.
--
-- We reuse HAF's keyauth EXTRACTION functions (hive.get_keyauths / get_genesis_keyauths)
-- — same source-of-truth as the old provider — but store the results as versioned
-- intervals [valid_from, valid_to) instead of overwriting.
--
-- M1 coverage: genesis (block 1) + the normal authority-changing account ops.
-- TODO (full mainnet fidelity, not needed for fresh test chains): hardfork fixups
-- hf09/hf21/hf24 (hive.get_hf{09,21,24}_keyauths at fixed mainnet blocks) and the
-- pow/pow2 new-vs-existing-account key initialization. WITNESS_SIGNING keys are
-- intentionally not tracked (irrelevant to second-layer user signing).

CREATE OR REPLACE FUNCTION l2_update_authorities(
    _first_block INT,
    _last_block  INT
)
RETURNS VOID
LANGUAGE plpgsql
VOLATILE
AS $$
DECLARE
  __schema TEXT;
BEGIN
  SHOW SEARCH_PATH INTO __schema;

  -- 1. Effective end-of-block authority changes in the range.
  --    Each surviving row is one member (key OR account) of the new, complete
  --    authority for some (account, role) at the block it changed. Block-level
  --    granularity: within a block, only the last op that touched (account, role)
  --    is effective (matches the cross-app block-level read granularity, doc 8D).
  CREATE TEMP TABLE __auth_changes ON COMMIT DROP AS
  WITH matching_op_types AS (
    SELECT ot.id
    FROM hafd.operation_types ot
    WHERE ot.name IN (
      'hive::protocol::account_create_operation',
      'hive::protocol::account_create_with_delegation_operation',
      'hive::protocol::create_claimed_account_operation',
      'hive::protocol::account_update_operation',
      'hive::protocol::account_update2_operation',
      'hive::protocol::recover_account_operation'
    )
  ),
  raw_events AS (
    -- genesis authorities at block 1
    SELECT g.account_name, g.key_kind, g.key_auth, g.account_auth,
           g.weight_threshold, g.w, 1 AS block_num, 0::BIGINT AS op_seq
    FROM hive.get_genesis_keyauths() g
    WHERE _first_block <= 1 AND 1 <= _last_block
    UNION ALL
    -- authority-changing operations in the range
    SELECT (hive.get_keyauths(ov.body::hafd.operation)).*,
           ov.block_num, ov.id AS op_seq
    FROM operations_view ov
    WHERE ov.block_num BETWEEN _first_block AND _last_block
      AND ov.op_type_id IN (SELECT id FROM matching_op_types)
  ),
  events AS (
    SELECT account_name,
           lower(key_kind::TEXT)::authority_role AS role,
           key_auth, account_auth, weight_threshold, w, block_num, op_seq
    FROM raw_events
    WHERE key_kind <> 'WITNESS_SIGNING'    -- not used for L2 user signing
  ),
  -- the op whose effect survives to end-of-block, per (account, role, block)
  winning AS (
    SELECT account_name, role, block_num, MAX(op_seq) AS op_seq
    FROM events
    GROUP BY account_name, role, block_num
  )
  SELECT e.account_name, e.role, e.block_num,
         e.key_auth, e.account_auth, e.weight_threshold, e.w
  FROM events e
  JOIN winning w
    ON  e.account_name = w.account_name
    AND e.role         = w.role
    AND e.block_num    = w.block_num
    AND e.op_seq       = w.op_seq;

  IF NOT EXISTS (SELECT 1 FROM __auth_changes) THEN
    RETURN;   -- nothing changed in this range
  END IF;

  -- 2. Resolve account ids (the authority owner, and any referenced account member).
  CREATE TEMP TABLE __resolved ON COMMIT DROP AS
  SELECT av.id              AS account_id,
         c.role,
         c.block_num,
         c.key_auth,
         rav.id             AS ref_account_id,   -- NULL for key members
         c.weight_threshold,
         c.w
  FROM __auth_changes c
  JOIN accounts_view av  ON av.name = c.account_name
  LEFT JOIN accounts_view rav ON rav.name = c.account_auth;

  -- 3. One version boundary per (account, role, block): valid_to is the next block
  --    that (account, role) changes again within this batch (else open / NULL).
  CREATE TEMP TABLE __versions ON COMMIT DROP AS
  SELECT account_id, role, block_num AS valid_from,
         weight_threshold,
         LEAD(block_num) OVER (PARTITION BY account_id, role ORDER BY block_num) AS valid_to
  FROM (
    SELECT DISTINCT account_id, role, block_num, weight_threshold
    FROM __resolved
  ) d;

  -- 4. Close any pre-existing open version for each changed (account, role) at the
  --    first block it changes in this batch.
  WITH first_change AS (
    SELECT account_id, role, MIN(block_num) AS min_block
    FROM __resolved GROUP BY account_id, role
  )
  UPDATE authority_threshold t SET valid_to = fc.min_block
  FROM first_change fc
  WHERE t.account_id = fc.account_id AND t.role = fc.role
    AND t.valid_to IS NULL AND t.valid_from < fc.min_block;

  WITH first_change AS (
    SELECT account_id, role, MIN(block_num) AS min_block
    FROM __resolved GROUP BY account_id, role
  )
  UPDATE authority_key k SET valid_to = fc.min_block
  FROM first_change fc
  WHERE k.account_id = fc.account_id AND k.role = fc.role
    AND k.valid_to IS NULL AND k.valid_from < fc.min_block;

  WITH first_change AS (
    SELECT account_id, role, MIN(block_num) AS min_block
    FROM __resolved GROUP BY account_id, role
  )
  UPDATE authority_account a SET valid_to = fc.min_block
  FROM first_change fc
  WHERE a.account_id = fc.account_id AND a.role = fc.role
    AND a.valid_to IS NULL AND a.valid_from < fc.min_block;

  -- 5. Insert the new versions.
  INSERT INTO authority_threshold (account_id, role, weight_threshold, valid_from, valid_to)
  SELECT account_id, role, weight_threshold, valid_from, valid_to
  FROM __versions
  ON CONFLICT (account_id, role, valid_from) DO UPDATE
    SET weight_threshold = EXCLUDED.weight_threshold, valid_to = EXCLUDED.valid_to;

  INSERT INTO authority_key (account_id, role, public_key, weight, valid_from, valid_to)
  SELECT r.account_id, r.role, r.key_auth, r.w, v.valid_from, v.valid_to
  FROM __resolved r
  JOIN __versions v ON v.account_id = r.account_id AND v.role = r.role AND v.valid_from = r.block_num
  WHERE r.key_auth IS NOT NULL
  ON CONFLICT (account_id, role, public_key, valid_from) DO UPDATE
    SET weight = EXCLUDED.weight, valid_to = EXCLUDED.valid_to;

  INSERT INTO authority_account (account_id, role, ref_account_id, weight, valid_from, valid_to)
  SELECT r.account_id, r.role, r.ref_account_id, r.w, v.valid_from, v.valid_to
  FROM __resolved r
  JOIN __versions v ON v.account_id = r.account_id AND v.role = r.role AND v.valid_from = r.block_num
  WHERE r.ref_account_id IS NOT NULL
  ON CONFLICT (account_id, role, ref_account_id, valid_from) DO UPDATE
    SET weight = EXCLUDED.weight, valid_to = EXCLUDED.valid_to;

  DROP TABLE __auth_changes;
  DROP TABLE __resolved;
  DROP TABLE __versions;
END
$$;
