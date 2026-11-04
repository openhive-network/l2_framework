-- l2_framework — temporal L1 authority tracking.
--
-- Maintains the block-versioned authority_threshold / authority_key /
-- authority_account tables (see l2_framework_app.sql) so the verifier can resolve
-- an account's authority AS OF any block. This is the time-travel replacement for
-- HFM's current-only keyauth state provider (which deletes+replaces in place);
-- readability is an explicit goal.
--
-- We reuse HAF's keyauth EXTRACTION functions (hive.get_keyauths /
-- get_genesis_keyauths / get_hf09|21|24_keyauths) — the same source-of-truth as the
-- old provider — but store the results as versioned intervals [valid_from, valid_to)
-- instead of overwriting. Source coverage mirrors state_providers/keyauth.sql:
-- genesis (block 1), the hardfork fixups at their (mainnet) blocks, pow/pow2, and
-- the normal authority-changing account ops.
--
-- Witness block-signing keys are tracked too, as role witness_signing: a 1-of-1 key
-- authority holding the key the witness signs blocks with, versioned at every
-- witness_update, witness_set_properties, witness-creating pow/pow2 and
-- shutdown_witness. A disabled witness (signing key set to the null public key, by
-- the witness or by hived's HF14-HF20 missed-block shutdown) gets a version whose
-- single key is null_public_key(), so "disabled as of block N" is a key lookup. No
-- signature recovers to the null key, so check_authority never accepts it — like
-- hived, which does not let a disabled witness produce blocks.
--
-- pow semantics (matching hived's evaluators): a pow/pow2 op changes an account's
-- owner/active/posting/memo authorities only when it creates the account, and its
-- witness signing key only when it creates the witness (see step 2).

-- mainnet hardfork blocks at which authorities were patched (see keyauth.sql)
CREATE OR REPLACE FUNCTION hf_fix_block(_hf INT)
RETURNS INT LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE _hf WHEN 9 THEN 3202773 WHEN 21 THEN 35921786 WHEN 24 THEN 47797680 END;
$$;

-- Genesis (block 1) authorities as hived's init_genesis created them. HAF's
-- hive.get_genesis_keyauths() emits only a MEMO row for 'miners' and 'null', but
-- hived gives both the impossible owner/active/posting authority {threshold 1, no
-- members}; without them those accounts would have no authority rows at all.
-- Supply each missing (account, role) as a member-less row (the shape HAF already
-- uses for 'temp'), and only where HAF does not emit it, so a fixed HAF
-- (hive/haf#425) wins.
CREATE OR REPLACE FUNCTION genesis_keyauths()
RETURNS SETOF hafd.key_type_c_int_to_enum
LANGUAGE sql STABLE AS $$
  WITH haf AS (SELECT * FROM hive.get_genesis_keyauths())
  SELECT * FROM haf
  UNION ALL
  SELECT a.account_name, k.key_kind, NULL::BYTEA, NULL::TEXT, 1, 0
  FROM (VALUES ('miners'), ('null')) a(account_name)
  CROSS JOIN (VALUES ('OWNER'::hafd.key_type), ('ACTIVE'), ('POSTING')) k(key_kind)
  WHERE NOT EXISTS (SELECT 1 FROM haf h WHERE h.account_name = a.account_name AND h.key_kind = k.key_kind)
  UNION ALL
  -- init_genesis also creates the initminer witness, signing with the init key (its
  -- owner key); HAF emits no WITNESS_SIGNING genesis row for it.
  SELECT h.account_name, 'WITNESS_SIGNING'::hafd.key_type, h.key_auth, NULL::TEXT, 1, 1
  FROM haf h
  WHERE h.account_name = 'initminer' AND h.key_kind = 'OWNER' AND h.key_auth IS NOT NULL
    AND NOT EXISTS (SELECT 1 FROM haf w WHERE w.account_name = 'initminer' AND w.key_kind = 'WITNESS_SIGNING');
$$;

-- hived's public_key_type(): the signing key of a disabled witness.
CREATE OR REPLACE FUNCTION null_public_key()
RETURNS BYTEA LANGUAGE sql IMMUTABLE AS $$
  SELECT decode(repeat('00', 33), 'hex');
$$;

CREATE OR REPLACE FUNCTION update_authorities(
    _first_block INT,
    _last_block  INT
)
RETURNS VOID
LANGUAGE plpgsql
VOLATILE
SET search_path TO l2, hive, hafd, public
AS $$
BEGIN
  -- 1. All authority-change events in the range, from every source, tagged with
  --    their block, an in-block ordering key (op_seq), and whether they came from
  --    a pow op (which needs the new-vs-existing filter in step 2).
  --    witness_signing is normalized to threshold 1 / key weight 1: a block-signing
  --    key signs alone, and witness_update's keyauth carries 0/0, which would make
  --    check_authority accept any signer.
  CREATE TEMP TABLE __events ON COMMIT DROP AS
  WITH op_types AS (
    SELECT ot.id, ot.name FROM hafd.operation_types ot WHERE ot.name IN (
      'hive::protocol::account_create_operation',
      'hive::protocol::account_create_with_delegation_operation',
      'hive::protocol::create_claimed_account_operation',
      'hive::protocol::account_update_operation',
      'hive::protocol::account_update2_operation',
      'hive::protocol::recover_account_operation',
      'hive::protocol::pow_operation',
      'hive::protocol::pow2_operation',
      'hive::protocol::witness_update_operation',
      'hive::protocol::witness_set_properties_operation',
      'hive::protocol::shutdown_witness_operation'
    )
  ),
  raw AS (
    -- genesis authorities at block 1
    SELECT g.account_name, g.key_kind, g.key_auth, g.account_auth, g.weight_threshold, g.w,
           1 AS block_num, 0::BIGINT AS op_seq, FALSE AS is_pow
    FROM genesis_keyauths() g
    WHERE _first_block <= 1 AND 1 <= _last_block
    UNION ALL
    -- hardfork fixups at their (mainnet) blocks, with a max in-block op_seq so they
    -- win their block over any regular op (mirrors the provider's op_stable_id).
    SELECT h.account_name, h.key_kind, h.key_auth, h.account_auth, h.weight_threshold, h.w,
           hf_fix_block(9), hafd.operation_id(hf_fix_block(9), 2147483647), FALSE
    FROM hive.get_hf09_keyauths() h
    WHERE _first_block <= hf_fix_block(9) AND hf_fix_block(9) <= _last_block
    UNION ALL
    SELECT h.account_name, h.key_kind, h.key_auth, h.account_auth, h.weight_threshold, h.w,
           hf_fix_block(21), hafd.operation_id(hf_fix_block(21), 2147483647), FALSE
    FROM hive.get_hf21_keyauths() h
    WHERE _first_block <= hf_fix_block(21) AND hf_fix_block(21) <= _last_block
    UNION ALL
    SELECT h.account_name, h.key_kind, h.key_auth, h.account_auth, h.weight_threshold, h.w,
           hf_fix_block(24), hafd.operation_id(hf_fix_block(24), 2147483647), FALSE
    FROM hive.get_hf24_keyauths() h
    WHERE _first_block <= hf_fix_block(24) AND hf_fix_block(24) <= _last_block
    UNION ALL
    -- operation-carried authority changes
    SELECT k.*,
           ov.block_num, ov.id,
           (ot.name IN ('hive::protocol::pow_operation','hive::protocol::pow2_operation'))
    FROM operations_view ov
    JOIN op_types ot ON ot.id = ov.op_type_id
    CROSS JOIN LATERAL (
      SELECT * FROM hive.get_keyauths(ov.body::hafd.operation)
      UNION ALL
      -- hived nulls the signing key of a witness it shuts down; the virtual op that
      -- reports it carries no keyauth, so record the null key here.
      SELECT ov.body_value->>'owner', 'WITNESS_SIGNING'::hafd.key_type, null_public_key(), NULL::TEXT, 1, 1
      WHERE ot.name = 'hive::protocol::shutdown_witness_operation'
    ) k
    WHERE ov.block_num BETWEEN _first_block AND _last_block
  )
  SELECT account_name,
         lower(key_kind::TEXT)::authority_role AS role,
         key_auth, account_auth,
         CASE WHEN key_kind = 'WITNESS_SIGNING' THEN 1 ELSE weight_threshold END AS weight_threshold,
         CASE WHEN key_kind = 'WITNESS_SIGNING' AND key_auth IS NOT NULL THEN 1 ELSE w END AS w,
         block_num, op_seq, is_pow
  FROM raw;

  IF NOT EXISTS (SELECT 1 FROM __events) THEN
    RETURN;
  END IF;

  -- 2. Apply the pow/pow2 creation filter, separately for the account's
  --    owner/active/posting/memo authorities and for its witness signing key:
  --    - owner/active/posting/memo: a pow or pow2 op modifies them ONLY when it
  --      creates the account (hived pow_evaluator/pow2_evaluator: for an
  --      already-existing account the op does not touch authority at all — it merely
  --      asserts the active key). So keep such a pow event only at the account's
  --      earliest-ever owner/active/posting/memo block (= its creation).
  --    - witness_signing: a pow creates the account's witness if it has none, with
  --      the worker key as signing key — also for an account that already existed —
  --      and leaves an existing witness's key alone (pow2 on an existing account
  --      emits no signing key at all). Every witness is created by genesis, a
  --      witness_update or a pow/pow2, all of which record a witness_signing
  --      version, so keep a pow witness_signing event only at the account's
  --      earliest-ever witness_signing block (= the witness's creation).
  --    "earliest-ever" combines this batch's events with already-stored history.
  --    (The legacy keyauth provider instead kept pow ACTIVE for existing accounts
  --    and relied on a batch-scoped "drop if a non-pow op competes" filter, which is
  --    batch-boundary dependent; the creation-only rule above is what consensus does.)
  --
  --    pow/pow2 ops only ever appear in the early chain (mining ended ~block 5M), so
  --    the vast majority of batches contain none. Gate the whole earliest-block
  --    computation on the presence of a pow event: otherwise every batch would scan
  --    the large, ever-growing authority_threshold history just to keep every
  --    (non-pow) event anyway — an O(history) cost per batch that dominates the run.
  IF EXISTS (SELECT 1 FROM __events WHERE is_pow) THEN
    CREATE TEMP TABLE __filtered ON COMMIT DROP AS
    WITH earliest AS (
      SELECT account_name, is_witness_signing, MIN(block_num) AS earliest_block
      FROM (
        SELECT e.account_name, e.role = 'witness_signing', e.block_num FROM __events e
        UNION ALL
        -- Stored history is only consulted for accounts that have a pow event in
        -- this batch (their earliest_block decides whether the pow is kept); limit
        -- the scan to those few accounts rather than the whole table.
        SELECT a.name, t.role = 'witness_signing', t.valid_from
        FROM l2.authority_threshold t JOIN accounts_view a ON a.id = t.account_id
        WHERE a.name IN (SELECT account_name FROM __events WHERE is_pow)
      ) x(account_name, is_witness_signing, block_num)
      GROUP BY account_name, is_witness_signing
    )
    SELECT e.account_name, e.role, e.key_auth, e.account_auth, e.weight_threshold, e.w,
           e.block_num, e.op_seq
    FROM __events e
    JOIN earliest ea ON ea.account_name = e.account_name
                    AND ea.is_witness_signing = (e.role = 'witness_signing')
    WHERE NOT e.is_pow
       OR e.block_num = ea.earliest_block;
  ELSE
    -- No pow events in this batch: every event is kept as-is.
    CREATE TEMP TABLE __filtered ON COMMIT DROP AS
    SELECT account_name, role, key_auth, account_auth, weight_threshold, w, block_num, op_seq
    FROM __events;
  END IF;

  -- 3. Block-level effective set: within (account, role, block) only the last op wins.
  CREATE TEMP TABLE __resolved ON COMMIT DROP AS
  WITH winning AS (
    SELECT account_name, role, block_num, MAX(op_seq) AS op_seq
    FROM __filtered GROUP BY account_name, role, block_num
  )
  SELECT av.id AS account_id, f.role, f.block_num, f.key_auth,
         rav.id AS ref_account_id, f.weight_threshold, f.w
  FROM __filtered f
  JOIN winning w ON w.account_name = f.account_name AND w.role = f.role
                AND w.block_num = f.block_num AND w.op_seq = f.op_seq
  JOIN accounts_view av  ON av.name = f.account_name
  LEFT JOIN accounts_view rav ON rav.name = f.account_auth;

  -- 4. Version boundaries per (account, role, block): valid_to = the next block this
  --    (account, role) changes again within this batch (else open / NULL).
  CREATE TEMP TABLE __versions ON COMMIT DROP AS
  SELECT account_id, role, block_num AS valid_from, weight_threshold,
         LEAD(block_num) OVER (PARTITION BY account_id, role ORDER BY block_num) AS valid_to
  FROM (SELECT DISTINCT account_id, role, block_num, weight_threshold FROM __resolved) d;

  -- 5. Close pre-existing open versions for each changed (account, role) at the
  --    first block it changes in this batch.
  WITH first_change AS (
    SELECT account_id, role, MIN(block_num) AS min_block FROM __resolved GROUP BY account_id, role
  )
  UPDATE authority_threshold t SET valid_to = fc.min_block FROM first_change fc
  WHERE t.account_id = fc.account_id AND t.role = fc.role AND t.valid_to IS NULL AND t.valid_from < fc.min_block;

  WITH first_change AS (
    SELECT account_id, role, MIN(block_num) AS min_block FROM __resolved GROUP BY account_id, role
  )
  UPDATE authority_key k SET valid_to = fc.min_block FROM first_change fc
  WHERE k.account_id = fc.account_id AND k.role = fc.role AND k.valid_to IS NULL AND k.valid_from < fc.min_block;

  WITH first_change AS (
    SELECT account_id, role, MIN(block_num) AS min_block FROM __resolved GROUP BY account_id, role
  )
  UPDATE authority_account a SET valid_to = fc.min_block FROM first_change fc
  WHERE a.account_id = fc.account_id AND a.role = fc.role AND a.valid_to IS NULL AND a.valid_from < fc.min_block;

  -- 6. Insert the new versions.
  INSERT INTO authority_threshold (account_id, role, weight_threshold, valid_from, valid_to)
  SELECT account_id, role, weight_threshold, valid_from, valid_to FROM __versions
  ON CONFLICT (account_id, role, valid_from) DO UPDATE
    SET weight_threshold = EXCLUDED.weight_threshold, valid_to = EXCLUDED.valid_to;

  INSERT INTO authority_key (account_id, role, public_key, weight, valid_from, valid_to)
  SELECT r.account_id, r.role, r.key_auth, r.w, v.valid_from, v.valid_to
  FROM __resolved r JOIN __versions v
    ON v.account_id = r.account_id AND v.role = r.role AND v.valid_from = r.block_num
  WHERE r.key_auth IS NOT NULL
  ON CONFLICT (account_id, role, public_key, valid_from) DO UPDATE
    SET weight = EXCLUDED.weight, valid_to = EXCLUDED.valid_to;

  INSERT INTO authority_account (account_id, role, ref_account_id, weight, valid_from, valid_to)
  SELECT r.account_id, r.role, r.ref_account_id, r.w, v.valid_from, v.valid_to
  FROM __resolved r JOIN __versions v
    ON v.account_id = r.account_id AND v.role = r.role AND v.valid_from = r.block_num
  WHERE r.ref_account_id IS NOT NULL
  ON CONFLICT (account_id, role, ref_account_id, valid_from) DO UPDATE
    SET weight = EXCLUDED.weight, valid_to = EXCLUDED.valid_to;

  DROP TABLE __events;
  DROP TABLE __filtered;
  DROP TABLE __resolved;
  DROP TABLE __versions;
END
$$;
