-- Unit tests for the recursive authority verifier (l2.check_authority), plus the
-- genesis authorities update_authorities tracks for member-less genesis accounts and
-- its witness signing key tracking (over synthetic witness/pow ops).
--
-- Seeds the temporal authority tables + hafd.accounts directly with SYNTHETIC
-- keys (arbitrary bytea), so the recursive algorithm — keys-first, weighted
-- threshold, account redirection, as-of-block, depth/cycle guards — is exercised
-- without any real crypto. Run after the l2_framework is installed (schema l2):
--   psql "$DB" -f tests/authority/authority_test.sql
-- Each check RAISEs EXCEPTION on failure (so ON_ERROR_STOP makes the script fail).

SET search_path TO l2, hive, hafd, public;

-- The verifier looks accounts up through the context's accounts_view, which shows a
-- row only once its block_num (NULL counts as block 1) is within the context's
-- processed range; on a fresh install the l2 context sits at block 0 and sees
-- nothing, so put it at block 1 for the duration of the test (restored at the end).
UPDATE hafd.contexts SET current_block_num = 1, irreversible_block = 1 WHERE name = 'l2';
-- test accounts (ids well above any real account to avoid collision in a fresh DB)
INSERT INTO hafd.accounts (id, name) VALUES
  (900001, 't_alice'), (900002, 't_bob'), (900003, 't_carol'),
  (900004, 't_cyc_a'), (900005, 't_cyc_b'),
  (900010, 't_ch0'), (900011, 't_ch1'), (900012, 't_ch2'), (900013, 't_ch3'), (900014, 't_ch4'), (900015, 't_ch5')
ON CONFLICT (id) DO NOTHING;

-- synthetic keys
--   k1=\x01 (alice posting, blocks [100, 200)), k1b=\x02 (alice posting from 200 on)
--   k_active=\x03 (alice active 2-of-2 with k_active2=\x04)
--   k_bob=\x05 (bob posting)
--   k_chain=\x06 (posting key of t_ch5, the end of the redirection chain)
TRUNCATE l2.authority_threshold, l2.authority_key, l2.authority_account;

INSERT INTO l2.authority_threshold (account_id, role, weight_threshold, valid_from, valid_to) VALUES
  (900001, 'posting', 1, 100, 200),     -- alice posting v1 [100,200)
  (900001, 'posting', 1, 200, NULL),    -- alice posting v2 [200, now) after rotation
  (900001, 'active',  2, 100, NULL),    -- alice active 2-of-2
  (900002, 'posting', 1, 100, NULL),    -- bob posting
  (900003, 'posting', 1, 100, NULL),    -- carol posting (redirects to alice+bob)
  (900004, 'posting', 1, 100, NULL),    -- cyc_a posting (redirects to cyc_b)
  (900005, 'posting', 1, 100, NULL),    -- cyc_b posting (redirects back to cyc_a)
  (900010, 'posting', 1, 100, NULL),    -- ch0 -> ch1 -> ch2 -> ch3 -> ch4 -> ch5 (key)
  (900011, 'posting', 1, 100, NULL),
  (900012, 'posting', 1, 100, NULL),
  (900013, 'posting', 1, 100, NULL),
  (900014, 'posting', 1, 100, NULL),
  (900015, 'posting', 1, 100, NULL);

INSERT INTO l2.authority_key (account_id, role, public_key, weight, valid_from, valid_to) VALUES
  (900001, 'posting', '\x01', 1, 100, 200),    -- alice old posting key
  (900001, 'posting', '\x02', 1, 200, NULL),   -- alice new posting key
  (900001, 'active',  '\x03', 1, 100, NULL),   -- alice active key A
  (900001, 'active',  '\x04', 1, 100, NULL),   -- alice active key B
  (900002, 'posting', '\x05', 1, 100, NULL),  -- bob posting key
  (900015, 'posting', '\x06', 1, 100, NULL);  -- ch5 posting key (end of chain)

-- carol's posting = 1-of (alice@posting, bob@posting) via account redirection
INSERT INTO l2.authority_account (account_id, role, ref_account_id, weight, valid_from, valid_to) VALUES
  (900003, 'posting', 900001, 1, 100, NULL),
  (900003, 'posting', 900002, 1, 100, NULL),
-- cyc_a@posting -> cyc_b@posting -> cyc_a@posting; neither holds a key
  (900004, 'posting', 900005, 1, 100, NULL),
  (900005, 'posting', 900004, 1, 100, NULL),
-- a 5-hop chain ch0 -> ... -> ch5, one hop more than the default _max_depth (4)
  (900010, 'posting', 900011, 1, 100, NULL),
  (900011, 'posting', 900012, 1, 100, NULL),
  (900012, 'posting', 900013, 1, 100, NULL),
  (900013, 'posting', 900014, 1, 100, NULL),
  (900014, 'posting', 900015, 1, 100, NULL);

DO $$
DECLARE
  K1  BYTEA := '\x01'; K1B BYTEA := '\x02'; KA BYTEA := '\x03'; KB BYTEA := '\x04'; KBOB BYTEA := '\x05';
  KCH BYTEA := '\x06';
  KX  BYTEA := '\xff';   -- a key in no authority
BEGIN
  -- helper: assert l2.check_authority(account, role, keys, block) == expected
  -- (inlined as repeated ASSERTs for clarity)

  -- direct key, threshold met
  ASSERT l2.check_authority('t_alice','posting', ARRAY[K1],  150), 'alice old key valid at block 150';
  -- wrong key
  ASSERT NOT l2.check_authority('t_alice','posting', ARRAY[KX], 150), 'unknown key must fail';
  -- as-of-block: old key valid at 150, NOT valid at 250 (rotated at 200)
  ASSERT     l2.check_authority('t_alice','posting', ARRAY[K1],  150), 'old key valid before rotation';
  ASSERT NOT l2.check_authority('t_alice','posting', ARRAY[K1],  250), 'old key invalid after rotation';
  ASSERT     l2.check_authority('t_alice','posting', ARRAY[K1B], 250), 'new key valid after rotation';
  ASSERT NOT l2.check_authority('t_alice','posting', ARRAY[K1B], 150), 'new key invalid before rotation';
  -- before the authority exists at all
  ASSERT NOT l2.check_authority('t_alice','posting', ARRAY[K1],  50),  'no authority before block 100';

  -- wrong role (alice has no posting match with active key)
  ASSERT NOT l2.check_authority('t_alice','posting', ARRAY[KA],  150), 'active key does not satisfy posting';

  -- multisig 2-of-2 active
  ASSERT NOT l2.check_authority('t_alice','active', ARRAY[KA],     150), '1 of 2 active is insufficient';
  ASSERT     l2.check_authority('t_alice','active', ARRAY[KA,KB],  150), '2 of 2 active satisfies';

  -- account redirection: carol posting satisfied by alice's posting key (recurse, same role)
  ASSERT     l2.check_authority('t_carol','posting', ARRAY[K1],   150), 'carol satisfied via alice redirection (old key)';
  ASSERT     l2.check_authority('t_carol','posting', ARRAY[KBOB], 150), 'carol satisfied via bob redirection';
  ASSERT NOT l2.check_authority('t_carol','posting', ARRAY[KX],   150), 'carol not satisfied by unknown key';
  -- carol via alice's NEW key after rotation, as-of-block
  ASSERT NOT l2.check_authority('t_carol','posting', ARRAY[K1],   250), 'carol via alice old key invalid after rotation';
  ASSERT     l2.check_authority('t_carol','posting', ARRAY[K1B],  250), 'carol via alice new key valid after rotation';

  -- cycle guard: a redirection cycle with no satisfying key answers FALSE and
  -- terminates; the huge _max_depth means only the visited set can stop the
  -- recursion (without it this would overflow the stack and raise)
  ASSERT NOT l2.check_authority('t_cyc_a','posting', ARRAY[K1,KBOB,KX], 150, _max_depth => 100000),
         'redirection cycle must answer FALSE';
  ASSERT NOT l2.check_authority('t_cyc_b','posting', ARRAY[K1,KBOB,KX], 150),
         'redirection cycle must answer FALSE at the default depth cap';

  -- depth cap: ch5's key is 5 redirections below ch0, beyond the default cap of 4
  ASSERT NOT l2.check_authority('t_ch0','posting', ARRAY[KCH], 150),
         'chain deeper than _max_depth must answer FALSE';
  ASSERT     l2.check_authority('t_ch0','posting', ARRAY[KCH], 150, _max_depth => 5),
         'same chain within a raised cap is satisfied';
  ASSERT     l2.check_authority('t_ch1','posting', ARRAY[KCH], 150),
         'a 4-hop chain is within the default cap';
  ASSERT     l2.check_authority('t_ch5','posting', ARRAY[KCH], 150),
         'chain end satisfied by its own key';

  -- resolver dispatch: did:hive and bare name equivalent
  ASSERT l2.resolve_authority('did:hive:t_alice','posting', ARRAY[K1], 150), 'did:hive resolves';
  ASSERT l2.resolve_authority('t_alice','posting', ARRAY[K1], 150),         'bare name resolves';

  RAISE NOTICE 'authority verifier: ALL CHECKS PASSED';
END
$$;

-- Genesis tracking (update_authorities over block 1): hived's init_genesis gives
-- 'miners' and 'null' the impossible owner/active/posting authority {threshold 1,
-- no members} and 'temp' {threshold 0, no members}. Every one of them must end up
-- with exactly one current threshold row per role, matching hived. The accounts
-- are added (ids 9000xx) only where the database does not already have them.
TRUNCATE l2.authority_threshold, l2.authority_key, l2.authority_account;
INSERT INTO hafd.accounts (id, name) VALUES (900020, 'miners'), (900021, 'null'), (900022, 'temp'),
                                           (900023, 'initminer')
ON CONFLICT (name) DO NOTHING;
SELECT l2.update_authorities(1, 1);

DO $$
DECLARE
  _acct TEXT; _role l2.authority_role; _expected INT; _n INT; _thr INT;
BEGIN
  FOR _acct, _expected IN VALUES ('miners', 1), ('null', 1), ('temp', 0) LOOP
    FOREACH _role IN ARRAY ARRAY['owner', 'active', 'posting']::l2.authority_role[] LOOP
      SELECT count(*), max(t.weight_threshold) INTO _n, _thr
      FROM l2.authority_threshold t JOIN hafd.accounts a ON a.id = t.account_id
      WHERE a.name = _acct AND t.role = _role AND t.valid_to IS NULL;
      IF _n <> 1 OR _thr <> _expected THEN
        RAISE EXCEPTION 'genesis %/%: % current threshold rows (threshold %), expected one with threshold %',
                        _acct, _role, _n, _thr, _expected;
      END IF;
      IF EXISTS (SELECT 1 FROM l2.authority_key k JOIN hafd.accounts a ON a.id = k.account_id
                 WHERE a.name = _acct AND k.role = _role AND k.valid_to IS NULL)
      OR EXISTS (SELECT 1 FROM l2.authority_account r JOIN hafd.accounts a ON a.id = r.account_id
                 WHERE a.name = _acct AND r.role = _role AND r.valid_to IS NULL) THEN
        RAISE EXCEPTION 'genesis %/%: hived gives this authority no members', _acct, _role;
      END IF;
    END LOOP;
  END LOOP;
  -- init_genesis creates the initminer witness, signing with initminer's init key
  SELECT count(*) INTO _n
  FROM l2.authority_threshold t JOIN hafd.accounts a ON a.id = t.account_id
  WHERE a.name = 'initminer' AND t.role = 'witness_signing' AND t.valid_from = 1
    AND t.valid_to IS NULL AND t.weight_threshold = 1;
  IF _n <> 1 THEN
    RAISE EXCEPTION 'genesis initminer/witness_signing: % current versions at block 1, expected one', _n;
  END IF;
  IF (SELECT array_agg(k.public_key) FROM l2.authority_key k JOIN hafd.accounts a ON a.id = k.account_id
      WHERE a.name = 'initminer' AND k.role = 'witness_signing' AND k.valid_to IS NULL)
     IS DISTINCT FROM
     (SELECT array_agg(k.public_key) FROM l2.authority_key k JOIN hafd.accounts a ON a.id = k.account_id
      WHERE a.name = 'initminer' AND k.role = 'owner' AND k.valid_to IS NULL) THEN
    RAISE EXCEPTION 'genesis initminer/witness_signing: the signing key is not the init (owner) key';
  END IF;
  RAISE NOTICE 'genesis authority tracking: ALL CHECKS PASSED';
END
$$;

-- Witness signing key tracking (update_authorities over synthetic ops). Blocks
-- 90000000+ are far above any block in a test database, so only these ops are in
-- range. Both accounts already exist (owner/active/posting/memo from block 100).
--   t_wit:   +10 witness_update K1 (creates the witness), +20 pow K2 (existing
--            witness: keeps K1), +30 witness_set_properties new_signing_key K2,
--            +40 witness_update with the null key (disabled)
--   t_miner: +50 pow K1 (existing account, not yet a witness: creates the witness
--            with the worker key, leaves the account authorities alone),
--            +60 shutdown_witness (hived nulls the key)
-- Synced in two batches split at +15, so the pow at +20 is judged against stored
-- history.
TRUNCATE l2.authority_threshold, l2.authority_key, l2.authority_account;
UPDATE hafd.contexts SET current_block_num = 90001000, irreversible_block = 90001000 WHERE name = 'l2';
INSERT INTO hafd.accounts (id, name) VALUES (900030, 't_wit'), (900031, 't_miner')
ON CONFLICT (id) DO NOTHING;
INSERT INTO l2.authority_threshold (account_id, role, weight_threshold, valid_from, valid_to)
SELECT a, r, 1, 100, NULL
FROM unnest(ARRAY[900030, 900031]) a
CROSS JOIN unnest(ARRAY['owner', 'active', 'posting', 'memo']::l2.authority_role[]) r;

-- A HAF database hived has not written to yet has no operation types; add the ones
-- used here (hived's ids) and drop them again at cleanup.
CREATE TEMP TABLE __test_op_types AS
SELECT * FROM (VALUES
  (11::SMALLINT, 'hive::protocol::witness_update_operation', FALSE),
  (14::SMALLINT, 'hive::protocol::pow_operation', FALSE),
  (42::SMALLINT, 'hive::protocol::witness_set_properties_operation', FALSE),
  (58::SMALLINT, 'hive::protocol::shutdown_witness_operation', TRUE)
) t(id, name, is_virtual)
WHERE NOT EXISTS (SELECT 1 FROM hafd.operation_types ot WHERE ot.name = t.name);
INSERT INTO hafd.operation_types (id, name, is_virtual) SELECT id, name, is_virtual FROM __test_op_types;

INSERT INTO hafd.operations (id, trx_in_block, op_type_id, op_pos, body_value)
SELECT hafd.operation_id(90000000 + o.blk, 0), 0, ot.id, 0, o.body::jsonb
FROM (VALUES
  (10, 'witness_update_operation', '{"owner": "t_wit", "url": "http://url.html",
        "block_signing_key": "STM65wH1LZ7BfSHcK69SShnqCAH5xdoSZpGkUjmzHJ5GCuxEK9V5G",
        "props": {"account_creation_fee": {"amount": "10000", "precision": 3, "nai": "@@000000021"},
                  "maximum_block_size": 131072, "hbd_interest_rate": 1000},
        "fee": {"amount": "0", "precision": 3, "nai": "@@000000021"}}'),
  (20, 'pow_operation', '{"worker_account": "t_wit", "block_id": "000004433bd4602cf5f74dbb564183837df9cef8", "nonce": 82,
        "work": {"worker": "STM8GC13uCZbP44HzMLV6zPZGwVQ8Nt4Kji8PapsPiNq1BK153XTX",
                 "input": "59b009f89477919f95914151cef06f28bf344dd6fb7670aca1c1f4323c80446b",
                 "signature": "1f3f83209097efcd01b7d6f27ce726164323d503d6fcf4d55bfb7cb3032796f6766738b36062b5850d69447fdf9c091cbc70825df5eeacc4710a0b11ffdbf0912a",
                 "work": "0b62f4837801cd857f01d6a541faeb13d6bb95f1c36c6b4b14a47df632aa6c92"},
        "props": {"account_creation_fee": {"amount": "100000", "precision": 3, "nai": "@@000000021"},
                  "maximum_block_size": 131072, "hbd_interest_rate": 1000}}'),
  -- props are fc::raw-packed: "key" is K1, "new_signing_key" is K2
  (30, 'witness_set_properties_operation', '{"owner": "t_wit",
        "props": [["key", "029db013797711c88cccca3692407f9ff9b9ce7221aaa2d797f1692be2215d0a5f"],
                  ["new_signing_key", "03bc5cd80588b23948aaa1e65be1a8b32cd9bed062a346c471c9319e62ba82a9ef"]],
        "extensions": []}'),
  (40, 'witness_update_operation', '{"owner": "t_wit", "url": "http://url.html",
        "block_signing_key": "STM1111111111111111111111111111111114T1Anm",
        "props": {"account_creation_fee": {"amount": "10000", "precision": 3, "nai": "@@000000021"},
                  "maximum_block_size": 131072, "hbd_interest_rate": 1000},
        "fee": {"amount": "0", "precision": 3, "nai": "@@000000021"}}'),
  (50, 'pow_operation', '{"worker_account": "t_miner", "block_id": "000004433bd4602cf5f74dbb564183837df9cef8", "nonce": 82,
        "work": {"worker": "STM65wH1LZ7BfSHcK69SShnqCAH5xdoSZpGkUjmzHJ5GCuxEK9V5G",
                 "input": "59b009f89477919f95914151cef06f28bf344dd6fb7670aca1c1f4323c80446b",
                 "signature": "1f3f83209097efcd01b7d6f27ce726164323d503d6fcf4d55bfb7cb3032796f6766738b36062b5850d69447fdf9c091cbc70825df5eeacc4710a0b11ffdbf0912a",
                 "work": "0b62f4837801cd857f01d6a541faeb13d6bb95f1c36c6b4b14a47df632aa6c92"},
        "props": {"account_creation_fee": {"amount": "100000", "precision": 3, "nai": "@@000000021"},
                  "maximum_block_size": 131072, "hbd_interest_rate": 1000}}'),
  (60, 'shutdown_witness_operation', '{"owner": "t_miner"}')
) o(blk, op, body)
JOIN hafd.operation_types ot ON ot.name = 'hive::protocol::' || o.op;

SELECT l2.update_authorities(90000001, 90000015);
SELECT l2.update_authorities(90000016, 90000100);

DO $$
DECLARE
  B   INT   := 90000000;
  K1  BYTEA := '\x029db013797711c88cccca3692407f9ff9b9ce7221aaa2d797f1692be2215d0a5f';
  K2  BYTEA := '\x03bc5cd80588b23948aaa1e65be1a8b32cd9bed062a346c471c9319e62ba82a9ef';
  KX  BYTEA := '\xff';
  _got TEXT;
  -- HAF from haf#436 (hive 57f45a932e + 5b0aa4b34) on emits pow's worker key and
  -- witness_set_properties' new_signing_key as WITNESS_SIGNING; an older HAF emits
  -- no pow signing key and the authorizing "key" instead of new_signing_key.
  _haf_436 BOOLEAN := EXISTS (
    SELECT 1 FROM hafd.operations o, hive.get_keyauths(jsonb_build_object(
             'type', 'pow_operation', 'value', o.body_value)::hafd.operation) k
    WHERE o.id = hafd.operation_id(B + 50, 0) AND k.key_kind = 'WITNESS_SIGNING');
BEGIN
  IF (SELECT count(*) FROM hafd.operations WHERE id BETWEEN hafd.operation_id(B, 0) AND hafd.operation_id(B + 100, 0)) <> 6 THEN
    RAISE EXCEPTION 'witness tracking: the synthetic ops were not all inserted (missing operation types?)';
  END IF;

  ASSERT NOT l2.check_authority('t_wit', 'witness_signing', ARRAY[K1], B + 5),  'no signing key before the witness exists';
  ASSERT     l2.check_authority('t_wit', 'witness_signing', ARRAY[K1], B + 10), 'witness_update key in force from its block';
  ASSERT NOT l2.check_authority('t_wit', 'witness_signing', ARRAY[KX], B + 15), 'an unrelated key does not satisfy (threshold is 1, not 0)';
  ASSERT     l2.check_authority('t_wit', 'witness_signing', ARRAY[K1], B + 25), 'pow on an existing witness keeps its key';
  ASSERT NOT l2.check_authority('t_wit', 'witness_signing', ARRAY[K2], B + 25), 'pow on an existing witness does not install the worker key';
  ASSERT NOT l2.check_authority('t_wit', 'witness_signing', ARRAY[K1, K2], B + 45), 'a disabled witness has no usable key';
  IF NOT EXISTS (SELECT 1 FROM l2.authority_key WHERE account_id = 900030 AND role = 'witness_signing'
                 AND valid_from = B + 40 AND valid_to IS NULL AND public_key = l2.null_public_key()) THEN
    RAISE EXCEPTION 't_wit: witness_update with the null key must record the null key from its block';
  END IF;
  ASSERT l2.resolve_authority('did:hive:t_wit', 'witness_signing', ARRAY[K1], B + 15), 'resolve_authority dispatches witness_signing';

  ASSERT NOT l2.check_authority('t_miner', 'witness_signing', ARRAY[K1], B + 45), 'not a witness before its pow';
  ASSERT NOT l2.check_authority('t_miner', 'witness_signing', ARRAY[K1], B + 65), 'shutdown_witness disables the key';
  IF NOT EXISTS (SELECT 1 FROM l2.authority_key WHERE account_id = 900031 AND role = 'witness_signing'
                 AND valid_from = B + 60 AND valid_to IS NULL AND public_key = l2.null_public_key()) THEN
    RAISE EXCEPTION 't_miner: shutdown_witness must record the null key from its block';
  END IF;

  -- neither pow touched the existing accounts' owner/active/posting/memo authorities
  IF EXISTS (SELECT 1 FROM l2.authority_threshold WHERE account_id IN (900030, 900031)
             AND role <> 'witness_signing' AND (valid_from <> 100 OR valid_to IS NOT NULL))
  OR EXISTS (SELECT 1 FROM l2.authority_key WHERE account_id IN (900030, 900031) AND role <> 'witness_signing') THEN
    RAISE EXCEPTION 'pow on an existing account changed its account authorities';
  END IF;

  IF _haf_436 THEN
    -- one version per signing-key change; the pow on the existing witness adds none
    SELECT string_agg(format('[%s,%s) %s', t.valid_from - B, COALESCE((t.valid_to - B)::TEXT, ''),
                             (SELECT string_agg(encode(k.public_key, 'hex'), ',') FROM l2.authority_key k
                              WHERE k.account_id = t.account_id AND k.role = t.role AND k.valid_from = t.valid_from)),
                      ' ' ORDER BY t.valid_from)
    INTO _got
    FROM l2.authority_threshold t
    WHERE t.account_id = 900030 AND t.role = 'witness_signing' AND t.weight_threshold = 1;
    IF _got IS DISTINCT FROM format('[10,30) %s [30,40) %s [40,) %s',
                                    encode(K1, 'hex'), encode(K2, 'hex'), encode(l2.null_public_key(), 'hex')) THEN
      RAISE EXCEPTION 't_wit witness_signing versions: %', _got;
    END IF;
    ASSERT     l2.check_authority('t_wit', 'witness_signing', ARRAY[K2], B + 35), 'new_signing_key in force from its block';
    ASSERT NOT l2.check_authority('t_wit', 'witness_signing', ARRAY[K1], B + 35), 'replaced key no longer verifies';
    ASSERT     l2.check_authority('t_miner', 'witness_signing', ARRAY[K1], B + 55), 'pow creating the witness installs the worker key';
  ELSE
    RAISE WARNING 'witness signing key tracking: this HAF predates haf#436 (no pow / new_signing_key WITNESS_SIGNING keyauths); '
                  'the witness_set_properties new_signing_key and witness-creating pow checks were NOT run';
  END IF;

  RAISE NOTICE 'witness signing key tracking: ALL CHECKS PASSED';
END
$$;

-- cleanup test data
DELETE FROM hafd.operations WHERE id BETWEEN hafd.operation_id(90000000, 0) AND hafd.operation_id(90000100, 0);
DELETE FROM hafd.operation_types WHERE id IN (SELECT id FROM __test_op_types);
DELETE FROM hafd.accounts WHERE id IN (900001,900002,900003,900004,900005,
                                       900010,900011,900012,900013,900014,900015,
                                       900020,900021,900022,900023,900030,900031);
TRUNCATE l2.authority_threshold, l2.authority_key, l2.authority_account;
UPDATE hafd.contexts SET current_block_num = 0, irreversible_block = 0 WHERE name = 'l2';
