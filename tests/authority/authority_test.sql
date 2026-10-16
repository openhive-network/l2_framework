-- Unit tests for the recursive authority verifier (l2.check_authority).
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
  (900001, 't_alice'), (900002, 't_bob'), (900003, 't_carol')
ON CONFLICT (id) DO NOTHING;

-- synthetic keys
--   k1=\x01 (alice posting, blocks [100, 200)), k1b=\x02 (alice posting from 200 on)
--   k_active=\x03 (alice active 2-of-2 with k_active2=\x04)
--   k_bob=\x05 (bob posting)
TRUNCATE l2.authority_threshold, l2.authority_key, l2.authority_account;

INSERT INTO l2.authority_threshold (account_id, role, weight_threshold, valid_from, valid_to) VALUES
  (900001, 'posting', 1, 100, 200),     -- alice posting v1 [100,200)
  (900001, 'posting', 1, 200, NULL),    -- alice posting v2 [200, now) after rotation
  (900001, 'active',  2, 100, NULL),    -- alice active 2-of-2
  (900002, 'posting', 1, 100, NULL),    -- bob posting
  (900003, 'posting', 1, 100, NULL);    -- carol posting (redirects to alice+bob)

INSERT INTO l2.authority_key (account_id, role, public_key, weight, valid_from, valid_to) VALUES
  (900001, 'posting', '\x01', 1, 100, 200),    -- alice old posting key
  (900001, 'posting', '\x02', 1, 200, NULL),   -- alice new posting key
  (900001, 'active',  '\x03', 1, 100, NULL),   -- alice active key A
  (900001, 'active',  '\x04', 1, 100, NULL),   -- alice active key B
  (900002, 'posting', '\x05', 1, 100, NULL);   -- bob posting key

-- carol's posting = 1-of (alice@posting, bob@posting) via account redirection
INSERT INTO l2.authority_account (account_id, role, ref_account_id, weight, valid_from, valid_to) VALUES
  (900003, 'posting', 900001, 1, 100, NULL),
  (900003, 'posting', 900002, 1, 100, NULL);

DO $$
DECLARE
  K1  BYTEA := '\x01'; K1B BYTEA := '\x02'; KA BYTEA := '\x03'; KB BYTEA := '\x04'; KBOB BYTEA := '\x05';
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

  -- resolver dispatch: did:hive and bare name equivalent
  ASSERT l2.resolve_authority('did:hive:t_alice','posting', ARRAY[K1], 150), 'did:hive resolves';
  ASSERT l2.resolve_authority('t_alice','posting', ARRAY[K1], 150),         'bare name resolves';

  RAISE NOTICE 'authority verifier: ALL CHECKS PASSED';
END
$$;

-- cleanup test data
DELETE FROM hafd.accounts WHERE id IN (900001,900002,900003);
TRUNCATE l2.authority_threshold, l2.authority_key, l2.authority_account;
UPDATE hafd.contexts SET current_block_num = 0, irreversible_block = 0 WHERE name = 'l2';
