-- Unit tests for the recursive authority verifier (l2.check_authority), plus the
-- genesis authorities update_authorities tracks for member-less genesis accounts.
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
INSERT INTO hafd.accounts (id, name) VALUES (900020, 'miners'), (900021, 'null'), (900022, 'temp')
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
  RAISE NOTICE 'genesis authority tracking: ALL CHECKS PASSED';
END
$$;

-- cleanup test data
DELETE FROM hafd.accounts WHERE id IN (900001,900002,900003,900004,900005,
                                       900010,900011,900012,900013,900014,900015,
                                       900020,900021,900022);
TRUNCATE l2.authority_threshold, l2.authority_key, l2.authority_account;
UPDATE hafd.contexts SET current_block_num = 0, irreversible_block = 0 WHERE name = 'l2';
