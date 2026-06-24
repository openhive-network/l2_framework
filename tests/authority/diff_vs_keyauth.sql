-- Differential validation: compare the l2_framework's temporal authority tables
-- (CURRENT rows, valid_to IS NULL) against HAF's legacy keyauth state provider for
-- the same chain. This is the ground-truth check for update_authorities at scale
-- (run it after a 5M-block / full sync where both have processed the same blocks).
--
-- Both store account_id referencing hafd.accounts, so we compare by id directly.
-- The provider's role enum is hafd.key_type (OWNER/ACTIVE/...); ours is lowercase
-- l2.authority_role. The provider also tracks WITNESS_SIGNING, which we don't.
--
--   SELECT * FROM l2.diff_vs_keyauth('<keyauth_provider_context_name>');
-- Returns one row per discrepancy; zero rows == exact match.

CREATE OR REPLACE FUNCTION l2.diff_vs_keyauth(_ctx TEXT)
RETURNS TABLE (kind TEXT, side TEXT, account_id INT, role TEXT, detail TEXT)
LANGUAGE plpgsql
STABLE
AS $$
BEGIN
  RETURN QUERY EXECUTE format($q$
    -- KEY members
    WITH mine AS (
      SELECT account_id, role::text AS role, public_key, weight
      FROM l2.authority_key WHERE valid_to IS NULL
    ),
    theirs AS (
      SELECT ka.account_id, lower(ka.key_kind::text) AS role, kk.key AS public_key, ka.w AS weight
      FROM hafd.%1$I_keyauth_a ka
      JOIN hafd.%1$I_keyauth_k kk ON kk.key_id = ka.key_serial_id
      WHERE lower(ka.key_kind::text) <> 'witness_signing'
    )
    SELECT 'key', 'only_in_l2',   account_id, role, encode(public_key,'hex')||' w='||weight FROM (SELECT * FROM mine EXCEPT SELECT * FROM theirs) d
    UNION ALL
    SELECT 'key', 'only_in_keyauth', account_id, role, encode(public_key,'hex')||' w='||weight FROM (SELECT * FROM theirs EXCEPT SELECT * FROM mine) d

    UNION ALL
    -- ACCOUNT members
    SELECT * FROM (
      WITH mine AS (
        SELECT account_id, role::text AS role, ref_account_id, weight
        FROM l2.authority_account WHERE valid_to IS NULL
      ),
      theirs AS (
        SELECT aa.account_id, lower(aa.key_kind::text) AS role, aa.account_auth_id AS ref_account_id, aa.w AS weight
        FROM hafd.%1$I_accountauth_a aa
        WHERE lower(aa.key_kind::text) <> 'witness_signing'
      )
      SELECT 'account', 'only_in_l2',   account_id, role, 'ref='||ref_account_id||' w='||weight FROM (SELECT * FROM mine EXCEPT SELECT * FROM theirs) d
      UNION ALL
      SELECT 'account', 'only_in_keyauth', account_id, role, 'ref='||ref_account_id||' w='||weight FROM (SELECT * FROM theirs EXCEPT SELECT * FROM mine) d
    ) acct

    UNION ALL
    -- THRESHOLDS
    SELECT * FROM (
      WITH mine AS (
        SELECT account_id, role::text AS role, weight_threshold
        FROM l2.authority_threshold WHERE valid_to IS NULL
      ),
      theirs AS (
        SELECT account_id, lower(key_kind::text) AS role, weight_threshold
        FROM hafd.%1$I_authority_definition
        WHERE lower(key_kind::text) <> 'witness_signing'
      )
      SELECT 'threshold', 'only_in_l2',   account_id, role, 'thr='||weight_threshold FROM (SELECT * FROM mine EXCEPT SELECT * FROM theirs) d
      UNION ALL
      SELECT 'threshold', 'only_in_keyauth', account_id, role, 'thr='||weight_threshold FROM (SELECT * FROM theirs EXCEPT SELECT * FROM mine) d
    ) thr
  $q$, _ctx);
END
$$;

-- convenience summary
CREATE OR REPLACE FUNCTION l2.diff_vs_keyauth_summary(_ctx TEXT)
RETURNS TABLE (kind TEXT, side TEXT, n BIGINT)
LANGUAGE sql STABLE AS $$
  SELECT kind, side, count(*) FROM l2.diff_vs_keyauth(_ctx) GROUP BY kind, side ORDER BY 1,2;
$$;
