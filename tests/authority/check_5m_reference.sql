-- 5M authority reference check: compares the l2_framework's temporal authority
-- tables, synced to block 5,000,000 (install_5m.sql + run_l2.sql), against a stored
-- reference. It replaces the live comparison against HAF's KEYAUTH state provider
-- (diff_vs_keyauth.sql), which HAF no longer ships (hive/haf#417).
--
-- The reference was captured once on a pre-hive/haf#417 HAF (fixture-5m, haf
-- 17c8606f) where both the KEYAUTH provider and l2 were synced to 5M and the live
-- diff_vs_keyauth comparison of the current rows differed only by the six
-- member-less owner/active/posting thresholds of 'miners' and 'null', which hived
-- creates at genesis and KEYAUTH never tracked (l2_framework#6).
--
-- Per table it checks the total and current (valid_to IS NULL) row counts, the
-- number of accounts, and an md5 over the current rows' content — the part the
-- KEYAUTH comparison verified. Accounts are hashed by name, not by HAF's account
-- id, and sorted by name under COLLATE "C" so the hash does not depend on the
-- database's collation (a linguistic collation ignores '-' and '.' in names at the
-- first sort level). A deliberate change to update_authorities that alters these
-- values must recapture the reference (run this script and copy the `actual` values).
-- witness_signing rows are excluded: the reference predates their tracking and
-- covers only the owner/active/posting/memo authorities KEYAUTH compared.
--   psql "$DB" -f tests/authority/check_5m_reference.sql
-- Raises on any mismatch, so ON_ERROR_STOP makes the script fail.
\set ON_ERROR_STOP on
SET search_path TO l2, hive, hafd, public;

CREATE TEMP TABLE authority_5m_actual AS
SELECT 'authority_threshold' AS tbl,
       (SELECT count(*) FROM l2.authority_threshold WHERE role <> 'witness_signing') AS total_rows,
       count(*) AS current_rows,
       count(DISTINCT t.account_id) AS accounts,
       md5(string_agg(concat_ws('|', a.name, t.role, t.weight_threshold), E'\n'
                      ORDER BY a.name COLLATE "C", t.role)) AS current_md5
FROM l2.authority_threshold t JOIN hafd.accounts a ON a.id = t.account_id
WHERE t.valid_to IS NULL AND t.role <> 'witness_signing'
UNION ALL
SELECT 'authority_key',
       (SELECT count(*) FROM l2.authority_key WHERE role <> 'witness_signing'),
       count(*),
       count(DISTINCT k.account_id),
       md5(string_agg(concat_ws('|', a.name, k.role, encode(k.public_key, 'hex'), k.weight), E'\n'
                      ORDER BY a.name COLLATE "C", k.role, k.public_key))
FROM l2.authority_key k JOIN hafd.accounts a ON a.id = k.account_id
WHERE k.valid_to IS NULL AND k.role <> 'witness_signing'
UNION ALL
SELECT 'authority_account',
       (SELECT count(*) FROM l2.authority_account WHERE role <> 'witness_signing'),
       count(*),
       count(DISTINCT r.account_id),
       md5(string_agg(concat_ws('|', a.name, r.role, ref.name, r.weight), E'\n'
                      ORDER BY a.name COLLATE "C", r.role, ref.name COLLATE "C"))
FROM l2.authority_account r
JOIN hafd.accounts a ON a.id = r.account_id
JOIN hafd.accounts ref ON ref.id = r.ref_account_id
WHERE r.valid_to IS NULL AND r.role <> 'witness_signing';

CREATE TEMP TABLE authority_5m_expected (tbl, total_rows, current_rows, accounts, current_md5) AS
VALUES
  ('authority_threshold', 446481::BIGINT, 369848::BIGINT, 92462::BIGINT, 'c80e1801df1210fa8590cc2a3738a777'),
  ('authority_key',       447029::BIGINT, 369932::BIGINT, 92462::BIGINT, '429deef07833fd580250713f1491541b'),
  ('authority_account',      357::BIGINT,    155::BIGINT,   142::BIGINT, '49ce45dd0e678ef6c76e766f85850905');

SELECT 'l2 at block ' || hive.app_get_current_block_num('l2') AS status;
SELECT e.tbl, a.total_rows, a.current_rows, a.accounts, a.current_md5,
       (a.total_rows, a.current_rows, a.accounts, a.current_md5)
         IS NOT DISTINCT FROM (e.total_rows, e.current_rows, e.accounts, e.current_md5) AS matches
FROM authority_5m_expected e LEFT JOIN authority_5m_actual a USING (tbl)
ORDER BY e.tbl;

DO $$
DECLARE
  _block INT := hive.app_get_current_block_num('l2');
  _bad TEXT;
BEGIN
  IF _block <> 5000000 THEN
    RAISE EXCEPTION 'l2 is at block %, the reference is for block 5000000', _block;
  END IF;
  SELECT string_agg(format('%s: actual (%s, %s, %s, %s), expected (%s, %s, %s, %s)',
                           e.tbl, a.total_rows, a.current_rows, a.accounts, a.current_md5,
                           e.total_rows, e.current_rows, e.accounts, e.current_md5), '; ')
  INTO _bad
  FROM authority_5m_expected e LEFT JOIN authority_5m_actual a USING (tbl)
  WHERE (a.total_rows, a.current_rows, a.accounts, a.current_md5)
        IS DISTINCT FROM (e.total_rows, e.current_rows, e.accounts, e.current_md5);
  IF _bad IS NOT NULL THEN
    RAISE EXCEPTION '5M authority reference mismatch: %', _bad;
  END IF;
  RAISE NOTICE '5M authority reference: ALL CHECKS PASSED';
END
$$;
