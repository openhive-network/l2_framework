-- l2_framework — recursive authority verifier (the L1-account resolver).
--
-- Given the set of public keys recovered from an L2 transaction's signatures,
-- decide whether they satisfy a required (account, role) authority AS OF a block,
-- walking the temporal authority tables. Mirrors the wax#68 algorithm:
--   (account, role) is satisfied iff
--     sum(weights of matched direct keys)
--   + sum(weight of each account member whose own (ref_account, role) is satisfied)
--   >= weight_threshold
-- keys-first; recurse into same-role account members (no L1 role-switch quirk,
-- doc 6.7); depth-capped with a visited-set cycle guard.
--
-- An authority member is resolved at the SAME role it is referenced under
-- (posting -> posting), deliberately diverging from L1's quirk of switching to
-- the active authority of a referenced account.

CREATE OR REPLACE FUNCTION check_authority(
    _account      TEXT,
    _role         authority_role,
    _signer_keys  BYTEA[],
    _as_of_block  INT,
    _max_depth    INT     DEFAULT 4,
    _depth        INT     DEFAULT 0,
    _visited      TEXT[]  DEFAULT '{}'
)
RETURNS BOOLEAN
LANGUAGE plpgsql
STABLE
SET search_path TO l2, hive, hafd, public   -- so the (cross-app-called) function and its
                                            -- recursive self-call resolve l2's own tables
AS $$
DECLARE
  __account_id INT;
  __threshold  INT;
  __sum        INT := 0;
  __visit_key  TEXT := _account || '/' || _role::TEXT;
  __member     RECORD;
BEGIN
  -- cycle guard
  IF __visit_key = ANY(_visited) THEN
    RETURN FALSE;
  END IF;

  SELECT id INTO __account_id FROM accounts_view WHERE name = _account;
  IF __account_id IS NULL THEN
    RETURN FALSE;
  END IF;

  -- the (account, role) authority effective at _as_of_block
  SELECT weight_threshold INTO __threshold
  FROM authority_threshold
  WHERE account_id = __account_id AND role = _role
    AND valid_from <= _as_of_block AND (valid_to IS NULL OR _as_of_block < valid_to);
  IF __threshold IS NULL THEN
    RETURN FALSE;   -- account has no such authority at that block
  END IF;

  -- keys first (cheap, no recursion)
  SELECT COALESCE(SUM(weight), 0) INTO __sum
  FROM authority_key
  WHERE account_id = __account_id AND role = _role
    AND valid_from <= _as_of_block AND (valid_to IS NULL OR _as_of_block < valid_to)
    AND public_key = ANY(_signer_keys);
  IF __sum >= __threshold THEN
    RETURN TRUE;
  END IF;

  IF _depth >= _max_depth THEN
    RETURN FALSE;   -- can't satisfy with keys and won't recurse deeper
  END IF;

  -- account members: recurse at the same role
  FOR __member IN
    SELECT ra.name AS ref_name, aa.weight
    FROM authority_account aa
    JOIN accounts_view ra ON ra.id = aa.ref_account_id
    WHERE aa.account_id = __account_id AND aa.role = _role
      AND aa.valid_from <= _as_of_block AND (aa.valid_to IS NULL OR _as_of_block < aa.valid_to)
  LOOP
    IF check_authority(__member.ref_name, _role, _signer_keys, _as_of_block,
                       _max_depth, _depth + 1, _visited || __visit_key) THEN
      __sum := __sum + __member.weight;
      IF __sum >= __threshold THEN
        RETURN TRUE;
      END IF;
    END IF;
  END LOOP;

  RETURN FALSE;
END
$$;

-- Resolver dispatch by account type (the DID method). This is the §8G seam that
-- lets other account types (lite accounts, ...) plug in their own resolver later.
-- This base version supports only L1 Hive accounts (`did:hive:<name>` or a bare
-- `<name>`); resolver_registry.sql REPLACES it with the registry-dispatching version.
-- _role is free-form TEXT (an app-defined role -- e.g. a lite 'battle' role -- never
-- applies to an L1 account); see resolver_registry.sql.
CREATE OR REPLACE FUNCTION resolve_authority(
    _did          TEXT,
    _role         TEXT,
    _signer_keys  BYTEA[],
    _as_of_block  INT,
    _max_depth    INT DEFAULT 4
)
RETURNS BOOLEAN
LANGUAGE plpgsql
STABLE
SET search_path TO l2, hive, hafd, public
AS $$
DECLARE
  __method TEXT;
  __id     TEXT;
BEGIN
  IF _did LIKE 'did:%' THEN
    __method := split_part(_did, ':', 2);
    __id     := substr(_did, length('did:' || __method || ':') + 1);
  ELSE
    __method := 'hive';        -- bare account name => an L1 Hive account
    __id     := _did;
  END IF;

  IF __method = 'hive' THEN
    IF _role NOT IN ('owner', 'active', 'posting', 'memo', 'witness_signing') THEN
      RETURN FALSE;
    END IF;
    RETURN check_authority(__id, _role::authority_role, _signer_keys, _as_of_block, _max_depth);
  END IF;

  -- Other account types register their resolver here later (e.g. lite accounts).
  RAISE EXCEPTION 'resolve_authority: unsupported account type (DID method) %', __method;
END
$$;
