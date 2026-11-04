-- l2_framework — pluggable authority-resolver registry (design checklist §C / §8G).
--
-- l2.resolve_authority dispatches on the DID method of an authority's identifier. L1
-- Hive accounts ('hive' / bare names) are resolved directly by check_authority; any
-- other account type (e.g. lite accounts, did:lite:...) is resolved by a function the
-- owning app registers here. This is what lets a new account-type app plug its own
-- authority model into the framework without changing framework code.
--
-- A registered resolver MUST have the signature
--   fn(_id TEXT, _role TEXT, _signer_keys BYTEA[], _as_of_block INT, _max_depth INT)
--   RETURNS BOOLEAN
-- where _id is the DID's method-specific identifier (the part after did:<method>:).
--
-- _role is free-form TEXT, not the L1 authority_role enum: an account type may define
-- its own roles (e.g. a lite account's app-defined 'battle' key role). The standard L1
-- roles (owner/active/posting/memo, and witness_signing: a witness's block-signing
-- key) are reserved with their usual meaning; everything else is an app-defined role
-- resolved entirely by the owning resolver.

CREATE TABLE IF NOT EXISTS l2.resolver_registry (
  method      TEXT PRIMARY KEY,        -- DID method, e.g. 'lite'
  resolver_fn TEXT NOT NULL            -- schema-qualified function name to dispatch to
);

-- SECURITY DEFINER so a consumer app (which does not own the framework's l2 schema)
-- can register its resolver during its own install: the function runs as its owner
-- (l2_framework_owner), who owns resolver_registry. EXECUTE is public by default.
CREATE OR REPLACE FUNCTION l2.register_resolver(_method TEXT, _resolver_fn TEXT)
RETURNS VOID
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path TO l2, public
AS $$
  INSERT INTO l2.resolver_registry(method, resolver_fn) VALUES (_method, _resolver_fn)
  ON CONFLICT (method) DO UPDATE SET resolver_fn = EXCLUDED.resolver_fn;
$$;

-- Resolve whether `_signer_keys` satisfy the (_did, _role) authority AS OF _as_of_block.
-- Dispatches by DID method: 'hive'/bare -> L1 check_authority (fast path, no dynamic
-- SQL); other methods -> the app-registered resolver. account_auth members can name any
-- DID, so an account of one type may delegate to another (resolution recurses back
-- through this dispatcher); _max_depth bounds that cross-resolver recursion.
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
  __fn     TEXT;
  __result BOOLEAN;
BEGIN
  IF _did LIKE 'did:%' THEN
    __method := split_part(_did, ':', 2);
    __id     := substr(_did, length('did:' || __method || ':') + 1);
  ELSE
    __method := 'hive';        -- bare account name => an L1 Hive account
    __id     := _did;
  END IF;

  IF __method = 'hive' THEN
    -- L1 accounts only ever have the standard Hive roles; an app-defined role never
    -- applies to one. Unknown role => not satisfied (and keeps the enum cast safe).
    IF _role NOT IN ('owner', 'active', 'posting', 'memo', 'witness_signing') THEN
      RETURN FALSE;
    END IF;
    RETURN check_authority(__id, _role::authority_role, _signer_keys, _as_of_block, _max_depth);
  END IF;

  SELECT resolver_fn INTO __fn FROM l2.resolver_registry WHERE method = __method;
  IF __fn IS NULL THEN
    RAISE EXCEPTION 'resolve_authority: no resolver registered for account type (DID method) %', __method;
  END IF;

  EXECUTE format('SELECT %s($1, $2, $3, $4, $5)', __fn)
    INTO __result USING __id, _role, _signer_keys, _as_of_block, _max_depth;
  RETURN __result;
END
$$;
