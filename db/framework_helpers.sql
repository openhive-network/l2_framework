-- l2_framework — Layer-B helpers that consumer L2 apps call.
--
-- A consumer app keeps its own processing loop and its own business tables; it
-- calls these helpers (in schema l2) to parse/validate the L2 transaction
-- envelope, recover signer keys, check expiration, and verify authority
-- (l2.resolve_authority / l2.check_authority, see authority_verifier.sql).
-- l2.setup_app_tables installs the standardized dedup + receipt tables in the
-- consumer's schema so reporting is uniform across apps (doc 8A/8F).

-- The validated envelope of one L2 transaction.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'envelope') THEN
    CREATE TYPE envelope AS (
      app           TEXT,
      version       INT,
      operations    JSONB,       -- array of {method, params}
      expiration    TIMESTAMP,
      nonce         TEXT,        -- nullable
      signatures    BYTEA[],     -- recoverable secp256k1 signatures
      signed_fields JSONB        -- {app, version, operations, expiration, nonce?} (the digest input)
    );
  END IF;
END
$$;

-- Parse + validate the L2 transaction object (the parsed `json` of the custom_json).
-- _expected_app is the consumer's app name (= the custom_json id it filtered on);
-- the in-body `app` MUST equal it (replay protection: the id is not signed, the
-- in-body app is). Raises on structural problems; the caller maps that to a
-- 'malformed' receipt.
CREATE OR REPLACE FUNCTION parse_envelope(_l2_tx JSONB, _expected_app TEXT)
RETURNS envelope
LANGUAGE plpgsql
IMMUTABLE
SET search_path TO l2, hive, hafd, public   -- so the l2.envelope type resolves for cross-app callers
AS $$
DECLARE
  __e envelope;
BEGIN
  IF jsonb_typeof(_l2_tx) <> 'object' THEN
    RAISE EXCEPTION 'l2 envelope is not a JSON object';
  END IF;
  IF NOT (_l2_tx ? 'app' AND _l2_tx ? 'version' AND _l2_tx ? 'operations'
          AND _l2_tx ? 'expiration' AND _l2_tx ? 'signatures') THEN
    RAISE EXCEPTION 'l2 envelope is missing a required field (app/version/operations/expiration/signatures)';
  END IF;

  __e.app := _l2_tx->>'app';
  IF __e.app IS DISTINCT FROM _expected_app THEN
    RAISE EXCEPTION 'l2 envelope app % does not match the custom_json id %', __e.app, _expected_app;
  END IF;

  IF jsonb_typeof(_l2_tx->'operations') <> 'array' THEN
    RAISE EXCEPTION 'l2 envelope operations is not an array';
  END IF;
  IF jsonb_typeof(_l2_tx->'signatures') <> 'array' THEN
    RAISE EXCEPTION 'l2 envelope signatures is not an array';
  END IF;

  __e.version    := (_l2_tx->>'version')::INT;
  __e.operations := _l2_tx->'operations';
  __e.expiration := (_l2_tx->>'expiration')::TIMESTAMP;
  __e.nonce      := _l2_tx->>'nonce';
  __e.signatures := ARRAY(
    SELECT decode(s, 'hex') FROM jsonb_array_elements_text(_l2_tx->'signatures') s
  );
  -- signed fields = everything except the signatures (matches the digest input)
  __e.signed_fields := _l2_tx - 'signatures';

  RETURN __e;
END
$$;

-- Recover the signer public keys (33-byte compressed bytea) from the signatures
-- over the L2 signing digest. Wraps the HFM C functions.
CREATE OR REPLACE FUNCTION recovered_keys(
    _signed_fields JSONB,
    _signatures    BYTEA[],
    _chain_id      TEXT DEFAULT NULL
)
RETURNS BYTEA[]
LANGUAGE plpgsql
STABLE
AS $$
DECLARE
  __digest BYTEA;
BEGIN
  __digest := hive.l2_transaction_digest(_signed_fields, _chain_id);
  RETURN ARRAY(
    SELECT hive.l2_pubkey_to_bytea(hive.pubkey_from_signature(s, __digest))
    FROM unnest(_signatures) AS s
  );
END
$$;

-- Expiration policy: the transaction is valid at _block_time iff it has not yet
-- expired AND its expiry is within the cap window of the block time. The cap is
-- what bounds the dedup lookback without TAPOS (doc 4.1/4.6).
CREATE OR REPLACE FUNCTION check_expiration(
    _expiration  TIMESTAMP,
    _block_time  TIMESTAMP,
    _max_window  INTERVAL DEFAULT INTERVAL '1 hour'
)
RETURNS BOOLEAN
LANGUAGE sql
IMMUTABLE
AS $$
  SELECT _expiration IS NOT NULL
     AND _expiration >  _block_time
     AND _expiration <= _block_time + _max_window;
$$;

-- Install the standardized dedup + receipt tables in a consumer app's schema,
-- registered for fork-rewind under the consumer's context. Call once at install.
CREATE OR REPLACE FUNCTION setup_app_tables(_schema TEXT)
RETURNS VOID
LANGUAGE plpgsql
VOLATILE
AS $$
BEGIN
  -- dedup set: a digest is retained only until its expiration (prune_expired)
  EXECUTE format($f$
    CREATE TABLE IF NOT EXISTS %I.l2_seen_digests (
      digest     BYTEA      NOT NULL,
      expiration TIMESTAMP  NOT NULL,
      CONSTRAINT pk_l2_seen_digests PRIMARY KEY (digest)
    )$f$, _schema);
  EXECUTE format('CREATE INDEX IF NOT EXISTS idx_l2_seen_digests_exp ON %I.l2_seen_digests (expiration)', _schema);

  -- one receipt per processed L2 transaction (doc 8A)
  EXECUTE format($f$
    CREATE TABLE IF NOT EXISTS %I.l2_receipts (
      l1_op_id  BIGINT     NOT NULL,   -- the custom_json op id (operations_view.id)
      block_num INT        NOT NULL,
      digest    BYTEA,                 -- NULL if it couldn't be computed (malformed)
      status    TEXT       NOT NULL,   -- applied / rejected / duplicate / expired / auth_failed / malformed
      error     TEXT,                  -- optional human-readable reason
      CONSTRAINT pk_l2_receipts PRIMARY KEY (l1_op_id)
    )$f$, _schema);

  -- multi-part reassembly buffer (see multipart.sql). Parts accumulate here until a
  -- transaction completes or expires. ops parts are keyed by their content hash so a
  -- forged part lands on its own (unused) key; sig parts are keyed by their op id.
  EXECUTE format($f$
    CREATE TABLE IF NOT EXISTS %I.l2_multipart_parts (
      multipart_id TEXT       NOT NULL,
      kind         TEXT       NOT NULL,   -- 'header' | 'ops' | 'sigs'
      part_key     TEXT       NOT NULL,   -- header:'h'; ops:content-hash; sigs:op id
      content      JSONB      NOT NULL,   -- header object / operations array / signatures array
      expiration   TIMESTAMP,             -- set on the header row, for pruning
      source_op_id BIGINT     NOT NULL,
      CONSTRAINT pk_l2_multipart_parts PRIMARY KEY (multipart_id, kind, part_key)
    )$f$, _schema);
  EXECUTE format('CREATE INDEX IF NOT EXISTS idx_l2_multipart_exp ON %I.l2_multipart_parts (expiration)', _schema);

  PERFORM hive.app_register_table(_schema, 'l2_seen_digests', _schema);
  PERFORM hive.app_register_table(_schema, 'l2_receipts', _schema);
  PERFORM hive.app_register_table(_schema, 'l2_multipart_parts', _schema);
END
$$;
