-- l2_framework — multi-part transactions (design doc §5).
--
-- Lets an L2 transaction exceed one L1 custom_json by splitting it across several
-- custom_json ops and reassembling. Self-certifying parts (§5.1): a header part
-- carries a manifest of the content-hash of each operation-bearing part; the
-- multipart id IS the hash of that header, so a forged part can neither share an
-- id without rebroadcasting the exact header, nor fill a manifest slot without
-- rebroadcasting the exact committed content. Signatures travel in their own
-- union-able signature parts (never in the manifest-committed operation parts),
-- which both avoids a signature-DOS and gives on-chain multisig collection (§5.2)
-- for free.
--
-- Part shapes (the `json` of a custom_json whose id = the app name):
--   header : { app, version, multipart:{ id, kind:'header' },
--              header:{ app, version, expiration, nonce?, parts:<N>, manifest:[<hex>,...] } }
--            where id = encode(l2.multipart_hash(header),'hex') and manifest[i] =
--            encode(l2.multipart_hash(<operations of part i>),'hex').
--   ops    : { app, version, multipart:{ id, kind:'ops' }, operations:[...] }
--   sigs   : { app, version, multipart:{ id, kind:'sigs' }, signatures:[...] }
--
-- The buffer table l2_multipart_parts lives in the consumer schema (created by
-- l2.setup_app_tables) and is fork-rewound with the consumer context.

-- Chain-agnostic content hash: sha256( 32 zero bytes || JCS(_x) ). Reuses the
-- existing C digest with a zero chain id so no new native function is required;
-- splitters compute the same value as sha256( b'\x00'*32 || rfc8785(_x) ).
CREATE OR REPLACE FUNCTION multipart_hash(_x JSONB)
RETURNS BYTEA
LANGUAGE sql IMMUTABLE
SET search_path TO l2, hive, hafd, public
AS $$
  SELECT hive.l2_transaction_digest(_x, repeat('0', 64));
$$;

-- Assemble the full L2 transaction for _id if it is complete (header present and
-- every manifest slot filled by a matching operation part); else NULL. Signatures
-- are the union of all signature parts seen so far. Pure read — does not mutate.
CREATE OR REPLACE FUNCTION assemble_multipart(_schema TEXT, _id TEXT)
RETURNS JSONB
LANGUAGE plpgsql
STABLE
SET search_path TO l2, hive, hafd, public
AS $$
DECLARE
  __header   JSONB;
  __manifest JSONB;
  __n        INT;
  __ops      JSONB := '[]'::jsonb;
  __sigs     JSONB;
  __slot     TEXT;
  __part_ops JSONB;
  __full     JSONB;
BEGIN
  EXECUTE format($q$ SELECT content FROM %I.l2_multipart_parts WHERE multipart_id = $1 AND kind = 'header' $q$, _schema)
    INTO __header USING _id;
  IF __header IS NULL THEN
    RETURN NULL;  -- no manifest yet
  END IF;

  __manifest := __header->'manifest';
  __n := jsonb_array_length(__manifest);

  -- every committed operation part must be present (matched by content hash)
  FOR i IN 0 .. __n - 1 LOOP
    __slot := __manifest->>i;
    EXECUTE format($q$ SELECT content FROM %I.l2_multipart_parts WHERE multipart_id = $1 AND kind = 'ops' AND part_key = $2 $q$, _schema)
      INTO __part_ops USING _id, __slot;
    IF __part_ops IS NULL THEN
      RETURN NULL;  -- incomplete
    END IF;
    __ops := __ops || __part_ops;   -- jsonb array concat, in manifest order
  END LOOP;

  -- union of all collected signatures (de-duplicated)
  EXECUTE format($q$
      SELECT COALESCE(jsonb_agg(DISTINCT s), '[]'::jsonb)
      FROM %I.l2_multipart_parts p, jsonb_array_elements_text(p.content) s
      WHERE p.multipart_id = $1 AND p.kind = 'sigs'
    $q$, _schema) INTO __sigs USING _id;

  __full := jsonb_build_object(
      'app',        __header->>'app',
      'version',    (__header->>'version')::int,
      'operations', __ops,
      'expiration', __header->>'expiration',
      'signatures', __sigs
  );
  IF __header ? 'nonce' THEN
    __full := __full || jsonb_build_object('nonce', __header->>'nonce');
  END IF;
  RETURN __full;
END
$$;

-- Ingest one multipart part. Stores it (forged/ malformed parts are dropped or
-- simply buffered-and-ignored) and returns the assembled full L2 transaction if
-- the operation set is now complete, else NULL. Does not clear the buffer — the
-- consumer calls multipart_clear once the transaction reaches a terminal state.
CREATE OR REPLACE FUNCTION multipart_ingest(
    _schema     TEXT,
    _payload    JSONB,
    _op_id      BIGINT,
    _block_time TIMESTAMP
)
RETURNS JSONB
LANGUAGE plpgsql
VOLATILE
SET search_path TO l2, hive, hafd, public
AS $$
DECLARE
  __mp   JSONB := _payload->'multipart';
  __id   TEXT  := __mp->>'id';
  __kind TEXT  := __mp->>'kind';
  __header JSONB;
  __exp    TIMESTAMP;
  __key    TEXT;
BEGIN
  IF __id IS NULL OR __kind NOT IN ('header','ops','sigs') THEN
    RETURN NULL;  -- malformed envelope; ignore
  END IF;

  IF __kind = 'header' THEN
    __header := _payload->'header';
    -- self-certification: the id must be the hash of the header it labels
    IF __header IS NULL OR encode(multipart_hash(__header),'hex') IS DISTINCT FROM __id THEN
      RETURN NULL;  -- forged / mislabelled header
    END IF;
    __exp := (__header->>'expiration')::timestamp;
    IF __exp IS NULL OR __exp <= _block_time THEN
      RETURN NULL;  -- already expired; do not buffer
    END IF;
    __key := 'h';
    EXECUTE format($q$ INSERT INTO %I.l2_multipart_parts(multipart_id, kind, part_key, content, expiration, source_op_id)
                       VALUES ($1,'header',$2,$3,$4,$5) ON CONFLICT DO NOTHING $q$, _schema)
      USING __id, __key, __header, __exp, _op_id;

  ELSIF __kind = 'ops' THEN
    IF jsonb_typeof(_payload->'operations') <> 'array' THEN
      RETURN NULL;
    END IF;
    -- key by content hash: a part only fills the manifest slot it actually matches,
    -- so a forged operation part lands on its own (unused) key and is ignored.
    __key := encode(multipart_hash(_payload->'operations'),'hex');
    EXECUTE format($q$ INSERT INTO %I.l2_multipart_parts(multipart_id, kind, part_key, content, source_op_id)
                       VALUES ($1,'ops',$2,$3,$4) ON CONFLICT DO NOTHING $q$, _schema)
      USING __id, __key, _payload->'operations', _op_id;

  ELSE  -- sigs
    IF jsonb_typeof(_payload->'signatures') <> 'array' THEN
      RETURN NULL;
    END IF;
    __key := _op_id::text;  -- each signature part is distinct
    EXECUTE format($q$ INSERT INTO %I.l2_multipart_parts(multipart_id, kind, part_key, content, source_op_id)
                       VALUES ($1,'sigs',$2,$3,$4) ON CONFLICT DO NOTHING $q$, _schema)
      USING __id, __key, _payload->'signatures', _op_id;
  END IF;

  RETURN assemble_multipart(_schema, __id);
END
$$;

CREATE OR REPLACE FUNCTION multipart_clear(_schema TEXT, _id TEXT)
RETURNS VOID
LANGUAGE plpgsql VOLATILE
SET search_path TO l2, hive, hafd, public
AS $$
BEGIN
  EXECUTE format($q$ DELETE FROM %I.l2_multipart_parts WHERE multipart_id = $1 $q$, _schema) USING _id;
END
$$;

-- Drop buffered parts of transactions that have expired as of _block_time.
CREATE OR REPLACE FUNCTION prune_multipart(_schema TEXT, _block_time TIMESTAMP)
RETURNS VOID
LANGUAGE plpgsql VOLATILE
SET search_path TO l2, hive, hafd, public
AS $$
BEGIN
  -- delete whole transactions whose header has expired
  EXECUTE format($q$
    DELETE FROM %I.l2_multipart_parts
    WHERE multipart_id IN (
      SELECT multipart_id FROM %I.l2_multipart_parts
      WHERE kind = 'header' AND expiration <= $1
    )
  $q$, _schema, _schema) USING _block_time;
END
$$;
