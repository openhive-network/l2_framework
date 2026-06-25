"""Helpers for building signed L2 transactions in tests.

An L2 transaction is the JSON payload carried in a custom_json op whose id equals
the target app name. Its signed form is:

    { app, version, operations:[{method,params}], expiration, nonce?, signatures:[hex...] }

The signature digest is  sha256( chain_id || JCS({app,version,operations,expiration,nonce?}) )
(RFC-8785 canonicalization; signatures excluded), signed secp256k1-recoverable —
the same scheme/format hived uses for L1 signatures (so hive.pubkey_from_signature
recovers the key).

We compute the digest with the HAF function hive.l2_transaction_digest(signed_fields,
NULL) — the *same* function the verifier (process_l2_tx) uses — so the signer and
verifier agree on chain_id by construction (no need to thread the testnet chain_id
through the test). The pure-Python rfc8785 digest is cross-checked independently by
tests/jcs/test_jcs_digest.py.
"""
from __future__ import annotations

import hashlib
import json
from typing import Callable

import rfc8785
from sqlalchemy.sql import text


def l2_signed_fields(app: str, operations: list, expiration: str, nonce: str | None = None,
                     version: int = 1) -> dict:
    """The digest input: the L2 transaction without its signatures."""
    sf = {"app": app, "version": version, "operations": operations, "expiration": expiration}
    if nonce is not None:
        sf["nonce"] = nonce
    return sf


def l2_digest_hex(session, signed_fields: dict) -> str:
    """64-char hex of sha256(chain_id || JCS(signed_fields)), via the HAF C function.

    JCS makes key order irrelevant, so the dict we pass and the on-chain json the
    verifier reconstructs canonicalize identically.
    """
    return session.execute(
        text("SELECT encode(hive.l2_transaction_digest(CAST(:sf AS jsonb), NULL), 'hex')"),
        {"sf": json.dumps(signed_fields)},
    ).scalar()


def build_signed_l2_tx(
    session,
    sign_digest: Callable[[str, str], str],
    app: str,
    operations: list,
    expiration: str,
    signing_keys: list[str],
    nonce: str | None = None,
) -> dict:
    """Build a ready-to-broadcast L2 transaction dict.

    session       : SQLAlchemy session on the HAF db (to compute the digest).
    sign_digest   : callable(digest_hex, public_key) -> signature_hex. Wire this to
                    the test wallet's beekeeper sign_digest. The matching private key
                    must already be imported into the wallet.
    signing_keys  : the public keys to sign with (one signature each).
    """
    sf = l2_signed_fields(app, operations, expiration, nonce)
    digest = l2_digest_hex(session, sf)
    signatures = [sign_digest(digest, pubkey) for pubkey in signing_keys]
    return {**sf, "signatures": signatures}


def l2_op(method: str, **params) -> dict:
    """One inner L2 operation, e.g. l2_op('set', account='alice', key='k', value='v')."""
    return {"method": method, "params": params}


# --------------------------------------------------------------------------- #
# Multi-part transactions (design doc §5)
# --------------------------------------------------------------------------- #
def _mp_hash(obj) -> str:
    """Chain-agnostic content hash matching the DB's l2.multipart_hash:
    sha256( 32 zero bytes || JCS(obj) )."""
    return hashlib.sha256(b"\x00" * 32 + rfc8785.dumps(obj)).hexdigest()


def split_l2_tx(app: str, op_chunks: list, expiration: str, nonce: str | None = None,
                version: int = 1):
    """Split a transaction's operations into a header part + one operation part per
    chunk. `op_chunks` is a list of operation sub-lists (concatenated in order they
    reproduce the full signed operation list). Returns (multipart_id, header_part,
    [ops_parts]) — signatures are added separately via sig_part()."""
    manifest = [_mp_hash(c) for c in op_chunks]
    header = {"app": app, "version": version, "expiration": expiration,
              "parts": len(op_chunks), "manifest": manifest}
    if nonce is not None:
        header["nonce"] = nonce
    mid = _mp_hash(header)
    header_part = {"app": app, "version": version,
                   "multipart": {"id": mid, "kind": "header"}, "header": header}
    ops_parts = [{"app": app, "version": version,
                  "multipart": {"id": mid, "kind": "ops"}, "operations": c} for c in op_chunks]
    return mid, header_part, ops_parts


def sig_part(app: str, multipart_id: str, signatures: list, version: int = 1) -> dict:
    """A signature-only part: contributes signatures over the (already committed)
    operation set. Multiple sig parts are unioned (online multisig, §5.2)."""
    return {"app": app, "version": version,
            "multipart": {"id": multipart_id, "kind": "sigs"}, "signatures": signatures}
