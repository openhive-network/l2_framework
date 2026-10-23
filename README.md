# l2_framework

A HAF application implementing the **second-layer (L2) transaction framework** for
Hive — the foundation from issue [hive/haf#214](https://gitlab.syncad.com/hive/haf/-/issues/214).

It lets applications process *second-layer transactions* carried inside L1
`custom_json` operations: a canonical signing scheme, secp256k1 signature
recovery, and a recursive authority verifier — plus its own **time-travel-capable
authority tracking** for the accounts that sign L2 transactions.

This is an **optional, standalone HAF app** — enable it on a node like any other
HAF app. It is *not* part of `hive_fork_manager` core; only the generic crypto /
JCS primitives it depends on live there.

## Status

**Milestone 1 — real L1 Hive accounts only** (plus multi-part transactions,
on-chain multisig signature collection, the pluggable authority-resolver registry,
and HAF application-registry integration -- see below). No social login, events, or
the on-chain app/op requirements registry yet. The framework + an
L1-account authority resolver is independently useful and fully testable with
ordinary Hive accounts; lite accounts arrive later as a separate app that plugs in
its own account/auth resolver.

## What an L2 transaction looks like

Carried in a `custom_json` op whose `id` = the target app name. **One app per
transaction.** Body:

```jsonc
{
  "app": "l2_notes",                    // = custom_json id; also signed (replay protection)
  "version": 1,
  "operations": [ { "method": "set", "params": { "account": "alice", "key": "k", "value": "v" } } ],
  "expiration": "2026-06-22T12:00:00",  // mandatory, capped; bounds the dup-check window
  "nonce": "…",                         // optional
  "signatures": [ "…" ]                 // secp256k1-recoverable; NOT part of the digest
}
```

Signed digest = `sha256( chain_id || JCS({app, version, operations, expiration, nonce?}) )`
where JCS = RFC-8785 canonical JSON. Numbers in the signed body are restricted to
integers within ±(2⁵³−1); larger or fractional values are carried as strings (so
signatures bind exact values and standard JCS libraries interoperate).

## Architecture (M1)

- **`l2` schema (this app):** temporal L1 authority tables (block-versioned),
  populated each batch by reusing HAF's keyauth *extraction* functions; the
  recursive authority verifier (`l2.check_authority(... as_of_block ...)`); and the
  schema-parameterized framework helpers consumer apps call.
- **Consumer apps** (e.g. the bundled `l2_notes` test app) keep their own loop and
  business tables and call the framework's verifier/helpers. A consumer registers
  with `l2.register_app(_context, _depends_on, _process_procedure, _schema, _app_id)`;
  unless it defines its own `<schema>.process_blocks(hive.blocks_range)`, one is
  generated that listens on `_app_id` if given, else on whatever
  `<schema>.custom_json_id()` returns at run time if that zero-argument function
  exists at registration, else on the context name. **An app that overrides its
  custom_json id (e.g. a test namespace `x_test` installed in context `x`) must
  either define `custom_json_id()` or pass `_app_id`** — otherwise it silently
  processes nothing.
- **Consumer callbacks:** `<schema>.l2_op_authority(op JSONB)` returns the
  (account, role, alt_group) requirements of an operation, and
  `<schema>.l2_apply(op JSONB, block_num INT, signer_keys BYTEA[])` (recommended)
  applies an authorized one. `signer_keys` is `l2.recovered_keys` of the
  transaction: the 33-byte compressed signer keys, one per signature, in signature
  order. `l2_op_authority` still decides *whether* the transaction is authorized;
  `signer_keys` only tells the app *who* signed it (e.g. "a posting key may remove
  only itself"). The older `l2_apply(op JSONB, block_num INT)` is still called for
  apps that define only that form; the driver picks the arity once per block range.
- **HFM core additions** (in the `haf` repo): `hive.l2_transaction_digest` (JCS),
  `hive.l2_pubkey_to_bytea`; reuses existing `hive.pubkey_from_signature`.

## Design docs

The full design lives in the `haf` repo under
`docs/investigations/2026-06-14-lite-accounts-l2-framework-design.md` (+ the
social-login and decisions-checklist companions).

## Layout

```
db/        core SQL: app install/context, temporal authority tracking, verifier, framework helpers
scripts/   install / block-processing drivers
tests/     SQL unit tests + integration tests + the l2_notes consumer app
```
