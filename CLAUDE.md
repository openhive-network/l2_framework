# l2_framework

HAF application implementing the second-layer (L2) transaction framework for Hive
(issue hive/haf#214). Processes L2 transactions carried in `custom_json` ops:
canonical (RFC-8785 JCS) signing digest, secp256k1 signature recovery, a recursive
authority verifier, and its own time-travel-capable L1 authority tracking.

**Milestone 1 scope: real L1 Hive accounts only** (lite accounts are a separate app
that plugs in a resolver). Has multi-part txs, on-chain multisig collection, the
resolver registry, and HAF application-registry integration (`l2.register_app`,
haf#341). No social login, events, or on-chain requirements registry yet.

## Tech Stack
- PostgreSQL / PL/pgSQL (a HAF app)
- Generic crypto/JCS C functions live in HAF core (`hive_fork_manager` shared lib)

## External dependencies
- **HAF** is cloned separately at `~/src/hive/haf` (not a submodule here). Core
  C functions this app needs (`hive.l2_transaction_digest`, `hive.l2_pubkey_to_bytea`,
  reused `hive.pubkey_from_signature`) live in HAF's `src/hive_fork_manager`.
- **Design docs** are in HAF: `docs/investigations/2026-06-14-lite-accounts-l2-framework-design.md`
  (+ social-login + decisions-checklist companions).

## Schema
- `l2` — temporal authority tables, the verifier, and schema-parameterized
  framework helpers consumer apps call.
- Consumer apps (e.g. `l2_notes`) own their loop + business tables and call `l2.*`.

## Key invariants (don't break)
- **One app per L2 transaction**; the in-body `app` field must equal the
  `custom_json` `id` (replay protection) and is covered by the signed digest.
- **In-order processing** by `operations_view.id` — authority is evaluated *as of
  the op's block* against the temporal tables; no parallel processing.
- **JCS numbers**: signed bodies allow only integers within ±(2⁵³−1); larger /
  fractional values must be strings.
- The temporal authority tracking is the intended **replacement** for HAF's
  current-only keyauth state provider — keep it readable.

## Layout
- `db/` — app install/context, temporal authority tracking, verifier, helpers
- `scripts/` — install / block-processing drivers
- `tests/` — SQL unit tests, integration tests, the `l2_notes` consumer app
