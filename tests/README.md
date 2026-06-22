# l2_framework tests

## Layout

- `jcs/test_jcs_digest.py` — RFC-8785 interop for `hive.l2_transaction_digest`:
  compares the C canonicalizer against the Python `rfc8785` reference and checks
  the restricted numeric profile (integers only, within ±(2⁵³−1)).
- `authority/authority_test.sql` — unit tests for the recursive verifier
  (`l2.check_authority`): single key, weighted threshold, wrong role, **as-of-block**
  (a key validates before a rotation but not after), multisig, account→account
  redirection, cycle/depth guards. Seeds the temporal tables + `hafd.accounts`
  directly with synthetic keys (no crypto needed to exercise the algorithm).
- `integration/test_l2_notes.py` — end-to-end: spin a HAF node, install the
  framework + `l2_notes`, create L1 accounts, broadcast signed `custom_json` L2
  transactions, run both app loops, and assert the `notes` table + receipts for
  applied / duplicate / wrong-key / expired / multisig / post-rotation cases.
- `l2_notes/db/l2_notes.sql` — the example/test consumer app.

## Validation status

| What | How | Status |
|---|---|---|
| C compiles + links + exports the new symbols | full HAF build (pg17) | ✅ verified |
| `hive.l2_transaction_digest` (JCS) | smoke test vs `rfc8785` golden values | ✅ **verified** (5/5 fixtures + float/bigint rejection) |
| Extension installs with the new functions | `CREATE EXTENSION` in a throwaway pg17 | ✅ verified |
| Temporal authority tracking / verifier / consumer | — | written; runtime test pending (needs a HAF env) |

## Running

JCS interop (needs any DB with the extension):

```bash
pip install rfc8785 psycopg
L2_TEST_DB_URL=postgresql://haf_admin@localhost:5432/haf_block_log \
  pytest tests/jcs/test_jcs_digest.py
```

Verifier unit tests (needs the framework installed in schema `l2`):

```bash
psql "$L2_TEST_DB_URL" -f tests/authority/authority_test.sql
```

The integration test runs under the HAF test harness (test-tools + a built hived
+ postgres), the same way the in-tree HAF app tests run
(`haf/tests/integration/system/applications/`). It needs an L2-signing helper
(compute the §4.5 digest with `rfc8785`, sign with the account's key, wrap in a
`custom_json`); see `build_signed_l2_tx` in the test.
