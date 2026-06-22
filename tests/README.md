# l2_framework tests

Planned (Milestone 1):
- `jcs/` — RFC-8785 digest golden fixtures, cross-checked vs JS `canonicalize` / Python `rfc8785`.
- `authority/` — temporal authority as-of-block + multisig/redirection unit tests; hived `verify_authority` differential oracle.
- `integration/` — `test_l2_notes.py`: broadcast `custom_json` L2 transactions, assert state + receipts.
- `l2_notes/` — the test consumer app (set/delete notes, authorized by L1 posting/active keys).
