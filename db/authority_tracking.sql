-- l2_framework — temporal L1 authority tracking.
--
-- Maintains the block-versioned authority_threshold / authority_key /
-- authority_account tables (see l2_framework_app.sql) so the verifier can resolve
-- an account's authority AS OF any block. This is the time-travel replacement for
-- HFM's current-only keyauth state provider; readability is an explicit goal.
--
-- Approach (to keep us from re-parsing operations): reuse HAF's existing keyauth
-- EXTRACTION functions — hive.get_keyauths(operation) plus the genesis / hf09 /
-- hf21 / hf24 / pow variants — which return, per authority-changing op, the
-- (account, role, key-or-account member, weight, weight_threshold) deltas. We then
-- VERSION the temporal tables: close the prior effective rows for a changed
-- (account, role) by setting valid_to = block, and insert the new members with
-- valid_from = block.
--
-- Source coverage to mirror (from src/hive_fork_manager/state_providers/keyauth.sql):
--   - genesis authorities at block 1
--   - hardfork fixups (hf09, hf21, hf24) at their blocks
--   - pow / pow2 operations
--   - account_create[_with_delegation] / create_claimed_account / account_update[2]
--   - (witness signing keys are out of scope for L2 signing: owner/active/posting/memo only)

CREATE OR REPLACE FUNCTION l2_update_authorities(
    _first_block INT,
    _last_block  INT
)
RETURNS VOID
LANGUAGE plpgsql
VOLATILE
AS $$
BEGIN
  -- TODO(task#3): implement the extraction + temporal versioning described above.
  -- For now this is a no-op stub so the app installs and the main loop runs; the
  -- temporal tables stay empty until the population logic lands.
  RAISE DEBUG 'l2_update_authorities(% , %) — stub, not yet implemented', _first_block, _last_block;
END
$$;
