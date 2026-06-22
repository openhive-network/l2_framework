"""End-to-end test for the l2_framework + l2_notes consumer.

Runs under the HAF test harness (the same way haf/tests/integration/system/
applications/ tests run): a hived InitNode feeds a HAF node; we install the
framework (schema l2) and l2_notes, broadcast signed custom_json L2 transactions,
drive both app loops, and assert the notes table + receipts.

Scenarios asserted (one receipt each):
  - applied      : valid `set` signed by the account's posting key
  - duplicate    : the same transaction broadcast again (same digest)
  - auth_failed  : `set` signed by a wrong / unrelated key
  - expired      : a transaction whose `expiration` is already past
  - post-rotation: after the account rotates its posting key, a tx signed by the
                   OLD key fails (authority is evaluated AS OF the op's block) and
                   one signed by the NEW key applies
  - multisig     : an account with a 2-of-2 posting authority; one signature fails,
                   both succeed
  - delete       : `delete` requires the ACTIVE authority

This test needs an L2-signing helper (not yet written): compute the §4.5 digest
  sha256( chain_id || rfc8785({app, version, operations, expiration, nonce?}) )
with `rfc8785`, sign it with the account's private key (secp256k1 recoverable, the
same scheme hived uses), hex-encode the signatures, and wrap the whole object as
the `json` of a custom_json op with id "l2_notes". See build_signed_l2_tx below.
"""
import pytest

pytest.skip("integration test requires the HAF test harness + an L2-signing helper "
            "(build_signed_l2_tx); run under haf/tests/integration tooling",
            allow_module_level=True)

import test_tools as tt  # noqa: E402


def build_signed_l2_tx(app, operations, expiration, signing_keys, chain_id, nonce=None):
    """TODO: compute the JCS digest, sign with each key (secp256k1 recoverable),
    return the L2 transaction dict {app, version, operations, expiration, nonce?,
    signatures:[hex...]} ready to be the `json` of a custom_json with id == app."""
    raise NotImplementedError


def install_apps(session):
    """SET search_path TO l2; \\i db/*.sql ; then SET search_path TO l2_notes; \\i l2_notes.sql"""
    raise NotImplementedError


def run_loops_to_head(framework_ctx, notes_ctx, head):
    """Process the framework loop to `head` first (so authority is current as of
    each block), then the l2_notes loop. (M1 has no wait_until_block_processed
    primitive; the test orders the two explicitly.)"""
    raise NotImplementedError


def test_l2_notes_end_to_end(haf_node):
    tt.logger.info("TODO: implement once build_signed_l2_tx exists")
