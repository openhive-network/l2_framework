"""End-to-end test for the l2_framework + the l2_notes example consumer.

Runs under the HAF integration harness (the same `haf_node` fixture the tests in
haf/tests/integration/system/applications use): a testnet InitNode feeds a HAF
node; we install the framework (schema l2) and l2_notes, broadcast signed L2
transactions as custom_json ops, drive both app loops, and assert the notes table
and receipts.

Requires a HAF built with the l2_framework crypto functions (hive.l2_transaction_digest
/ hive.l2_pubkey_to_bytea) — i.e. the efrias/l2-framework HAF branch.

Scenarios (each yields exactly one receipt):
  applied       : valid `set` signed by the account's posting key
  duplicate     : the same tx broadcast again (same digest)
  auth_failed   : `set` signed by an unrelated key
  expired       : a tx whose `expiration` is already past
  wrong_role    : `delete` (needs ACTIVE) signed only by the POSTING key
  rotation      : after the account rotates its posting key, a tx signed by the OLD
                  key fails (authority is evaluated AS OF the op's block) and one
                  signed by the NEW key applies
  multisig      : a 2-of-2 posting authority — one signature fails, both succeed
"""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import test_tools as tt
from schemas.operations.custom_json_operation import CustomJsonOperation
from sqlalchemy.sql import text

from haf_local_tools.haf_node.monolithic_workaround import apply_block_log_type_to_monolithic_workaround
from haf_local_tools.system.haf import connect_nodes

from l2_signing import (build_signed_l2_tx, l2_op, l2_signed_fields, l2_digest_hex,
                        split_l2_tx, sig_part)

# The l2_framework repo root: set L2_FRAMEWORK_DIR when this test is run from inside
# the HAF source tree (the container run mounts the repo there); otherwise default to
# the repo this file lives in.
REPO_ROOT = Path(os.getenv("L2_FRAMEWORK_DIR", Path(__file__).resolve().parents[2]))
APP = "l2_notes"


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def install_apps(haf_node) -> None:
    """Install the framework (schema l2) and the l2_notes consumer (schema l2_notes)
    by running their install scripts against the node's HAF database."""
    url = haf_node.database_url
    subprocess.run([str(REPO_ROOT / "scripts" / "install_app.sh"), f"--postgres-url={url}"],
                   check=True)
    # l2_notes consumer: install its single SQL file in its own schema/context.
    _psql(url, "CREATE SCHEMA IF NOT EXISTS l2_notes;")
    subprocess.run(
        ["psql", url, "-v", "ON_ERROR_STOP=on",
         "-c", "SET search_path TO l2_notes;",
         "-f", str(REPO_ROOT / "tests" / "l2_notes" / "db" / "l2_notes.sql")],
        check=True,
    )


def _psql(url: str, sql: str) -> None:
    subprocess.run(["psql", url, "-v", "ON_ERROR_STOP=on", "-c", sql], check=True)


def drive_to_head(haf_node, head: int) -> None:
    """Advance the framework loop first (so authority is current as of each block),
    then the l2_notes loop. Each statement must run in its own (autocommit) transaction
    because main() commits via app_next_iteration, so we feed psql a file (-f) rather
    than -c (which would wrap SET + CALL in a single transaction → 'invalid transaction
    termination')."""
    _run_loop(haf_node.database_url, "l2", head)
    _run_loop(haf_node.database_url, "l2_notes", head)


def _run_loop(url: str, schema: str, head: int) -> None:
    import tempfile
    with tempfile.NamedTemporaryFile("w", suffix=".sql", delete=False) as f:
        f.write(f"SET search_path TO {schema}, hive, hafd, public;\n")
        f.write(f"CALL main('{schema}'::hive.context_name, {head});\n")
        path = f.name
    subprocess.run(["psql", url, "-v", "ON_ERROR_STOP=on", "-f", path], check=True)


def signer(wallet):
    """Return sign_digest(digest_hex, public_key) -> signature_hex backed by the
    wallet's beekeeper. Keys must already be imported into `wallet`."""
    from test_tools.__private.user_handles.get_implementation import get_implementation
    from test_tools.__private.wallet.wallet import Wallet
    beekeeper_wallet = get_implementation(wallet, Wallet).beekeeper_wallet

    def _sign(digest_hex: str, public_key: str) -> str:
        return beekeeper_wallet.sign_digest(sig_digest=digest_hex, key=public_key)
    return _sign


def future_iso(node, minutes: int = 30) -> str:
    head_time = tt.Time.parse(node.api.database.get_dynamic_global_properties().time)
    return tt.Time.serialize(head_time + tt.Time.minutes(minutes), format_=tt.TimeFormats.DEFAULT_FORMAT_WITH_MILLIS)[:19]


def receipts(session, status: str | None = None):
    q = "SELECT status, error FROM l2_notes.l2_receipts ORDER BY l1_op_id"
    rows = session.execute(text(q)).fetchall()
    return [r for r in rows if status is None or r[0] == status]


def note_value(session, account_id: int, key: str):
    return session.execute(
        text("SELECT value FROM l2_notes.notes WHERE account_id=:a AND key=:k"),
        {"a": account_id, "k": key},
    ).scalar()


def account_id(session, name: str) -> int:
    return session.execute(text("SELECT id FROM hive.accounts_view WHERE name=:n"), {"n": name}).scalar()


# --------------------------------------------------------------------------- #
# test
# --------------------------------------------------------------------------- #
def test_l2_notes_end_to_end(haf_node):
    init_node = tt.InitNode()
    apply_block_log_type_to_monolithic_workaround(init_node)
    init_node.run()

    connect_nodes(init_node, haf_node)
    haf_node.run(wait_for_live=True)
    session = haf_node.session

    install_apps(haf_node)

    wallet = tt.Wallet(attach_to=init_node)
    sign = signer(wallet)

    # accounts: alice has DISTINCT active vs posting keys (so a posting signature does
    # not satisfy the ACTIVE authority — needed for the delete-requires-active case);
    # `alice` is alice's posting signer, `alice_act` her active/owner key. bob is a
    # 2-of-2 posting multisig; mallory is unrelated. `relay` broadcasts the custom_jsons.
    alice = tt.Account("alice", secret="posting")
    alice_act = tt.Account("alice", secret="active")
    bob1, bob2 = tt.Account("bob", secret="k1"), tt.Account("bob", secret="k2")
    mallory = tt.Account("mallory")
    relay = "initminer"

    wallet.api.create_account_with_keys("initminer", "alice", "{}",
                                        alice_act.public_key, alice_act.public_key, alice.public_key, alice_act.public_key)
    wallet.api.create_account_with_keys("initminer", "mallory", "{}",
                                        mallory.public_key, mallory.public_key, mallory.public_key, mallory.public_key)
    # bob: posting authority requires BOTH bob1 and bob2 (threshold 2, each weight 1)
    wallet.api.create_account_with_keys("initminer", "bob", "{}",
                                        bob1.public_key, bob1.public_key, bob1.public_key, bob1.public_key)
    # fund alice/bob with HP so they have RC to pay for their own account_update txs
    for name in ("alice", "bob"):
        wallet.api.transfer_to_vesting("initminer", name, tt.Asset.Test(10))
    # import keys before modifying authorities (changing bob's posting needs bob's ACTIVE key)
    for acct in (alice, alice_act, bob1, bob2, mallory):
        wallet.api.import_key(acct.private_key)
    wallet.api.update_account_auth_key("bob", "posting", bob2.public_key, 1)
    wallet.api.update_account_auth_threshold("bob", "posting", 2)

    def broadcast(tx: dict):
        op = CustomJsonOperation(required_auths=[], required_posting_auths=[relay], id_=APP, json_=json.dumps(tx))
        wallet.send([op], broadcast=True, blocking=True)

    aid = lambda n: account_id(session, n)

    # --- applied: alice sets a note signed by her posting key ---
    exp = future_iso(init_node)
    tx_applied = build_signed_l2_tx(session, sign, APP, [l2_op("set", account="alice", key="color", value="blue")],
                                    exp, [alice.public_key])
    broadcast(tx_applied)

    # --- duplicate: same tx again ---
    broadcast(tx_applied)

    # --- auth_failed: alice's note signed by mallory's key ---
    tx_auth = build_signed_l2_tx(session, sign, APP, [l2_op("set", account="alice", key="x", value="y")],
                                 future_iso(init_node), [mallory.public_key])
    broadcast(tx_auth)

    # --- expired: expiration already in the past ---
    tx_exp = build_signed_l2_tx(session, sign, APP, [l2_op("set", account="alice", key="z", value="1")],
                                "1970-01-01T00:00:00", [alice.public_key])
    broadcast(tx_exp)

    # --- wrong_role: delete needs ACTIVE; sign with posting only -> auth_failed ---
    tx_wrole = build_signed_l2_tx(session, sign, APP, [l2_op("delete", account="alice", key="color")],
                                  future_iso(init_node), [alice.public_key])
    broadcast(tx_wrole)

    # --- multisig: bob needs both keys ---
    tx_ms_fail = build_signed_l2_tx(session, sign, APP, [l2_op("set", account="bob", key="m", value="1")],
                                    future_iso(init_node), [bob1.public_key])
    broadcast(tx_ms_fail)
    tx_ms_ok = build_signed_l2_tx(session, sign, APP, [l2_op("set", account="bob", key="m", value="2")],
                                  future_iso(init_node), [bob1.public_key, bob2.public_key])
    broadcast(tx_ms_ok)

    init_node.wait_number_of_blocks(3)
    head = init_node.get_last_block_number()
    haf_node.wait_for_block_with_number(head)
    drive_to_head(haf_node, head)

    # --- assertions ---
    statuses = [r[0] for r in receipts(session)]
    assert statuses.count("applied") == 2          # alice set + bob 2-of-2
    assert "duplicate" in statuses
    assert "expired" in statuses
    assert statuses.count("auth_failed") >= 3      # mallory, wrong_role, bob 1-of-2

    assert note_value(session, aid("alice"), "color") == "blue"
    assert note_value(session, aid("bob"), "m") == "2"
    assert note_value(session, aid("alice"), "x") is None   # auth_failed never applied

    # --- multipart (§5.1): a tx split into a header + 2 op parts + a sig part,
    #     broadcast OUT OF ORDER and alongside a FORGED op part (must be ignored). ---
    mp_ops = [l2_op("set", account="alice", key="mp1", value="a"),
              l2_op("set", account="alice", key="mp2", value="b")]
    mp_exp = future_iso(init_node)
    mp_sig = sign(l2_digest_hex(session, l2_signed_fields(APP, mp_ops, mp_exp)), alice.public_key)
    mid, header_part, ops_parts = split_l2_tx(APP, [[mp_ops[0]], [mp_ops[1]]], mp_exp)
    forged = {"app": APP, "version": 1, "multipart": {"id": mid, "kind": "ops"},
              "operations": [l2_op("set", account="alice", key="evil", value="x")]}
    for part in (ops_parts[1], sig_part(APP, mid, [mp_sig]), forged, header_part, ops_parts[0]):
        broadcast(part)

    # --- online multisig (§5.2): bob's 2-of-2 collected across separate sig parts.
    #     header+ops+one signature => pending; the second signature => applied. ---
    om_ops = [l2_op("set", account="bob", key="om", value="z")]
    om_exp = future_iso(init_node)
    om_digest = l2_digest_hex(session, l2_signed_fields(APP, om_ops, om_exp))
    bob1_sig, bob2_sig = sign(om_digest, bob1.public_key), sign(om_digest, bob2.public_key)
    om_id, om_header, om_ops_parts = split_l2_tx(APP, [om_ops], om_exp)
    broadcast(om_header)
    broadcast(om_ops_parts[0])
    broadcast(sig_part(APP, om_id, [bob1_sig]))   # only one of two — must stay pending

    init_node.wait_number_of_blocks(3)
    head = init_node.get_last_block_number()
    haf_node.wait_for_block_with_number(head)
    drive_to_head(haf_node, head)

    assert note_value(session, aid("alice"), "mp1") == "a"      # multipart reassembled + applied
    assert note_value(session, aid("alice"), "mp2") == "b"
    assert note_value(session, aid("alice"), "evil") is None    # forged part ignored
    assert note_value(session, aid("bob"), "om") is None        # 1-of-2 so far: pending, not applied

    broadcast(sig_part(APP, om_id, [bob2_sig]))                 # second signature completes it
    init_node.wait_number_of_blocks(3)
    head = init_node.get_last_block_number()
    haf_node.wait_for_block_with_number(head)
    drive_to_head(haf_node, head)
    assert note_value(session, aid("bob"), "om") == "z"         # online multisig threshold met

    # --- rotation: alice rotates posting key; a tx signed by the OLD key must fail ---
    alice_new = tt.Account("alice", secret="rotated")
    wallet.api.update_account_auth_key("alice", "posting", alice_new.public_key, 1)  # add new key
    wallet.api.update_account_auth_key("alice", "posting", alice.public_key, 0)      # remove old key (weight 0)
    wallet.api.import_key(alice_new.private_key)
    init_node.wait_number_of_blocks(2)

    tx_old = build_signed_l2_tx(session, sign, APP, [l2_op("set", account="alice", key="after", value="old")],
                                future_iso(init_node), [alice.public_key])
    broadcast(tx_old)
    tx_new = build_signed_l2_tx(session, sign, APP, [l2_op("set", account="alice", key="after", value="new")],
                                future_iso(init_node), [alice_new.public_key])
    broadcast(tx_new)

    init_node.wait_number_of_blocks(3)
    head = init_node.get_last_block_number()
    haf_node.wait_for_block_with_number(head)
    drive_to_head(haf_node, head)

    assert note_value(session, aid("alice"), "after") == "new"   # old key rejected, new key applied
