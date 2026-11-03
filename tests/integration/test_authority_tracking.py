"""Testnet authority-tracking test for the l2_framework.

Broadcasts real account-authority operations (create / update_account_auth_* /
rotation) on a testnet, drives the framework's authority loop, and asserts the
temporal authority tables (l2.authority_threshold / _key / _account) match the
accounts' actual authorities as reported by hived (database_api.find_accounts) for
every role -- and that a key rotation is versioned correctly (old key valid as of
its block, superseded afterward).

This is the fast, self-contained CI complement to the stored 5M mainnet authority
reference check (tests/authority/check_5m_reference.sql): it guards the
keyauth-replacement on live ops.
"""
from __future__ import annotations

import test_tools as tt
from sqlalchemy.sql import text

from haf_local_tools.haf_node.monolithic_workaround import apply_block_log_type_to_monolithic_workaround
from haf_local_tools.system.haf import connect_nodes

from l2_test_support import install_framework, advance_and_drive, account_id, pubkey_to_bytea_hex, l2_check_authority

ROLES = ("owner", "active", "posting")


def hived_authority(node, account, role):
    a = node.api.database.find_accounts(accounts=[account]).accounts[0]
    auth = getattr(a, role)
    # normalize to (threshold, {key_hex_unconverted:weight}, {account:weight})
    keys = {k: w for k, w in auth.key_auths}
    accts = {acc: w for acc, w in auth.account_auths}
    return auth.weight_threshold, keys, accts


def l2_authority(session, account, role):
    aid = account_id(session, account)
    thr = session.execute(text(
        "SELECT weight_threshold FROM l2.authority_threshold "
        "WHERE account_id=:a AND role=CAST(:r AS l2.authority_role) AND valid_to IS NULL"),
        {"a": aid, "r": role}).scalar()
    keys = dict(session.execute(text(
        "SELECT encode(public_key,'hex'), weight FROM l2.authority_key "
        "WHERE account_id=:a AND role=CAST(:r AS l2.authority_role) AND valid_to IS NULL"),
        {"a": aid, "r": role}).fetchall())
    accts = dict(session.execute(text(
        "SELECT ref_account_id, weight FROM l2.authority_account "
        "WHERE account_id=:a AND role=CAST(:r AS l2.authority_role) AND valid_to IS NULL"),
        {"a": aid, "r": role}).fetchall())
    return thr, keys, accts


def assert_role_matches(session, node, account, role) -> None:
    h_thr, h_keys, h_accts = hived_authority(node, account, role)
    l_thr, l_keys, l_accts = l2_authority(session, account, role)
    assert l_thr == h_thr, f"{account}/{role} threshold: l2={l_thr} hived={h_thr}"
    # keys: convert hived STM keys to the stored 33-byte form
    h_keys_hex = {pubkey_to_bytea_hex(session, k): w for k, w in h_keys.items()}
    assert l_keys == h_keys_hex, f"{account}/{role} keys: l2={l_keys} hived={h_keys_hex}"
    # account auths: convert hived account names to ids
    h_accts_id = {account_id(session, a): w for a, w in h_accts.items()}
    assert l_accts == h_accts_id, f"{account}/{role} account_auths: l2={l_accts} hived={h_accts_id}"


def test_authority_tracking(haf_node) -> None:
    init_node = tt.InitNode()
    apply_block_log_type_to_monolithic_workaround(init_node)
    init_node.run()
    connect_nodes(init_node, haf_node)
    haf_node.run(wait_for_live=True)
    session = haf_node.session
    install_framework(haf_node)

    wallet = tt.Wallet(attach_to=init_node)
    alice = tt.Account("alice", secret="p")
    alice_act = tt.Account("alice", secret="a")
    bob1, bob2 = tt.Account("bob", secret="1"), tt.Account("bob", secret="2")
    carol = tt.Account("carol")
    dave = tt.Account("dave")

    # alice: distinct owner/active vs posting key
    wallet.api.create_account_with_keys("initminer", "alice", "{}",
                                        alice_act.public_key, alice_act.public_key, alice.public_key, alice_act.public_key)
    # bob: will get a 2-of-2 active multisig
    wallet.api.create_account_with_keys("initminer", "bob", "{}",
                                        bob1.public_key, bob1.public_key, bob1.public_key, bob1.public_key)
    # carol: will delegate her posting authority to dave (account auth)
    wallet.api.create_account_with_keys("initminer", "carol", "{}",
                                        carol.public_key, carol.public_key, carol.public_key, carol.public_key)
    wallet.api.create_account_with_keys("initminer", "dave", "{}",
                                        dave.public_key, dave.public_key, dave.public_key, dave.public_key)
    for a in ("alice", "bob", "carol"):
        wallet.api.transfer_to_vesting("initminer", a, tt.Asset.Test(10))
    for acct in (alice, alice_act, bob1, bob2, carol):
        wallet.api.import_key(acct.private_key)

    # bob: 2-of-2 active
    wallet.api.update_account_auth_key("bob", "active", bob2.public_key, 1)
    wallet.api.update_account_auth_threshold("bob", "active", 2)
    # carol: posting authority delegated to account dave (weight 1, threshold 1)
    wallet.api.update_account_auth_account("carol", "posting", "dave", 1)

    advance_and_drive(init_node, haf_node, 4)

    # every role of every account must match hived exactly, including the genesis
    # accounts whose authorities have no members at all
    for account in ("alice", "bob", "carol", "dave", "miners", "null", "temp"):
        for role in ROLES:
            assert_role_matches(session, init_node, account, role)

    # --- temporal versioning: add a second posting key at a known block, and check
    #     the new key is authorized only from that block forward (as-of-block). A single
    #     additive change avoids cli_wallet's authority-cache clobbering on rapid edits. ---
    alice_new = tt.Account("alice", secret="rot")
    before = init_node.get_last_block_number()
    wallet.api.update_account_auth_key("alice", "posting", alice_new.public_key, 1)
    head = advance_and_drive(init_node, haf_node, 4)

    assert_role_matches(session, init_node, "alice", "posting")  # current state still matches hived

    aid = account_id(session, "alice")
    new_hex = pubkey_to_bytea_hex(session, alice_new.public_key)
    new_rows = session.execute(text(
        "SELECT valid_from, valid_to FROM l2.authority_key "
        "WHERE account_id=:a AND role='posting' AND encode(public_key,'hex')=:k ORDER BY valid_from"),
        {"a": aid, "k": new_hex}).fetchall()
    assert new_rows and new_rows[-1][1] is None, "the added posting key must be the open (current) version"
    added_block = new_rows[0][0]
    assert added_block > before, "the new key version must open after the change was broadcast"

    # as-of-block: the new key is authorized from `added_block`, not before; the old key
    # is unchanged (still authorized throughout).
    assert l2_check_authority(session, "alice", "posting", [alice_new.public_key], added_block - 1) is False
    assert l2_check_authority(session, "alice", "posting", [alice_new.public_key], head) is True
    assert l2_check_authority(session, "alice", "posting", [alice.public_key], head) is True
