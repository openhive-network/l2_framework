"""Testnet authority-tracking test for the l2_framework.

Broadcasts real account-authority operations (create / update_account_auth_* /
rotation) on a testnet, drives the framework's authority loop, and asserts the
temporal authority tables (l2.authority_threshold / _key / _account) match the
accounts' actual authorities as reported by hived (database_api.find_accounts) for
every role -- and that a key rotation is versioned correctly (old key valid as of
its block, superseded afterward). It also follows a witness's block-signing key
(role witness_signing) through witness_update, witness_set_properties and a disabling
witness_update, against hived's signing_key after each change. pow cannot be
broadcast on a testnet; tests/authority/authority_test.sql covers it.

This is the fast, self-contained CI complement to the stored 5M mainnet authority
reference check (tests/authority/check_5m_reference.sql): it guards the
keyauth-replacement on live ops.
"""
from __future__ import annotations

from typing import Any, Callable

import test_tools as tt
from schemas.operations.witness_set_properties_operation import WitnessSetPropertiesOperation
from sqlalchemy.sql import text

from haf_local_tools.haf_node.monolithic_workaround import apply_block_log_type_to_monolithic_workaround
from haf_local_tools.system.haf import connect_nodes

from l2_test_support import install_framework, advance_and_drive, account_id, pubkey_to_bytea_hex, l2_check_authority

ROLES = ("owner", "active", "posting")
WITNESS_PROPS = {"account_creation_fee": tt.Asset.Test(3), "maximum_block_size": 131072, "hbd_interest_rate": 1000}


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


def l2_signing_key_hex(session: Any, account: str, block: int) -> list[str]:
    """The witness_signing key(s) of `account` in force at `block`, as hex."""
    return [r[0] for r in session.execute(text(
        "SELECT encode(public_key,'hex') FROM l2.authority_key "
        "WHERE account_id=:a AND role='witness_signing' "
        "AND valid_from <= :b AND (valid_to IS NULL OR :b < valid_to)"),
        {"a": account_id(session, account), "b": block}).fetchall()]


def hived_signing_key(node: Any, witness: str) -> str:
    return str(node.api.database.find_witnesses(owners=[witness]).witnesses[0].signing_key)


def haf_emits_new_signing_key(session: Any) -> bool:
    """Whether HAF's keyauth extraction records witness_set_properties' new_signing_key
    (haf#436, hive 57f45a932e); an older HAF records the authorizing "key" instead."""
    return bool(session.execute(text("""
        SELECT EXISTS (SELECT 1 FROM hive.get_keyauths(CAST(CAST(:op AS jsonb) AS hafd.operation))
                       WHERE encode(key_auth, 'hex') = :new)"""),
        {"op": '{"type": "witness_set_properties_operation", "value": {"owner": "w", "props": ['
               '["key", "029db013797711c88cccca3692407f9ff9b9ce7221aaa2d797f1692be2215d0a5f"], '
               '["new_signing_key", "03bc5cd80588b23948aaa1e65be1a8b32cd9bed062a346c471c9319e62ba82a9ef"]], '
               '"extensions": []}}',
         "new": "03bc5cd80588b23948aaa1e65be1a8b32cd9bed062a346c471c9319e62ba82a9ef"}).scalar())


def check_witness_signing_tracking(session: Any, init_node: Any, haf_node: Any, wallet: Any) -> None:
    """alice becomes a witness signing with w1, switches to w2 with
    witness_set_properties, then disables herself (null key) with witness_update.
    Each change opens one witness_signing version at its op's block, and the l2 key
    as of the block where hived reported each key is that key."""
    w1, w2 = tt.Account("alice", secret="sign1"), tt.Account("alice", secret="sign2")
    null_key = w1.public_key[:3] + "1111111111111111111111111111111114T1Anm"
    for acct in (w1, w2):
        wallet.api.import_key(acct.private_key)
    new_key_tracked = haf_emits_new_signing_key(session)

    # While alice has a live key she is scheduled to produce blocks no node can sign,
    # so the three changes go back to back and l2 is driven once afterwards.
    def change(do: Callable[[], object], expected_key: str) -> int:
        """Broadcast, wait until hived reports `expected_key`; return that block."""
        do()
        for _ in range(5):
            init_node.wait_number_of_blocks(1)
            if hived_signing_key(init_node, "alice") == expected_key:
                return int(init_node.get_last_block_number())
        raise AssertionError(f"hived never reported alice's signing key {expected_key}")

    h1 = change(lambda: wallet.api.update_witness("alice", "http://url.html", w1.public_key, WITNESS_PROPS),
                w1.public_key)
    h2 = change(lambda: wallet.send([WitnessSetPropertiesOperation(
        owner="alice", props=[("key", pubkey_to_bytea_hex(session, w1.public_key)),
                              ("new_signing_key", pubkey_to_bytea_hex(session, w2.public_key))])],
        broadcast=True, blocking=True), w2.public_key)
    h3 = change(lambda: wallet.api.update_witness("alice", "http://url.html", null_key, WITNESS_PROPS),
                null_key)
    head = advance_and_drive(init_node, haf_node, 3)

    op_blocks = [r[0] for r in session.execute(text(
        "SELECT ov.block_num FROM hive.operations_view ov "
        "JOIN hafd.operation_types ot ON ot.id = ov.op_type_id "
        "WHERE ot.name IN ('hive::protocol::witness_update_operation', "
        "                  'hive::protocol::witness_set_properties_operation') "
        "AND ov.body_value->>'owner' = 'alice' ORDER BY ov.id")).fetchall()]
    assert len(op_blocks) == 3, op_blocks

    # one version per change, opened at the change's block
    versions = session.execute(text(
        "SELECT valid_from, weight_threshold FROM l2.authority_threshold "
        "WHERE account_id=:a AND role='witness_signing' ORDER BY valid_from"),
        {"a": account_id(session, "alice")}).fetchall()
    assert [(v, t) for v, t in versions] == [(b, 1) for b in op_blocks], (versions, op_blocks)

    null_hex = session.execute(text("SELECT encode(l2.null_public_key(), 'hex')")).scalar()
    assert l2_signing_key_hex(session, "alice", h3) == [null_hex], "a disabled witness's key is the null key"
    assert l2_signing_key_hex(session, "alice", head) == [null_hex]

    # as of the block where hived reported each key
    assert l2_signing_key_hex(session, "alice", h1) == [pubkey_to_bytea_hex(session, w1.public_key)]
    assert l2_check_authority(session, "alice", "witness_signing", [w1.public_key], h1) is True
    assert l2_check_authority(session, "alice", "witness_signing", [w1.public_key], op_blocks[0] - 1) is False
    assert l2_check_authority(session, "alice", "witness_signing", [w1.public_key], h3) is False
    assert l2_check_authority(session, "alice", "witness_signing", [w2.public_key], h3) is False
    if new_key_tracked:
        assert l2_signing_key_hex(session, "alice", h2) == [pubkey_to_bytea_hex(session, w2.public_key)]
        assert l2_check_authority(session, "alice", "witness_signing", [w2.public_key], h2) is True
        assert l2_check_authority(session, "alice", "witness_signing", [w1.public_key], h2) is False
    else:
        tt.logger.warning("HAF predates haf#436: witness_set_properties new_signing_key checks skipped")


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

    check_witness_signing_tracking(session, init_node, haf_node, wallet)

    # tracking witness keys left the account authorities as hived has them
    for role in ROLES:
        assert_role_matches(session, init_node, "alice", role)
