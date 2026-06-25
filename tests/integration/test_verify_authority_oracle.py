"""Differential oracle: l2.check_authority vs hived's own authority verification.

Builds accounts with varied authority shapes (single key, weighted, 2-of-2, 1-of-2,
account->account delegation incl. recursion) on a testnet, drives the framework's
authority loop, then for a matrix of (account, role, signer-key-subset) asserts that
l2.check_authority agrees with hived database_api.verify_account_authority -- the
consensus implementation. Guards the recursive verifier against drift from hived.
"""
from __future__ import annotations

import test_tools as tt

from haf_local_tools.haf_node.monolithic_workaround import apply_block_log_type_to_monolithic_workaround
from haf_local_tools.system.haf import connect_nodes

from l2_test_support import install_framework, advance_and_drive, l2_check_authority


def hived_verify(node, account, role, stm_keys) -> bool:
    return node.api.database.verify_account_authority(
        account=account, signers=list(stm_keys), level=role).valid


def test_verify_authority_oracle(haf_node):
    init_node = tt.InitNode()
    apply_block_log_type_to_monolithic_workaround(init_node)
    init_node.run()
    connect_nodes(init_node, haf_node)
    haf_node.run(wait_for_live=True)
    session = haf_node.session
    install_framework(haf_node)

    wallet = tt.Wallet(attach_to=init_node)

    # one keypair per role we touch, distinct per account
    def acct(name, secret):
        return tt.Account(name, secret=secret)

    k = {n: acct(n, "k") for n in ("single", "multi1", "multi2", "weighted",
                                   "oneofa", "oneofb", "deleg", "delegatee", "outsider")}

    def create(name, active_key):
        wallet.api.create_account_with_keys("initminer", name, "{}",
                                            active_key, active_key, active_key, active_key)
        wallet.api.transfer_to_vesting("initminer", name, tt.Asset.Test(10))

    create("single",    k["single"].public_key)
    create("multi",     k["multi1"].public_key)     # -> 2-of-2 active
    create("weighted",  k["weighted"].public_key)   # -> key weight 2, threshold 2
    create("oneof",     k["oneofa"].public_key)    # -> threshold 1, two keys
    create("deleg",     k["deleg"].public_key)      # -> active delegated to delegatee
    create("delegatee", k["delegatee"].public_key)

    for name in ("single", "multi1", "weighted", "oneofa", "deleg", "delegatee"):
        wallet.api.import_key(k[name].private_key)

    # multi: 2-of-2 active
    wallet.api.update_account_auth_key("multi", "active", k["multi2"].public_key, 1)
    wallet.api.update_account_auth_threshold("multi", "active", 2)
    # weighted: single key with weight 2, threshold 2 (the key alone suffices)
    wallet.api.update_account_auth_key("weighted", "active", k["weighted"].public_key, 2)
    wallet.api.update_account_auth_threshold("weighted", "active", 2)
    # oneof: add a second key, keep threshold 1 (either key suffices)
    wallet.api.update_account_auth_key("oneof", "active", k["oneofb"].public_key, 1)
    # deleg: active authority delegated to account `delegatee` (weight 1, threshold 1),
    # and drop deleg's own key so only the delegation satisfies it
    wallet.api.update_account_auth_account("deleg", "active", "delegatee", 1)
    wallet.api.update_account_auth_key("deleg", "active", k["deleg"].public_key, 0)

    head = advance_and_drive(init_node, haf_node, 4)

    other = k["outsider"].public_key
    # (account, role, signer-key-subset) — diverse, including met/not-met and recursion
    cases = [
        ("single",   "active", []),
        ("single",   "active", [k["single"].public_key]),
        ("single",   "active", [other]),
        ("single",   "posting", [k["single"].public_key]),
        ("single",   "owner",  [k["single"].public_key]),
        ("multi",    "active", [k["multi1"].public_key]),                       # 1 of 2 -> no
        ("multi",    "active", [k["multi2"].public_key]),                       # 1 of 2 -> no
        ("multi",    "active", [k["multi1"].public_key, k["multi2"].public_key]),  # 2 of 2 -> yes
        ("weighted", "active", [k["weighted"].public_key]),                    # weight 2 >= 2 -> yes
        ("oneof",    "active", [k["oneofa"].public_key]),                      # either -> yes
        ("oneof",    "active", [k["oneofb"].public_key]),
        ("oneof",    "active", [other]),
        ("deleg",    "active", [k["delegatee"].public_key]),                    # recursion -> yes
        ("deleg",    "active", [k["deleg"].public_key]),                        # own key removed -> no
        ("deleg",    "active", [other]),
    ]

    mismatches = []
    for account, role, keys in cases:
        l2 = l2_check_authority(session, account, role, keys, head)
        hv = hived_verify(init_node, account, role, keys)
        if bool(l2) != bool(hv):
            mismatches.append((account, role, keys, l2, hv))
    assert not mismatches, "l2.check_authority disagrees with hived verify_account_authority: " + "; ".join(
        f"{a}/{r} keys={len(ks)} l2={l2} hived={hv}" for a, r, ks, l2, hv in mismatches)
