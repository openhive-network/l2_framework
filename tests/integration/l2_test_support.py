"""Shared helpers for the l2_framework testnet integration tests.

Installs the framework (schema/context `l2`) and drives its authority-tracking loop,
plus small query helpers. Used by the authority tests; test_l2_notes keeps its own
copies so it stays self-contained.
"""
from __future__ import annotations

import os
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Callable

from sqlalchemy.sql import text

REPO_ROOT = Path(os.getenv("L2_FRAMEWORK_DIR", Path(__file__).resolve().parents[2]))


def install_framework(haf_node) -> None:
    """Install the l2_framework app (schema/context `l2`) into the node's HAF db."""
    subprocess.run([str(REPO_ROOT / "scripts" / "install_app.sh"),
                    f"--postgres-url={haf_node.database_url}"], check=True)


def drive_l2(haf_node, head: int) -> None:
    """Run the framework authority loop up to `head`. Via -f (autocommit) because
    main() commits through app_next_iteration."""
    with tempfile.NamedTemporaryFile("w", suffix=".sql", delete=False) as f:
        f.write("SET search_path TO l2, hive, hafd, public;\n")
        f.write(f"CALL main('l2'::hive.context_name, {head});\n")
        path = f.name
    subprocess.run(["psql", haf_node.database_url, "-v", "ON_ERROR_STOP=on", "-f", path], check=True)


def advance_and_drive(init_node, haf_node, n: int = 3) -> int:
    """Produce a few blocks, wait for HAF, drive the l2 loop; return the head block."""
    init_node.wait_number_of_blocks(n)
    head = init_node.get_last_block_number()
    haf_node.wait_for_block_with_number(head)
    drive_l2(haf_node, head)
    return head


def signer(wallet: Any) -> Callable[[str, str], str]:
    """sign_digest(digest_hex, public_key) -> signature_hex via the wallet beekeeper."""
    from test_tools.__private.user_handles.get_implementation import get_implementation
    from test_tools.__private.wallet.wallet import Wallet
    beekeeper_wallet = get_implementation(wallet, Wallet).beekeeper_wallet

    def _sign(digest_hex: str, public_key: str) -> str:
        return beekeeper_wallet.sign_digest(sig_digest=digest_hex, key=public_key)
    return _sign


def account_id(session, name: str) -> int:
    return session.execute(text("SELECT id FROM hive.accounts_view WHERE name=:n"), {"n": name}).scalar()


def pubkey_to_bytea_hex(session, stm_key: str) -> str:
    return session.execute(text("SELECT encode(hive.l2_pubkey_to_bytea(:k), 'hex')"), {"k": stm_key}).scalar()


def l2_check_authority(session, account: str, role: str, stm_keys: list[str], block: int) -> bool:
    """l2.check_authority for `account`/`role` with the given STM signer keys, as of
    `block`. Keys are converted to the stored 33-byte form via hive.l2_pubkey_to_bytea."""
    return session.execute(
        text("""
            SELECT l2.check_authority(
                :acct, CAST(:role AS l2.authority_role),
                (SELECT COALESCE(array_agg(hive.l2_pubkey_to_bytea(k)), '{}')
                 FROM unnest(CAST(:keys AS text[])) AS k),
                :blk)
        """),
        {"acct": account, "role": role, "keys": list(stm_keys), "blk": block},
    ).scalar()
