"""The recovered signer keys reach a three-argument l2_apply(op, block_num, signer_keys).

A minimal consumer `l2_signers` (its context name is its custom_json id) whose only
operation, `touch {account, tag}`, requires (account, posting); its three-argument
l2_apply records the signer_keys it receives per tag. Asserted:

  alice      one posting key            -> signer_keys = [alice]
  bob_12     bob's 2-of-2 posting, K1,K2 -> signer_keys = [K1, K2]
  bob_21     the same keys, K2,K1        -> signer_keys = [K2, K1] (signature order)
  forged     alice's op signed by mallory -> auth_failed, l2_apply never called

and every recorded array equals l2.recovered_keys over the on-chain transaction.
The two-argument path is covered by test_l2_notes.py (l2_notes keeps that form).
"""
from __future__ import annotations

import json
import subprocess
import tempfile
from typing import Any

import test_tools as tt
from schemas.operations.custom_json_operation import CustomJsonOperation
from sqlalchemy.sql import text

from haf_local_tools.haf_node.monolithic_workaround import apply_block_log_type_to_monolithic_workaround
from haf_local_tools.system.haf import connect_nodes

from l2_signing import build_signed_l2_tx, l2_op
from l2_test_support import advance_and_drive, install_framework, pubkey_to_bytea_hex, signer

APP = "l2_signers"

CONSUMER_SQL = f"""
CREATE SCHEMA {APP};
SET search_path TO {APP};
SELECT hive.app_create_context(_name => '{APP}', _schema => '{APP}', _is_forking => TRUE);
SELECT l2.setup_app_tables('{APP}');
CREATE TABLE {APP}.seen(tag TEXT PRIMARY KEY, signer_keys BYTEA[] NOT NULL);

CREATE FUNCTION {APP}.l2_op_authority(_op JSONB)
RETURNS TABLE(account TEXT, role TEXT, alt_group INT)
LANGUAGE sql STABLE AS $$ SELECT _op->'params'->>'account', 'posting'::TEXT, NULL::INT $$;

CREATE FUNCTION {APP}.l2_apply(_op JSONB, _block_num INT, _signer_keys BYTEA[])
RETURNS VOID LANGUAGE sql AS $$
  INSERT INTO {APP}.seen(tag, signer_keys) VALUES (_op->'params'->>'tag', _signer_keys)
$$;

SELECT hive.create_custom_json_type_index(ARRAY['{APP}']);
SELECT l2.register_app('{APP}'::hive.context_name, ARRAY['l2']::hive.context_name[]);
"""


def _psql_file(url: str, sql: str) -> None:
    """Run `sql` through psql -f: autocommit per statement, which l2.app_main needs."""
    with tempfile.NamedTemporaryFile("w", suffix=".sql", delete=False) as f:
        f.write(sql)
        path = f.name
    subprocess.run(["psql", url, "-v", "ON_ERROR_STOP=on", "-f", path], check=True)


def seen_keys_hex(session: Any) -> dict[str, list[str]]:
    rows = session.execute(text(
        f"SELECT tag, ARRAY(SELECT encode(k, 'hex') FROM unnest(signer_keys) WITH ORDINALITY AS u(k, n) ORDER BY n) "
        f"FROM {APP}.seen")).fetchall()
    return {tag: list(keys) for tag, keys in rows}


def recovered_keys_hex(session: Any) -> dict[str, list[str]]:
    """l2.recovered_keys over each on-chain L2 transaction, keyed by its op's tag."""
    rows = session.execute(text(f"""
        SELECT (ov.body_value->>'json')::jsonb->'operations'->0->'params'->>'tag',
               ARRAY(SELECT encode(k, 'hex')
                     FROM unnest(l2.recovered_keys(e.signed_fields, e.signatures)) WITH ORDINALITY AS u(k, n)
                     ORDER BY n)
        FROM {APP}.operations_view ov
        CROSS JOIN LATERAL l2.parse_envelope((ov.body_value->>'json')::jsonb, '{APP}') e
        WHERE ov.body_value->>'id' = '{APP}'""")).fetchall()
    return {tag: list(keys) for tag, keys in rows}


def test_l2_apply_receives_signer_keys(haf_node: Any) -> None:
    init_node = tt.InitNode()
    apply_block_log_type_to_monolithic_workaround(init_node)
    init_node.run()
    connect_nodes(init_node, haf_node)
    haf_node.run(wait_for_live=True)
    session = haf_node.session
    url = haf_node.database_url

    install_framework(haf_node)
    _psql_file(url, CONSUMER_SQL)

    wallet = tt.Wallet(attach_to=init_node)
    sign = signer(wallet)
    alice, mallory = tt.Account("alice"), tt.Account("mallory")
    bob1, bob2 = tt.Account("bob", secret="k1"), tt.Account("bob", secret="k2")
    for acct in (alice, mallory, bob1):
        k = acct.public_key
        wallet.api.create_account_with_keys("initminer", acct.name, "{}", k, k, k, k)
    wallet.api.transfer_to_vesting("initminer", "bob", tt.Asset.Test(10))
    for acct in (alice, mallory, bob1, bob2):
        wallet.api.import_key(acct.private_key)
    # bob's posting authority: 2-of-2 over K1, K2
    wallet.api.update_account_auth_key("bob", "posting", bob2.public_key, 1)
    wallet.api.update_account_auth_threshold("bob", "posting", 2)

    head_time = tt.Time.parse(init_node.api.database.get_dynamic_global_properties().time)
    expiration = tt.Time.serialize(head_time + tt.Time.minutes(30),
                                   format_=tt.TimeFormats.DEFAULT_FORMAT_WITH_MILLIS)[:19]

    def broadcast(account: str, tag: str, keys: list[str]) -> None:
        tx = build_signed_l2_tx(session, sign, APP, [l2_op("touch", account=account, tag=tag)],
                                expiration, keys)
        op = CustomJsonOperation(required_auths=[], required_posting_auths=["initminer"], id_=APP,
                                 json_=json.dumps(tx))
        wallet.send([op], broadcast=True, blocking=True)

    broadcast("alice", "alice", [alice.public_key])
    broadcast("bob", "bob_12", [bob1.public_key, bob2.public_key])
    broadcast("bob", "bob_21", [bob2.public_key, bob1.public_key])
    broadcast("alice", "forged", [mallory.public_key])

    head = advance_and_drive(init_node, haf_node)
    _psql_file(url, f"SET search_path TO {APP}, hive, hafd, public;\n"
                    f"CALL l2.app_main('{APP}'::hive.context_name, {head});\n")

    k = lambda acct: pubkey_to_bytea_hex(session, acct.public_key)
    seen = seen_keys_hex(session)
    assert seen == {
        "alice": [k(alice)],
        "bob_12": [k(bob1), k(bob2)],
        "bob_21": [k(bob2), k(bob1)],
    }
    recovered = recovered_keys_hex(session)
    assert {tag: recovered[tag] for tag in seen} == seen

    statuses = dict(session.execute(text(f"""
        SELECT (ov.body_value->>'json')::jsonb->'operations'->0->'params'->>'tag', r.status
        FROM {APP}.l2_receipts r JOIN {APP}.operations_view ov ON ov.id = r.l1_op_id""")).fetchall())
    assert statuses == {"alice": "applied", "bob_12": "applied", "bob_21": "applied",
                        "forged": "auth_failed"}
