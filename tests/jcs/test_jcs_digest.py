"""JCS interop tests for hive.l2_transaction_digest.

Verifies the C canonicalizer (RFC-8785) bit-for-bit against the Python `rfc8785`
reference, plus the restricted numeric profile (integers only, within +-(2^53-1)).

Requires a database with the hive_fork_manager extension installed; point at it via
the L2_TEST_DB_URL env var (e.g. postgresql://haf_admin@localhost:5432/haf_block_log).

    pip install rfc8785 psycopg
    L2_TEST_DB_URL=... pytest tests/jcs/test_jcs_digest.py
"""
import hashlib
import os

import pytest

rfc8785 = pytest.importorskip("rfc8785")
psycopg = pytest.importorskip("psycopg")

CHAIN_ID = "beeab0de00000000000000000000000000000000000000000000000000000000"

# signed_fields fixtures (keys deliberately unordered; cover nesting, unicode,
# optional nonce, integers).
FIXTURES = [
    pytest.param({"app": "l2_notes", "version": 1, "expiration": "2026-06-22T12:00:00",
                  "operations": [{"method": "set",
                                  "params": {"account": "alice", "key": "k", "value": "v"}}]},
                 id="simple"),
    pytest.param({"version": 1, "operations": [], "app": "x",
                  "expiration": "2026-01-01T00:00:00"}, id="key_order"),
    pytest.param({"app": "x", "version": 2, "nonce": "e8459c74",
                  "expiration": "2026-01-01T00:00:00", "operations": []}, id="with_nonce"),
    pytest.param({"app": "x", "version": 1, "expiration": "2026-01-01T00:00:00",
                  "operations": [{"method": "set", "params": {"v": 'héllo é "q" \\b\n'}}]},
                 id="unicode"),
    pytest.param({"app": "x", "version": 1, "expiration": "2026-01-01T00:00:00",
                  "operations": [{"method": "a", "params": {"n": [1, 2, 3], "m": {"z": 1, "a": 2}}}]},
                 id="nested"),
    pytest.param({"app": "x", "version": 1, "expiration": "2026-01-01T00:00:00",
                  "operations": [], "big": "9223372036854775807"},  # large value carried as string
                 id="bigint_as_string"),
]


def reference_digest(obj: dict) -> str:
    return hashlib.sha256(bytes.fromhex(CHAIN_ID) + rfc8785.dumps(obj)).hexdigest()


@pytest.fixture(scope="module")
def conn():
    url = os.environ.get("L2_TEST_DB_URL")
    if not url:
        pytest.skip("set L2_TEST_DB_URL to a HAF database to run JCS interop tests")
    with psycopg.connect(url) as c:
        yield c


def db_digest(conn, obj_json: str) -> str:
    with conn.cursor() as cur:
        cur.execute("SELECT encode(hive.l2_transaction_digest(%s::jsonb, %s), 'hex')",
                    (obj_json, CHAIN_ID))
        return cur.fetchone()[0]


@pytest.mark.parametrize("obj", FIXTURES)
def test_digest_matches_rfc8785(conn, obj):
    import json
    assert db_digest(conn, json.dumps(obj)) == reference_digest(obj)


@pytest.mark.parametrize("bad", ['{"x": 1.5}',                       # float
                                 '{"x": 100000000000000001}',       # > 2^53
                                 '{"x": -9007199254740993}'])        # < -(2^53-1)
def test_disallowed_numbers_rejected(conn, bad):
    with pytest.raises(psycopg.Error):
        with conn.cursor() as cur:
            cur.execute("SELECT hive.l2_transaction_digest(%s::jsonb, %s)", (bad, CHAIN_ID))
    conn.rollback()
