#!/bin/bash
# Run the l2_framework L2-transaction end-to-end test (tests/integration/test_l2_notes.py)
# under the HAF test-tools harness, inside a testnet HAF container.
#
# Requirements:
#   - A *testnet* HAF image that contains the l2_framework crypto C functions
#     (hive.l2_transaction_digest / l2_pubkey_to_bytea): the HAF develop testnet
#     image (registry.gitlab.syncad.com/hive/haf/testnet:<commit>), or one built with
#       POSTGRES_VERSION=17 haf/scripts/ci-helpers/build_instance.sh <tag> <haf_src> \
#         <registry> --network-type=testnet
#   - The HAF source tree (for the test-tools harness in
#     tests/integration/haf-local-tools); pass its path in HAF_SRC_DIR.
#
# Env:
#   HAF_TESTNET_IMAGE  (required) testnet HAF image with the l2 crypto functions
#   HAF_SRC_DIR        (required) path to a HAF checkout (provides haf-local-tools)
#   L2_FRAMEWORK_DIR   (default: repo root of this script)
#   KEEP_CONTAINER     (optional) if set, don't remove the container on exit
set -euo pipefail

SCRIPTPATH="$( cd -- "$(dirname "$0")" >/dev/null 2>&1 ; pwd -P )"
L2_FRAMEWORK_DIR="${L2_FRAMEWORK_DIR:-$(cd "${SCRIPTPATH}/.." && pwd)}"
: "${HAF_TESTNET_IMAGE:?set HAF_TESTNET_IMAGE to a testnet HAF image with the l2 crypto functions}"
: "${HAF_SRC_DIR:?set HAF_SRC_DIR to a HAF checkout (for tests/integration/haf-local-tools)}"

CONTAINER="${CONTAINER_NAME:-l2-e2e-$$}"

cleanup() { [ -n "${KEEP_CONTAINER:-}" ] || docker rm -f "$CONTAINER" >/dev/null 2>&1 || true; }
trap cleanup EXIT

echo "Starting testnet HAF container ($HAF_TESTNET_IMAGE) as $CONTAINER ..."
docker run -d --name "$CONTAINER" \
  -e L2_FRAMEWORK_DIR=/l2_framework \
  -v "${HAF_SRC_DIR}:/haf_src:rw" \
  -v "${L2_FRAMEWORK_DIR}:/l2_framework:ro" \
  "$HAF_TESTNET_IMAGE" --skip-hived >/dev/null

echo "Waiting for PostgreSQL ..."
for _ in $(seq 1 30); do
  if docker exec "$CONTAINER" pg_isready -h 127.0.0.1 -p 5432 >/dev/null 2>&1; then break; fi
  sleep 2
done

echo "Preparing the container (git, pg_hba trust for local TCP) ..."
docker exec -u 0 "$CONTAINER" bash -lc '
  set -e
  command -v git >/dev/null 2>&1 || { apt-get update -qq && apt-get install -y -qq git >/dev/null; }
  HBA=$(su postgres -c "psql -tAc \"SHOW hba_file\"")
  grep -q "127.0.0.1/32 trust" "$HBA" || { echo "host all all 127.0.0.1/32 trust" >> "$HBA"; echo "host all all ::1/128 trust" >> "$HBA"; }
  su postgres -c "psql -tAc \"SELECT pg_reload_conf()\"" >/dev/null
'

echo "Installing the test-tools (poetry) environment ..."
docker exec "$CONTAINER" bash -lc '
  set -e
  export PATH="$HOME/.local/bin:$PATH"
  python3.14 -m pip install -q --break-system-packages pipx==1.19.2   # PEP 668: Debian-managed Python in the HAF image; throwaway container
  python3.14 -m pipx install poetry==2.1.3 >/dev/null
  cd /haf_src/tests/integration/haf-local-tools && poetry install
  poetry run pip install -q rfc8785   # RFC-8785 reference, used by the test splitter
'

echo "Staging the tests ..."
# Copy all l2_framework integration test modules + helpers into the harness dir (it
# provides the haf_node fixture). Only our test_*.py files are run, not HAF's own.
docker exec "$CONTAINER" bash -lc '
  cp /l2_framework/tests/integration/*.py /haf_src/tests/integration/system/applications/
'

echo "Running pytest ..."
docker exec "$CONTAINER" bash -lc '
  export PATH="$HOME/.local/bin:$PATH"
  export HIVED_PATH=/home/hived/bin/hived GET_DEV_KEY_PATH=/home/hived/bin/get_dev_key CLI_WALLET_PATH=/home/hived/bin/cli_wallet
  export BLOCK_LOG_UTIL_PATH=/home/hived/bin/block_log_util COMPRESS_BLOCK_LOG_PATH=/home/hived/bin/compress_block_log
  export DB_URL=postgresql://haf_admin@127.0.0.1:5432/haf_block_log
  APPS=/haf_src/tests/integration/system/applications
  cd /haf_src/tests/integration/haf-local-tools
  poetry run pytest -p no:cacheprovider -o addopts= \
    --junitxml=/tmp/l2_e2e_report.xml \
    "$APPS/test_l2_notes.py" "$APPS/test_authority_tracking.py" "$APPS/test_verify_authority_oracle.py" \
    "$APPS/test_register_app_custom_json_id.py" "$APPS/test_l2_apply_signer_keys.py"
'

docker cp "$CONTAINER:/tmp/l2_e2e_report.xml" "${L2_FRAMEWORK_DIR}/l2_e2e_report.xml" 2>/dev/null || true
echo "E2E tests passed."
