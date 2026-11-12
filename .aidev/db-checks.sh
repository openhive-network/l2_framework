#!/usr/bin/env bash
# The step functions are called indirectly, through `run`.
# shellcheck disable=SC2317,SC2329
# Runs inside the HAF testnet image as the maintenance script of its entrypoint,
# after PostgreSQL is up (.aidev/run-checks.sh starts it):
#
#   L2_CHECK_OUT=<report dir> L2_CHECK_STEPS="install unit e2e" \
#     /home/hived/docker_entrypoint.sh --execute-maintenance-script=/work/.aidev/db-checks.sh
#
# One case per step is appended to $L2_CHECK_OUT/cases.tsv (see run-checks.sh); the
# pytest steps also write their own junit there. The harness (HAF's
# tests/integration/haf-local-tools) is baked into the image at /haf_src by
# .aidev/runtime/Dockerfile, as are poetry, rfc8785 and psycopg.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
src="$PWD"
out="${L2_CHECK_OUT:?L2_CHECK_OUT must name the report directory}"
cases="$out/cases.tsv"
export PATH="$HOME/.local/bin:$PATH"
harness=/haf_src/tests/integration/haf-local-tools
db_url="postgresql://haf_admin@127.0.0.1:5432/haf_block_log"
status=0

run() {  # name command...
    local name="$1"; shift
    local log="$out/$name.log" t0=$SECONDS rc=0
    echo "== $name" >&2
    "$@" > "$log" 2>&1 < /dev/null || rc=$?
    if [ "$rc" -eq 0 ]; then
        printf 'case\t%s\tpass\t%s\t\n' "$name" "$((SECONDS - t0))" >> "$cases"
    else
        status=1
        printf 'case\t%s\tfail\t%s\texit %s\t%s\n' "$name" "$((SECONDS - t0))" "$rc" "$log" >> "$cases"
    fi
}

step_install() {
    scripts/install_app.sh "--postgres-url=$db_url" || return 1
    [ "$(psql "$db_url" -tA -c "SELECT to_regprocedure('l2.genesis_keyauths()') IS NULL")" = t ] || {
        echo "fresh install created l2.genesis_keyauths()"; return 1; }
    # Plant the function pre-#8 installs carry; the reinstall below must drop it.
    psql "$db_url" -v ON_ERROR_STOP=on -c "SET ROLE l2_framework_owner;
        CREATE FUNCTION l2.genesis_keyauths() RETURNS SETOF hafd.key_type_c_int_to_enum
        LANGUAGE sql STABLE AS 'SELECT * FROM hive.get_genesis_keyauths()';" || return 1
    # The reinstall below must opt the context into early block processing again.
    psql "$db_url" -v ON_ERROR_STOP=on -c "SET ROLE l2_framework_owner;
        DO \$\$ BEGIN IF to_regproc('hive.app_context_set_early_block_processing') IS NOT NULL THEN
          PERFORM hive.app_context_set_early_block_processing(ARRAY['l2']::hive.contexts_group, FALSE);
        END IF; END \$\$;" || return 1
    # Reinstall over an installed framework (what a haf_api_node `up` does): it must
    # notice the context and skip, not fail.
    scripts/install_app.sh "--postgres-url=$db_url" > "$out/install-again.log" 2>&1 || {
        cat "$out/install-again.log"; echo "second install failed"; return 1; }
    grep -q 'already exists' "$out/install-again.log" || {
        cat "$out/install-again.log"; echo "second install did not report the existing context"; return 1; }
    [ "$(psql "$db_url" -tA -c "SELECT to_regprocedure('l2.genesis_keyauths()') IS NULL")" = t ] || {
        echo "reinstall left l2.genesis_keyauths() in place"; return 1; }
    [ "$(psql "$db_url" -tA -c "SELECT to_regproc('hive.app_context_set_early_block_processing') IS NULL
        OR (SELECT early_block_processing FROM hafd.contexts WHERE name = 'l2')")" = t ] || {
        echo "reinstall did not opt the l2 context into early block processing"; return 1; }
}

step_unit_authority() {
    psql "$db_url" -v ON_ERROR_STOP=on -f tests/authority/authority_test.sql
}

step_unit_early_block_processing() {
    psql "$db_url" -v ON_ERROR_STOP=on -f tests/authority/early_block_processing_test.sql
}

step_unit_register_app() {
    psql "$db_url" -v ON_ERROR_STOP=on -f tests/app_driver/register_app_test.sql
}

step_unit_process_blocks_stop() {
    "$src/tests/scripts/process_blocks_stop_test.sh" "$db_url"
}

step_unit_jcs() {
    cd "$harness" || return 1
    L2_TEST_DB_URL="$db_url" poetry run pytest -p no:cacheprovider -o addopts= \
        --junitxml="$out/unit-jcs.xml" "$src/tests/jcs/test_jcs_digest.py"
}

step_e2e() {
    # As scripts/run_e2e_test.sh: the test modules are staged into the harness's
    # applications dir (it provides the haf_node fixture); only ours are run.
    local apps=/haf_src/tests/integration/system/applications
    cp "$src"/tests/integration/*.py "$apps/" || return 1
    # The staged tests find this repository through L2_FRAMEWORK_DIR (their file
    # location would otherwise name the harness tree).
    export L2_FRAMEWORK_DIR="$src" \
        HIVED_PATH=/home/hived/bin/hived GET_DEV_KEY_PATH=/home/hived/bin/get_dev_key \
        CLI_WALLET_PATH=/home/hived/bin/cli_wallet BLOCK_LOG_UTIL_PATH=/home/hived/bin/block_log_util \
        COMPRESS_BLOCK_LOG_PATH=/home/hived/bin/compress_block_log DB_URL="$db_url"
    cd "$harness" || return 1
    poetry run pytest -p no:cacheprovider -o addopts= --junitxml="$out/e2e.xml" \
        "$apps/test_l2_notes.py" "$apps/test_authority_tracking.py" "$apps/test_verify_authority_oracle.py" \
        "$apps/test_register_app_custom_json_id.py" "$apps/test_l2_apply_signer_keys.py"
}

for s in ${L2_CHECK_STEPS:?L2_CHECK_STEPS must list the steps}; do
    case "$s" in
        install) run install step_install ;;
        unit) run unit-authority step_unit_authority; run unit-early-block-processing step_unit_early_block_processing
              run unit-register-app step_unit_register_app
              run unit-jcs step_unit_jcs
              run unit-process-blocks-stop step_unit_process_blocks_stop ;;
        e2e) run e2e step_e2e ;;
        *) echo "unknown step: $s" >&2; status=1 ;;
    esac
done
exit "$status"
