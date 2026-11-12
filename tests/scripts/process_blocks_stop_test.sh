#!/usr/bin/env bash
# scripts/process_blocks.sh stops promptly and cleanly on SIGTERM, and still fails
# when psql fails on its own.
#
#   tests/scripts/process_blocks_stop_test.sh <postgres url of an installed l2_framework>
#
# The script is signalled directly rather than through `docker stop`: outside a
# container bash is not PID 1 and dies on SIGTERM by default, leaving psql (and its
# l2_framework_processing session) running, so the session check below is what
# tells a forwarded stop from an orphaned psql.
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 1

admin_url="${1:?usage: $0 <postgres url>}"
app_name=l2_framework_processing
processor_url="postgresql://l2_framework_owner@127.0.0.1:5432/haf_block_log?application_name=$app_name"
log="${TMPDIR:-/tmp}/process_blocks_stop_test.$$.log"
fail() { echo "FAIL: $*"; echo "--- process_blocks.sh output"; cat "$log"; exit 1; }

sessions() {
    psql "$admin_url" -tA -c "SELECT count(*) FROM pg_stat_activity WHERE application_name = '$app_name'"
}

scripts/process_blocks.sh "--postgres-url=$processor_url" > "$log" 2>&1 &
pid=$!

for _ in $(seq 240); do
    grep -q 'Waiting for next block' "$log" && break
    kill -0 "$pid" 2>/dev/null || fail "process_blocks.sh exited before waiting for a block"
    sleep 0.5
done
grep -q 'Waiting for next block' "$log" || { kill -KILL "$pid"; fail "never reached 'Waiting for next block'"; }
[ "$(sessions)" -eq 1 ] || fail "expected one $app_name session while processing"

t0=$SECONDS
kill -TERM "$pid"
rc=0
wait "$pid" || rc=$?
elapsed=$((SECONDS - t0))
echo "SIGTERM: exit $rc after ${elapsed}s"
[ "$rc" -eq 0 ] || fail "a requested stop exited $rc, expected 0"
[ "$elapsed" -lt 10 ] || fail "stopping took ${elapsed}s"

for _ in $(seq 20); do
    [ "$(sessions)" -eq 0 ] && break
    sleep 0.25
done
[ "$(sessions)" -eq 0 ] || fail "the $app_name session outlived the stop"

# psql failing on its own (database unreachable) must still fail the script.
rc=0
scripts/process_blocks.sh "--postgres-url=postgresql://l2_framework_owner@127.0.0.1:1/haf_block_log" > "$log" 2>&1 || rc=$?
echo "unreachable database: exit $rc"
[ "$rc" -ne 0 ] || fail "process_blocks.sh exited 0 although psql failed"

rm -f "$log"
echo "PASS"
