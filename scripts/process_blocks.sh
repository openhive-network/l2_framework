#! /bin/bash
# Start l2_framework block processing (the main loop that keeps the temporal
# authority tables current). Run after install_app.sh.
set -e
set -o pipefail

SCRIPTPATH="$( cd -- "$(dirname "$0")" >/dev/null 2>&1 || exit 1; pwd -P )"
# shellcheck source=scripts/stop_forwarding.sh
. "$SCRIPTPATH/stop_forwarding.sh"

print_help () {
    echo "Usage: $0 [OPTION[=VALUE]]..."
    echo "  --host=VALUE          PostgreSQL host (default: haf)"
    echo "  --port=NUMBER         PostgreSQL port (default: 5432)"
    echo "  --postgres-url=URL    Full PostgreSQL URL (overrides host/port)"
    echo "  --schema=NAME         Context/schema name (default: l2)"
    echo "  --stop-at-block=NUM   Stop after this block (default: run indefinitely)"
    echo "  --help"
}

POSTGRES_USER=${POSTGRES_USER:-"l2_framework_owner"}
POSTGRES_HOST=${POSTGRES_HOST:-"haf"}
POSTGRES_PORT=${POSTGRES_PORT:-5432}
POSTGRES_URL=${POSTGRES_URL:-""}
L2_SCHEMA=${L2_SCHEMA:-"l2"}
BLOCK_LIMIT=${BLOCK_LIMIT:-null}

while [ $# -gt 0 ]; do
  case "$1" in
    --host=*)          POSTGRES_HOST="${1#*=}" ;;
    --port=*)          POSTGRES_PORT="${1#*=}" ;;
    --user=*)          POSTGRES_USER="${1#*=}" ;;
    --postgres-url=*)  POSTGRES_URL="${1#*=}" ;;
    --schema=*)        L2_SCHEMA="${1#*=}" ;;
    --stop-at-block=*) BLOCK_LIMIT="${1#*=}" ;;
    --help)            print_help; exit 0 ;;
    *) echo "ERROR: '$1' is not a valid option"; print_help; exit 1 ;;
  esac
  shift
done

if [ -n "${LOG_FILE:-}" ]; then
    # Also append all output to LOG_FILE (haf_api_node keeps it in the datadir).
    # tee -i ignores the SIGINT a terminal sends the whole group, so it drains to the
    # end; on exit, close our side of the pipe and give it a moment to finish so the
    # last lines ("Stopped on request.") reach the file before the container goes away.
    # The wait is bounded: a leftover child still holding the pipe must not delay a stop.
    exec > >(tee -i -a "$LOG_FILE") 2>&1
    _log_tee_pid=$!
    _drain_log_tee() {
        exec >&- 2>&-
        for _ in $(seq 20); do
            kill -0 "$_log_tee_pid" 2>/dev/null || return 0
            sleep 0.1
        done
    }
    trap _drain_log_tee EXIT
fi

POSTGRES_ACCESS=${POSTGRES_URL:-"postgresql://$POSTGRES_USER@$POSTGRES_HOST:$POSTGRES_PORT/haf_block_log?application_name=l2_framework_processing"}

echo "Starting l2_framework processing (schema=${L2_SCHEMA}, stop-at=${BLOCK_LIMIT})..."

# Record startup time so the container healthcheck can confirm the processor started.
date -uIseconds > /tmp/l2_framework_startup_time.txt

run_stoppable psql "$POSTGRES_ACCESS" -v ON_ERROR_STOP=on \
  -c "\timing" \
  -c "SET SEARCH_PATH TO ${L2_SCHEMA};" \
  -c "CALL main('${L2_SCHEMA}'::hive.context_name, ${BLOCK_LIMIT});"
