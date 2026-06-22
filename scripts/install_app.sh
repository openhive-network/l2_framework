#! /bin/bash
# Install the l2_framework HAF app into a database already running a HAF instance.
set -e
set -o pipefail

SCRIPTPATH="$( cd -- "$(dirname "$0")" >/dev/null 2>&1 || exit 1; pwd -P )"
SRCPATH="${SCRIPTPATH}/.."

print_help () {
    echo "Usage: $0 [OPTION[=VALUE]]..."
    echo "  --host=VALUE              PostgreSQL host (default: localhost)"
    echo "  --port=NUMBER             PostgreSQL port (default: 5432)"
    echo "  --postgres-url=URL        Full PostgreSQL URL (overrides host/port)"
    echo "  --schema=NAME             Install schema / context name (default: l2)"
    echo "  --is_forking=TRUE/FALSE   Whether the app context is forking (default: true)"
    echo "  --help"
}

POSTGRES_USER=${POSTGRES_USER:-"haf_admin"}
POSTGRES_HOST=${POSTGRES_HOST:-"localhost"}
POSTGRES_PORT=${POSTGRES_PORT:-5432}
POSTGRES_URL=${POSTGRES_URL:-""}
L2_SCHEMA=${L2_SCHEMA:-"l2"}
IS_FORKING=${IS_FORKING:-"true"}

while [ $# -gt 0 ]; do
  case "$1" in
    --host=*)         POSTGRES_HOST="${1#*=}" ;;
    --port=*)         POSTGRES_PORT="${1#*=}" ;;
    --postgres-url=*) POSTGRES_URL="${1#*=}" ;;
    --schema=*)       L2_SCHEMA="${1#*=}" ;;
    --is_forking=*)   IS_FORKING="${1#*=}" ;;
    --help)           print_help; exit 0 ;;
    *) echo "ERROR: '$1' is not a valid option"; print_help; exit 1 ;;
  esac
  shift
done

POSTGRES_ACCESS=${POSTGRES_URL:-"postgresql://$POSTGRES_USER@$POSTGRES_HOST:$POSTGRES_PORT/haf_block_log?application_name=l2_framework_install"}

apply() { # $1 = sql file path relative to repo root
  psql "$POSTGRES_ACCESS" -v ON_ERROR_STOP=on \
    -c "SET custom.is_forking = '$IS_FORKING'; SET SEARCH_PATH TO ${L2_SCHEMA};" \
    -f "$SRCPATH/$1"
}

echo "Installing l2_framework into schema/context '${L2_SCHEMA}'..."
psql "$POSTGRES_ACCESS" -v ON_ERROR_STOP=on -c "CREATE SCHEMA IF NOT EXISTS ${L2_SCHEMA};"

# Order matters: app (context + tables + main loop) first, then the pieces it calls.
apply db/l2_framework_app.sql
apply db/authority_tracking.sql
apply db/authority_verifier.sql
# Future (added by later milestones): db/l2_framework.sql (envelope/dedup/receipts helpers)

echo "l2_framework installed."
