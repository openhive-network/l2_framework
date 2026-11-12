#! /bin/bash
# Install the l2_framework HAF app into a database already running a HAF instance.
# Mirrors the proxy_whitelist / reputation_tracker install convention: create the
# app roles, then install the schema (context + temporal authority tables + tracking
# + verifier + framework helpers) owned by l2_framework_owner.
set -e
set -o pipefail

SCRIPTPATH="$( cd -- "$(dirname "$0")" >/dev/null 2>&1 || exit 1; pwd -P )"
SRCPATH="${SCRIPTPATH}/.."
# shellcheck source=scripts/stop_forwarding.sh
. "$SCRIPTPATH/stop_forwarding.sh"

print_help () {
    echo "Usage: $0 [OPTION[=VALUE]]..."
    echo "  --host=VALUE              PostgreSQL host (default: haf)"
    echo "  --port=NUMBER             PostgreSQL port (default: 5432)"
    echo "  --postgres-url=URL        Full PostgreSQL URL (overrides host/port)"
    echo "  --schema=NAME             Install schema / context name (default: l2)"
    echo "  --is_forking=TRUE/FALSE   Whether the app context is forking (default: true)"
    echo "  --help"
}

POSTGRES_USER=${POSTGRES_USER:-"haf_admin"}
POSTGRES_HOST=${POSTGRES_HOST:-"haf"}
POSTGRES_PORT=${POSTGRES_PORT:-5432}
POSTGRES_URL=${POSTGRES_URL:-""}
L2_SCHEMA=${L2_SCHEMA:-"l2"}
IS_FORKING=${IS_FORKING:-"true"}
POSTGRES_APP_NAME=l2_framework_install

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

POSTGRES_ACCESS=${POSTGRES_URL:-"postgresql://$POSTGRES_USER@$POSTGRES_HOST:$POSTGRES_PORT/haf_block_log?application_name=${POSTGRES_APP_NAME}"}

apply() { # $1 = sql file path relative to repo root; installed as l2_framework_owner
  run_stoppable psql "$POSTGRES_ACCESS" -v ON_ERROR_STOP=on \
    -c "SET ROLE l2_framework_owner; SET custom.is_forking = '$IS_FORKING'; SET SEARCH_PATH TO ${L2_SCHEMA};" \
    -f "$SRCPATH/$1"
}

echo "Installing l2_framework into schema/context '${L2_SCHEMA}'..."

# Roles first (idempotent), then a schema owned by the app owner. Create the schema
# as the connecting (admin) role with AUTHORIZATION so we don't require the owner to
# hold database-level CREATE (a production HAF grants that to app owners, but a bare
# HafNode test database does not); the owner still ends up owning the schema, so the
# app SQL below (run via SET ROLE) can create its objects inside it.
run_stoppable psql "$POSTGRES_ACCESS" -v ON_ERROR_STOP=on -f "$SRCPATH/db/builtin_roles.sql"
run_stoppable psql "$POSTGRES_ACCESS" -v ON_ERROR_STOP=on \
  -c "CREATE SCHEMA IF NOT EXISTS ${L2_SCHEMA} AUTHORIZATION l2_framework_owner;"

# Order matters: app (context + tables + main loop) first, then the pieces it calls.
# framework_helpers references the hive.l2_* C functions only inside function bodies,
# so it installs cleanly even on a HAF without them (verification just can't run until
# a HAF built with the l2_framework crypto functions is deployed).
apply db/l2_framework_app.sql
apply db/authority_tracking.sql
apply db/authority_verifier.sql
# resolver_registry redefines resolve_authority to dispatch by DID method to a
# registered resolver (lite accounts, ...); it must come AFTER authority_verifier
# (which defines the base resolve_authority + check_authority it overrides/reuses).
apply db/resolver_registry.sql
apply db/framework_helpers.sql
apply db/multipart.sql
apply db/app_driver.sql

# Register the framework app itself with the HAF application registry (haf#341): its
# per-range procedure keeps the temporal authority tables current, so a generic
# block-processing driver can move it (`haf_app_driver.py --app ${L2_SCHEMA}`).
run_stoppable psql "$POSTGRES_ACCESS" -v ON_ERROR_STOP=on \
  -c "SET ROLE l2_framework_owner; SET SEARCH_PATH TO ${L2_SCHEMA}; SELECT l2.register_app('${L2_SCHEMA}'::hive.context_name, ARRAY[]::hive.context_name[], '${L2_SCHEMA}.process_blocks');"

# Let the read-only user see the app's objects (forward-compat for a future API).
run_stoppable psql "$POSTGRES_ACCESS" -v ON_ERROR_STOP=on \
  -c "SET ROLE l2_framework_owner; GRANT USAGE ON SCHEMA ${L2_SCHEMA} TO l2_framework_user;"
run_stoppable psql "$POSTGRES_ACCESS" -v ON_ERROR_STOP=on \
  -c "SET ROLE l2_framework_owner; GRANT SELECT ON ALL TABLES IN SCHEMA ${L2_SCHEMA} TO l2_framework_user;"

echo "l2_framework installed."
