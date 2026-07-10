#!/usr/bin/env bash
# Launch the Production Read posture for production evaluation from an
# operator-supplied environment. The repository does not itself confer
# production support: deployment topology and external audit retention remain
# operator evidence.
#
# This launcher deliberately does not provision PostgreSQL and never starts
# pgb-applyd. It validates the configured deployment with `pgb-cli doctor`,
# starts the read proxy + warden, and prints the MCP command whose catalog omits
# every write tool. Database/network/cloud prerequisites remain the operator's
# infrastructure responsibility; doctor must establish the evidence it can see.

set -Eeuo pipefail
IFS=$'\n\t'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
STATE_DIR="${PGB_READ_ONLY_STATE_DIR:-${TMPDIR:-/tmp}/pg_brakes-read-only}"
STATE_MARKER="$STATE_DIR/.pg_brakes-read-only-state"
DO_BUILD=1
PGB_PROXY_LISTEN="${PGB_PROXY_LISTEN:-127.0.0.1:6432}"
export PGB_PROXY_LISTEN

if [ "${1:-}" = "--no-build" ]; then
  DO_BUILD=0
elif [ -n "${1:-}" ]; then
  printf 'usage: %s [--no-build]\n' "$0" >&2
  exit 2
fi

log() { printf '[read-only-up] %s\n' "$*" >&2; }
die() { printf '[read-only-up] ERROR: %s\n' "$*" >&2; exit 1; }
require_env() {
  local key="$1"
  [ -n "${!key:-}" ] || die "$key is required"
}

for key in \
  PGB_POLICY_PATH PGB_DOCTOR_ROLE PGB_DOCTOR_PASSWORD \
  PGB_PROXY_TLS_CERT PGB_PROXY_TLS_KEY PGB_PROXY_TLS_CA \
  PGB_PROXY_TLS_SERVER_NAME PGB_PROXY_SOURCE_CIDR \
  PGB_AGENT_USER PGB_AGENT_PASSWORD PGB_PROXY_PASSWORD PGB_PROXY_DB PGB_PROXY_USER \
  PGB_BACKEND_PASSWORD \
  PGB_BACKEND_TLS_CA PGB_BACKEND_TLS_SERVER_NAME \
  PGB_META_DSN PGB_AUDIT_SIGNING_KEY PGB_ANCHOR_PATH \
  PGB_WARDEN_ADMIN_PASSWORD PGB_AUDIT_WRITER_PASSWORD \
  PGB_MCP_META_READER_DSN; do
  require_env "$key"
done

# Production Read must observe the exact replica selected by policy. Refuse
# even an empty endpoint override instead of silently forwarding a second source
# of truth into the warden process.
for key in PGB_WARDEN_HOST PGB_WARDEN_PORT PGB_WARDEN_DB \
  PGB_DEV_ALLOW_WARDEN_TARGET_OVERRIDE; do
  if printenv "$key" >/dev/null 2>&1; then
    die "$key is not supported by the Production Read launcher; configure replica.target in policy.yaml"
  fi
done

[ "${PGB_PROXY_REQUIRE_TLS:-true}" != "false" ] \
  || die "production-read refuses PGB_PROXY_REQUIRE_TLS=false"
[ "$PGB_AGENT_USER" = "$PGB_PROXY_USER" ] \
  || die "PGB_AGENT_USER and PGB_PROXY_USER must name the same proxy identity"
[ "$PGB_AGENT_PASSWORD" = "$PGB_PROXY_PASSWORD" ] \
  || die "PGB_AGENT_PASSWORD and PGB_PROXY_PASSWORD must describe the same SCRAM secret"
case "$STATE_DIR" in
  ""|"/"|*'/../'*|*'/..') die "unsafe PGB_READ_ONLY_STATE_DIR" ;;
  /*) : ;;
  *) die "PGB_READ_ONLY_STATE_DIR must be an absolute path" ;;
esac
command -v pgbench >/dev/null \
  || die "pgbench is required for authenticated extended-protocol TLS readiness"

if [ "$DO_BUILD" = "1" ]; then
  log "building read-posture binaries"
  (cd "$REPO_ROOT" && cargo build --locked \
    -p pgb-proxy -p pgb-warden -p pgb-cli -p pgb-mcp)
fi

PROXY_BIN="$REPO_ROOT/target/debug/pgb-proxy"
WARDEN_BIN="$REPO_ROOT/target/debug/pgb-warden"
CLI_BIN="$REPO_ROOT/target/debug/pgb-cli"
MCP_BIN="$REPO_ROOT/target/debug/pgb-mcp"
for binary in "$PROXY_BIN" "$WARDEN_BIN" "$CLI_BIN" "$MCP_BIN"; do
  [ -x "$binary" ] || die "missing executable $binary"
done

log "running fail-closed deployment doctor"
COMMON_ENV=("PATH=$PATH" "HOME=${HOME:-/}")
DOCTOR_ENV=(
  "${COMMON_ENV[@]}"
  "PGB_POLICY_PATH=$PGB_POLICY_PATH"
  "PGB_DOCTOR_PASSWORD=$PGB_DOCTOR_PASSWORD"
  "PGB_DOCTOR_ROLE=$PGB_DOCTOR_ROLE"
  "PGB_BACKEND_PASSWORD=$PGB_BACKEND_PASSWORD"
  "PGB_META_DSN=$PGB_META_DSN"
  "PGB_MCP_META_READER_DSN=$PGB_MCP_META_READER_DSN"
  "PGB_AUDIT_SIGNING_KEY=$PGB_AUDIT_SIGNING_KEY"
  "PGB_ANCHOR_PATH=$PGB_ANCHOR_PATH"
  "PGB_PROXY_SOURCE_CIDR=$PGB_PROXY_SOURCE_CIDR"
)
for key in PGB_BACKEND_HOST PGB_BACKEND_PORT PGB_BACKEND_DB PGB_PROXY_BACKEND_ROLE \
  PGB_REPLICA_PASSWORD PGB_AGENT_ROLE PGB_APP_SCHEMA \
  PGB_REPLICA_DOCTOR_PASSWORD PGB_PG_ROOT_CERT PGSSLROOTCERT; do
  [ -z "${!key:-}" ] || DOCTOR_ENV+=("$key=${!key}")
done
DOCTOR_REPORT="$(env -i "${DOCTOR_ENV[@]}" "$CLI_BIN" doctor 2>&1)" || {
  printf '%s\n' "$DOCTOR_REPORT" >&2
  die "doctor did not establish the production-evaluation prerequisites"
}
printf '%s\n' "$DOCTOR_REPORT" >&2
printf '%s\n' "$DOCTOR_REPORT" | grep -q 'posture: ProductionRead' \
  || die "policy posture is not production-read"

if [ -L "$STATE_DIR" ]; then
  die "PGB_READ_ONLY_STATE_DIR must not be a symlink"
fi
if [ -e "$STATE_DIR" ] && [ ! -d "$STATE_DIR" ]; then
  die "PGB_READ_ONLY_STATE_DIR exists but is not a directory"
fi
mkdir -p "$STATE_DIR"
chmod 0700 "$STATE_DIR"
shopt -s nullglob dotglob
state_entries=("$STATE_DIR"/*)
shopt -u nullglob dotglob
if [ -e "$STATE_MARKER" ]; then
  [ ! -L "$STATE_MARKER" ] || die "state marker must not be a symlink"
  [ "$(cat "$STATE_MARKER" 2>/dev/null || true)" = "pg_brakes-read-only-v1" ] \
    || die "state directory has an invalid ownership marker"
elif [ "${#state_entries[@]}" -ne 0 ]; then
  die "refusing to reuse a non-empty unmarked state directory"
else
  printf '%s\n' 'pg_brakes-read-only-v1' >"$STATE_MARKER"
  chmod 0600 "$STATE_MARKER"
fi

for name in proxy warden; do
  pid_file="$STATE_DIR/$name.pid"
  if [ -e "$pid_file" ]; then
    [ ! -L "$pid_file" ] || die "$pid_file must not be a symlink"
    pid="$(cat "$pid_file" 2>/dev/null || true)"
    case "$pid" in
      ''|*[!0-9]*) die "$pid_file does not contain a valid PID" ;;
    esac
    if kill -0 "$pid" 2>/dev/null; then
      die "$name already has a live tracked PID $pid; run deploy/read-only-down.sh first"
    fi
    rm -f "$pid_file"
  fi
done
WARDEN_READY_FILE="$STATE_DIR/warden.ready"
for output in proxy.log warden.log readiness.log warden.ready; do
  [ ! -L "$STATE_DIR/$output" ] || die "$STATE_DIR/$output must not be a symlink"
done
rm -f "$WARDEN_READY_FILE"

cleanup_failed_start() {
  [ -z "${WARDEN_PID:-}" ] || kill "$WARDEN_PID" 2>/dev/null || true
  [ -z "${PROXY_PID:-}" ] || kill "$PROXY_PID" 2>/dev/null || true
  [ -z "${WARDEN_PID:-}" ] || wait "$WARDEN_PID" 2>/dev/null || true
  [ -z "${PROXY_PID:-}" ] || wait "$PROXY_PID" 2>/dev/null || true
  rm -f "$STATE_DIR/warden.pid" "$STATE_DIR/proxy.pid" "$WARDEN_READY_FILE"
}
trap cleanup_failed_start EXIT

PROXY_LOG="$STATE_DIR/proxy.log"
PROXY_ENV=(
  "${COMMON_ENV[@]}"
  "PGB_POLICY_PATH=$PGB_POLICY_PATH"
  "PGB_PROXY_LISTEN=$PGB_PROXY_LISTEN"
  "PGB_PROXY_REQUIRE_TLS=true"
  "PGB_PROXY_TLS_CERT=$PGB_PROXY_TLS_CERT"
  "PGB_PROXY_TLS_KEY=$PGB_PROXY_TLS_KEY"
  "PGB_AGENT_USER=$PGB_AGENT_USER"
  "PGB_AGENT_PASSWORD=$PGB_AGENT_PASSWORD"
  "PGB_BACKEND_PASSWORD=$PGB_BACKEND_PASSWORD"
  "PGB_BACKEND_TLS_CA=$PGB_BACKEND_TLS_CA"
  "PGB_BACKEND_TLS_SERVER_NAME=$PGB_BACKEND_TLS_SERVER_NAME"
  "PGB_META_DSN=$PGB_META_DSN"
  "PGB_AUDIT_SIGNING_KEY=$PGB_AUDIT_SIGNING_KEY"
  "PGB_ANCHOR_PATH=$PGB_ANCHOR_PATH"
  "PGB_ANCHOR_ROLE=owner"
)
for key in PGB_REPLICA_PASSWORD PGB_POLICY_ROLE PGB_SEARCH_PATH \
  PGB_STATEMENT_TIMEOUT_MS PGB_CLIENT_FRAME_TIMEOUT_MS PGB_MAX_CONNECTIONS \
  PGB_ANCHOR_INTERVAL_MS PGB_PG_ROOT_CERT PGSSLROOTCERT; do
  [ -z "${!key:-}" ] || PROXY_ENV+=("$key=${!key}")
done
env -i "${PROXY_ENV[@]}" "$PROXY_BIN" >"$PROXY_LOG" 2>&1 &
PROXY_PID=$!
printf '%s' "$PROXY_PID" >"$STATE_DIR/proxy.pid"

WARDEN_LOG="$STATE_DIR/warden.log"
WARDEN_ENV=(
  "${COMMON_ENV[@]}"
  "PGB_POLICY_PATH=$PGB_POLICY_PATH"
  "PGB_WARDEN_ADMIN_PASSWORD=$PGB_WARDEN_ADMIN_PASSWORD"
  "PGB_AUDIT_WRITER_PASSWORD=$PGB_AUDIT_WRITER_PASSWORD"
  "PGB_META_DSN=$PGB_META_DSN"
  "PGB_WARDEN_READY_FILE=$WARDEN_READY_FILE"
)
for key in PGB_WARDEN_ADMIN_ROLE PGB_AUDIT_WRITER_ROLE PGB_PG_ROOT_CERT PGSSLROOTCERT; do
  [ -z "${!key:-}" ] || WARDEN_ENV+=("$key=${!key}")
done
env -i "${WARDEN_ENV[@]}" "$WARDEN_BIN" >"$WARDEN_LOG" 2>&1 &
WARDEN_PID=$!
printf '%s' "$WARDEN_PID" >"$STATE_DIR/warden.pid"

READINESS_LOG="$STATE_DIR/readiness.log"
READY=0
WARDEN_READY=0
READINESS_DEADLINE=$((SECONDS + 10))
while [ "$SECONDS" -lt "$READINESS_DEADLINE" ]; do
  kill -0 "$PROXY_PID" 2>/dev/null || {
    tail -40 "$PROXY_LOG" >&2
    die "proxy exited during startup"
  }
  kill -0 "$WARDEN_PID" 2>/dev/null || {
    tail -40 "$WARDEN_LOG" >&2
    die "warden exited during startup"
  }
  if [ -e "$WARDEN_READY_FILE" ]; then
    [ ! -L "$WARDEN_READY_FILE" ] || die "warden readiness marker became a symlink"
    [ -f "$WARDEN_READY_FILE" ] || die "warden readiness marker is not a regular file"
    READY_PID="$(cat "$WARDEN_READY_FILE" 2>/dev/null || true)"
    [ "$READY_PID" = "$WARDEN_PID" ] \
      || die "warden readiness marker does not match the tracked warden PID"
    WARDEN_READY=1
  fi
  PROXY_QUERY_READY=0
  if printf 'select 1;\n' | env -i \
      "${COMMON_ENV[@]}" \
      "PGHOST=$PGB_PROXY_TLS_SERVER_NAME" \
      "PGHOSTADDR=${PGB_PROXY_LISTEN%:*}" \
      "PGPORT=${PGB_PROXY_LISTEN##*:}" \
      "PGDATABASE=$PGB_PROXY_DB" \
      "PGUSER=$PGB_PROXY_USER" \
      "PGPASSWORD=$PGB_PROXY_PASSWORD" \
      "PGAPPNAME=pgb_readiness" \
      "PGSSLMODE=verify-full" \
      "PGSSLROOTCERT=$PGB_PROXY_TLS_CA" \
      "PGCONNECT_TIMEOUT=1" \
      pgbench --no-vacuum --protocol=extended --client=1 --transactions=1 \
        --file=- --report-per-command >"$READINESS_LOG" 2>&1; then
    PROXY_QUERY_READY=1
  fi
  if [ "$PROXY_QUERY_READY" = "1" ] && [ "$WARDEN_READY" = "1" ]; then
    READY=1
    break
  fi
  sleep 0.1
done

kill -0 "$PROXY_PID" 2>/dev/null || die "proxy is not running"
kill -0 "$WARDEN_PID" 2>/dev/null || die "warden is not running"
[ "$READY" = "1" ] || {
  tail -40 "$PROXY_LOG" >&2
  tail -40 "$WARDEN_LOG" >&2
  tail -20 "$READINESS_LOG" >&2
  die "proxy query and one successful warden tick did not both become ready within 10 seconds"
}
trap - EXIT

cat >&2 <<EOF

pg_brakes Production Read evaluation posture is running.

  proxy:  ${PGB_PROXY_LISTEN:-127.0.0.1:6432} (TLS required)
  warden: pid $WARDEN_PID
  state:  $STATE_DIR
  writes: disabled; pgb-applyd was not started

Connect an MCP client using this executable and environment:

  env -i PATH='$PATH' HOME='${HOME:-/}' \\
  PGB_POLICY_PATH='$PGB_POLICY_PATH' \\
  PGB_PROXY_HOST='$PGB_PROXY_TLS_SERVER_NAME' \\
  PGB_PROXY_PORT='${PGB_PROXY_LISTEN##*:}' \\
  PGB_PROXY_DB='$PGB_PROXY_DB' \\
  PGB_PROXY_USER='$PGB_PROXY_USER' \\
  PGB_PROXY_PASSWORD='$PGB_PROXY_PASSWORD' \\
  PGB_PROXY_REQUIRE_TLS=true \\
  PGB_PROXY_TLS_CA='$PGB_PROXY_TLS_CA' \\
  PGB_MCP_META_READER_DSN='$PGB_MCP_META_READER_DSN' \\
  PGB_PG_ROOT_CERT='${PGB_PG_ROOT_CERT:-}' \\
  PGSSLROOTCERT='${PGSSLROOTCERT:-}' \\
  '$MCP_BIN'

The MCP catalog contains read tools only. Keep PGB_APPLYD_SOCKET unset.
Stop with: PGB_READ_ONLY_STATE_DIR='$STATE_DIR' deploy/read-only-down.sh
EOF

log "production-read evaluation runtime ready"
