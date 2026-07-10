#!/usr/bin/env bash
# Stop only the proxy and warden started by deploy/read-only-up.sh.
#
# This teardown never invokes the Development local-stack helper, never touches
# PostgreSQL data, and never recursively removes a caller-selected path.

set -Eeuo pipefail
IFS=$'\n\t'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
STATE_DIR="${PGB_READ_ONLY_STATE_DIR:-${TMPDIR:-/tmp}/pg_brakes-read-only}"
STATE_MARKER="$STATE_DIR/.pg_brakes-read-only-state"

log() { printf '[read-only-down] %s\n' "$*" >&2; }
die() { printf '[read-only-down] ERROR: %s\n' "$*" >&2; exit 1; }

case "$STATE_DIR" in
  ""|"/"|*'/../'*|*'/..') die "unsafe PGB_READ_ONLY_STATE_DIR" ;;
  /*) : ;;
  *) die "PGB_READ_ONLY_STATE_DIR must be an absolute path" ;;
esac
[ ! -L "$STATE_DIR" ] || die "PGB_READ_ONLY_STATE_DIR must not be a symlink"
[ -d "$STATE_DIR" ] || die "state directory does not exist: $STATE_DIR"
[ ! -L "$STATE_MARKER" ] || die "state marker must not be a symlink"
[ "$(cat "$STATE_MARKER" 2>/dev/null || true)" = "pg_brakes-read-only-v1" ] \
  || die "refusing an unmarked or foreign state directory"

process_is_expected() {
  local pid="$1" name="$2" command expected
  command="$(ps -o command= -p "$pid" 2>/dev/null || true)"
  expected="$REPO_ROOT/target/debug/pgb-$name"
  case "$command" in
    "$expected"|"$expected "*) return 0 ;;
    *) return 1 ;;
  esac
}

stop_tracked() {
  local name="$1" pid_file="$STATE_DIR/$1.pid" pid
  [ -e "$pid_file" ] || { log "$name: no tracked PID"; return 0; }
  [ ! -L "$pid_file" ] || die "$pid_file must not be a symlink"
  pid="$(cat "$pid_file" 2>/dev/null || true)"
  case "$pid" in
    ''|*[!0-9]*) die "$pid_file does not contain a valid PID" ;;
  esac
  if ! kill -0 "$pid" 2>/dev/null; then
    log "$name: tracked PID $pid is no longer running"
    rm -f "$pid_file"
    return 0
  fi
  process_is_expected "$pid" "$name" \
    || die "PID $pid does not match the expected $name executable; refusing to signal it"

  log "stopping $name (PID $pid)"
  kill -TERM "$pid"
  for _ in $(seq 1 50); do
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.1
  done
  if kill -0 "$pid" 2>/dev/null; then
    process_is_expected "$pid" "$name" \
      || die "PID $pid changed identity while stopping; refusing SIGKILL"
    kill -KILL "$pid"
  fi
  rm -f "$pid_file"
}

stop_tracked warden
stop_tracked proxy
WARDEN_READY_FILE="$STATE_DIR/warden.ready"
if [ -e "$WARDEN_READY_FILE" ]; then
  [ ! -L "$WARDEN_READY_FILE" ] || die "warden readiness marker must not be a symlink"
  [ -f "$WARDEN_READY_FILE" ] || die "warden readiness marker must be a regular file"
  rm -f "$WARDEN_READY_FILE"
fi
log "read-only runtime stopped; logs retained in $STATE_DIR"
