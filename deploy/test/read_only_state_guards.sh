#!/usr/bin/env bash
# Destructive-action guards for the Production Read launcher/teardown.

set -Eeuo pipefail
IFS=$'\n\t'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
DOWN="$REPO_ROOT/deploy/read-only-down.sh"
UP="$REPO_ROOT/deploy/read-only-up.sh"
SCRATCH="$(mktemp -d "${TMPDIR:-/tmp}/pgb-read-only-guards.XXXXXX")"
UNRELATED_PID=""

cleanup() {
  if [ -n "$UNRELATED_PID" ]; then
    kill "$UNRELATED_PID" 2>/dev/null || true
    wait "$UNRELATED_PID" 2>/dev/null || true
  fi
  rm -rf "$SCRATCH"
}
trap cleanup EXIT

expect_refusal() {
  local state="$1"
  if PGB_READ_ONLY_STATE_DIR="$state" "$DOWN" >/dev/null 2>&1; then
    printf 'expected teardown refusal for %s\n' "$state" >&2
    exit 1
  fi
}

UNMARKED="$SCRATCH/unmarked"
mkdir "$UNMARKED"
expect_refusal "$UNMARKED"

MARKED="$SCRATCH/marked"
mkdir "$MARKED"
printf '%s\n' 'pg_brakes-read-only-v1' >"$MARKED/.pg_brakes-read-only-state"
printf '%s\n' 'retain this evidence' >"$MARKED/operator.log"
printf '%s\n' '4242' >"$MARKED/warden.ready"

ln -s "$MARKED" "$SCRATCH/symlink-state"
expect_refusal "$SCRATCH/symlink-state"

sleep 30 &
UNRELATED_PID=$!
printf '%s' "$UNRELATED_PID" >"$MARKED/warden.pid"
expect_refusal "$MARKED"
kill -0 "$UNRELATED_PID"
rm -f "$MARKED/warden.pid"

PGB_READ_ONLY_STATE_DIR="$MARKED" "$DOWN" >/dev/null
[ -f "$MARKED/operator.log" ]
[ -f "$MARKED/.pg_brakes-read-only-state" ]
[ ! -e "$MARKED/warden.ready" ]

if grep -Fq 'rm -rf "$STATE_DIR"' "$UP"; then
  printf 'read-only launcher must not recursively remove its state path\n' >&2
  exit 1
fi
grep -Fq "deploy/read-only-down.sh" "$UP"
if grep -Fq "deploy/down.sh" "$UP"; then
  printf 'read-only launcher must not invoke the Development teardown\n' >&2
  exit 1
fi

# PID liveness alone is not readiness: the launcher must pass a private marker
# path and require the marker PID to match the process it started.
grep -Fq 'PGB_WARDEN_READY_FILE=$WARDEN_READY_FILE' "$UP"
grep -Fq '[ "$READY_PID" = "$WARDEN_PID" ]' "$UP"
grep -Fq 'pgbench --no-vacuum --protocol=extended' "$UP"
grep -Fq 'PROXY_QUERY_READY=1' "$UP"
grep -Fq '[ "$PROXY_QUERY_READY" = "1" ] && [ "$WARDEN_READY" = "1" ]' "$UP"

# Production Read accepts no alternate warden endpoint source.
grep -Fq 'for key in PGB_WARDEN_HOST PGB_WARDEN_PORT PGB_WARDEN_DB' "$UP"
grep -Fq 'die "$key is not supported by the Production Read launcher' "$UP"

printf 'read-only state/teardown guards: PASS\n'
