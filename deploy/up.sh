#!/usr/bin/env bash
# pg_brakes — deploy/up.sh: THE one-command runnable stack (S5 demo).
#
# Brings up the FULL assembled stack and prints a ready-to-paste `claude mcp add`
# line so a REAL Claude Code can connect and exercise the deterministic floor:
#   clone → build → `deploy/up.sh` → paste the printed line → ask Claude Code to
#   read/write → watch a DROP TABLE get REFUSED and a no-WHERE UPDATE get bounded.
#
# What it ACTUALLY launches (live, honest — see the per-line health checks):
#   1. a hardened throwaway Postgres via deploy/local-stack.sh up (primary 54321 +
#      meta 54323 + replica 54322; NEVER 5432). The native-role WALL `pgb_agent`
#      is applied to the primary by local-stack (deploy/sql/10_hardened_role.sql).
#   2. a demo DB on the primary carrying the canonical `_meta` audit chain
#      (crates/audit/sql/10_audit_meta.sql → pgb_audit schema + the INSERT-capable
#      pgb_audit_writer for the daemons + the SELECT-only pgb_audit_reader the
#      agent-facing get_audit uses) and a single-int-PK `accounts` table (the
#      bounded-reversible-write shape), with SELECT on the read surface GRANTed to
#      the WALL role `pgb_agent`.
#   3. pgb-proxy — the inline agent endpoint IN FRONT of the primary. The MCP read
#      path connects HERE (agent SCRAM endpoint), NOT raw Postgres. Dev-mode TLS is OFF
#      (PGB_PROXY_REQUIRE_TLS=false) — stated explicitly; the proxy still does
#      SCRAM-SHA-256 of the agent and originates the backend session as the WALL
#      role. The proxy is the audit-chain anchor OWNER.
#   4. pgb-applyd — the write-path daemon on a Unix socket (the grant-gated
#      guarded_apply floor). It connects to the primary as the CONSTRAINED, DML-only
#      applier role `pgb_applier` (S5 #77) — NOT the superuser and NOT the read-only
#      WALL role — so a bug in the apply path cannot DDL (defense-in-depth under the
#      §4 application-layer floor). Audit-chain VERIFY-only (the proxy owns the anchor).
#   5. pgb-warden — the live out-of-band watchdog (terminates agent-tagged runaway
#      reads; audits to the SAME `_meta` chain).
#
# PIDs are tracked under $STATE_DIR; each daemon is health-checked before success.
# Tear down with deploy/down.sh (stops the three daemons + local-stack, frees
# ports, verifies :5432 untouched).
#
# Usage:
#   deploy/up.sh                 # build (unless --no-build) + launch + print connect line
#   deploy/up.sh --no-build      # skip the cargo build (use prebuilt artifacts)
#
# Requirements: a Homebrew keg-only PostgreSQL 14-18 binary set (PGBIN) and a Rust
# toolchain. The throwaway Ed25519 approver keypair is minted by the Rust-native
# `pgb-cli keygen` (no extra runtime). Clean-room; Apache/MIT/BSD/ISC deps only.

set -Eeuo pipefail
IFS=$'\n\t'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
# PG bin dir. Precedence (unified — issues #44, #102): PG_BRAKES_PG_BIN → PGBIN
# (legacy) → the version-neutral Homebrew keg path (macOS dev fallback).
# Version-agnostic across the supported PG 14-18 range.
PGBIN="${PG_BRAKES_PG_BIN:-${PGBIN:-/opt/homebrew/opt/postgresql/bin}}"

# Dedicated high ports (NEVER 5432). The primary/meta/replica come from
# local-stack; the proxy's agent endpoint is its own high port.
PRIMARY_PORT="${PG_BRAKES_PRIMARY_PORT:-54321}"
META_PORT="${PG_BRAKES_META_PORT:-54323}"
PROXY_PORT="${PGB_UP_PROXY_PORT:-6432}"
HOST="127.0.0.1"

# The demo DB on the PRIMARY that carries BOTH the `_meta` audit chain and the
# demo `accounts`/read tables (one DB ⇒ one unified hash-chained audit chain that
# pgb-cli verify proves end-to-end).
DEMO_DB="${PGB_UP_DEMO_DB:-pgb_demo}"

# Out-of-tree state dir (PIDs, anchor file, socket, keys) so down.sh can stop the
# daemons even if the repo tree is touched. Stable across runs.
STATE_DIR="${PGB_UP_STATE_DIR:-${TMPDIR:-/tmp}/pg_brakes-up}"
SOCKET_PATH="$STATE_DIR/applyd.sock"
ANCHOR_PATH="$STATE_DIR/audit.anchor.dev"

# Dev secrets (placeholders matching the local-stack WALL role; production sources
# them from a secret store — see deploy/proxy.env.example).
AGENT_PASSWORD="pgb_agent_dev_pw"
# The constrained, DML-ONLY applier credential (S5 #77). applyd connects as this role to
# run the guarded apply on the primary. It has SELECT/INSERT/UPDATE/DELETE on the demo
# tables and CANNOT DDL (NOSUPERUSER, no CREATE on schema) — defense-in-depth under the
# §4 application-layer apply floor. Running applyd as the superuser is discouraged.
APPLIER_PASSWORD="pgb_applier_dev_pw"
# The audit-WRITER credential: it can INSERT audit rows. It stays ONLY with the
# proxy/applyd/warden (the path that legitimately appends the chain) — it is NEVER
# forwarded into the agent-facing pgb-mcp process.
AUDIT_WRITER_PASSWORD="pgb_audit_writer_dev_pw"
# The audit-READER credential: SELECT-ONLY on the audit chain (no INSERT/UPDATE/DELETE).
# This is what the agent-facing pgb-mcp `get_audit` connects as, so the agent process
# can read the audit tail WITHOUT holding a credential able to forge audit rows.
AUDIT_READER_PASSWORD="pgb_audit_reader_dev_pw"
AUDIT_SIGNING_KEY="pgb-audit-signing-key-dev-000001"
SESSION_ID="pgb-demo-session"

DO_BUILD=1
[ "${1:-}" = "--no-build" ] && DO_BUILD=0

log()  { printf '[up.sh] %s\n' "$*" >&2; }
die()  { printf '[up.sh] ERROR: %s\n' "$*" >&2; exit 1; }

[ "$PROXY_PORT" != "5432" ] && [ "$PRIMARY_PORT" != "5432" ] || die "refusing to use :5432 (the founder's cluster)"

# ----------------------------------------------------------------------------
# Pre-flight: the founder's :5432 must be left exactly as we found it.
# ----------------------------------------------------------------------------
port_listeners() { lsof -tiTCP:"$1" -sTCP:LISTEN 2>/dev/null | sort -u | tr '\n' ' '; }
PRE_5432="$(port_listeners 5432)"
log "pre-flight :5432 listener(s): ${PRE_5432:-<none>} (we NEVER touch these)"

[ -x "$PGBIN/initdb" ] || die "initdb not found at $PGBIN; set PGBIN to a PostgreSQL 14-18 bin dir"
command -v cargo >/dev/null || die "cargo not found"

psql_primary() {
  "$PGBIN/psql" -X -h "$HOST" -p "$PRIMARY_PORT" -U postgres -d "${1:-postgres}" -v ON_ERROR_STOP=1 -tAc "$2"
}

# ----------------------------------------------------------------------------
# 1. Build the binaries + the deployable MCP server (unless --no-build).
# ----------------------------------------------------------------------------
if [ "$DO_BUILD" = "1" ]; then
  log "building pgb-proxy, pgb-applyd, pgb-warden, pgb-cli, pgb-mcp…"
  ( cd "$REPO_ROOT" && cargo build --locked -p pgb-proxy -p pgb-applyd -p pgb-warden -p pgb-cli -p pgb-mcp )
fi

PROXY_BIN="$REPO_ROOT/target/debug/pgb-proxy"
APPLYD_BIN="$REPO_ROOT/target/debug/pgb-applyd"
WARDEN_BIN="$REPO_ROOT/target/debug/pgb-warden"
# The CLI binary — also mints the throwaway approver keypair via `keygen` below.
CLI_BIN="$REPO_ROOT/target/debug/pgb-cli"
# The single deployable MCP server: the native Rust pgb-mcp (EPIC #83). The
# original non-Rust mcp/server is gone — this binary IS the connectable stdio MCP server.
MCP_BIN="$REPO_ROOT/target/debug/pgb-mcp"
for b in "$PROXY_BIN" "$APPLYD_BIN" "$WARDEN_BIN" "$CLI_BIN" "$MCP_BIN"; do
  [ -e "$b" ] || die "missing build artifact: $b (run without --no-build, or build first)"
done

# ----------------------------------------------------------------------------
# 2. Bring up the hardened throwaway Postgres (primary + meta + replica) via local-stack.
# ----------------------------------------------------------------------------
log "bringing up the throwaway Postgres (deploy/local-stack.sh up; primary $PRIMARY_PORT, meta $META_PORT)…"
PGBIN="$PGBIN" "$SCRIPT_DIR/local-stack.sh" up

# Fresh state dir (keys, socket dir, anchor) for this run.
rm -rf "$STATE_DIR"
mkdir -p "$STATE_DIR"
chmod 0700 "$STATE_DIR"

# ----------------------------------------------------------------------------
# 3. Seed the demo DB on the primary: the `_meta` audit chain + the demo tables.
# ----------------------------------------------------------------------------
log "seeding demo DB '$DEMO_DB' on the primary (audit _meta chain + accounts read surface)…"
psql_primary postgres "SELECT 1 FROM pg_database WHERE datname='$DEMO_DB'" | grep -q 1 \
  || psql_primary postgres "CREATE DATABASE \"$DEMO_DB\""

# The AGENT-ONLY hardened-role WALL (deploy/sql/10_hardened_role.sql) must be applied to the
# DB the agent ACTUALLY connects to (issue #108). local-stack applied it to the `postgres` DB,
# but the proxy/applyd connect to '$DEMO_DB' (PGB_BACKEND_DB below) — and the file's DB-scoped
# statements (REVOKE CREATE / REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA public FROM pgb_agent,
# GRANT USAGE, the TEMP drift-revoke) act on current_database(). Applying it here re-targets
# those to '$DEMO_DB' so the agent's DB-level hardening protects the demo DB it uses, not just
# `postgres`. Idempotent (roles use IF NOT EXISTS; re-asserts the hardened state).
log "applying AGENT-ONLY hardened-role WALL to demo DB '$DEMO_DB' (deploy/sql/10_hardened_role.sql)…"
"$PGBIN/psql" -X -h "$HOST" -p "$PRIMARY_PORT" -U postgres -d "$DEMO_DB" -v ON_ERROR_STOP=1 -q \
  -f "$SCRIPT_DIR/sql/10_hardened_role.sql" >/dev/null

# The canonical _meta schema (creates pgb_audit schema + the pgb_audit_writer and
# SELECT-only pgb_audit_reader roles +
# the append-only audit_log). Strip psql meta-commands the -f path tolerates but
# we keep it simple by running the file directly.
"$PGBIN/psql" -X -h "$HOST" -p "$PRIMARY_PORT" -U postgres -d "$DEMO_DB" -v ON_ERROR_STOP=1 -q \
  -f "$REPO_ROOT/crates/audit/sql/10_audit_meta.sql" >/dev/null

# The hardened WALL role `pgb_agent` and the constrained applier role `pgb_applier`
# already exist on the primary (created by local-stack; the agent-only DB-level hardening
# was just re-applied to THIS demo DB above), but the object-level grants on THIS demo DB's
# tables must be granted here. Seed the demo
# tables + GRANT the read surface to the WALL role so reads THROUGH THE PROXY (which
# connects as pgb_agent) succeed, and GRANT DML on the writable table to pgb_applier
# (S5 #77) so applyd's guarded apply runs under the constrained, DDL-incapable role
# rather than the superuser. The tables stay owned by postgres, so pgb_applier can
# mutate ROWS but cannot ALTER/DROP them.
"$PGBIN/psql" -X -h "$HOST" -p "$PRIMARY_PORT" -U postgres -d "$DEMO_DB" -v ON_ERROR_STOP=1 -q <<SQL >/dev/null
-- single-int-PK accounts: the MVP bounded-reversible-write shape.
CREATE TABLE IF NOT EXISTS public.accounts (
    id      int PRIMARY KEY,
    owner   text NOT NULL,
    balance bigint NOT NULL,
    notes   text NOT NULL DEFAULT ''
);
TRUNCATE public.accounts;
INSERT INTO public.accounts(id, owner, balance, notes)
  SELECT g, 'owner-' || g, (g * 1000)::bigint, 'note-' || g FROM generate_series(1, 8) AS g;

-- A whitelisted read surface for the agent (read THROUGH the proxy as pgb_agent).
GRANT USAGE ON SCHEMA public TO pgb_agent;
GRANT SELECT ON public.accounts TO pgb_agent;

-- THE APPLIER'S DML SURFACE (S5 #77): the constrained write role applyd connects as
-- gets SELECT (for the FOR-UPDATE pre-image) + INSERT/UPDATE/DELETE (forward op + the
-- typed-inverse revert) on the writable table — and NOTHING that lets it DDL (it owns
-- no objects and has no CREATE on the schema, so it cannot ALTER/DROP `accounts`).
GRANT USAGE ON SCHEMA public TO pgb_applier;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.accounts TO pgb_applier;

-- A NON-whitelisted secret the WALL must keep from the agent (default-deny proof). The
-- applier has no business reading/writing it either (defense-in-depth default-deny).
CREATE TABLE IF NOT EXISTS public.secret_data (id int PRIMARY KEY, secret text NOT NULL);
INSERT INTO public.secret_data(id, secret) VALUES (1, 'TOP SECRET — never to the agent')
  ON CONFLICT (id) DO NOTHING;
REVOKE ALL ON public.secret_data FROM pgb_agent;
REVOKE ALL ON public.secret_data FROM pgb_applier;

-- Drift-correct the SELECT-only audit reader's dev login password so the agent-facing
-- reader DSN below authenticates. The role + its SELECT grant (and the REVOKE of every
-- write) are created by 10_audit_meta.sql applied just above; this only pins the password
-- (CREATE ROLE in that file runs once; ALTER keeps it in sync across re-runs).
ALTER ROLE pgb_audit_reader LOGIN PASSWORD '$AUDIT_READER_PASSWORD';
-- Drift-correct the constrained applier's dev login password so the applyd launch below
-- authenticates as pgb_applier. The role + its attribute matrix are created by
-- 10_hardened_role.sql (applied by local-stack); this only pins the password.
ALTER ROLE pgb_applier LOGIN PASSWORD '$APPLIER_PASSWORD';
SQL

# FIXTURE ONLY (issue #108): the demo DB is a THROWAWAY/dedicated DB, so apply the opt-in
# strict PUBLIC lockdown (deploy/sql/21_public_lockdown.sql — the `… FROM PUBLIC` revokes) to
# it as well, so the demo's DB-level posture matches a dedicated deployment. A real BYO user
# applies ONLY the agent-only 10_hardened_role.sql and opts into the lockdown ONLY for a
# dedicated DB after a clone rehearsal (KNOWN_DANGERS.md D1). Idempotent; dedicated-DB safe.
log "applying OPT-IN strict PUBLIC lockdown to demo DB '$DEMO_DB' (deploy/sql/21_public_lockdown.sql — fixture only)…"
"$PGBIN/psql" -X -h "$HOST" -p "$PRIMARY_PORT" -U postgres -d "$DEMO_DB" -v ON_ERROR_STOP=1 -q \
  -f "$SCRIPT_DIR/sql/21_public_lockdown.sql" >/dev/null

# The audit-WRITER DSN — used ONLY by the proxy/applyd/warden daemons (the path that
# legitimately appends the chain). It carries the INSERT-capable credential and MUST
# NEVER be forwarded into the agent-facing pgb-mcp process.
META_WRITER_DSN="host=$HOST port=$PRIMARY_PORT dbname=$DEMO_DB user=pgb_audit_writer password=$AUDIT_WRITER_PASSWORD sslmode=disable"
# The audit-READER DSN — SELECT-only. This is what the agent-facing pgb-mcp `get_audit`
# connects as, so the agent process can READ the audit tail but holds NO credential able
# to forge audit rows (least privilege; the deleted TS server likewise never held a
# write credential — it routed get_audit through applyd).
META_READER_DSN="host=$HOST port=$PRIMARY_PORT dbname=$DEMO_DB user=pgb_audit_reader password=$AUDIT_READER_PASSWORD sslmode=disable"

# ----------------------------------------------------------------------------
# Helpers to launch + health-check a daemon.
# ----------------------------------------------------------------------------
track_pid() { printf '%s' "$2" > "$STATE_DIR/$1.pid"; }

wait_tcp() { # host port label tries
  local h="$1" p="$2" label="$3" tries="${4:-100}"
  for _ in $(seq 1 "$tries"); do
    if "$PGBIN/pg_isready" -h "$h" -p "$p" -q 2>/dev/null || nc -z "$h" "$p" 2>/dev/null; then
      return 0
    fi
    sleep 0.1
  done
  return 1
}

# ----------------------------------------------------------------------------
# 4. Launch pgb-proxy — IN FRONT of the primary; the MCP read path connects HERE.
#    The proxy is the audit anchor OWNER (anchors genesis before any traffic).
# ----------------------------------------------------------------------------
log "launching pgb-proxy (agent endpoint $HOST:$PROXY_PORT → primary $PRIMARY_PORT as WALL role pgb_agent; TLS OFF dev-mode)…"
PROXY_LOG="$STATE_DIR/proxy.log"
env \
  PGB_PROXY_LISTEN="$HOST:$PROXY_PORT" \
  PGB_PROXY_REQUIRE_TLS=false \
  PGB_AGENT_USER=pgb_agent \
  PGB_AGENT_PASSWORD="$AGENT_PASSWORD" \
  PGB_BACKEND_HOST="$HOST" \
  PGB_BACKEND_PORT="$PRIMARY_PORT" \
  PGB_BACKEND_DB="$DEMO_DB" \
  PGB_PROXY_BACKEND_ROLE=pgb_agent \
  PGB_BACKEND_PASSWORD="$AGENT_PASSWORD" \
  PGB_POLICY_PATH="$REPO_ROOT/crates/policy/policy.example.yaml" \
  PGB_POLICY_ROLE=analytics \
  PGB_STATEMENT_TIMEOUT_MS=30000 \
  PGB_META_DSN="$META_WRITER_DSN" \
  PGB_AUDIT_SIGNING_KEY="$AUDIT_SIGNING_KEY" \
  PGB_ANCHOR_PATH="$ANCHOR_PATH" \
  PGB_ANCHOR_INTERVAL_MS=60000 \
  PGB_ANCHOR_ROLE=owner \
  "$PROXY_BIN" >"$PROXY_LOG" 2>&1 &
PROXY_PID=$!
track_pid proxy "$PROXY_PID"

if ! wait_tcp "$HOST" "$PROXY_PORT" proxy 100; then
  log "pgb-proxy did not open $HOST:$PROXY_PORT. Tail of its log:"; tail -30 "$PROXY_LOG" >&2
  die "pgb-proxy failed to start"
fi
kill -0 "$PROXY_PID" 2>/dev/null || { tail -30 "$PROXY_LOG" >&2; die "pgb-proxy exited early"; }
log "pgb-proxy up (pid $PROXY_PID; reads route through here, NOT raw Postgres)."

# ----------------------------------------------------------------------------
# 5. Generate the throwaway Ed25519 approver keypair (the apply-time trust root).
#    Same shape crates/policy/crates/cli expect: a 32-byte seed (hex) signs grants
#    at `approve`; the 32-byte public key (hex) is applyd's configured trust root.
#    Minted by the Rust-native `pgb-cli keygen` (issue #101) — it prints the seed
#    on line 1 and the pubkey on line 2, byte-identical to the old (last-32-bytes-
#    of-the-PKCS8/SPKI-DER) derivation, so applyd's from_bytes parsers are unchanged.
# ----------------------------------------------------------------------------
{ read -r APPROVER_SEED; read -r APPROVER_PUBKEY; } < <("$CLI_BIN" keygen)
[ -n "$APPROVER_SEED" ] && [ -n "$APPROVER_PUBKEY" ] || die "pgb-cli keygen produced no keypair"
printf '%s' "$APPROVER_PUBKEY" > "$STATE_DIR/approver.pub.hex"
printf '%s' "$APPROVER_SEED"  > "$STATE_DIR/approver.seed.hex"
chmod 0600 "$STATE_DIR/approver.seed.hex"
log "generated throwaway Ed25519 approver keypair (pubkey ${APPROVER_PUBKEY:0:16}…; seed in $STATE_DIR/approver.seed.hex)."

# ----------------------------------------------------------------------------
# 6. Launch pgb-applyd — the write-path socket daemon. VERIFY-only on the chain.
# ----------------------------------------------------------------------------
log "launching pgb-applyd (Unix socket $SOCKET_PATH; constrained DML-only role pgb_applier on the primary; audit verify-only)…"
APPLYD_LOG="$STATE_DIR/applyd.log"
env \
  PGB_APPLYD_SOCKET="$SOCKET_PATH" \
  PGB_APPROVER_PUBKEY="$APPROVER_PUBKEY" \
  PGB_POLICY_PATH="$REPO_ROOT/crates/policy/policy.example.yaml" \
  PGB_BACKEND_HOST="$HOST" \
  PGB_BACKEND_PORT="$PRIMARY_PORT" \
  PGB_BACKEND_DB="$DEMO_DB" \
  PGB_APPLYD_ROLE=pgb_applier \
  PGB_BACKEND_PASSWORD="$APPLIER_PASSWORD" \
  PGB_DEV_ALLOW_PLAINTEXT_PG=true \
  PGB_META_DSN="$META_WRITER_DSN" \
  PGB_AUDIT_SIGNING_KEY="$AUDIT_SIGNING_KEY" \
  PGB_ANCHOR_PATH="$ANCHOR_PATH" \
  PGB_ANCHOR_INTERVAL_MS=60000 \
  PGB_ANCHOR_ROLE=verify \
  "$APPLYD_BIN" >"$APPLYD_LOG" 2>&1 &
APPLYD_PID=$!
track_pid applyd "$APPLYD_PID"

for _ in $(seq 1 100); do [ -S "$SOCKET_PATH" ] && break; sleep 0.1; done
[ -S "$SOCKET_PATH" ] || { tail -30 "$APPLYD_LOG" >&2; die "pgb-applyd socket never appeared at $SOCKET_PATH"; }
kill -0 "$APPLYD_PID" 2>/dev/null || { tail -30 "$APPLYD_LOG" >&2; die "pgb-applyd exited early"; }
log "pgb-applyd up (pid $APPLYD_PID; socket → guarded_apply_with_grant → primary)."

# ----------------------------------------------------------------------------
# 7. Launch pgb-warden — the live out-of-band watchdog over the primary.
# ----------------------------------------------------------------------------
log "launching pgb-warden (live watchdog over the primary; audits to the same _meta chain)…"
WARDEN_LOG="$STATE_DIR/warden.log"
env \
  PGB_POLICY_PATH="$REPO_ROOT/crates/policy/policy.example.yaml" \
  PGB_BACKEND_HOST="$HOST" \
  PGB_BACKEND_PORT="$PRIMARY_PORT" \
  PGB_BACKEND_DB="$DEMO_DB" \
  PGB_AUDIT_DB="$DEMO_DB" \
  PGB_WARDEN_ADMIN_ROLE=postgres \
  PGB_WARDEN_ADMIN_PASSWORD=unused-trust \
  PGB_AUDIT_WRITER_ROLE=pgb_audit_writer \
  PGB_AUDIT_WRITER_PASSWORD="$AUDIT_WRITER_PASSWORD" \
  PGB_META_DSN="$META_WRITER_DSN" \
  PGB_DEV_ALLOW_PLAINTEXT_PG=true \
  "$WARDEN_BIN" >"$WARDEN_LOG" 2>&1 &
WARDEN_PID=$!
track_pid warden "$WARDEN_PID"

sleep 1.5
kill -0 "$WARDEN_PID" 2>/dev/null || { tail -30 "$WARDEN_LOG" >&2; die "pgb-warden exited early"; }
log "pgb-warden up (pid $WARDEN_PID)."

# ----------------------------------------------------------------------------
# 8. Record the connect env for down.sh / the operator approve hop, and PRINT the
#    ready-to-paste `claude mcp add` line.
# ----------------------------------------------------------------------------
cat > "$STATE_DIR/connect.env" <<ENV
PGB_APPLYD_SOCKET=$SOCKET_PATH
PGB_PROXY_HOST=$HOST
PGB_PROXY_PORT=$PROXY_PORT
PGB_PROXY_DB=$DEMO_DB
PGB_PROXY_USER=pgb_agent
PGB_PROXY_PASSWORD=$AGENT_PASSWORD
PGB_PROXY_APP_NAME=pgb_proxy
PGB_ROLE=pgb_agent
PGB_APPLYD_ROLE=pgb_applier
PGB_SESSION_ID=$SESSION_ID
# The agent-facing PGB_MCP_META_READER_DSN is the SELECT-only reader (get_audit reads, never
# forges). The writer DSN is recorded separately for daemon restarts only — it is
# NOT the value forwarded into the agent process.
PGB_MCP_META_READER_DSN=$META_READER_DSN
PGB_META_WRITER_DSN=$META_WRITER_DSN
PGB_AUDIT_SIGNING_KEY=$AUDIT_SIGNING_KEY
PGB_ANCHOR_PATH=$ANCHOR_PATH
PGB_APPROVER_SEED_HEX=$APPROVER_SEED
DEMO_DB=$DEMO_DB
PRIMARY_PORT=$PRIMARY_PORT
ENV
# connect.env aggregates the Ed25519 approver seed, the audit signing key, and the
# meta DSN password — the same class of secret as approver.seed.hex (which IS
# 0600). Lock it down to the owner for a consistent posture (defense-in-depth; the
# real boundary is the proxy/applyd, not file perms).
chmod 0600 "$STATE_DIR/connect.env"

# Post-flight: :5432 must be untouched.
POST_5432="$(port_listeners 5432)"
[ "$PRE_5432" = "$POST_5432" ] || die ":5432 listener set changed (pre='$PRE_5432' post='$POST_5432') — investigate!"

cat >&2 <<BANNER

================================================================================
 pg_brakes stack is UP. Reads route through pgb-proxy (NOT raw Postgres). :5432 untouched.
================================================================================

  pgb-proxy  : $HOST:$PROXY_PORT   (agent SCRAM endpoint, TLS OFF dev-mode, WALL role pgb_agent)
  pgb-applyd : $SOCKET_PATH        (write-path Unix socket)
  pgb-warden : live (pid $WARDEN_PID)
  Postgres   : primary $PRIMARY_PORT, meta $META_PORT  (throwaway; NEVER 5432)
  demo DB    : $DEMO_DB  (accounts read surface + the _meta audit chain)

  Connect a REAL Claude Code to this stack — paste this single line:

  claude mcp add pg-brakes \\
    --env PGB_PROXY_HOST=$HOST \\
    --env PGB_PROXY_PORT=$PROXY_PORT \\
    --env PGB_PROXY_DB=$DEMO_DB \\
    --env PGB_PROXY_USER=pgb_agent \\
    --env PGB_PROXY_PASSWORD=$AGENT_PASSWORD \\
    --env PGB_PROXY_APP_NAME=pgb_proxy \\
    --env PGB_PROXY_REQUIRE_TLS=false \\
    --env PGB_ROLE=pgb_agent \\
    --env PGB_SESSION_ID=$SESSION_ID \\
    --env PGB_APPLYD_ROLE=pgb_applier \\
    --env PGB_APPLYD_SOCKET=$SOCKET_PATH \\
    --env PGB_MCP_META_READER_DSN='$META_READER_DSN' \\
    -- $MCP_BIN

  Then ask Claude Code to:
    • read:    "query SELECT * FROM public.accounts"        → rows (bounded; through pgb-proxy)
    • refused: "propose_write DROP TABLE public.accounts"   → REFUSED (NOT_REHEARSABLE)
    • bounded: "propose_write UPDATE public.accounts SET balance=0 WHERE id IN (2,4,6,8)"
               then dry_run → blast radius; apply_write → APPROVAL_REQUIRED
    • approve (operator, out-of-band — the signing key NEVER enters the agent path):
        the approver seed is in $STATE_DIR/approver.seed.hex; the operator calls
        the applyd socket 'approve' RPC (see deploy/README.md / the e2e test), then
        apply_write → COMMITTED, bounded + reversible.
    • verify:  PGB_META_DSN='$META_READER_DSN' \\
               PGB_AUDIT_SIGNING_KEY=$AUDIT_SIGNING_KEY \\
               PGB_ANCHOR_PATH=$STATE_DIR/verify.anchor.dev \\
               $REPO_ROOT/target/debug/pgb-cli verify   → the chain verifies (read-only).

  Tear it all down:   deploy/down.sh
================================================================================
BANNER

log "stack ready."
