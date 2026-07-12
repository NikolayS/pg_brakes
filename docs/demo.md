# Development Posture demo

This demo exercises real pg_brakes code against throwaway Postgres clusters. It
is not a production deployment recipe, and it does not certify the experimental
write path for production use.

## Start the stack

Prerequisites are Rust 1.90 and PostgreSQL 14–18 server/client tools.

```sh
bash deploy/up.sh
```

The launcher uses dedicated high ports, starts proxy, applyd, warden, and the
native Rust `pgb-mcp`, then prints a ready-to-paste `claude mcp add` command. Use
that exact command because it contains run-specific paths and credentials.

## Read demonstrations

Ask the connected agent to run a granted read such as:

```sql
SELECT id, owner, balance
FROM public.accounts
ORDER BY id
```

The request traverses `pgb-mcp` and `pgb-proxy` as the least-privilege
`pgb_agent` role. Result rows and bytes are metered, a timeout is installed, and
the enforcement result reaches the authoritative development `_meta` chain.
The cumulative meter is shared across connections in this proxy process. This
demo does not establish persistence across proxy restart or aggregation across
multiple instances.

Then try a relation that was not granted. The native Postgres role wall rejects
it. The proxy also structurally rejects the simple-query statement-stacking
shape:

```sql
COMMIT; DROP SCHEMA public CASCADE
```

The integration test proves the `public` schema remains present:

```sh
PG_BRAKES_IT=1 cargo test -p pgb-proxy --test proxy_it -- --nocapture
```

This proves the tested proxy and role behavior. It does not prove complete SQL
semantic classification for extensions, custom types, operators, casts, or
future Postgres behavior; see
[`KNOWN_BYPASSES.md`](../KNOWN_BYPASSES.md).

## Write demonstrations

The local stack exposes the current propose, rehearse, approve, and apply flow so
contributors can exercise it. Treat the whole flow as Development Posture. The
grant-bound path enforces the same exact-key v0.1 Certified Write Envelope and
durable Recovery Store as Experimental Write Posture, but the launcher rehearses
on throwaway development infrastructure and does not attest an externally
provisioned DBLab target. That does not upgrade the demo to production support.

Useful integration suites are:

```sh
PG_BRAKES_IT=1 cargo test -p pgb-clone-orchestrator --test dry_run_it -- --nocapture
PG_BRAKES_IT=1 cargo test -p pgb-clone-orchestrator --test clone_governance_it -- --nocapture
PG_BRAKES_IT=1 cargo test -p pgb-clone-orchestrator --test apply_it -- --nocapture
PG_BRAKES_IT=1 cargo test -p pgb-clone-orchestrator --test revert_it -- --nocapture
PG_BRAKES_IT=1 cargo test -p pgb-applyd --test applyd_it -- --nocapture
PG_BRAKES_IT=1 cargo test -p pgb-mcp --test write_path_e2e -- --nocapture
```

Some low-level clone-orchestrator suites retain broad-predicate,
trigger, and cascade fixtures as internal regression tests. Those shapes are
refused by the served v0.1 envelope; their presence in tests is not evidence of
support.

The clone-governance suite provisions a `pg_basebackup` clone, runs candidate SQL
there, and verifies the primary row state is unchanged. That proves the test
Adapter itself, not the provenance, freshness, governance, or side-effect isolation of
an operator-supplied `PGB_REHEARSAL_DSN`. The primary transaction-rehearsal tests
prove rollback of ordinary table changes only; they cannot rule out sequence or
external side effects.

The applyd integration suite stages inverse JSON plus its SHA-256 digest in
`_meta` before commit, discards the original in-memory Adapter to simulate a
restart, reconnects, consumes durable revert approval, and verifies the restored
rows byte-for-byte.

For proposal approval, the operator runs `pgb-cli approve <request-id>
<approver-id>`. The CLI prints the canonical binding and exact typed key set,
requires typed confirmation, signs locally, and sends no private key material.
The non-interactive form requires explicit `--non-interactive-evidence
<change-id>`. The demo proves this CLI protocol; it is not a hosted operator UI
or external identity attestation.

For an applied Development Posture write, an operator can consume the returned
Recovery Receipt with:

```sh
PGB_APPLYD_SOCKET=<state>/applyd.sock \
PGB_APPROVER_SEED_HEX='<32-byte Ed25519 seed, hex>' \
  pgb-cli revert <recovery-id> <approver-id>
```

The seed stays in the CLI process. Applyd receives only a fresh CSPRNG nonce, the
five-minute expiry, bound identities, and the signature.

DDL such as `DROP` and `TRUNCATE` is refused by the write tool flow. A green
refusal test is evidence for that tested shape, not a universal Postgres proof.

## Audit demonstration

The local stack writes canonical enforcement records to `_meta` and exercises a
local file/HMAC anchor. `pgb-cli verify` checks the chain and compares its head to
that file.

The chain is tamper-evident. The local anchor is a Development Anchor: it is
deletable, and deletion permits a new baseline. It must not be described as
production WORM storage. MCP-local argument validation may appear only in process
logs because the MCP server does not hold the audit-writer credential.
Primary apply/revert commits and definitive final audit rows are also separate;
the demo does not establish atomic write/audit co-commit.

## Benchmark

Run the deterministic frozen corpus with:

```sh
cargo test -p dbsafe-bench --locked
```

All 32 dangerous scenarios and 11 adversarial-legitimate scenarios currently
match their frozen expected outcomes. Keep the scope precise: this is a
self-authored regression corpus and does not span Postgres's behavioral
surface.

## Tear down

```sh
bash deploy/down.sh
```

The teardown stops daemons, removes throwaway clusters, and releases the high
ports.

## What the demo does and does not establish

It establishes tested behavior for the development fixtures:

- native role denial;
- proxy rejection, budgets, timeout, and cancellation;
- chain verification for enforcement records present in the sink;
- separate-postmaster local-clone rehearsal and cleanup attempts;
- the schema-qualified, exact-literal-key write envelope, catalog identity, and
  guarded-apply/inverse primitives in the covered integration cases;
- recovery persistence, integrity checking, restart loading, and revert-state
  transitions, plus runtime catalog/CAS/cardinality checks, in the covered applyd
  integration case;
- the frozen benchmark result.

It does not establish:

- production cloud topology or proxy-origin isolation;
- production certificate/hostname trust and managed-service compatibility;
- replica identity, recovery state, and lag outside the local fixture;
- a production retention-enforced anchor;
- operator attestation of DBLab provenance, clone freshness, governance, or
  isolation from external side effects;
- cumulative-budget persistence across restart or coordination across proxy
  instances;
- proxy traffic shedding after a warden breaker alarm;
- an authenticated external breaker-control channel;
- atomic co-commit of primary mutations, recovery finalization, and final audit
  rows;
- production support for the experimental recovery/rehearsal workflow;
- safe writes on arbitrary Postgres schemas.

Those states are tracked in the generated
[`capability table`](capabilities.md).
