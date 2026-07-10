# pg_brakes components

This is a concise map of the current tree. Capability maturity is generated from
[`capabilities.json`](../capabilities.json) in
[`capabilities.md`](capabilities.md); do not infer production support merely from
the presence of a crate or type.

## Runtime crates

| Crate | Current responsibility | Important maturity note |
|---|---|---|
| [`core`](../crates/core) | Deterministic clocks, barriers, blast-radius types, typed PK values, exact row identity, and serializable inverse primitives. | Recovery orchestration lives in experimental applyd, not in this dependency-light crate. |
| [`policy`](../crates/policy) | Runtime posture, role budgets, typed primary/replica targets, signed grants, intent types, and risk seam. | Production Read requires a typed replica; `RiskEngine` is an `Allow` stub. |
| [`pgwire`](../crates/pgwire) | PostgreSQL v3 frames with 64 KiB startup/16 MiB tagged allocation caps, SCRAM messages, tag detector, and default-deny handling of the Recognized Read Subset. | Classification uses a generic parser and curated semantics, not PostgreSQL-native catalog resolution; live doctor evidence remains load-bearing. |
| [`proxy`](../crates/proxy) | Agent-side TLS/SCRAM, verified read-backend TLS/SCRAM, posture-owned replica routing, extended-protocol-only enforcement, SQL/parameter gates, per-frame receive deadlines, process-local connection admission, budgets, cancellation, and statement audit. | Cumulative metering and connection admission are process-local; the meter resets on restart. |
| [`warden`](../crates/warden) | Polling, thresholds, agent-session targeting, termination, slot alarms, and an audited in-process breaker model. | The proxy does not consume breaker state, and its publicly mintable Rust marker is not an authenticated external channel. Correct target identity and termination privileges remain load-bearing. |
| [`audit`](../crates/audit) | Canonical records, hash chain, PostgreSQL `_meta` sink, verification, and anchoring primitives. | File/HMAC anchor is Development Posture; no production anchor Adapter exists. |
| [`pg-client`](../crates/pg-client) | Shared synchronous PostgreSQL connector for applyd, warden, audit, doctor, and MCP audit reads. | TCP is certificate/hostname-validated with no downgrade; Unix sockets are local transport; `sslmode=disable` TCP is Development-only, with an additional env opt-in in applyd, warden, and doctor. |
| [`clone-orchestrator`](../crates/clone-orchestrator) | Exact-envelope certification, rehearsal, catalog-bound guarded apply, typed inverse, recovery staging seam, and compare-and-swap revert primitives. | Primary rehearsal is development-only; applyd checks a distinct external target but the operator attests clone provenance and governance. |
| [`applyd`](../crates/applyd) | Local-socket write lifecycle, rehearsal-target selection, canonical approval inspection, signed-grant/apply enforcement, durable Recovery Store, and operator-only revert RPC. | Recovery survives restart, but primary commits, recovery finalization, and final audit appends are not atomic; the write posture remains experimental and non-production. |
| [`mcp`](../crates/mcp) | Native Rust `pgb-mcp` stdio tool server. | Implemented and current; cooperative, not a security seam. |
| [`cli`](../crates/cli) | Doctor, canonical-binding inspection, locally signed proposal approval, audit verification, and signed operator `revert` commands. | Approval requires interactive confirmation or explicit change evidence and keeps private seeds out of applyd; it is not an IdP-backed operator UI. |

The workspace also contains [`test-support`](../crates/test-support), the focused
[`dbsafe-bench`](../dbsafe-bench) corpus, fuzz targets under [`fuzz`](../fuzz),
and the historical [`spikes/fidelity`](../spikes/fidelity) harness.

## Security-relevant entry points

### Read floor

- [`pgwire/src/classifier.rs`](../crates/pgwire/src/classifier.rs) — Recognized
  Read Subset, denial reasons, and documented semantic residuals.
- [`proxy/src/enforce.rs`](../crates/proxy/src/enforce.rs) — frontend gate.
- [`proxy/src/budget.rs`](../crates/proxy/src/budget.rs) — per-statement row and
  byte limits.
- [`proxy/src/window.rs`](../crates/proxy/src/window.rs) — cumulative limits.
- [`proxy/src/session.rs`](../crates/proxy/src/session.rs) — PostgreSQL relay,
  timeout, cancellation, and backend transport.
- [`warden/src/run.rs`](../crates/warden/src/run.rs) — out-of-band enforcement.

### Write machinery

- [`clone-orchestrator/src/dry_run.rs`](../crates/clone-orchestrator/src/dry_run.rs)
  — pre-execution checks and measurement.
- [`clone-orchestrator/src/predicate.rs`](../crates/clone-orchestrator/src/predicate.rs)
  — predicate structure and volatility checks.
- [`clone-orchestrator/src/provider.rs`](../crates/clone-orchestrator/src/provider.rs)
  — clone-provider seam and governance.
- [`clone-orchestrator/src/apply.rs`](../crates/clone-orchestrator/src/apply.rs)
  — guarded-apply ordering and effect checks.
- [`clone-orchestrator/src/conn.rs`](../crates/clone-orchestrator/src/conn.rs) —
  PostgreSQL rehearsal/apply/revert Adapter. Exact identity handling here is
  security-critical.
- [`clone-orchestrator/src/revert.rs`](../crates/clone-orchestrator/src/revert.rs)
  — in-process inverse execution.
- [`applyd/src/main.rs`](../crates/applyd/src/main.rs) — posture-aware rehearsal
  placement and operator-only RPC dispatch.
- [`applyd/src/recovery.rs`](../crates/applyd/src/recovery.rs) — durable inverse,
  integrity digest, recovery state machine, and single-use revert approval.
- [`applyd/src/service.rs`](../crates/applyd/src/service.rs) — write/recovery
  lifecycle, a bound `apply_precommit_intent` after inverse staging and before
  primary COMMIT, a bound `revert_precommit_intent` before the primary revert
  transaction, and post-commit final records. Primary commits and definitive
  final audit appends are not atomic.

### Audit evidence

- [`audit/src/record.rs`](../crates/audit/src/record.rs) — canonical payload.
- [`audit/src/chain.rs`](../crates/audit/src/chain.rs) — chain construction and
  verification.
- [`audit/src/pg.rs`](../crates/audit/src/pg.rs) — authoritative `_meta` sink.
- [`audit/src/anchor.rs`](../crates/audit/src/anchor.rs) and
  [`audit/src/kms.rs`](../crates/audit/src/kms.rs) — development anchoring only.
- [`mcp/src/server.rs`](../crates/mcp/src/server.rs) — cooperative checks that may
  happen before an authoritative enforcement process is reached.

## Deployment assets

- [`deploy/sql/10_hardened_role.sql`](../deploy/sql/10_hardened_role.sql) —
  agent-scoped WALL and applier roles.
- [`deploy/sql/21_public_lockdown.sql`](../deploy/sql/21_public_lockdown.sql) —
  optional dedicated-database global lockdown; unsafe to apply casually to a
  shared application database.
- [`deploy/hba/`](../deploy/hba) — self-managed proxy-origin guidance.
- [`deploy/read-only-up.sh`](../deploy/read-only-up.sh) and
  [`deploy/read-only-down.sh`](../deploy/read-only-down.sh) — start/stop only the
  prepared Production Read binaries; they do not provision or attest external
  infrastructure.
- [`deploy/up.sh`](../deploy/up.sh) — Development Posture stack.
- [`deploy/local-stack.sh`](../deploy/local-stack.sh) and
  [`deploy/docker-compose.yml`](../deploy/docker-compose.yml) — CI/dev/test
  fixtures, not production onboarding.

## Evidence discipline

The green PostgreSQL 14–18 matrix is strong compatibility evidence for covered
tests. It is not evidence for shapes, extensions, topology, or side effects that
the tests do not model. New public claims must add a capability-registry entry or
update an existing one with concrete implementation and test paths.
