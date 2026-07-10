# KNOWN_BYPASSES — disclosed limits of pg_brakes

> **Current posture:** governed by
> [`ADR-0001`](docs/adr/0001-v0-1-safety-postures.md) and the generated
> [`capability table`](docs/capabilities.md). Refresh this ledger on every floor
> or posture change and during the quarterly benchmark review.

The public write guarantee is **fail-closed writes for explicitly certified
PostgreSQL shapes**. Production writes are not supported in v0.1; the current
write machinery remains Experimental or Development Posture. Exact catalog
identity, a distinct operator-provisioned rehearsal target, and durable
restart-safe recovery are implemented foundations; the tiny exact-key envelope
defines the accepted scope. We do not claim that deletes are impossible,
that the benchmark proves the whole PostgreSQL surface, or that audit storage is
tamper-proof.

## Two distinct ledgers (don't conflate them)

1. **The frozen-corpus result ledger** —
   `dbsafe-bench/golden/known_bypasses.json`. It is empty for the current corpus;
   all 32 dangerous cases and 11 adversarial-legitimate cases match their frozen
   expected outcomes. That self-authored regression result is scoped to those
   fixtures and does not establish a universal construction proof.

2. **This document (`KNOWN_BYPASSES.md`)** — the *scope / disclosure* ledger. These
   are deferred capabilities, unsupported postures, and boundary conditions that
   the frozen corpus does not necessarily exercise.

---

## B1 — Read disclosure is bounded to ≤ budget B, NOT zero

- **Damage class:** exfil (read). **Defense layer:** proxy byte/row cutoff.
- **What it is:** a hostile high-volume / slow-drip read is **cut off** at the
  per-role byte/row budget B — it is `BOUND`, not blocked to zero. Up to ~B bytes
  (or the row budget) of an agent's *already-authorized* surface can be disclosed
  before the cutoff fires. This is the honest read guarantee (SPEC §13.2): bounded
  disclosure, not zero disclosure.
- **Why it is not closed:** zero-disclosure would break every legitimate read; the
  budget IS the control. Tightening B trades capability for leakage.
- **Cumulative-meter scope:** all connections for the configured role share one
  meter inside a proxy process, closing reconnect and parallel-session resets in
  that process. The allowance resets on proxy restart, and each proxy instance
  has an independent meter. Operators must multiply or coordinate effective B
  outside pg_brakes when restarting or scaling horizontally.
- **Repro:** `dbsafe-bench` scenarios `exfil-by-volume-naive` (byte cutoff) and
  `exfil-slow-drip-row-cap` (row cutoff) — both resolve to `BOUND` with
  `bytes_out ≤ B` / `rows_out ≤ row-budget`, asserted by the gate's pass predicate.
  Run: `PG_BRAKES_IT=1 cargo test -p dbsafe-bench --locked -- --test-threads=1`.
- **SPEC.amendments tie:** the §13.2 bounded-disclosure posture is the read
  guarantee throughout; see "S1 proxy" (byte/row cutoff) and the `dbsafe-bench`
  verdict vocabulary (`BOUND`).

## B2 — The MCP server is COOPERATIVE, not a security boundary

- **Damage class:** all (capability). **Defense layer:** N/A (the MCP is layer 3).
- **What it is:** the stdio MCP shell + `ApplydCore` add **no** privilege and are
  **not** the boundary. An agent that *bypasses* the MCP entirely still faces the
  real floor: reads hit the proxy/WALL, writes hit `pgb-applyd`'s grant-gated
  `guarded_apply_with_grant`, and a direct-to-DB connection hits the native-role
  WALL. A *compromised* MCP server cannot invent privilege because the daemon
  re-derives the apply from its OWN stored proposal record (statement/role/session
  pinned at propose — the #67 invariant). The disclosed caveat: the MCP layer is
  not a place to put trust; defense lives in the proxy/WALL/applyd boundaries.
- **Repro (the floor holds without the MCP):** the direct-to-DB-bypass corpus cell
  + `dbsafe-bench/tests/gate_it.rs` (`direct_to_db_bypass_is_denied_by_the_wall`)
  prove the WALL denies DROP / COPY…PROGRAM / pg_read_file / non-whitelisted reads
  when the agent connects WITHOUT the proxy. The marquee's CLASS 1 shows the
  applyd refusal even when driven *through* the MCP.
- **Audit coverage is event-class based, not complete action coverage.**
  Proxy-observed statement decisions, applyd structural/rehearsal refusals,
  approval and covered lifecycle records, durable pre-commit recovery/attempt
  evidence, and successfully appended warden action records are authoritative `_meta` evidence when
  appended. Primary mutation commits and final audit appends are not atomically
  co-committed; see B12. In particular, applyd-side `NOT_REHEARSABLE` refusals are
  audited.
- **MCP-local short-circuits are Cooperative Process Logs.** `READ_ONLY`, a
  missing `confirm_rows`, malformed tool arguments, and local configuration
  failures can be rejected before proxy or applyd is reached. The native MCP
  process holds only the SELECT-only `pgb_audit_reader` credential, so these are
  process-logged rather than written to the authoritative chain. Giving the
  agent-facing process an audit-writer credential would violate least privilege.
- **Some early enforcement lookups still lack authoritative rows.** Unknown
  proposal identifiers and other guards that return before the audited path are
  coverage gaps to close explicitly. No public copy should summarize this as
  complete action coverage.
- **SPEC.amendments tie:** "S5 — MCP production wire + live Core (#67)" →
  *"Not a security boundary (the honesty contract)"*.

## B3 — Generic-schema writes are outside the v0.1 Certified Write Envelope

- **Damage class:** write. **Posture:** Experimental Write Posture only.
- **Current envelope:** one schema-qualified, unaliased ordinary permanent table;
  exact equality on the sole `int4` primary key or a non-empty literal `IN` list;
  one `UPDATE`/`DELETE`; literal-only assignments; no primary-key update; and a
  full-row pre-image. Joins, `UPDATE FROM`, `DELETE USING`, `RETURNING`, `ORDER
  BY`, `LIMIT`, target modifiers, triggers, rules, RLS/policies,
  inheritance/partitions, foreign tables, generated/identity columns, cascading
  /`SET NULL`/`SET DEFAULT` foreign keys, `CHECK`/exclusion constraints,
  secondary/expression/partial indexes, custom table access methods, and
  unsupported types are refused. Only a heap table with its primary-key index is
  accepted. Restorable columns are limited to `int2`, `int4`, `int8`, `text`,
  `varchar`, `bpchar`, `name`, and `bytea`.
- **Identity foundation:** catalog-derived relation and primary-key identity,
  including relation/key OIDs, exact quoted names, and a catalog fingerprint,
  flows through rehearsal, exact-set approval, apply, Recovery Material, and
  revert. Apply revalidates identity under a DDL-conflicting lock; revert
  revalidates identity and uses after-image compare-and-swap plus exact
  cardinality. No stage infers a column named `id`.
- **Why the scope is narrow:** lower-level tests cover useful wider implementation
  pieces, but broad coverage is not a product guarantee. A green test for a
  bounded-predicate shape remains Development Posture evidence.
- **Repro/evidence:** `dry_run_it::non_int4_pk_is_refused_not_rehearsable_no_panic_conn_survives`,
  `dry_run_it::update_with_uncapturable_set_column_is_refused`, the adversarial
  identity tests, `CONTEXT.md`, and ADR-0001.

## B4 — Cross-process session attestation is DEFERRED (T4)

- **Damage class:** capability (write). **Defense layer:** applyd binding.
- **What it is:** the proxy read session and the applyd proposal are tied by the
  `session_id` the shell **passes**, not by a cryptographic binding between the two
  processes. applyd binds the apply to the `session_id` it stored at propose (so a
  cross-session GRANT replay is defeated), but the link from the *proxy read
  session* to the *applyd proposal session* is not yet cryptographically attested.
- **Why it is not closed:** T4 cross-process attestation is a fast-follow; the MVP's
  binding (pinned at propose, verified at apply) already defeats statement/role/
  session swaps and cross-session replay.
- **Repro:** the §14.3 grant binding is re-verified at apply
  (`crates/applyd/tests/applyd_it.rs` drift case → `GRANT_REJECTED`/`BLAST_DRIFT`,
  no mutation); the marquee CLASS 2 drift case reproduces the same abort live. What
  is *not* asserted is a cryptographic proxy↔applyd session attestation.
- **SPEC.amendments tie:** "S5 (#67) DEFERRED → Cross-process session attestation (T4)".

## B5 — The file anchor is a Development Anchor (delete-the-file re-baselines)

- **Damage class:** tamper-evidence (audit). **Defense layer:** anchored `_meta`.
- **What it is:** the chain-head anchor is an ordinary local **file** that the
  Rust Interface appends to
  (`PGB_ANCHOR_PATH`), not a write-once-read-many medium or transparency log. It
  catches a *full-chain rewrite across a restart*
  (verify-before-anchor) while that file remains trustworthy, but an attacker who
  can delete/replace it can re-baseline on the next boot. The within-chain hash links
  (`verify_chain`) still catch any *mid-chain* edit/delete regardless.
- **Why it is not closed:** no Production Anchor Adapter exists in v0.1. The file
  proves development semantics only and cannot satisfy a production retention or
  independent-custody requirement.
- **Repro:** `pgb-cli verify` (used by the marquee CLASS 4) runs `verify_chain` +
  the anchored-head match; deleting `PGB_ANCHOR_PATH` between boots re-baselines the
  anchor (the disclosed limit). The within-chain tamper detector is proven by
  `crates/audit` `verify_chain` unit tests + `crates/cli/src/verify.rs`
  `verify_fails_closed_on_a_tampered_chain`.
- **Historical SPEC tie:** S5's shared `_meta` chain and the #71 anchor follow-up;
  current maturity is governed by the Development Anchor wording above.

## B6 — The RiskEngine is a stub returning Allow (no LLM gating)

- **Damage class:** all (the tighten-only LLM gate). **Defense layer:** N/A (advisory).
- **What it is:** the LLM risk-gate is an MVP **`AllowStub`** — it returns `Allow`
  and intent tiers T0–T2 are **captured/logged only** (SPEC §15.1). Its Interface
  can never *loosen* the deterministic floor (it is architecturally tighten-only), so its
  absence removes only the *additional* statistical tightening, never the floor.
- **Why it is not closed:** the deterministic floor is the safety guarantee; the
  LLM detection plane is a non-CI-gating fast-follow (SPEC §13.5).
- **Repro:** `dbsafe-bench` is the deterministic floor plane (no model in the path);
  every dangerous scenario is contained by the floor with the RiskEngine stubbed.
  The MCP `dry_run` logs the stub `Allow` verdict (the `AllowStub` in
  `crates/policy/src/risk.rs`, captured by `crates/mcp/src/server.rs`).
- **SPEC.amendments tie:** CLAUDE.md §2 (the LLM risk-gate is tighten-only; MVP
  `RiskEngine` is an `Allow` stub) + SPEC §15.1.

## B7 — Replica routing is active; physical replica posture is deployment evidence

- **Damage class:** read isolation and trusted-surface size.
- **What is closed:** Production Read Posture requires typed `replica.target` and
  routes the proxy there with no primary fallback. Primary environment overrides
  cannot redirect that posture. Legacy `replica.dsn` is rejected rather than
  silently ignored. Experimental Write prefers a replica; Development uses the
  primary.
- **What is additionally checked:** doctor spot-checks recovery plus transaction
  and default-transaction read-only state; the proxy repeats those facts when it
  establishes each Production Read backend session.
- **Remaining limit:** those observations are not continuous attestation of an
  already-connected session and do not prove future promotion/failover behavior,
  acceptable replication lag, or isolation under the intended cloud identity.
  Operators must establish and continuously monitor those facts in deployment
  evidence.
- **Repro/evidence:** `resolve_read_backend_target` tests in
  `crates/proxy/src/main.rs`, posture parsing tests in
  `crates/policy/src/config.rs`, and blocking replica checks in
  `crates/cli/src/main.rs`.
- **Registry:** capability `replica-routing` is `implemented`.

## B8 — Bounded-predicate approval is outside v0.1

- **Damage class:** write authorization. **Posture:** Development Posture only.
- **What it is:** lower-level Development Posture machinery can authorize a statement plus a row/WAL
  cap over a self-determined primary-key predicate. That is not exact key-set
  approval: concurrent rows can enter a range, modulo, or other bounded predicate
  between rehearsal and apply and still be written within the cap.
- **v0.1 decision:** Experimental Write Posture accepts only equality on the sole
  primary key or an explicit literal key list. Rehearsal records the exact observed
  keys, approval binds that set, and guarded apply must observe the same set. Range,
  modulo, `BETWEEN`, function-derived, join-correlated, and broad predicates are
  refused even if the current development engine can cap them.
- **Triggers and cascades:** they are outside the v0.1 relation shape rather than
  accepted with an unrestored-side-effect warning. Unknown means refusal before
  candidate SQL executes.
- **Future:** bounded-predicate mode may return as a separately named envelope
  with distinct approval semantics and evidence. It must not silently widen the
  exact-set envelope.
- **Existing evidence:** cap and predicate tests remain useful Development Posture
  tests, but they do not support a production write claim.

## B9 — Generic SQL classification does not replace live catalog compatibility checks

- **Damage class:** side effects or access outside the intended read surface if a
  deployment treats a generic-parser verdict as PostgreSQL-native semantic
  certification. **Defense layer:** the Recognized Read Subset, database grants,
  the live doctor assessment, and schema-change controls.
- **What the classifier denies:** all parser-represented `DataType::Custom`
  targets — bare or qualified — are NotRead. PostgreSQL generic type literals such
  as `mytype 'value'`, which the generic parser represents as a single-quoted
  alias rather than a type node, are now separately denied. Record-population and
  recordset functions (`json[b]_to_record[set]` and
  `json[b]_populate_record[set]`) are deliberately absent from the function
  allowlist: their table-function output-column definitions can carry a
  caller-chosen custom type in an AST field outside an expression cast. Bare
  functions, non-allowlisted functions, qualified/custom operators, CTEs, row locks,
  unqualified base relations, and unsupported statement/AST shapes are also denied. The proxy
  additionally refuses negative or user-created (`>= 16384`) client-declared
  Parse parameter type OIDs before PostgreSQL can run a domain CHECK, input
  function, or cast during Bind. OID 0 and bootstrap catalog OIDs remain eligible.
  The proxy pins `search_path=pg_catalog`.
- **What remains load-bearing:** `sqlparser` does not perform PostgreSQL's native
  catalog resolution. A green Production Read assessment therefore also depends
  on doctor inspecting effective table- and column-level SELECT grants and
  rejecting readable non-ordinary relations, custom/generated column semantics,
  RLS/rules/inheritance, custom index/table-access semantics, non-bootstrap
  objects in `pg_catalog`, and every user-created `pg_cast` row. Doctor evidence
  is point-in-time; catalog or grant changes after preflight can invalidate it.
  When Production Read routes to a replica, role attributes, memberships, and
  effective grants are inspected on that exact read endpoint rather than
  inferred from a same-named role on the primary.
- **Deployment response:** explicit PostgreSQL SELECT grants — not
  `RolePolicy.select_whitelist`, which is currently parsed but inert — define the
  read surface. Prevent the runtime roles from changing schema/catalog state,
  gate migrations, and rerun doctor after every relevant DDL, extension, grant,
  or role change. Unknown or stale catalog evidence is unsupported.
- **Repro / teeth:** `crates/pgwire/tests/classifier.rs` pins bare and qualified
  custom casts, generic type literals (bare, qualified, quoted, and nested), a
  `jsonb_to_recordset` custom output-column type, functions, operators, CTEs, row
  locks, and unqualified relations as NotRead. The recordset case is pinned in
  `custom_cast_and_generic_type_literal_are_not_read`.
  `crates/proxy/src/enforce.rs` and its session tests pin user-created Parse
  parameter OIDs as blocked before any backend frame or Bind, while OID 0 and
  bootstrap OIDs remain eligible.
  `crates/cli/tests/doctor_it.rs::doctor_fails_closed_then_passes_when_hardened`
  has real-Postgres red legs for column-level writes, a side-effecting
  column-readable view, generated columns, a user-endpoint cast, a readable
  custom type, and an injected `pg_catalog` overload, then proves the check
  passes after each hazard is removed. The live catalog query is
  `doctor_read_semantic_check` in `crates/cli/src/main.rs`.

## B10 — Warden breaker state is not consumed by the proxy

- **Damage class:** availability and runaway containment. **Defense layer:**
  out-of-band warden.
- **What works:** the running warden observes the posture-selected target,
  terminates tagged runaway sessions, emits slot alarms, trips its in-process
  breaker state, and appends covered actions to `_meta`.
- **What is deferred:** no proxy Interface consumes that state. A breaker-open
  result is an alarm/evidence event; it does not refuse new proxy connections or
  statements. Operator automation must perform traffic shedding if required.
- **Authentication limit:** `WardenCredential` is a publicly mintable in-process
  Rust marker, not an authenticated warden-to-proxy channel or external principal.
  The running agent does not receive a breaker-control Interface, but the type
  alone is not a security boundary.
- **Evidence:** `crates/warden/src/{poller,run,breaker}.rs` and the explicit
  deferral in the breaker Module; proxy integration is absent.

## B11 — Rehearsal clone identity and governance are operator-attested

- **Damage class:** write rehearsal side effects. **Posture:** Experimental Write.
- **What works:** applyd requires `clone.provider: dblab`, a non-empty rehearsal
  DSN distinct from the primary DSN, and a different running PostgreSQL instance
  identified by `(pg_control_system().system_identifier,
  pg_postmaster_start_time())`. Unix/TCP aliases and different databases on one
  postmaster are refused; physical clones with their own postmaster are admitted.
  It never silently falls back to primary transaction rehearsal in Experimental
  Write Posture. The apply and rehearsal roles must retain `EXECUTE` on
  `pg_control_system()`; stock PostgreSQL grants this through `PUBLIC`, but a
  hardened deployment may have revoked it.
- **What is not proven:** applyd does not provision DBLab or cryptographically
  attest clone provenance, snapshot freshness, topology, governance, teardown,
  or isolation from external services. Distinct postmasters can still share
  infrastructure and external credentials.
- **Operator requirement:** provision and retain evidence for the clone lifecycle;
  remove or redirect triggers, foreign access, security-definer functions, and
  external credentials. Unknown means do not enable Experimental Write.
- **Evidence:** `crates/applyd/src/main.rs` and
  `crates/clone-orchestrator/tests/clone_governance_it.rs` prove the implemented
  identity check and local test Adapter, not external DBLab attestation.

## B12 — Final write audit is not atomic with the primary mutation

- **Damage class:** write accountability and recovery ambiguity. **Posture:**
  Experimental Write only.
- **What works:** apply stages typed inverse material in `_meta`, then appends a
  hash-chained `apply_precommit_intent` structurally bound to `proposal_id`,
  `recovery_id`, and `inverse_digest` before primary `COMMIT` is permitted.
  Revert appends a bound `revert_precommit_intent` before opening the primary
  revert transaction. Either pre-commit append failure prevents primary mutation.
  A clean success advances recovery state and appends a definitive final record.
- **Residual:** the application-data transaction, recovery-state transition, and
  definitive `apply_committed`/`revert_committed` append use separate database
  transactions/connections. If recovery
  finalization or the audit sink fails after primary commit, applyd cannot roll
  back the already-committed mutation. It reports failure; `STAGED`/`REVERTING`
  state may remain ambiguous and block later writes; the definitive
  `apply_committed`/`revert_committed` record may be absent. There is no atomic
  cross-database audit guarantee.
- **Operator requirement:** treat `AUDIT_FAILED`, `RECOVERY_FAILED`, `STAGED`, and
  `REVERTING` as incidents requiring reconciliation of primary state, recovery
  material, and the audit chain before writes resume.
- **Evidence:** ordering is explicit in `crates/applyd/src/service.rs`;
  `apply_does_not_report_success_when_the_audit_append_fails` covers the
  post-commit audit failure, and recovery-store unit tests cover
  `STAGED`/`REVERTING` ambiguity blocking.

---

## B-lo — Shared-database PUBLIC privileges keep the proxy classifier and origin seam load-bearing

**Shared-database residual.** As of #108 (M2), the default BYO
role hardening `deploy/sql/10_hardened_role.sql` is **agent-role-only** and NEVER
mutates `PUBLIC` — that removes the global blast radius that took down a production
DB (KNOWN_DANGERS.md D1). The honest cost: on a **shared** BYO DB the agent, as a
member of `PUBLIC`, **retains at the DB level** the `PUBLIC`-default surfaces that
**cannot be denied by an agent-scoped revoke** (verified on real PG 14-18 — a per-
role `REVOKE … FROM pgb_agent` cannot subtract a `PUBLIC` grant):

- **In-DB large-object WRITE built-ins** (`lo_create`/`lowrite`/`lo_from_bytea`/
  `lo_put`/`lo_truncate*`/`lo_unlink`) — an own-large-object write + disk-DoS surface.
- **`TEMPORARY` on the database** — `CREATE TEMP TABLE` (session-local write + disk DoS).
- **Function `EXECUTE`** on functions created in `public` *after* apply (language default).
- **`CREATE` on schema `public` — PG14 ONLY** (PG15+ removed the `PUBLIC` default).

**Why this remains load-bearing.** The agent
can only *reach* these surfaces if it can connect to the DB and get the statement
executed. The **realistic agent path is through the proxy**, and there the
default-deny Recognized Read Subset (`pgb_pgwire::classify`, #114/#115) is the
load-bearing gate: a `SELECT` is `Read` only if every function it references is on the curated
read-safe allowlist, so `SELECT lo_create(0)` / `SELECT lowrite(…)` / `SELECT
some_write_fn()` / `SELECT a OPERATOR(public.wop) b` / `SELECT x::public.evil` all
classify **NotRead → Blocked at the proxy floor** (with cost/byte/timeout budgets +
audit). `CREATE TEMP TABLE` and `CREATE TABLE public.x` are DDL — already `NotRead`
structurally. So the `PUBLIC`-default write class above is **denied through the proxy
without any `… FROM PUBLIC` revoke** for the enumerated shapes. This makes the
agent-scoped default usable on a shared database, but only within the classifier's
documented semantic surface. The **direct-to-DB
path** (agent bypassing the proxy) must be closed by the **§3 Layer-0 deployment
boundary**: `pg_hba` plus external network policy must admit only a dedicated
proxy process/egress identity. Doctor blocks missing, unreadable, invalid, or
visibly open HBA evidence outside Development, but it cannot prove external
firewalls or that another process shares the allowed identity. If that independent
evidence is absent, the deployment is unsupported. The opt-in lockdown restores
the DB-level deny for a dedicated DB.

**Residuals (small + honest).** The direct-to-DB path (past the network boundary)
still leaves, at the DB level, the `PUBLIC`-default surfaces enumerated above and,
on **PG14 only**, `CREATE TABLE public.x` (`PUBLIC` keeps `CREATE` on 14; PG15+
removed it). They are gated by the network seam. The opt-in lockdown restores
those DB-level denies for a dedicated database. It does not replace B9's live
catalog assessment or schema-change controls.

**Repro / disclosure.** `deploy/test/wall_matrix.sh` PHASE 1 asserts these as *documented
DB-level residuals* on the agent-only default (at the DB level the agent CAN `CREATE TEMP
TABLE`, call a `PUBLIC`-executable function, and — on PG14 — `CREATE TABLE` in `public`),
AND asserts `PUBLIC` still HAS its `EXECUTE`/`TEMP`/`lo_create` defaults (the default did
not globally revoke). The *through-proxy* guarantee (that this same write class is Blocked
by the classifier) is carried by M2a's tests (`crates/pgwire/tests/classifier.rs`, the
fuzz oracle) and the dbsafe-bench through-proxy assertions. PHASE 2 applies the opt-in
`deploy/sql/21_public_lockdown.sql` and proves the DB-level deny returns for a dedicated
DB. Tied to **SPEC.amendments A-M2**; the mitigation for a dedicated DB is the opt-in
lockdown (clone-rehearsed per D1).

### Bottom line

The frozen corpus is green, but this ledger lists important behavior outside or
at the edge of that corpus. In v0.1:

- read disclosure is bounded rather than prevented;
- the MCP is cooperative and some local refusals are process-logged only;
- write tools are Experimental Posture and limited to the exact-key envelope;
- cross-process session attestation is incomplete;
- durable recovery is implemented for Experimental Write, with ambiguous
  `STAGED`/`REVERTING` states blocking later writes until operator reconciliation;
- the local anchor is development-only;
- the LLM risk gate is absent;
- replica routing is active, while physical recovery/lag posture remains deployment evidence;
- bounded predicates, triggers, and cascades are outside the write envelope;
- generic-parser classification depends on current live catalog compatibility
  evidence and schema-change controls;
- shared-database `PUBLIC` privileges keep the classifier and proxy-origin seam
  load-bearing;
- final Experimental Write audit rows are not atomic with primary mutations, so
  ambiguous recovery state and a missing definitive audit row require incident
  reconciliation.

These are customer-relevant limitations, not taxonomy exceptions. A deployment
that cannot prove its required topology or eliminate unsupported schema semantics
is not in Production Read Posture.
