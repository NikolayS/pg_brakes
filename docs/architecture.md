# pg_brakes architecture

The current architecture follows
[`ADR-0001`](adr/0001-v0-1-safety-postures.md). Capability maturity and evidence
come from [`capabilities.json`](../capabilities.json), rendered in
[`capabilities.md`](capabilities.md). The files under `docs/spec/` are historical
design records, not the current status ledger.

## Runtime postures

### Production Read Posture

The only v0.1 posture eligible for production evaluation. The agent receives read
tools, reaches PostgreSQL through the proxy-origin seam, and is constrained by:

- the native least-privilege WALL role;
- extended-protocol-only, default-deny handling of the Recognized Read Subset;
- row, byte, statement-time, and cumulative-window budgets;
- cancellation and the out-of-band warden;
- authoritative `_meta` audit evidence.

Eligibility is refusal-oriented: an unknown network origin, credential path,
transport mode, audit sink, or operational prerequisite is unsupported. The
proxy uses mutually verified backend SCRAM and CA/hostname-verified TLS on its
read-backend hop with no plaintext fallback. Applyd, warden, audit, doctor, and
the MCP audit reader use a shared synchronous connector: TCP defaults to
certificate- and hostname-validated TLS with no downgrade; production postures
reject explicit plaintext TCP; Unix sockets are accepted as local OS transport.
Extra trust roots come from `PGB_PG_ROOT_CERT` or `PGSSLROOTCERT`. Doctor makes
missing/open HBA, replica, and audit evidence blocking outside Development
Posture. External firewall, cloud-network, and dedicated process/egress identity
still require deployment evidence.

### Experimental Write Posture

Non-production. Candidate SQL may execute only after catalog certification and
only on an operator-provisioned rehearsal target proven to be a different
running PostgreSQL instance. The v0.1 Certified Write Envelope is one
schema-qualified, unaliased ordinary permanent table; an exact-literal-key
`UPDATE` or `DELETE`; literal-only assignments; full-row pre-image; a sole
`int4` primary key; and the catalog/type/constraint exclusions defined in
[`CONTEXT.md`](../CONTEXT.md).

Apply may report success only after durable Recovery Material exists. Revert
must accept a Recovery Receipt, survive process restart, and require a signed,
single-use operator approval. Applyd implements these foundations with a write-ahead `_meta`
record and an operator-only revert RPC. Writes remain experimental because clone
provenance/governance, operator identity, production audit retention, operational
hardening, and independent review are not production-qualified.

### Development Posture

The local stack and integration suites use throwaway PostgreSQL clusters,
primary transaction rehearsal, and a local file/HMAC anchor. These are useful
test Adapters but cannot establish production eligibility.

## Enforcement layout

```text
                           cooperative
agent --------------------> pgb-mcp
                               |
                 reads         | writes (experimental)
                               |
                               v
                     +-------------------+
                     | proxy / applyd    |
                     +---------+---------+
                               |
                  dedicated proxy origin
                               |
                               v
                    PostgreSQL WALL roles
                               |
             +-----------------+-----------------+
             |                                   |
       application data                  authoritative _meta

pgb-warden ---- monitor/terminate --------> tagged agent sessions
operator-provisioned target <--- rehearsal --- experimental write path
```

The MCP process is deliberately cooperative. It improves intent and UX but is
not a security seam. A hostile client can skip MCP, so the role wall, network
topology, proxy, applyd, and warden own enforcement.

## Read flow

1. The agent connects to the proxy using the PostgreSQL extended protocol.
2. The proxy authenticates the agent and originates a separate backend session
   as the least-privilege `pgb_agent` role.
   In Production Read, doctor validates the configured role on the actual
   replica endpoint; it does not substitute primary-side facts about a
   same-named role.
3. Simple-query and frontend COPY frames are rejected. Within the generic
   parser's Recognized Read Subset, stacked statements, non-read statements,
   non-allowlisted functions, and unsupported expression shapes are denied.
   Negative or user-created Parse parameter type OIDs are denied before Bind.
   Startup/tagged frame sizes are allocation-capped; every agent frame has a
   receive deadline and every proxy process has a concurrent-session cap.
4. PostgreSQL grants provide default-deny data access. The proxy injects a
   statement timeout, meters result rows and bytes, enforces the cumulative
   window, and cancels or closes on overrun.
5. The warden monitors and terminates tagged agent sessions, emits slot alarms,
   trips a local breaker model, and attempts to append action records. Its Rust
   marker is not external authentication. The proxy does not consume breaker
   state, so it does not currently shed new traffic.
6. Covered enforcement evidence is appended to the canonical `_meta` hash chain.

The classifier is load-bearing on a shared database because the agent-scoped
hardening intentionally does not alter global `PUBLIC` privileges. The known
semantic residuals are documented in
[`KNOWN_BYPASSES.md`](../KNOWN_BYPASSES.md). A dedicated database with stricter
global revokes reduces that trusted surface. Production Read Posture requires a
typed `replica.target`, routes reads there, and forbids primary fallback. The
operator must still establish that the endpoint is physically read-only and has
an acceptable recovery/lag posture.

The cumulative byte/row meter is shared across concurrent and reconnecting
sessions for the configured role inside one proxy process. It resets on process
restart and each proxy instance has an independent allowance.

## Write flow required by ADR-0001

```text
candidate
   |
   v
PG-aware certify ---- refusal on unknown/unsupported semantics
   |
   v
Certified Target + catalog fingerprint + exact keys
   |
   v
operator-provisioned rehearsal ---- exact observed key set + recovery shape
   |
   v
signed, single-use exact approval
   |
   v
guarded apply txn
   |-- revalidate catalog identity and exact keys
   |-- capture live full-row pre-images
   |-- execute generated, exactly quoted SQL
   |-- enforce caps and effect invariants
   |-- durably store Recovery Material
   `-- commit only after Recovery Material is staged durably
   |
   v
Recovery Receipt ---- restart-safe, signed-approval CAS/cardinality revert
```

Catalog-derived relation/PK identity flows through rehearsal, exact-set approval,
apply, inverse, and revert; quoted names are preserved; catalog fingerprints are
revalidated; and primary-key updates are refused. Exact-key certification is the
only shape accepted by the Experimental Write Posture. It remains experimental
because clone governance is operator-asserted and operator identity, audit
retention, operational hardening, and independent review are not
production-qualified.
Development alone permits primary transaction rehearsal. Production write tools
stay disabled.

## Exact PostgreSQL identity

A Certified Target must come from the PostgreSQL catalog and carry relation OID,
schema and relation identifiers, primary-key attnum/name/type, and restorable
column metadata. Identifiers are always schema-qualified and quoted from catalog
values. Rehearsal, guarded apply, Recovery Material, and revert consume that same
identity; none may substitute a conventional name such as `id`.

Catalog fingerprints are revalidated both on the clone and inside the primary
apply transaction. Rename, type, trigger, rule, relation-kind, or envelope-shape
drift is a refusal.

## Rehearsal placement

An operator-provisioned rehearsal Adapter is mandatory for Experimental Write Posture.
Applyd requires `clone.provider: dblab`, a non-empty `PGB_REHEARSAL_DSN` distinct
from the primary DSN, and a different `(pg_control_system().system_identifier,
pg_postmaster_start_time())` before it accepts experimental requests. This
refuses Unix/TCP aliases and separate databases on one postmaster while admitting
physical clones with a distinct postmaster start. Both database roles need
`EXECUTE` on `pg_control_system()`; stock PostgreSQL supplies it through
`PUBLIC`, but hardened deployments may revoke it. Instance separation is not an
attestation of DBLab provenance, freshness, or isolation from external systems.
Applyd does not itself provision that external clone; the operator remains
responsible for DBLab lifecycle and governance.
`LocalCloneProvider` supplies a governed
`pg_basebackup` clone for development and integration testing. The `NoneProvider`
primary path is Development Posture only.

Rollback protects ordinary transactional row changes. It does not recall
sequence values, external HTTP calls, foreign-system writes, filesystem effects,
or arbitrary trigger behavior. Unknown placement or side effects mean refusal.

## Approval Interface

The owner-only CLI calls `inspect_approval` before any signature exists. Applyd
returns the canonical binding and typed exact key set; the CLI prints every field,
checks its hash, and requires either the exact interactive confirmation phrase or
an explicit `--non-interactive-evidence <change-id>`. The Ed25519 seed stays in
the CLI process. Only the binding, signature, caller-supplied approver id, and
confirmation evidence cross the Unix socket.

Applyd requires the approver id to differ from the requester and revalidates the
stored proposal, inspected binding, catalog-bound target, execution role,
configured public key, request deadline, hard 30-minute ceiling, and single-use
request state. This is not a WebAuthn/IdP-backed operator UI or dual-control
workflow; identity assurance comes from owner-only socket and signing-key custody.
The socket path must be absolute. Applyd creates a missing parent at `0700`, but
an existing parent must already be a non-symlink directory with no group/other
permissions; it is never chmod'd into compliance. The bound socket is `0600`.

## Recovery durability

Experimental applyd uses a PostgreSQL `_meta` Recovery Store:

1. Guarded apply serializes the full typed inverse to JSON, hashes it with
   SHA-256, and persists it as `STAGED` before primary commit. Persistence failure
   rolls the primary transaction back.
2. After primary commit returns, applyd transitions the record to `APPLIED` and
   returns its Recovery Receipt. A failed transition is reported explicitly.
3. `pgb-cli revert <recovery-id> <approver-id>` reads the owner-only applyd socket
   and operator seed from its environment, generates a 32-byte CSPRNG nonce and
   five-minute expiry, and signs locally. Only recovery id, approver id, nonce,
   expiry, and Ed25519 signature cross the socket. Applyd verifies the request,
   durably inserts the globally unique nonce, hash-verifies the inverse, and
   atomically moves `APPLIED → REVERTING`.
4. Revert revalidates catalog identity, compares each current row to its captured
   after-image, and requires exact cardinality. A successful atomic revert moves
   `REVERTING → REVERTED`; failure records the error and returns to `APPLIED`, but
   the consumed nonce cannot be reused.

Because primary and `_meta` cannot co-commit, a crash can leave `STAGED` or
`REVERTING` evidence with an ambiguous outcome. Applyd blocks subsequent writes
until an operator reconciles it; it never guesses or replays. The real-PostgreSQL
integration test drops the original in-memory Adapter, reconnects after the
simulated daemon restart, loads and hash-verifies the inverse, reverts, and
compares the restored rows byte-for-byte.

The byte-for-byte comparison is integration evidence, not a separate runtime
diff system. The runtime protection is catalog validation plus after-image
compare-and-swap and cardinality.

## Audit evidence

Authoritative audit evidence currently covers events that reach enforcement:

- proxy-observed statement allows, blocks, rejects, and cutoffs;
- covered applyd structural/rehearsal refusals after sufficient proposal context
  exists;
- approval inspection, signed-grant, guarded-apply, recovery, and signed
  operator-revert lifecycle records handled by enforcement processes;
- durable inverse material plus bound `apply_precommit_intent` before primary
  COMMIT and bound `revert_precommit_intent` before the primary revert transaction;
- warden action records successfully appended by the running loop. A sink failure
  stops that loop but cannot undo an already-issued backend termination.

Primary apply/revert commits and final `_meta` appends use separate connections
and are not one atomic transaction. A later recovery-state finalization or audit
append can fail after the row mutation committed, leaving `STAGED`/`REVERTING`
ambiguity and no definitive final audit record. The daemon reports that failure
and blocks later writes for reconciliation; it cannot retroactively make the
cross-database evidence atomic.

MCP-local argument/schema checks and failures before proxy or applyd are
Cooperative Process Logs. The MCP process intentionally has no audit-writer
credential, so those records do not enter the authoritative chain automatically.

The `_meta` chain is tamper-evident. The only shipped anchor Adapter is a local
file plus development HMAC key; deleting it permits a new baseline. Startup use
of that Adapter does not make it production storage. A production
retention-enforced anchor and production key separation are deferred.

## Deployment support

Self-managed PostgreSQL can close the direct path with `pg_hba.conf` plus network
policy. Managed-cloud and Kubernetes deployments need a dedicated proxy egress
identity that other workloads cannot share. The repository documents the general
requirement in [`deploy/hba/NETWORK-POLICY.md`](../deploy/hba/NETWORK-POLICY.md),
but does not yet ship production-qualified recipes for common clouds.

`pgb-cli doctor` validates roles, grants, replica reachability, audit evidence,
and HBA facts. Missing, unreadable, invalid, or visibly open evidence is blocking
outside Development Posture. Database-visible HBA state still cannot prove an
external firewall, cloud security group, Kubernetes policy, or dedicated proxy
process identity; those remain deployment prerequisites under ADR-0001.
For Experimental Write, the applier assessment rejects effective table- or
column-level writes beyond the envelope, CREATE/TRUNCATE privileges, dangerous
attributes or memberships, and ownership throughout the persistent
owner-bearing catalogs checked by PostgreSQL. These catalog and role snapshots
must be refreshed after relevant DDL, ownership, grant, role, or endpoint
changes.

## Current Module map

- `pgb-pgwire` — PostgreSQL wire codec and SQL classification.
- `pgb-proxy` — inline read enforcement and statement audit.
- `pgb-warden` — out-of-band monitoring, cancellation, alarms, and in-process
  breaker state; proxy traffic-shed consumption is deferred.
- `pgb-policy` — roles, budgets, approval grants, and the stub risk seam.
- `pgb-clone-orchestrator` — proposals, rehearsal, clone governance, guarded
  apply, typed inverse, and revert primitives.
- `pgb-applyd` — write lifecycle over an owner-only local socket.
- `pgb-audit` — canonical records, PostgreSQL sink, chain verification, and the
  Development Anchor.
- `pgb-pg-client` — verified synchronous PostgreSQL transport Adapter.
- `pgb-mcp` — native Rust agent-facing tool server.
- `pgb-cli` — doctor, approval, and verification commands.

See [`components.md`](components.md) for file-level entry points and
[`capabilities.md`](capabilities.md) for authoritative maturity.
