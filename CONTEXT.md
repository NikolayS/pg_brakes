# pg_brakes domain language

This file defines the safety terms used by code, policy, tests, and public
documentation. A guarantee is valid only when its prerequisites are proven by
the runtime posture and the capability registry.

## Runtime postures

### Production Read Posture

The only v0.1 posture eligible for production evaluation. The agent receives the
five read tools only, connects through the proxy-origin seam to a physical
replica, and is constrained by the WALL, the Recognized Read Subset,
byte/row/time/window budgets, cancellation, warden monitoring, and Authoritative
Audit Evidence. A production verdict requires every load-bearing deployment
prerequisite to be proven; an unknown prerequisite is unsupported, not a
warning. The repository alone does not confer production support.

### Experimental Write Posture

An explicitly enabled, non-production posture for the Certified Write Envelope.
It never falls back to primary transaction rehearsal. Applyd verifies a distinct
running-postmaster identity, while the operator attests clone provenance,
freshness, isolation, and governance. If rehearsal, approval, recovery
durability, or database-visible prerequisites are unavailable, the runtime
refuses the write. Applyd cannot detect missing external governance evidence, so
the operator must not enable this posture when that evidence is unknown.

### Development Posture

A local-test posture that may use development Adapters such as a file anchor or
throwaway Postgres. It must be named as development in output and documentation
and can never produce a production-supported verdict.

## Write safety

### Certified Write Envelope

The complete set of PostgreSQL write shapes the deterministic floor accepts.
For v0.1 it is deliberately tiny: one schema-qualified, unaliased ordinary
permanent table; one `UPDATE` or `DELETE`; exact equality on the sole `int4`
primary key or a non-empty `IN` list of `int4` literals; literal-only `UPDATE`
assignments; full-row pre-image; and no primary-key update. `UPDATE FROM`,
`DELETE USING`, joins, `RETURNING`, `ORDER BY`, `LIMIT`, target modifiers,
triggers, rules, RLS/policies, inheritance/partitions, foreign tables,
generated/identity columns, cascading/`SET NULL`/`SET DEFAULT` foreign keys,
`CHECK`/exclusion constraints, secondary/expression/partial indexes, custom table
access methods, and unsupported column types are refused. Only a heap table with
its primary-key index is accepted. Restorable column types are `int2`, `int4`,
`int8`, `text`, `varchar`, `bpchar`, `name`, and `bytea`. Anything outside the
envelope is refused.

### Certified Target

Catalog-derived, exact PostgreSQL identity for the target relation, its primary
key, and its restorable columns. It includes relation OID, key attnum/type OID,
exact quoted names, and a catalog fingerprint. Certification creates it once;
rehearsal, exact-set approval, guarded apply, recovery capture, and revert
consume and revalidate the same identity and never substitute a conventional
column name such as `id`.

### Isolated Rehearsal

Execution of candidate SQL on an operator-provisioned target asserted to be a
governed clone rather than the production primary. Applyd proves a different
running PostgreSQL instance using `(pg_control_system().system_identifier,
pg_postmaster_start_time())`; Unix/TCP aliases and separate databases on one
postmaster are refused, while a physical clone with its own postmaster is
admitted. The apply and rehearsal roles must be able to execute
`pg_control_system()`. Applyd does not provision DBLab or attest provenance,
freshness, external-side-effect isolation, or lifecycle governance. A
transaction rolled back on the primary is not Isolated Rehearsal. Unknown
instance identity is a refusal; governance remains operator evidence.

### Recovery Material

The durable, restart-safe record needed to restore an applied write: the exact
Certified Target identity, full pre-images, inverse operation, ordering, apply
identity, and recovery state. Apply may not report success until Recovery
Material is durable. A boolean `reversible` without retrievable Recovery
Material is not reversibility.

### Certified Approval

An owner-only CLI ceremony over the exact canonical binding returned by applyd:
SQL, role/session, proposal and rehearsal identity, catalog identity, cap, typed
key-set checksum, nonce, and expiry. The operator sees and confirms the binding,
then signs locally; private key material never crosses the applyd socket. Applyd
revalidates the stored and inspected binding, execution role, authority, TTL,
signature, and single-use state. The shipped approver identity is based on socket
and signing-key custody, not WebAuthn, an identity provider, or dual control.

### Recovery Receipt

The operator-facing identifier and state returned after durable Recovery
Material exists. It is the only input accepted by the revert workflow, which is
signed-approval-gated and single-use. Runtime revert revalidates catalog identity,
compare-and-swaps captured after-images, and requires exact cardinality within one
row-restore transaction; an integration test separately compares restored rows
byte-for-byte. Recovery finalization and the final audit append are separate from
that transaction and may fail afterward.

## Read safety

### Recognized Read Subset

The SQL forms the generic parser and curated semantic allowlist classify as
read-safe. Unsupported or recognized-dangerous forms are denied, but this is not
PostgreSQL-native catalog resolution. The known generic type-literal AST mismatch
is explicitly denied, while a current green doctor catalog assessment and
schema-change controls remain deployment constraints.

### Cumulative Window Meter

The byte/row allowance shared by all connections for the configured role inside
one proxy process. It closes reconnect and parallel-connection resets within
that process. It resets when the process restarts and is not coordinated across
multiple proxy instances.

### Verified PostgreSQL Transport

For production postures, agent-to-proxy and every PostgreSQL TCP hop validate
the peer certificate and expected hostname without plaintext downgrade. The
proxy additionally verifies the backend SCRAM server signature. Synchronous
control-plane Modules share the `pgb-pg-client` Adapter and may use a local Unix
socket instead. Explicit plaintext TCP belongs only to Development Posture.

## Evidence and capability

### Capability Registry

The machine-readable source of truth for capability maturity, runtime posture,
prerequisites, limitations, and verification evidence. It distinguishes
`implemented`, `experimental`, `development-only`, `parsed-but-inert`, and
`deferred`. Runtime output and public status tables derive from it or are checked
against it in CI.

### Authoritative Audit Evidence

An event durably appended to the canonical `_meta` hash chain by an enforcement
process. Current coverage is event-class-specific: proxy statement decisions and
cutoffs; covered applyd certification, refusal, approval, lifecycle, and
pre-commit recovery/attempt records; and successfully appended warden action
records. Primary
apply/revert commits are not atomically co-committed with final `_meta` records. A
post-commit sink/finalization failure can therefore leave explicit ambiguous
recovery state and no definitive final audit row. MCP-local checks, requests
rejected before enforcement, and some early applyd lookups are not Authoritative
Audit Evidence.

### Cooperative Process Log

An event emitted only by the agent-facing MCP process before an enforcement
process is reached. It is useful operational evidence but is not Authoritative
Audit Evidence, because the MCP holds no audit-writer credential.

### Development Anchor

The local file/HMAC Adapter used to exercise anchoring semantics. It is
deletable and re-baselinable and therefore is not a production WORM anchor.

### Production Anchor

An independently administered, retention-enforced WORM or transparency-log
Adapter with production key separation. No Production Anchor Adapter exists in
v0.1; Production Read Posture must report that limitation explicitly.
