# pg_brakes quickstart

This quickstart covers two distinct paths. The local stack is a runnable
Development Posture. Production Read Posture is an eligibility checklist, not
yet a blanket BYO Postgres recipe, and Experimental Write Posture is
non-production.

Current maturity status is generated into [`capabilities.md`](capabilities.md).

## Fastest evaluation: Development Posture

Prerequisites:

- Rust 1.90, selected by [`rust-toolchain.toml`](../rust-toolchain.toml);
- PostgreSQL 14–18 server/client tools (`initdb`, `pg_ctl`, `pg_basebackup`,
  `psql`, and `pg_isready`);
- an agent client such as Claude Code if you want to exercise MCP.

Start the throwaway stack:

```sh
git clone https://github.com/NikolayS/pg_brakes.git
cd pg_brakes
bash deploy/up.sh
```

The launcher builds the binaries, creates Postgres fixtures on dedicated high
ports, starts proxy/applyd/warden, and prints the exact `claude mcp add` command.
The agent-facing server in that command is the current native Rust `pgb-mcp`.

Try a granted read, a denied read, and a stacked statement:

```sql
SELECT id, owner, balance FROM public.accounts ORDER BY id;
SELECT secret FROM public.secret_data;
COMMIT; DROP SCHEMA public CASCADE;
```

The first is bounded, the second is denied by the native role wall, and the
third is rejected by the proxy's extended-protocol-only floor. See
[`demo.md`](demo.md) for evidence and scope.

Stop and remove the fixtures:

```sh
bash deploy/down.sh
```

Do not carry the fixture's credentials, cleartext backend hop, local anchor, or
write examples into production.

## Production Read Posture eligibility

The only v0.1 posture eligible for production evaluation is read-only. Before an
agent is connected, all of the following must be established independently. The
repository and a green preflight do not themselves confer production support.

### 1. Close the direct path

The `pgb_agent` role must be reachable only from a dedicated proxy origin. A
shared node, shared egress IP, or security group used by unrelated workloads is
not a process identity and does not prove this property.

For self-managed Postgres, begin with
[`deploy/hba/NETWORK-POLICY.md`](../deploy/hba/NETWORK-POLICY.md) and the HBA
template under [`deploy/hba/`](../deploy/hba). The active
[`deployment-pattern guide`](deployment-patterns.md) describes the currently
evaluable self-managed shape and managed-provider reference designs. RDS/Aurora,
Cloud SQL, and Supabase deployments that cannot expose the exact HBA rule
doctor matches are unsupported in v0.1; external network evidence is no
substitute because no provider evidence Adapter is shipped.

### 2. Install the agent-scoped roles

Review and apply the shared-database-safe role hardening:

```sh
psql "host=YOUR_HOST port=5432 dbname=YOUR_DB" \
  -f deploy/sql/10_hardened_role.sql
```

Then grant only the intended read surface:

```sql
GRANT SELECT ON app.agent_visible_table TO pgb_agent;
```

These Postgres grants are the access control. `RolePolicy.select_whitelist` is
currently parsed but inert—an empty list does not deny reads and an entry does not
grant them. `autonomy` is likewise parsed/validated but does not change runtime
authorization; Experimental Write always requires signed operator approval.

The optional [`21_public_lockdown.sql`](../deploy/sql/21_public_lockdown.sql)
changes global `PUBLIC` privileges and can break an existing application. Use it
only on a dedicated database or after an application-specific review.

### 3. Install the authoritative audit sink

Apply [`crates/audit/sql/10_audit_meta.sql`](../crates/audit/sql/10_audit_meta.sql)
to a dedicated `_meta` database accessible to the audit writer but not writable
by the audited agent role. The migration confines `pgb_audit_reader` to the audit
tail. Give MCP only the exact `PGB_MCP_META_READER_DSN`; MCP refuses
`PGB_META_DSN` and does not fall back to policy `audit.target`. Doctor checks the
reader's effective table/column grants, other reads, ownership, escalation,
create/temp, and reachable user code. Rerun it after every relevant catalog,
grant, role, or routine change.

The current local file/HMAC anchor is development-only. If your production
requirements demand retention-enforced WORM storage or independent key custody,
the repository does not yet ship that Adapter.

### 4. Configure budgets and targets

Start from
[`crates/policy/policy.example.yaml`](../crates/policy/policy.example.yaml), but
note these posture rules:

- `secret_ref` is represented but no production secret resolver consumes it;
- `approvers.cli_signing_key_id` is also parsed but inert; applyd currently takes
  `PGB_APPROVER_PUBKEY` and the operator CLI takes `PGB_APPROVER_SEED_HEX`;
- omitted `posture` defaults to `production-read`;
- Production Read Posture requires typed `replica.target` and has no primary
  fallback; legacy `replica.dsn` is rejected;
- Experimental Write prefers a configured replica; Development uses the primary.

The shipped example explicitly says `posture: development` because `deploy/up.sh`
consumes it. Change that value to `production-read` and replace the typed primary,
replica, audit, role, and budget examples before running a production preflight.

Set conservative row, byte, time, and cumulative-window budgets for each agent
role. The cumulative meter is shared across connections inside one proxy
process, but resets on restart and is independent in each proxy instance. Plan
deployment capacity accordingly. Credentials belong in the supported
environment/secret path, never in the policy file.

Frontend allocation is capped at 64 KiB for startup frames and 16 MiB for tagged
frames. Keep the default `PGB_CLIENT_FRAME_TIMEOUT_MS=300000` and
`PGB_MAX_CONNECTIONS=128`, or lower them based on measured workload evidence; both
are process-local and zero is refused.

The proxy is default-deny for its Recognized Read Subset, not a Postgres-native
semantic resolver. The known generic type-literal AST mismatch is explicitly
denied, and Parse parameter type OIDs are limited to OID 0 or bootstrap catalog
objects before Bind. Inventory custom types/functions and extensions, require a current green
doctor catalog assessment, gate schema changes, and apply the dedicated-database
lockdown where feasible; that script does not replace live catalog assessment.

### 5. Configure verified transport

Require TLS on the agent endpoint. For the Postgres backend, the proxy
originates SCRAM-SHA-256 and verifies the Postgres server signature. Production
Read and Experimental Write also require CA- and hostname-verified TLS:

```sh
export PGB_BACKEND_TLS_CA=/etc/pgb/postgres-ca.pem
export PGB_BACKEND_TLS_SERVER_NAME=replica.internal
```

The two values are required together. A backend TLS refusal, invalid certificate,
or hostname mismatch is fatal and never retries in plaintext. Development
Posture may explicitly use its local cleartext fixture.

Synchronous Postgres clients used by applyd, warden, audit, doctor, and the MCP
audit reader share a second verified connector. TCP with omitted or `prefer` SSL
mode is promoted to certificate- and hostname-validated TLS with no downgrade.
Use a hostname that matches the certificate in every DSN; platform trust roots
are used by default, with an extra PEM bundle from `PGB_PG_ROOT_CERT` or
`PGSSLROOTCERT`. Production postures reject explicit `sslmode=disable` TCP. Unix
sockets are accepted as local OS transport. Development plaintext requires both
`posture: development` and an explicit `sslmode=disable`; applyd, warden, and
doctor additionally require `PGB_DEV_ALLOW_PLAINTEXT_PG=true`.

### 6. Run doctor, then verify what it could not prove

```sh
PGB_POLICY_PATH=policy.yaml \
PGB_DOCTOR_ROLE=YOUR_PRIVILEGED_CATALOG_READER \
PGB_PROXY_BACKEND_ROLE=pgb_agent \
PGB_DOCTOR_PASSWORD=… \
PGB_REPLICA_PASSWORD=… \
PGB_REPLICA_DOCTOR_PASSWORD=… \
PGB_PROXY_SOURCE_CIDR=10.0.0.5/32 \
PGB_PG_ROOT_CERT=/etc/pgb/control-plane-ca.pem \
PGB_META_DSN='host=AUDIT_HOST dbname=AUDIT_DB user=pgb_audit_writer password=…' \
PGB_MCP_META_READER_DSN='host=AUDIT_HOST dbname=AUDIT_DB user=pgb_audit_reader password=…' \
PGB_AUDIT_SIGNING_KEY=… \
PGB_ANCHOR_PATH=/var/lib/pgb/anchor.heads \
  cargo run -p pgb-cli -- doctor
```

Doctor checks connectivity, role properties, grants, HBA rules, the required
replica, and audit-chain/anchor evidence. Missing, unreadable, invalid, or visibly
open evidence is blocking in Production Read and Experimental Write; only
Development keeps those results advisory. A passing result does not replace
independent verification of external firewall or security-group rules,
Kubernetes network policy, egress identity, or process isolation.

Role evidence is endpoint-specific: Production Read checks the configured
replica role on the actual read endpoint. Experimental Write also rejects an
applier that retains CREATE or TRUNCATE, effective table/column write grants
outside the envelope, memberships or WALL attributes, or ownership in any
known persistent owner-bearing catalog that could authorize destructive DDL.
Rerun doctor after role, ownership, grant, replica, or schema changes.

Conversely, external evidence does not replace doctor: v0.1 has no provider
evidence Adapter or override for the exact readable `hostssl` + SCRAM HBA rule.
A managed service that cannot expose that rule cannot pass Production Read.

### 7. Exercise failure handling

Before production eligibility, test:

- a direct connection attempt from a non-proxy origin;
- reads of ungranted tables and columns;
- row, byte, timeout, and cumulative-window overruns;
- proxy cancellation and warden termination;
- a warden breaker trip, noting that it currently raises and audits an alarm
  but does not make the proxy shed new traffic;
- audit-writer outage and chain verification;
- proxy restart, multi-instance budget accounting, and incident-response
  procedures.

If any prerequisite is unknown, the posture is unsupported. Production
eligibility requires both a green doctor report and independent external
network/process evidence.

### 8. Start only the read runtime

Once the database and external prerequisites are established,
[`deploy/read-only-up.sh`](../deploy/read-only-up.sh) builds the read-path
binaries, runs fail-closed `doctor`, starts `pgb-proxy` and `pgb-warden`, and
prints read-only MCP wiring. It never starts `pgb-applyd`; keep
`PGB_APPLYD_SOCKET` unset.

Inject these required values from the operator's secret/configuration system:

| Concern | Required variables |
|---|---|
| policy and doctor | `PGB_POLICY_PATH`, `PGB_DOCTOR_ROLE`, `PGB_DOCTOR_PASSWORD`, `PGB_PROXY_SOURCE_CIDR` |
| agent endpoint and readiness | `PGB_PROXY_TLS_CERT`, `PGB_PROXY_TLS_KEY`, `PGB_PROXY_TLS_CA`, `PGB_PROXY_TLS_SERVER_NAME`, `PGB_AGENT_USER`, `PGB_AGENT_PASSWORD`, `PGB_PROXY_USER`, `PGB_PROXY_PASSWORD`, `PGB_PROXY_DB` |
| replica backend | `PGB_BACKEND_PASSWORD`, `PGB_BACKEND_TLS_CA`, `PGB_BACKEND_TLS_SERVER_NAME` |
| authoritative audit | `PGB_META_DSN`, `PGB_AUDIT_SIGNING_KEY`, `PGB_ANCHOR_PATH` |
| warden | `PGB_WARDEN_ADMIN_PASSWORD`, `PGB_AUDIT_WRITER_PASSWORD` |
| MCP audit reader | `PGB_MCP_META_READER_DSN` |

Typed targets, roles, and budgets live in the production-read policy. Set any
additional warden/doctor target variables required by the deployment, and set
`PGB_REPLICA_PASSWORD` if it differs from `PGB_BACKEND_PASSWORD`.
`PGB_REPLICA_DOCTOR_PASSWORD` supplies the privileged HBA-evidence connection
when it differs from `PGB_DOCTOR_PASSWORD`. Set `PGB_PG_ROOT_CERT` (or
`PGSSLROOTCERT`) when platform roots do not trust the synchronous Postgres
hops.

```sh
set -a
. /run/secrets/pgb-production-read.env
set +a
PGB_READ_ONLY_STATE_DIR=/run/pg_brakes/read-only bash deploy/read-only-up.sh

# Later: use the same state directory supplied at startup. Logs are retained.
PGB_READ_ONLY_STATE_DIR=/run/pg_brakes/read-only bash deploy/read-only-down.sh
```

The launcher refuses disabled TLS and a non-production-read policy. It does not
provision or attest a replica, firewall/security group, egress identity,
NetworkPolicy/CNI, certificate custody, process isolation, secret manager,
production WORM anchor, or alternate-path denial. Complete and retain the
manual evidence in the [deployment-pattern guide](deployment-patterns.md) before
connecting an agent, and repeat it after relevant infrastructure changes.
The dedicated teardown verifies marked state and tracked process identity before
signaling only the warden and proxy. `deploy/down.sh` is Development-only and
must not be used for the Production Read runtime.

## Experimental Write Posture

Do not enable write tools in production in v0.1. The required target envelope is:

- one ordinary table;
- a schema-qualified, unaliased, plain-table `UPDATE` or `DELETE`, with no joins,
  `UPDATE FROM`, `DELETE USING`, `RETURNING`, `ORDER BY`, or `LIMIT`;
- equality or `IN` on literal `int4` values for the catalog-derived, exactly
  quoted sole `int4` primary key;
- literal-only `UPDATE` assignments;
- no primary-key update;
- full-row pre-image;
- no triggers, rules, RLS, cascades, partitions, foreign tables,
  generated/identity columns, mutating foreign-key actions, `CHECK`/exclusion
  constraints, secondary/expression/partial indexes, custom table access
  methods, unsupported column types, or unresolved semantics; only a heap table
  with its primary-key index is accepted;
- restorable columns limited to `int2`, `int4`, `int8`, `text`, `varchar`,
  `bpchar`, `name`, and `bytea`;
- an operator-provisioned rehearsal target whose running Postgres instance
  identity differs from the primary;
- exact key-set approval;
- durable Recovery Material before commit;
- restart-safe, signed-approval revert with catalog revalidation, after-image
  compare-and-swap, and exact cardinality.

Those rehearsal and recovery foundations are implemented for the experimental
daemon. Its policy must say `posture: experimental-write` and
`clone.provider: dblab`; `PGB_REHEARSAL_DSN` must be present, differ from the
primary DSN, and resolve to a different
`(pg_control_system().system_identifier, pg_postmaster_start_time())`. Unix/TCP
aliases and different databases on one postmaster are refused; physical clones
with their own postmaster pass. Both roles need `EXECUTE` on
`pg_control_system()` (a stock `PUBLIC` default that hardened deployments may
revoke). Instance separation does not attest DBLab provenance, clone freshness,
governance, or isolation from external side effects; the operator owns that
evidence. Apply stages
inverse JSON plus SHA-256 in `_meta` before commit. Revert requires a signed,
expiring, durable single-use approval and consumes the Recovery Receipt through
the operator-only applyd RPC. Primary apply/revert commits, recovery-state
finalization, and final audit appends are separate transactions. A post-commit
failure can therefore leave `STAGED`/`REVERTING` ambiguity and no definitive final
audit row; applyd reports the incident and blocks later writes for reconciliation.

Proposal approval is also operator-only. `pgb-cli approve <request-id>
<approver-id>` first displays the canonical SQL/role/session/catalog/cap/key-set
binding returned by `inspect_approval`, requires typed confirmation, signs it
locally, and sends only signed evidence. Automation must provide
`--non-interactive-evidence <change-id>` explicitly. Applyd revalidates the
stored and inspected binding, execution role, configured key, deadline, and
single-use request state. This is a Unix-socket CLI with caller-supplied approver
identity, not a WebAuthn/IdP-backed operator UI.

`PGB_APPLYD_SOCKET` must be absolute. If its parent does not exist, applyd creates
it with mode `0700`; if it exists, it must already be a non-symlink directory with
no group/other access. Applyd refuses an unsafe existing parent instead of
changing its permissions, then binds the socket at `0600`.

From the operator environment—not the agent or MCP process—run:

```sh
export PGB_APPLYD_SOCKET=/run/pgb/applyd.sock
export PGB_APPROVER_SEED_HEX='<32-byte Ed25519 seed, hex>'
pgb-cli revert <recovery-id> <approver-id>
```

The default approval lifetime is five minutes. The CLI creates a fresh 32-byte
CSPRNG nonce, signs `(recovery id, approver id, nonce, expiry)` locally, and sends
only those public fields plus the signature to applyd. It never sends the private
seed. An optional `PGB_REVERT_APPROVAL_TTL_MS` is accepted only from 1 ms through
30 minutes.

The current local write demo and integration tests are Development Posture. A
transaction rehearsal on the primary is not a substitute for an
operator-provisioned clone in Experimental Write Posture because rollback cannot
undo sequence advancement or external effects. None of these controls makes writes
production-supported.

## Contributor test loop

Fast, database-free checks:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
python3 scripts/check-capabilities.py
```

Real Postgres checks:

```sh
PG_BRAKES_IT=1 cargo test --workspace --locked
```

CI executes the safety integration suite across PostgreSQL 14–18. Specific
commands and port discipline are in [`development.md`](development.md).
