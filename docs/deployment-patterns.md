# Production Read deployment patterns

Status: active operator guide for v0.1 Production Read Posture. Last reviewed
against the linked provider documentation on 2026-07-09.

This document defines one currently evaluable self-managed shape and reference
designs for environments that still need provider evidence Adapters. It does not
qualify Experimental Write Posture or certify a cloud account, cluster, or
network.

In v0.1, Production Read doctor requires readable database evidence showing that
every HBA allow reaching `pgb_agent` is `hostssl` + SCRAM from the exact dedicated
proxy `/32` or `/128`. Missing or unreadable HBA evidence is a hard failure.
External security-group, firewall, authorized-network, or NetworkPolicy evidence
cannot substitute for that check. This repository ships no AWS, Google Cloud, Supabase, or Kubernetes evidence Adapter.
Therefore a managed service that cannot expose an exact matching HBA rule is unsupported in v0.1.
The
managed-provider sections below are explicitly future/reference designs, even
when their external controls are otherwise sound.

## The invariant every pattern must establish

```text
agent/MCP client --TLS--> pgb-proxy --CA + hostname verified TLS--> physical read replica
                              |
                              +--> authoritative audit sink

agent/MCP client -------- no route and no alternate credential --------X PostgreSQL
```

Any future supported pattern must have the following properties:

1. `replica.target` names a physical, provider-enforced read replica. A role
   default such as `default_transaction_read_only=on`, a primary endpoint, or a
   logical subscriber is not a substitute. Promotion or endpoint failover that
   makes the target writable must stop the proxy until the target is
   re-qualified.
2. The database accepts the `pgb_agent` connection only from a dedicated proxy
   origin. The agent runtime has neither a network route nor an alternate
   database/API credential. A source IP, security group, node, or NAT shared
   with unrelated workloads is not a process identity.
3. The agent-facing hop requires TLS. The proxy read-backend hop uses its
   configured CA and expected server name. Synchronous applyd, warden, audit,
   doctor, and MCP-audit TCP hops validate certificate and DSN hostname using
   platform roots plus `PGB_PG_ROOT_CERT`/`PGSSLROOTCERT` when needed. Refusal,
   an unknown CA, or a hostname mismatch is fatal and never falls back to
   plaintext. Unix sockets are accepted as local OS transport.
4. The proxy runtime is isolated from the agent runtime. Do not place an
   untrusted agent in the proxy pod, task, host network namespace, or OS account.
   Run the privileged warden under a separate workload/OS identity and keep its
   credentials out of the proxy and agent environments.
5. Read grants, row/byte/time/cumulative budgets, cancellation, the warden, and
   the authoritative audit sink are configured and failure-tested. The local
   file anchor remains a Development Anchor, not production WORM storage.
6. The schema is compatible with the Recognized Read Subset. Custom types,
   input functions, operators, extensions, and search-path objects are
   inventoried; an unreviewed shared schema is unsupported. A physical replica
   prevents ordinary PostgreSQL writes but does not neutralize external effects
   in callable functions.

The cumulative meter aggregates connections only inside one proxy process. It
resets on restart and is not coordinated across instances. The warden can
terminate tagged sessions and audit its in-process breaker state, but a breaker
trip does not currently make the proxy shed new traffic. Capacity and incident
procedures must account for both limitations.

PostgreSQL processes `pg_hba.conf` records in order, and `hostssl` records match
only TLS connections. The official documentation also describes
`clientcert=verify-full` when a self-managed installation uses client
certificates: [PostgreSQL `pg_hba.conf`](https://www.postgresql.org/docs/current/auth-pg-hba-conf.html)
and [PostgreSQL TLS](https://www.postgresql.org/docs/current/ssl-tcp.html).

## What `doctor` proves—and what it cannot

`doctor` checks evidence visible through the configured policy and PostgreSQL
connections: connectivity, posture and target configuration, role properties,
grants, HBA rules, the required replica, and audit-chain/anchor evidence. It
passes HBA only when every relevant readable allow is `hostssl` + SCRAM from the
exact configured proxy `/32` or `/128`. Missing, unreadable, invalid, or visibly
open evidence is blocking in Production Read Posture; there is no provider-evidence
override.

`doctor` does **not** query AWS, Google Cloud, Supabase, Kubernetes, a CNI, an
egress gateway, a host firewall, or an identity provider. Consequently it cannot
establish:

- which interfaces, tasks, pods, or processes share an allowed source identity;
- security-group, firewall, route, NAT, authorized-network, or NetworkPolicy
  attachments and their effective behavior;
- that a NetworkPolicy controller actually enforces a submitted object;
- that the agent lacks another credential or an HTTPS data path;
- private-key custody, host/process isolation, or who can mutate infrastructure;
- whether a managed endpoint will later be promoted or resolve to a writer.

A passing report is necessary, never sufficient. A managed provider export is
additional evidence, not a substitute for the HBA result. Preserve a dated evidence
bundle for each release and after every network, replica, DNS, certificate, or
identity change.

## Evidence and manual acceptance test

At minimum, retain:

- the exact policy, its digest, the `doctor` report, and the running binary/image
  digest;
- provider control-plane exports showing the replica type/state, endpoint,
  network controls, their attachments, and every workload sharing the allowed
  identity;
- the proxy and agent workload specifications, service/OS identities, routes,
  egress identities, and secret-access policies;
- certificate issuer, expected DNS name, expiry/rotation owner, and a test in
  which both proxy-backend and synchronous control-plane connectors reject a
  wrong CA and a wrong hostname;
- an authenticated read through the proxy with row, byte, and timeout cutoff
  evidence;
- a direct connection attempt from the real agent origin, using an
  operator-controlled test credential, that fails before a SQL statement can
  execute;
- a second attempt from any workload that could accidentally share the proxy's
  source identity; if it succeeds, the deployment is unsupported;
- provider replica inventory plus a SQL observation such as
  `SELECT pg_is_in_recovery(), current_setting('transaction_read_only')` where
  the provider implements those PostgreSQL semantics, and an operator-controlled
  write-refusal test against a disposable object;
- audit-writer outage, proxy cancellation, warden termination, restart, DNS
  change, and replica promotion/failover exercises;
- parallel/reconnecting reads, a proxy restart, and every horizontally scaled
  proxy instance to measure the effective cumulative disclosure allowance;
- a warden breaker trip, verifying the alarm and termination behavior without
  assuming that new proxy connections are shed.

Do not give a live agent the direct database credential to perform the negative
test. Run it from the same network identity through an operator-controlled test
process, rotate the credential afterward, and retain the failure evidence.

## Pattern 1: self-managed PostgreSQL

### Production Read-evaluable shape

- Create a physical streaming standby dedicated to agent reads, keep hot standby
  enabled, and point `replica.target` at that standby—not the primary or a load
  balancer that can select the primary.
- Run `pgb-proxy` on a dedicated host, VM, or network namespace with a stable
  `/32` or `/128`. No agent process or unrelated workload may originate from that
  address. Put the warden on a separately protected identity if it can terminate
  primary sessions.
- At the host/network firewall, allow the standby's PostgreSQL port only from the
  proxy origin. Deny the agent subnet and general application subnets.
- Install the repository's
  [`pg_hba` companion](../deploy/hba/NETWORK-POLICY.md), placing an allow for the
  `pgb_agent` role from the exact proxy address before explicit rejects. In
  production, use `hostssl` with SCRAM; client-certificate verification can add
  an identity independent of source address. Inspect `pg_hba_file_rules` after
  reload and test from both allowed and denied origins.
- Give the agent access only to the proxy's TLS listener. Keep PostgreSQL DNS,
  routes, credentials, Unix sockets, bastions, and port forwards out of the
  agent environment.

The relevant PostgreSQL behavior is documented in
[`pg_hba.conf`](https://www.postgresql.org/docs/current/auth-pg-hba-conf.html).

### Evidence outside `doctor`

Retain firewall exports, host/interface inventory for the allowed address,
process/OS-account and secret-permission evidence, standby/recovery state,
certificate validation evidence, and the two-origin negative test. `doctor`
cannot prove that a `/32` belongs only to the proxy process or that an agent
cannot enter the host namespace.

### Unsupported

- a primary, logical replica, or writable connection pool as `replica.target`;
- a proxy address shared through host networking, a bastion, or NAT;
- a broad proxy subnet/CIDR containing agent or application workloads;
- plaintext `host` access, an allow below a broader HBA record, or unreadable HBA
  configuration;
- co-locating the agent and proxy without a separately enforced network and
  secret boundary.

## Pattern 2: Amazon RDS for PostgreSQL or Aurora PostgreSQL

### Reference design; not v0.1 Production Read eligible

The following is the intended external topology, not current pg_brakes support.
RDS/Aurora security-group evidence cannot replace doctor's exact readable-HBA
requirement, and no AWS evidence Adapter is shipped. Unless the selected service
can expose an exact matching HBA rule to doctor, the launcher must fail and the
deployment remains unsupported.

1. Use an RDS for PostgreSQL read-replica endpoint, or an Aurora reader endpoint
   backed by at least one healthy Aurora Replica. RDS documents PostgreSQL read
   replicas as physical, read-only replicas:
   [RDS PostgreSQL read-replica configuration](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_PostgreSQL.Replication.ReadReplicas.Configuration.html).
   Aurora explicitly warns that its reader endpoint connects to the writable
   primary when the cluster has no Aurora Replicas:
   [Aurora reader endpoints](https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/Aurora.Endpoints.Reader.html).
2. Keep the database and proxy origin private. Attach a dedicated security group
   only to the proxy workload's ENI. The replica security group admits
   `tcp/5432` only from that proxy group; the proxy group permits database egress
   only to the replica group. The agent security group may reach the proxy
   listener but may not reach either database group. AWS security-group
   references apply to every interface associated with the referenced group, so
   attachment inventory is part of the evidence:
   [VPC security-group rules](https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html)
   and [RDS security groups](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Overview.RDSSecurityGroups.html).
3. For ECS, `awsvpc` gives each task an ENI and permits task-level security groups;
   dedicate the task and group to `pgb-proxy`:
   [ECS task networking](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-networking-awsvpc.html).
4. RDS Proxy is optional for Aurora only in this pattern. If used, create a
   read-only proxy endpoint backed by at least one reader and chain dedicated
   groups `pgb-proxy -> RDS Proxy -> Aurora`. RDS Proxy is a connection pool, not
   a replacement for pg_brakes' enforcement proxy. AWS documents both the
   private-VPC constraint and Aurora read-only proxy endpoints:
   [RDS Proxy](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/rds-proxy.html)
   and [Aurora reader endpoints](https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/Aurora.Endpoints.Reader.html).
5. Enable the RDS/Aurora server-side TLS requirement and configure the AWS CA and
   exact endpoint hostname in pg_brakes. AWS notes that common client defaults
   can fall back to plaintext and shows `verify-full`; pg_brakes does not permit
   that fallback:
   [RDS PostgreSQL TLS](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/PostgreSQL.Concepts.General.SSL.html).

### Evidence outside `doctor`

Retain `describe-db-instances` or `describe-db-clusters` output, replica count
and state, endpoint DNS, `describe-security-groups`, ENI/task attachment
inventory, route/public-access state, RDS Proxy endpoint/target data when used,
and negative tests from the agent ENI and another ENI. Flow logs are useful
supporting evidence, not proof that a future attachment is safe.

`doctor` cannot detect a security group later attached to an unrelated workload,
an Aurora reader endpoint with zero readers, public routing, IAM permission to
change the topology, or promotion of an RDS read replica.

### Unsupported

- an RDS primary endpoint or Aurora writer/cluster endpoint;
- an Aurora reader endpoint with zero actual Aurora Replicas;
- a default/read-write RDS Proxy endpoint, or treating RDS Proxy as the pg_brakes
  enforcement layer;
- a source security group attached to agent, application, or shared-node ENIs;
- a public database, shared NAT/source address, `0.0.0.0/0`, or unverified TLS.

## Pattern 3: Google Cloud SQL for PostgreSQL

### Reference design; not v0.1 Production Read eligible

The following is the intended external topology, not current pg_brakes support.
Cloud firewall/PSC/authorized-network evidence cannot replace doctor's exact
readable-HBA requirement, and no Google Cloud evidence Adapter is shipped.
Unless the selected service can expose an exact matching HBA rule to doctor, the
deployment remains unsupported.

1. Create a Cloud SQL read replica and configure `replica.target` with that
   replica's endpoint. Cloud SQL documents read replicas as read-only and says
   they are addressed directly:
   [Cloud SQL replication](https://cloud.google.com/sql/docs/postgres/replication)
   and [create a read replica](https://cloud.google.com/sql/docs/postgres/replication/create-replica).
2. Prefer Private Service Connect with an endpoint in a dedicated proxy project
   and VPC, allowing only that project, or private services access in a VPC that
   contains only the proxy and required infrastructure. Disable public IP. Cloud
   SQL documents project allowlisting for Private Service Connect and notes that
   one VPC per private-IP instance improves isolation:
   [Private Service Connect](https://cloud.google.com/sql/docs/postgres/about-private-service-connect)
   and [Cloud SQL private IP](https://cloud.google.com/sql/docs/postgres/private-ip).
3. Assign the proxy VM/workload a dedicated service account and network identity.
   Apply default-deny egress to agent workloads and allow database egress only
   from the proxy identity. Google Cloud firewall rules can target workload
   service accounts, but their attachment and effective priority remain operator
   evidence:
   [VPC firewall rules](https://cloud.google.com/firewall/docs/using-firewalls).
4. Configure the Cloud SQL CA and the replica certificate's DNS name as
   `PGB_BACKEND_TLS_SERVER_NAME`; enable server identity verification. Cloud SQL
   explains how to retrieve the certificate DNS name and use `verify-full`:
   [Cloud SQL TLS configuration](https://cloud.google.com/sql/docs/postgres/configure-ssl-instance).

A future public-IP design would additionally require that the authorized network
is the proxy's dedicated static egress `/32`, no other workload uses that egress,
all IPv4 public paths are otherwise closed, and verified TLS is enabled. Google
documents that authorized networks govern direct public-IP clients:
[Cloud SQL authorized networks](https://cloud.google.com/sql/docs/postgres/authorize-networks).

Private services access automatically authorizes RFC1918 clients that can route
to the instance. Therefore an authorized-networks entry does not isolate the
proxy from other private clients; the dedicated VPC/project and egress rules are
load-bearing. The provider documents this behavior in
[Cloud SQL private IP](https://cloud.google.com/sql/docs/postgres/private-ip).

### Evidence outside `doctor`

Retain the replica's `gcloud sql instances describe` output, PSC allowed-project
and endpoint inventory or private-services-access configuration, public-IP
state, VPC/firewall policy and priorities, VM/service-account attachments,
routes, and negative tests from both the agent and another RFC1918 workload.
`doctor` cannot see any of those control-plane facts.

### Unsupported

- a primary Cloud SQL instance, writable load balancer, or logical subscriber;
- a default/shared VPC in which agent or unrelated RFC1918 clients can route to
  the instance;
- a public endpoint with a broad authorized network or shared Cloud NAT address;
- relying on an authorized-networks list to restrict RFC1918 private-IP clients;
- connector enforcement as a replacement for a physical replica. Cloud SQL
  documents an incompatibility between connector enforcement and read replicas
  in its [replication guide](https://cloud.google.com/sql/docs/postgres/replication);
- an IP-only TLS connection with no CA and hostname verification.

## Pattern 4: Supabase

### Reference design; not v0.1 Production Read eligible

The following is the intended external topology, not current pg_brakes support.
Supabase Network Restrictions cannot replace doctor's exact readable-HBA
requirement, and no Supabase evidence Adapter is shipped. Unless the project can
expose an exact matching HBA rule to doctor, the deployment remains unsupported.

1. Provision an actual Supabase Read Replica and use its dedicated **database**
   endpoint. Do not use the Primary endpoint or the API load balancer; Supabase
   states that read replicas are read-only, while the API load balancer routes
   non-`GET` requests to the Primary:
   [Supabase Read Replicas](https://supabase.com/docs/guides/platform/read-replicas).
   Supabase describes initializing a replica from a physical backup and then
   applying archived and streamed WAL in its
   [replica setup guide](https://supabase.com/docs/guides/platform/read-replicas/getting-started).
2. Give `pgb-proxy` a dedicated static egress address and restrict the project's
   database/pooler routes to that exact IPv4 and, where applicable, IPv6 CIDR.
   Confirm that restrictions have actually been applied; an empty list with
   `applied=false` permits every IP:
   [Supabase Network Restrictions](https://supabase.com/docs/guides/platform/network-restrictions).
3. Enable database SSL enforcement, download the project CA, and configure the
   exact replica hostname. Supabase recommends `verify-full` because `require`
   does not verify the CA or hostname:
   [Supabase SSL enforcement](https://supabase.com/docs/guides/platform/ssl-enforcement).
4. Keep all Supabase Data API, PostgREST, pooler, Primary, service-role, and other
   data-bearing credentials out of the agent. Network Restrictions do not apply
   to Supabase HTTPS APIs. If the agent can read the protected data through an
   HTTPS key, that route bypasses pg_brakes' budgets and authoritative audit and
   the deployment is unsupported.

### Evidence outside `doctor`

Retain replica inventory and the exact selected endpoint, Network Restrictions
output with `applied=true`, IPv4/IPv6 egress ownership, SSL-enforcement state,
the CA/hostname rejection test, direct database failures from non-proxy origins,
and an alternate-API test showing the agent cannot obtain protected data.
`doctor` cannot inspect Supabase project settings, IP ownership, or API keys.

### Unsupported

- Primary, API load-balancer, or any endpoint that can route writes to Primary;
- no Read Replica;
- empty/unapplied restrictions, `0.0.0.0/0`, `::/0`, or a shared NAT address;
- an agent with a usable Supabase HTTPS data path or database/pooler credential;
- SSL `require` without CA/hostname verification, or plaintext database access.

## Pattern 5: Kubernetes

This pattern applies whether PostgreSQL is external or runs in the cluster. Pair
it with the provider pattern for an external managed replica.

### Conditional infrastructure design

Kubernetes can host the currently evaluable self-managed pattern only when the
PostgreSQL server exposes the exact HBA evidence doctor requires. For an external
managed replica, this section inherits that provider section's unsupported
v0.1 status. NetworkPolicy/CNI exports cannot substitute for HBA evidence, and
no Kubernetes/CNI evidence Adapter is shipped.

- Put `pgb-proxy` in a dedicated namespace under a dedicated ServiceAccount; put
  agent workloads in another namespace and identity. Set
  `automountServiceAccountToken: false` unless the process needs the Kubernetes
  API. Kubernetes describes ServiceAccounts as pod process identities:
  [ServiceAccounts for Pods](https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/).
- Do not use `hostNetwork`, a privileged pod, a shared pod/sidecar, or a shared
  secret volume. Give the warden a separate ServiceAccount, secrets, and network
  identity because its database privilege is stronger.
- Use a CNI that demonstrably enforces NetworkPolicy. Apply default-deny ingress
  and egress in both namespaces; allow agent egress only to the proxy TLS
  Service, and allow proxy egress only to DNS, the physical replica, and the
  audit sink. Kubernetes warns that a NetworkPolicy object has no effect without
  an enforcing network plugin:
  [Kubernetes NetworkPolicy](https://kubernetes.io/docs/concepts/services-networking/network-policies/).
- If the replica itself runs in Kubernetes, default-deny its namespace ingress
  and allow its PostgreSQL port only from both the dedicated proxy namespace and
  proxy pod selectors; pair that with the agent-role HBA rule. Test the actual
  CNI behavior because source-NAT implementation details can change which
  address PostgreSQL observes.
- Give proxy pods a dedicated, externally visible egress identity: a dedicated
  egress gateway/static address, a pod-level cloud security group/ENI, or an
  equivalently isolated CNI identity. The database allowlist must name that
  identity, and no agent or unrelated pod may use it. A node IP or cluster-wide
  NAT used by multiple workloads is not sufficient.
- Treat the ServiceAccount as Kubernetes API/workload identity, not by itself as
  network provenance. The dedicated egress and enforced NetworkPolicy remain
  necessary.
- Protect namespace labels, workload labels, NetworkPolicies, egress routing,
  secrets, and the proxy Service with RBAC/admission policy. A user able to copy
  the proxy labels or ServiceAccount can otherwise acquire the allowed path.

### Evidence outside `doctor`

Retain namespace, Pod, ServiceAccount, Secret-reference, RBAC/admission,
NetworkPolicy, CNI, egress-gateway, node/pod-interface, and cloud-firewall
exports. Demonstrate the proxy egress identity, then run the same authenticated
connection from an agent pod and an unrelated pod and show both fail. Also test
policy enforcement after rescheduling the proxy and agent onto the same node.

`doctor` cannot prove CNI enforcement, NAT behavior, pod/node sharing,
`hostNetwork` escape paths, label mutation rights, or which pods use an egress
gateway.

### Unsupported

- a NetworkPolicy manifest on a cluster whose CNI does not enforce it;
- node IP, host networking, or cluster-wide NAT as the allowed database source;
- agent and proxy in one pod/network namespace, or agent access to proxy/database
  secrets;
- selectors or ServiceAccounts that untrusted namespace users can copy;
- a policy that allows agent egress directly to the database, even if the agent
  currently lacks a password.

## Starting the read-only runtime

After the provider-specific controls and PostgreSQL roles/audit schema exist,
[`deploy/read-only-up.sh`](../deploy/read-only-up.sh) is the provided launcher
for the repository binaries. It does not provision infrastructure or confer a
production verdict. It builds the
read-path binaries (unless `--no-build` is passed), runs fail-closed `doctor`,
requires `posture: production-read`, starts only `pgb-proxy` and `pgb-warden`,
and prints MCP wiring whose catalog omits write tools. It never starts
`pgb-applyd`; keep `PGB_APPLYD_SOCKET` unset.

The launcher requires all of these operator-injected variables:

| Concern | Required variables |
|---|---|
| policy and doctor | `PGB_POLICY_PATH`, `PGB_DOCTOR_ROLE`, `PGB_DOCTOR_PASSWORD`, `PGB_PROXY_SOURCE_CIDR` |
| agent endpoint and readiness | `PGB_PROXY_TLS_CERT`, `PGB_PROXY_TLS_KEY`, `PGB_PROXY_TLS_CA`, `PGB_PROXY_TLS_SERVER_NAME`, `PGB_AGENT_USER`, `PGB_AGENT_PASSWORD`, `PGB_PROXY_USER`, `PGB_PROXY_PASSWORD`, `PGB_PROXY_DB` |
| replica backend | `PGB_BACKEND_PASSWORD`, `PGB_BACKEND_TLS_CA`, `PGB_BACKEND_TLS_SERVER_NAME` |
| authoritative audit | `PGB_META_DSN`, `PGB_AUDIT_SIGNING_KEY`, `PGB_ANCHOR_PATH` |
| warden | `PGB_WARDEN_ADMIN_PASSWORD`, `PGB_AUDIT_WRITER_PASSWORD` |
| MCP audit reader | `PGB_MCP_META_READER_DSN` |

The typed primary/replica endpoints, roles, and budgets come from the policy;
set runtime target/role variables required by your warden and doctor deployment.
Use `PGB_REPLICA_PASSWORD` when the replica password differs from
`PGB_BACKEND_PASSWORD`; use `PGB_REPLICA_DOCTOR_PASSWORD` when privileged
replica evidence uses a different secret from `PGB_DOCTOR_PASSWORD`. Supply
`PGB_PG_ROOT_CERT` or `PGSSLROOTCERT` when platform roots do not trust the
synchronous PostgreSQL endpoints. Optional `PGB_PROXY_LISTEN` and
`PGB_READ_ONLY_STATE_DIR` select the listener and local process-state directory.
`PGB_PROXY_REQUIRE_TLS=false` is refused.

```sh
set -a
. /run/secrets/pgb-production-read.env
set +a
PGB_READ_ONLY_STATE_DIR=/run/pg_brakes/read-only bash deploy/read-only-up.sh

# Later: use the same state directory supplied at startup. Logs are retained.
PGB_READ_ONLY_STATE_DIR=/run/pg_brakes/read-only bash deploy/read-only-down.sh
```

[`deploy/read-only-down.sh`](../deploy/read-only-down.sh) reads the marked state
directory, verifies each tracked PID still names the expected repository binary,
and signals only `pgb-warden` and `pgb-proxy`. It does not remove the directory or
its logs. `deploy/down.sh` is a separate Development-fixture teardown and must
not be used for this runtime.

The launcher uses the shipped file/HMAC Development Anchor for startup chain-head
checks; that does not provide independent retention or production key custody.
The launcher does not create or verify cloud firewalls, dedicated egress, CNI
enforcement, process isolation, a physical replica, certificates, production
WORM anchoring, or secret custody. Do not start it until the external evidence
bundle and negative tests above are complete; rerun those checks after any
relevant infrastructure change.
