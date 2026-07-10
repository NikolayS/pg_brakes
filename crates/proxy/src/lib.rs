//! pg_brakes **proxy** — the inline, agent-only enforcement point (SPEC §3
//! layer 2, §4, §7 S1).
//!
//! The proxy terminates an agent's PostgreSQL connection (SCRAM-SHA-256 over
//! TLS), opens a separate backend connection as the hardened WALL role
//! `pgb_agent`, and drives the FE/BE message loop through
//! [`crate::pgwire`]-level framing. Making this the only reachable database path
//! is an external deployment prerequisite; the binary cannot establish that
//! boundary by itself.
//!
//! 1. **extended-protocol-only** — reject the simple `Query` ('Q') path and all
//!    `COPY` traffic, removing the simple-query statement-stacking path;
//!    startup frames are capped at 64 KiB and tagged frames at 16 MiB before
//!    allocation; the binary also applies per-frame receive and connection caps;
//! 2. **Recognized Read Subset** — classify each `Parse` SQL with a generic SQL
//!    parser plus a curated function allowlist; non-read or unknown accepted-AST
//!    shapes are blocked. Qualified user functions/operators, non-builtin
//!    schema-qualified casts, large-object/sequence helpers, and row-lock clauses
//!    are among the refused forms. Parse parameter type OIDs for user-created
//!    catalog objects are refused before Bind can run their semantics;
//! 3. **EXPLAIN-cost gate** ([`explain`]) — before a read executes, run
//!    `EXPLAIN` (no `ANALYZE`) and block pre-flight if the planner's estimated
//!    cost/rows exceed the per-role ceiling;
//! 4. **byte/row mid-stream cutoff** — count `DataRow` bytes/rows from the
//!    backend and cut the stream off at the per-role budget from `policy.yaml`;
//! 5. **cumulative per-window volume budget** ([`window`]) — accumulate
//!    bytes/rows across connections sharing one proxy-process policy-role meter.
//!    This state resets on restart and is not coordinated across proxy instances;
//! 6. **timeout injection** — `SET statement_timeout` on the backend session;
//! 7. **default deny for recognized enforcement uncertainty**; and
//! 8. **audit** — statement decisions and cutoffs observed at this enforcement
//!    boundary are recorded on a hash-chained [`pgb_audit`] sink.
//!
//! ## Classifier boundary
//!
//! This is not PostgreSQL-native parsing or catalog resolution and is not a proof
//! over PostgreSQL's semantic surface. The known generic type-literal AST
//! mismatch is explicitly denied, but on shared BYO databases the dedicated
//! role, explicit grants, proxy-only network path, a current green doctor catalog
//! assessment, and schema-change controls therefore remain load-bearing. See
//! `KNOWN_BYPASSES.md` for the current residuals.
//!
//! ## Clean-room note
//! Built from the SPEC and the public PostgreSQL v3 protocol / RFC 5802+7677
//! only. No pgDog (AGPL) code was consulted or copied.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod auth;
pub mod budget;
pub mod config;
pub mod enforce;
pub mod explain;
pub mod recorder;
pub mod session;
pub mod threaded_sink;
pub mod tls;
pub mod window;

pub use budget::{Budget, BudgetOutcome};
pub use config::ProxyConfig;
pub use enforce::{Enforcement, GateDecision, RejectKind};
pub use explain::{
    EstimateDecision, EstimateDim, ExplainCeiling, ExplainGate, PlanEstimate, explain_wrap,
};
pub use recorder::Recorder;
pub use session::{SessionError, serve_connection};
pub use threaded_sink::ThreadedSink;
pub use window::{WindowCap, WindowMeter, WindowOutcome};
