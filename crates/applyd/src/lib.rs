//! `pgb-applyd` — the non-production Experimental Write daemon.
//!
//! A long-lived process that binds a **Unix-domain socket** (`PGB_APPLYD_SOCKET`,
//! absolute path, socket `0600`) and speaks
//! **line-delimited JSON-RPC 2.0** (one JSON object per line). It owns the
//! proposal/approval state in-process, TTL'd via an injected
//! [`pgb_core::Clock`], while recovery material lives in the durable Recovery
//! Store. It drives the grant-gated
//! apply floor ([`pgb_clone_orchestrator::guarded_apply_with_grant`], #66) for
//! writes. The native Rust MCP client uses this socket; reads go through the proxy.
//! A missing socket parent is created `0700`; an existing parent must already be
//! a non-symlink directory with no group/other access and is never chmod'd into
//! compliance.
//!
//! - [`protocol`] — the JSON-RPC types + the stable recoverable-error vocabulary
//!   (`PROPOSAL_NOT_FOUND` / `VOLATILE` / `PK_LESS` / `NOT_REHEARSABLE` /
//!   `APPROVAL_REQUIRED` / `GRANT_REJECTED` / `CONFIRM_MISMATCH` / `BLAST_DRIFT`).
//! - [`service`] — the DB-free [`service::Service`] state machine: proposals,
//!   cached blast radii, elevation requests, the nonce store,
//!   the approver key, the policy, the shared `_meta` audit chain, and the
//!   propose / dry_run / request_elevation / approve / apply methods. The
//!   security-critical invariant lives here: `apply` re-derives the
//!   [`pgb_clone_orchestrator::LiveRequest`] from the STORED proposal record,
//!   never from apply-time params.
//!
//! The grant crypto, the audit chain, and the §4 guards are all **reused** from
//! `pgb-policy` / `pgb-audit` / `pgb-clone-orchestrator` — applyd only
//! orchestrates them behind the socket. Socket ownership alone is not the write
//! guarantee; applyd revalidates the stored request, signature, exact binding,
//! envelope, recovery ordering, and single-use state.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod isolation;
pub mod protocol;
pub mod recovery;
pub mod service;

pub use isolation::{RehearsalIsolationError, prove_isolated_rehearsal};
pub use protocol::{
    AuditRecordWire, BlockData, ErrorCode, JSONRPC_VERSION, Method, Request, Response, RpcError,
};
pub use service::{ApplyAdapters, DEFAULT_REQUEST_TTL_MILLIS, MAX_GRANT_TTL_MILLIS, Service};
