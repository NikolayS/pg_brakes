//! Clone-orchestrator for pg_brakes — the **dry-run blast-radius engine**
//! (SPEC §4, §10.1, §12).
//!
//! Rehearses a proposed write through a caller-supplied [`Rehearsal`] Adapter,
//! records a [`pgb_core::BlastRadius`], and guards apply with an exact typed-key
//! checksum so row-identity drift is caught even when row count is unchanged.
//! The served Experimental Write path additionally requires the catalog-backed
//! Exact-key Certified Write Envelope; these lower-level engines alone do not
//! certify broad PostgreSQL behavior.
//!
//! # The flow
//!
//! 1. [`propose`] a candidate statement → a [`Proposal`] (stable id + TTL,
//!    measured against the injected [`pgb_core::Clock`], §10.4).
//! 2. [`dry_run`] the proposal against a [`Rehearsal`] backend: it refuses
//!    volatile/non-deterministic predicates and PK-less targets **before
//!    executing**, otherwise runs the statement in a `BEGIN … ROLLBACK` txn and
//!    measures the affected-key set and runtime facts. Rollback undoes ordinary
//!    transactional table changes; it does not undo sequence, remote, external,
//!    filesystem, or other non-transactional effects. Primary rehearsal is
//!    Development-only.
//!
//! # Refusals (fail-closed)
//!
//! - Volatile predicate → REFUSED, never executed (SPEC §4) — the WHERE clause is
//!   AST-walked; non-deterministic special keywords (`now()`/`CURRENT_TIMESTAMP`
//!   /…) are refused by name and every other function is resolved against
//!   `pg_proc.provolatile` (volatile/unknown ⇒ refuse, fail-closed). See
//!   [`predicate`].
//! - No primary key → REFUSED, **no `ctid` fallback** (SPEC §10.2; identity is
//!   keyed on the PK only today — `REPLICA IDENTITY` is orthogonal — see
//!   [`dry_run::DryRunError::PkLess`]).
//! - Non-certified shape (DDL/`TRUNCATE`/`INSERT`/…) → REFUSED (default-deny,
//!   §10.3).
//!
//! # Guarded apply (S3, [`apply`])
//!
//! Once a proposal has passed the served envelope and rehearsal,
//! [`guarded_apply`] applies it under transaction guards —
//! PITR fence (when enabled; else the typed-inverse is the undo, §1) → `BEGIN` +
//! `statement_timeout ≈ 3× dry-run` → [`pgb_core::ApplyBarrier`] seam → apply with
//! `RETURNING` (capturing full target-row pre-images + the actual written-key
//! set) → **exact target-key reconciliation** against the complete typed set bound
//! by the signed checksum → **symmetric `pg_stat_xact_*`
//! full-effect reconciliation** → full-row target pre-image capture → durable recovery
//! precommit → `COMMIT`, returning the captured **typed-inverse** for the revert.
//! The v0.1 served envelope refuses triggers, cascades, rules, RLS, partitions,
//! foreign tables, generated/identity columns, secondary indexes, and the other
//! shapes listed in `capabilities.json`. Broader low-level test seams are not a
//! supported-write claim.
//! [`guard_decision`] below is the low-level drift-decision primitive the engine's
//! PK-set check builds on.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod apply;
pub mod apply_grant;
/// PostgreSQL connection Adapters (`PgRehearsal` / `PgApplyConn` / `PgRevertConn`).
/// Behind the
/// `pg` feature so the DB-free build never links a Postgres client.
#[cfg(feature = "pg")]
pub mod conn;
pub mod dry_run;
pub mod predicate;
pub mod proposal;
pub mod provider;
pub mod revert;
#[cfg(any(feature = "pg", test))]
mod write_envelope;

pub use apply::{
    AppliedWrite, ApplyConn, ApplyError, CapturedRow, ForwardResult, MIN_STATEMENT_TIMEOUT_MS,
    NoopRecoveryJournal, PitrConfig, RecoveryFence, RecoveryJournal, RelationChange,
    STATEMENT_TIMEOUT_MULTIPLIER, guarded_apply, guarded_apply_with_recovery, statement_timeout_ms,
};
pub use apply_grant::{
    BridgedApplyConfig, GrantedApplyError, LiveRequest, guarded_apply_with_grant,
    guarded_apply_with_grant_and_recovery,
};
#[cfg(feature = "pg")]
pub use conn::{PgApplyConn, PgRehearsal, PgRevertConn};
pub use dry_run::{
    AffectedTable, DryRunError, Measurement, Rehearsal, RelationEffect, WriteKind, classify,
    dry_run,
};
pub use predicate::{
    FunctionVolatility, NONDETERMINISTIC_KEYWORDS, NoFunctionVolatility, NotSelfDetermined,
    VolatileReason, Volatility, predicate_volatile_reason, self_determined_predicate_reason,
    self_determined_predicate_structural_reason,
};
pub use proposal::{DEFAULT_TTL_MILLIS, Proposal, propose, propose_with_ttl};
pub use provider::{
    CloneError, CloneGovernance, CloneHandle, CloneLedger, CloneProvider, ColumnGrant,
    DataClassification, DblabProvider, LedgerEntry, LocalCloneConfig, LocalCloneProvider,
    NoneProvider, OWNER_MARKER, OrphanAlarm, OwnerIdentity, ParityReport, PrimaryRef, ProviderKind,
    ReapOutcome, RlsPolicy, check_parity, reap_orphans, reap_orphans_with_sweep, with_clone,
    write_owner_marker,
};
pub use revert::{RevertConn, RevertError, RevertReport, RevertRow, revert};

/// The outcome of comparing the dry-run affected-PK set against the apply-time set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriftDecision {
    /// PK sets match — safe to proceed to commit.
    Proceed,
    /// PK sets diverged — abort before commit (fail-closed).
    Abort,
}

/// Decide whether a guarded apply may proceed given the dry-run and apply-time
/// affected-PK-set checksums.
///
/// Guard is the PK-set checksum, *not* cardinality: identical counts with
/// different rows still drift and must abort.
pub fn guard_decision(dry_run_checksum: u64, apply_checksum: u64) -> DriftDecision {
    if dry_run_checksum == apply_checksum {
        DriftDecision::Proceed
    } else {
        DriftDecision::Abort
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matching_pk_set_proceeds() {
        assert_eq!(guard_decision(0xABCD, 0xABCD), DriftDecision::Proceed);
    }

    #[test]
    fn predicate_flip_same_count_different_rows_aborts() {
        // The count-only blind spot: different checksum => abort even if the
        // cardinality were equal upstream.
        assert_eq!(guard_decision(0xABCD, 0x1234), DriftDecision::Abort);
    }
}
