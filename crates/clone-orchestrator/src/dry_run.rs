//! The dry-run blast-radius engine (SPEC §4, §10.1, §12 baseline in-txn).
//!
//! [`dry_run`] takes a [`Proposal`] and a measurement
//! [`Rehearsal`] backend, runs the candidate statement **inside a transaction it
//! always rolls back**, and folds the measured facts into a [`pgb_core::BlastRadius`]
//! record (§10.1). Ordinary transactional table changes are rolled back. Sequence
//! advances, external calls, remote writes, filesystem effects, and other
//! non-transactional behavior are not undone by PostgreSQL rollback.
//!
//! ## Development baseline = in-txn dry-run (`clone.provider: none`)
//!
//! The baseline provider runs the rehearsal **in a `BEGIN … ROLLBACK` on a
//! provided connection**. Only Development Posture may point this baseline at its
//! primary. It **holds the write's locks for the duration
//! of the rehearsal** — the dry-run takes the same `RowExclusiveLock` (etc.) the
//! apply would, and keeps them until the `ROLLBACK`. That cost is the explicit
//! tradeoff of the no-clone baseline. The orchestration here is provider-agnostic;
//! the [`Rehearsal`] trait accepts any caller-provided target. This module does
//! not provision that target or attest its provenance, freshness, governance, or
//! isolation from external systems.
//!
//! ## Refusals (fail-closed, never executed)
//!
//! Two classes are refused **before any forward execution**:
//!
//! - **Volatile/non-deterministic predicate** (SPEC §4): the WHERE predicate is
//!   AST-walked; the non-deterministic special keywords
//!   (`now()`/`CURRENT_TIMESTAMP`/`CURRENT_DATE`/…) are refused by name, and every
//!   other predicate function is resolved against `pg_proc.provolatile` on the
//!   live connection (`'v'` → refuse; **unknown → refuse, fail-closed**). This
//!   catches volatile built-ins (`random`/`clock_timestamp`/`nextval`/…) and
//!   volatile UDFs alike. The statement is [`DryRunError::Volatile`] and never
//!   run.
//! - **No primary key** (SPEC §10.2): affected rows cannot be keyed across the
//!   dry-run/apply boundary, so the write is [`DryRunError::PkLess`] — **no
//!   `ctid` fallback**. The identity is keyed strictly on the PK today (a
//!   unique-not-null fallback is a documented future change, not yet
//!   implemented). (A PK-bearing table with `REPLICA IDENTITY NOTHING` still
//!   proceeds — see [`DryRunError::PkLess`].)
//!
//! The orchestration (parse → refuse → measure → assemble → rollback) is
//! DB-free and unit-tested against a mock [`Rehearsal`]; the PostgreSQL Adapter
//! lives in the integration tests behind `PG_BRAKES_IT=1`.

use std::collections::BTreeMap;

use pgb_core::blast_radius::{Affected, ConstraintViolation, OpCounts};
use pgb_core::{
    BlastRadius, Clock, InverseKind, LockHeld, LockMode, PkChecksum, PkSetBuilder, PkTuple,
    TriggerFired,
};

use crate::predicate::{
    FunctionVolatility, NotSelfDetermined, VolatileReason, Volatility, predicate_volatile_reason,
    self_determined_predicate_reason,
};
use crate::proposal::Proposal;

/// The statement class the dry-run engine recognizes (advisory parse, SPEC §4).
///
/// Only the bounded + reversible certified shapes (`UPDATE`/`DELETE`) are
/// rehearsed by the baseline engine; everything else is refused up front so the
/// engine never executes an op outside the certified action set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteKind {
    /// `UPDATE …` — inverse is a pre-image upsert (§10.3).
    Update,
    /// `DELETE …` — inverse is a re-insert (§10.3).
    Delete,
}

impl WriteKind {
    /// The typed-inverse kind that reverses this write (SPEC §10.1/§10.3).
    pub const fn inverse_kind(self) -> InverseKind {
        match self {
            WriteKind::Update => InverseKind::for_update(),
            WriteKind::Delete => InverseKind::for_delete(),
        }
    }

    /// The op-type footprint of `n` directly-written rows of this kind — `UPDATE`
    /// ⇒ `upd = n`, `DELETE` ⇒ `del = n`. Used only when the backend did not
    /// measure the full `pg_stat_xact_*` footprint (older mock), to synthesize a
    /// per-op-type prediction rather than a collapsed total (cascades of a DELETE
    /// are also deletes).
    pub const fn op_counts(self, n: u64) -> OpCounts {
        match self {
            WriteKind::Update => OpCounts::new(0, n, 0),
            WriteKind::Delete => OpCounts::new(0, 0, n),
        }
    }
}

/// Why a dry-run refused or failed (all fail-closed; the statement is never
/// committed under any of these).
#[derive(Debug, thiserror::Error)]
pub enum DryRunError {
    /// The proposed statement references a volatile / non-deterministic function
    /// — **REFUSED, never executed** (SPEC §4).
    #[error("REFUSED: volatile/non-deterministic predicate — {0}")]
    Volatile(VolatileReason),

    /// The proposed statement is not a certified, rehearsable shape
    /// (`UPDATE`/`DELETE`). DDL / `TRUNCATE` / unknown ops are refused here
    /// rather than executed (default-deny, §10.3).
    #[error("REFUSED: statement is not a rehearsable certified write ({0})")]
    NotRehearsable(String),

    /// The grant-bound write's WHERE predicate is **not self-determined** (EPIC
    /// #91 PR-A): it references something other than the immutable primary-key
    /// column + literals + immutable functions on the PK (a non-PK column, a
    /// subquery/correlated ref, or a volatile function), so its row set can be
    /// steered by other writes between approval and apply. **REFUSED before
    /// rehearsal**, fail-closed (`NOT_REHEARSABLE`-class). This gate narrows the
    /// accepted language; exact typed-key disclosure and apply-time reconciliation
    /// separately bind the approved row identities.
    #[error("REFUSED: predicate is not self-determined (steerable) — {0}")]
    NotSelfDetermined(NotSelfDetermined),

    /// The target relation has **no primary key**, so the affected-row set cannot
    /// be keyed across the dry-run/apply boundary. **REFUSED, no `ctid` fallback**
    /// (SPEC §10.2).
    ///
    /// ## §10.2 mapping: PK-set capture vs. REPLICA IDENTITY
    ///
    /// Today the affected-row set is keyed strictly on the **primary key** — the
    /// `pk_columns` lookup filters `pg_index.indisprimary`, so a table with no PK
    /// is refused even if it carries a unique-not-null index. (Extending the
    /// certified set to fall back to a unique-not-null index is a future change;
    /// it is **not** implemented here, so the message names only the PK.) The PK
    /// is what `RETURNING`/pre-image captures and what the checksum hashes.
    ///
    /// That on-disk identity is **orthogonal** to a table's `REPLICA IDENTITY`
    /// setting, which governs what a *logical-replication* `UPDATE`/`DELETE` WAL
    /// record carries for downstream subscribers. SPEC §10.2's "PK-less /
    /// no-replica-identity" is naming the **genuinely identity-less** case (no PK
    /// at all); it is not asking us to refuse a PK-bearing table merely because
    /// its `REPLICA IDENTITY` is `NOTHING`/`DEFAULT`. Consequence: a PK-bearing
    /// table with `REPLICA IDENTITY NOTHING` **proceeds** (we capture the PK
    /// exactly), and we refuse only the real PK-less case this error names.
    #[error("REFUSED: target relation `{0}` has no primary key (no ctid fallback)")]
    PkLess(String),

    /// The proposal has outlived its TTL; re-propose before rehearsing.
    #[error("REFUSED: proposal `{0}` has expired (TTL elapsed)")]
    Expired(String),

    /// The measurement backend failed (DB error etc.). Surfaced as a string so
    /// the DB-free core stays dependency-light.
    #[error("dry-run measurement failed: {0}")]
    Backend(String),
}

/// The per-relation affected-PK set measured by the rehearsal: the typed
/// [`PkChecksum`] plus the row count, for the target and (separately) cascades.
#[derive(Debug, Clone)]
pub struct AffectedTable {
    /// `schema.table`.
    pub relation: String,
    /// Affected-PK-set checksum (core `sha256:…`). `None` ⇒ the relation is
    /// PK-less / has no replica identity → the engine refuses.
    pub checksum: Option<PkChecksum>,
    /// Actual typed PK tuples returned by rehearsal, sorted later by the engine
    /// into the exact-set approval payload.
    pub exact_keys: Vec<PkTuple>,
    /// Number of affected rows in this relation.
    pub rows: u64,
}

/// One relation's full, **per-op-type** in-txn change footprint, measured from the
/// rehearsal txn's `pg_stat_xact_n_tup_{ins,upd,del}` deltas (SPEC §4). This
/// captures the **FULL** effect of the forward op — target, cascades, **and every
/// relation a fired trigger wrote to** (e.g. an audit table) — which the guarded
/// apply reconciles its own deltas against **per op channel**. A relation the apply touches that is
/// absent here, with more changes of any op type than recorded here, or with an op
/// type the prediction never had, is drift and aborts the apply. Carrying the op
/// type (not a collapsed total) is what prevents an INSERT-of-N prediction being
/// silently satisfied by a destructive DELETE of N pre-existing rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelationEffect {
    /// `schema.table`.
    pub relation: String,
    /// The per-op-type rows changed in the relation within the rehearsal txn.
    pub counts: OpCounts,
}

/// Everything the rehearsal measured for one proposed write, before the engine
/// folds it into a [`BlastRadius`]. The backend produces this **inside the
/// rolled-back txn**; the engine adds no DB facts of its own.
#[derive(Debug, Clone)]
pub struct Measurement {
    /// The target relation's affected-PK set (the directly-written rows).
    pub target: AffectedTable,
    /// Cascade-affected relations (`ON DELETE/UPDATE CASCADE`), each with its
    /// own affected-PK set.
    pub cascades: Vec<AffectedTable>,
    /// The FULL per-relation change footprint (`pg_stat_xact_*` deltas) — target,
    /// cascades, and trigger-written tables. Empty ⇒ the backend did not measure it
    /// (older mock); the engine then synthesizes a footprint from target+cascades.
    pub full_effect: Vec<RelationEffect>,
    /// Triggers the write fired, with per-trigger row counts.
    pub triggers_fired: Vec<TriggerFired>,
    /// Locks the write took (from `pg_locks`, held during the rehearsal).
    pub locks: Vec<LockHeld>,
    /// Predicted apply duration in ms (measured by the backend via [`Clock`]).
    pub duration_ms: u64,
    /// WAL volume the forward op generated, from a `pg_current_wal_lsn()` delta.
    pub wal_bytes: u64,
    /// Constraints the write would violate (empty ⇒ none).
    pub constraint_violations: Vec<ConstraintViolation>,
    /// The clone/connection LSN the rehearsal ran against.
    pub clone_lsn: String,
    /// How far behind prod the clone is, in WAL bytes (0 for the in-txn baseline
    /// running on prod itself).
    pub staleness_lsn_bytes: u64,
}

/// The measurement-backend seam.
///
/// An implementor runs the candidate `statement` **inside a transaction it will
/// roll back**, captures the pre-image / `RETURNING` affected-PK set, and
/// measures locks / WAL / triggers / duration. The Development baseline
/// implements this against a provided connection; a deployment may bind it to a
/// separately provisioned rehearsal target. The trait itself does not prove the
/// target is a clone or isolate external side effects.
///
/// The engine guarantees it only ever calls [`rehearse`](Rehearsal::rehearse)
/// with a statement it has already classified as a certified, non-volatile
/// write — but the backend is still responsible for the `BEGIN`/`ROLLBACK`
/// bracket so transactional database changes are rolled back where the
/// connection actually lives. Rollback is not a general side-effect sandbox.
pub trait Rehearsal {
    /// Catalog-bound target identity captured before rehearsal. Real served
    /// backends return OID/attnum/type/fingerprint metadata; DB-free legacy
    /// fixtures may return `None` but cannot mint a served grant.
    fn certified_row_identity(&mut self, target_relation: &str) -> Option<pgb_core::RowIdentity> {
        let _ = target_relation;
        None
    }

    /// Resolve the `pg_proc.provolatile` class of a predicate function `name`
    /// **without executing the candidate statement** (a read of `pg_proc` only).
    ///
    /// The engine calls this — once per distinct function in the predicate —
    /// *before* [`rehearse`](Rehearsal::rehearse), so a volatile UDF or built-in
    /// is refused before any forward execution (SPEC §4). `name` is lowercase and
    /// dot-joined as written (`now`, `pg_catalog.now`, `public.evil_now`); the
    /// implementor resolves it the way Postgres would (search_path / qualified)
    /// and **MUST** return [`Volatility::Unknown`] rather than guessing when it
    /// cannot determine the class, so the engine fails closed.
    ///
    /// The default implementation returns [`Volatility::Unknown`] — a backend
    /// with no `pg_proc` access thereby refuses every non-keyword predicate
    /// function (fail-closed). Real backends override it.
    fn volatility_of(&mut self, name: &str) -> Volatility {
        let _ = name;
        Volatility::Unknown
    }

    /// Certify the **apply shape** of `statement` against the live catalog
    /// **before rehearsing** (S5 #75) — a `pg_attribute` read only, no forward
    /// execution. Returns `Some(reason)` to **REFUSE** the proposal cleanly
    /// ([`DryRunError::NotRehearsable`]), or `None` to proceed.
    ///
    /// The MVP apply path (`PgApplyConn`/`PgRevertConn`) is constrained to the
    /// **single-`int4`-PK** shape and a reversible-capturable column set. This is the
    /// gate that makes that constraint explicit at dry-run instead of surfacing as an
    /// apply-time backend error: a wider PK type (`int8`/`text`/`uuid`/composite) or
    /// an `UPDATE` whose SET columns are not losslessly capturable is refused HERE,
    /// fail-closed, so it never reaches apply.
    ///
    /// The default implementation returns `None` (proceed) — the DB-free mock
    /// backends in the unit tests model the engine orchestration, not the catalog
    /// shape; the real [`crate::conn::PgRehearsal`] overrides it and the env-gated
    /// integration tests cover the refusal against PostgreSQL.
    fn certify_apply_shape(
        &mut self,
        statement: &str,
        kind: WriteKind,
        target_relation: &str,
    ) -> Option<String> {
        let _ = (statement, kind, target_relation);
        None
    }

    /// The **single primary-key column name** of `target_relation`, for the
    /// self-determined-predicate gate (EPIC #91 PR-A) — a `pg_index`/`pg_attribute`
    /// read only, never the candidate statement.
    ///
    /// Returns `Some(col)` for a relation whose PK is a single column (the MVP
    /// single-`int4`-PK shape `certify_apply_shape` already constrains to), so the
    /// engine can require the WHERE predicate to reference **only** that immutable
    /// PK column (+ literals + immutable functions on it). Returns `None` when the
    /// backend cannot/does not resolve a single-column PK name — in which case the
    /// engine **skips** the self-determined gate (the `certify_apply_shape`
    /// single-`int4`-PK constraint and the §10.2 `PkLess` refusal still apply; a
    /// genuinely composite/absent PK is refused there, not here).
    ///
    /// The default implementation returns `None` — the DB-free mock backends in the
    /// unit tests opt in explicitly when they want to exercise the gate; the real
    /// [`crate::conn::PgRehearsal`] overrides it and the env-gated integration tests
    /// cover the refusal against PostgreSQL.
    fn self_determined_pk_column(&mut self, target_relation: &str) -> Option<String> {
        let _ = target_relation;
        None
    }

    /// Rehearse `statement` (a certified `kind` write on `target_relation`) in a
    /// rolled-back transaction and return the [`Measurement`].
    ///
    /// MUST `BEGIN`, execute, measure, then `ROLLBACK` — no committed change.
    /// MUST return [`AffectedTable::checksum`] `= None` for any PK-less target
    /// so the engine can refuse (no `ctid` fallback).
    fn rehearse(
        &mut self,
        statement: &str,
        kind: WriteKind,
        target_relation: &str,
    ) -> Result<Measurement, String>;
}

/// Adapts a `&mut dyn Rehearsal` to the [`FunctionVolatility`] resolver seam so
/// the DB-free predicate check can consult the backend's `pg_proc` lookup.
struct RehearsalVolatility<'a>(&'a mut dyn Rehearsal);

impl FunctionVolatility for RehearsalVolatility<'_> {
    fn volatility_of(&mut self, name: &str) -> Volatility {
        self.0.volatility_of(name)
    }
}

/// Classify the proposed statement (advisory `sqlparser` parse, §4): is it a
/// rehearsable certified write, and on what relation?
///
/// Returns `(kind, schema.table)`. DDL / `TRUNCATE` / multi-statement / unknown
/// shapes are [`DryRunError::NotRehearsable`] (default-deny). The relation is
/// returned `schema.table`-qualified (defaulting the schema to `public`).
pub fn classify(statement: &str) -> Result<(WriteKind, String), DryRunError> {
    use sqlparser::ast::{FromTable, Statement};
    use sqlparser::dialect::PostgreSqlDialect;
    use sqlparser::parser::Parser;

    let dialect = PostgreSqlDialect {};
    let parsed = Parser::parse_sql(&dialect, statement)
        .map_err(|e| DryRunError::NotRehearsable(format!("parse error: {e}")))?;
    if parsed.len() != 1 {
        return Err(DryRunError::NotRehearsable(format!(
            "expected exactly one statement, got {}",
            parsed.len()
        )));
    }
    match &parsed[0] {
        Statement::Update(update) => {
            let rel = relation_of_table_factor(&update.table.relation).ok_or_else(|| {
                DryRunError::NotRehearsable("UPDATE target is not a plain table".into())
            })?;
            Ok((WriteKind::Update, rel))
        }
        Statement::Delete(delete) => {
            let names = match &delete.from {
                FromTable::WithFromKeyword(t) | FromTable::WithoutKeyword(t) => t,
            };
            let first = names
                .first()
                .ok_or_else(|| DryRunError::NotRehearsable("DELETE has no target table".into()))?;
            let rel = relation_of_table_factor(&first.relation).ok_or_else(|| {
                DryRunError::NotRehearsable("DELETE target is not a plain table".into())
            })?;
            Ok((WriteKind::Delete, rel))
        }
        other => Err(DryRunError::NotRehearsable(format!(
            "statement kind `{}` is not a certified rehearsable write",
            stmt_label(other)
        ))),
    }
}

/// Extract a `schema.table` from a `sqlparser` table factor, defaulting the
/// schema to `public`. Returns `None` for non-table factors (subqueries etc.).
fn relation_of_table_factor(factor: &sqlparser::ast::TableFactor) -> Option<String> {
    use sqlparser::ast::TableFactor;
    match factor {
        TableFactor::Table { name, .. } => {
            let parts: Vec<String> = name.0.iter().map(|p| p.to_string()).collect();
            match parts.len() {
                1 => Some(format!("public.{}", parts[0])),
                _ => Some(parts.join(".")),
            }
        }
        _ => None,
    }
}

/// A short label for an unsupported statement kind (for the refusal message).
fn stmt_label(stmt: &sqlparser::ast::Statement) -> &'static str {
    use sqlparser::ast::Statement;
    match stmt {
        Statement::Insert(_) => "INSERT",
        Statement::Truncate { .. } => "TRUNCATE",
        Statement::Drop { .. } => "DROP",
        Statement::AlterTable { .. } => "ALTER",
        Statement::CreateTable(_) => "CREATE TABLE",
        Statement::Query(_) => "SELECT",
        Statement::Merge { .. } => "MERGE",
        _ => "unsupported",
    }
}

/// Run the dry-run blast-radius rehearsal for `proposal` against `rehearsal`.
///
/// Pipeline (all fail-closed):
/// 1. **TTL** — refuse an expired proposal.
/// 2. **Classify** — refuse non-certified shapes (DDL/TRUNCATE/unknown).
/// 3. **Volatile predicate** — AST-walk the WHERE predicate and refuse
///    `now()`/`CURRENT_TIMESTAMP`/`random()`/a volatile UDF *before* executing,
///    resolving function volatility from the backend's `pg_proc` (fail-closed on
///    unknown). Steps 2–3 only parse / read `pg_proc`; no forward write runs.
/// 4. **Self-determined-predicate gate** (EPIC #91 PR-A) — refuse a grant-bound
///    write whose WHERE references anything other than the immutable single-column
///    PK + literals + immutable functions on it (a non-PK column, a
///    subquery/correlated ref, a volatile fn). This is an additional language
///    restriction; the exact rehearsed key set is still disclosed and checked at
///    apply. `pg_index`/`pg_attribute` read only; refused *before* rehearsal.
/// 5. **Rehearse** — the backend runs the statement in a rolled-back txn and
///    measures the blast radius (PK set + cascades + triggers + locks + WAL +
///    duration + LSN/staleness).
/// 6. **PK-less guard** — refuse if the target (or any cascade) has no primary
///    key (no `ctid` fallback).
/// 7. **Assemble** — fold the measurement into the §10.1 [`BlastRadius`] record.
///
/// On success the returned record reflects a write that was rehearsed and then
/// **rolled back** — no row was persisted.
pub fn dry_run(
    proposal: &Proposal,
    rehearsal: &mut dyn Rehearsal,
    clock: &dyn Clock,
) -> Result<BlastRadius, DryRunError> {
    // (1) TTL — an expired preview must be re-proposed.
    if proposal.is_expired(clock) {
        return Err(DryRunError::Expired(proposal.id.clone()));
    }

    // (2) Classify the certified write shape + target relation (advisory parse).
    //     Refusing non-certified shapes first gives the precise default-deny
    //     message; it touches the DB for nothing (pure parse).
    let (kind, target_relation) = classify(&proposal.statement)?;

    // (3) Volatile/non-deterministic predicate — REFUSED, never executed (§4).
    //     AST-based: walks the WHERE predicate, refuses the non-deterministic
    //     special keywords by name and resolves every other function against the
    //     backend's `pg_proc.provolatile` (`Rehearsal::volatility_of`). This is a
    //     `pg_proc` *read* only — the candidate statement is never executed — and
    //     it is fail-closed (unknown volatility ⇒ refuse). It happens *before*
    //     `rehearse`, so the DB write never runs on a non-deterministic predicate.
    {
        let mut resolver = RehearsalVolatility(rehearsal);
        if let Some(reason) = predicate_volatile_reason(&proposal.statement, &mut resolver) {
            return Err(DryRunError::Volatile(reason));
        }
    }

    // (3b) Apply-shape certification (S5 #75) — REFUSE, before rehearsing, a shape
    //      the MVP apply path cannot reversibly carry: a wider-than-`int4` / composite
    //      PK, or an `UPDATE` whose SET columns are not losslessly capturable. This is
    //      a `pg_attribute` read only (no forward execution) and is fail-closed —
    //      `NotRehearsable` here, never a backend error / unrevertable commit later.
    if let Some(reason) = rehearsal.certify_apply_shape(&proposal.statement, kind, &target_relation)
    {
        return Err(DryRunError::NotRehearsable(reason));
    }

    // (3c) Self-determined-predicate gate (EPIC #91 PR-A) — REFUSE, before
    //      rehearsing, a grant-bound write whose WHERE predicate is steerable: it
    //      may reference ONLY the immutable single-column primary key + literals +
    //      immutable functions on the PK. A non-PK column, a subquery/correlated
    //      ref, or a volatile function means the approved predicate's row set could
    //      be re-pointed at a chosen sensitive row between approval and apply. Exact
    //      key-set reconciliation remains mandatory as an independent check.
    //
    //      This needs the PK column name; the backend supplies it via
    //      `self_determined_pk_column` (a `pg_index`/`pg_attribute` READ only — the
    //      candidate is never executed). When the backend cannot resolve a single
    //      PK column, the gate is skipped (the single-`int4`-PK certify constraint +
    //      §10.2 PkLess refusal already cover composite/absent PKs). Fail-closed: a
    //      non-self-determined predicate is REFUSED here, before any rehearsal.
    if let Some(pk_col) = rehearsal.self_determined_pk_column(&target_relation) {
        let mut resolver = RehearsalVolatility(rehearsal);
        if let Some(reason) =
            self_determined_predicate_reason(&proposal.statement, &pk_col, &mut resolver)
        {
            return Err(DryRunError::NotSelfDetermined(reason));
        }
    }

    let target_identity = rehearsal.certified_row_identity(&target_relation);

    // (4) Rehearse in a rolled-back txn (the backend owns BEGIN/ROLLBACK).
    let measurement = rehearsal
        .rehearse(&proposal.statement, kind, &target_relation)
        .map_err(DryRunError::Backend)?;

    // (5) PK-less guard: refuse if the target or any cascade has no primary key
    //     (no ctid fallback — §10.2).
    assemble(proposal, kind, target_identity, measurement)
}

/// Fold a [`Measurement`] into the §10.1 [`BlastRadius`] record, enforcing the
/// PK-less refusal (step 5) along the way.
fn assemble(
    proposal: &Proposal,
    kind: WriteKind,
    target_identity: Option<pgb_core::RowIdentity>,
    m: Measurement,
) -> Result<BlastRadius, DryRunError> {
    // Target must have a usable PK.
    let target_checksum = m
        .target
        .checksum
        .as_ref()
        .ok_or_else(|| DryRunError::PkLess(m.target.relation.clone()))?
        .as_prefixed();

    let mut by_table: BTreeMap<String, u64> = BTreeMap::new();
    let mut cascade_by_table: BTreeMap<String, u64> = BTreeMap::new();
    let mut pk_set_checksum: BTreeMap<String, String> = BTreeMap::new();
    let mut exact_pk_set_by_table: BTreeMap<String, Vec<PkTuple>> = BTreeMap::new();

    by_table.insert(m.target.relation.clone(), m.target.rows);
    pk_set_checksum.insert(m.target.relation.clone(), target_checksum);
    exact_pk_set_by_table.insert(m.target.relation.clone(), verified_exact_keys(&m.target)?);

    let mut total_rows = m.target.rows;
    for cascade in &m.cascades {
        // Cascades to a PK-less relation are equally unsafe → refuse.
        let cs = cascade
            .checksum
            .as_ref()
            .ok_or_else(|| DryRunError::PkLess(cascade.relation.clone()))?
            .as_prefixed();
        cascade_by_table.insert(cascade.relation.clone(), cascade.rows);
        pk_set_checksum.insert(cascade.relation.clone(), cs);
        exact_pk_set_by_table.insert(cascade.relation.clone(), verified_exact_keys(cascade)?);
        total_rows = total_rows.saturating_add(cascade.rows);
    }

    // The FULL per-relation, per-op-type change footprint the guarded apply
    // reconciles against (SPEC §4 `pg_stat_xact_*`): prefer the backend's measured
    // `full_effect` (target + cascades + trigger-written tables, each as typed
    // `OpCounts`); if the backend did not measure it, synthesize it from
    // target+cascades — keyed by the write's op type (an UPDATE writes `upd`, a
    // DELETE + its cascades write `del`) so the field is never empty AND never
    // collapses op type (a collapsed total would let an apply-time DELETE satisfy a
    // predicted INSERT footprint). An empty footprint makes the apply refuse
    // (fail-closed).
    let mut effect_by_table: BTreeMap<String, OpCounts> = BTreeMap::new();
    if m.full_effect.is_empty() {
        effect_by_table.insert(m.target.relation.clone(), kind.op_counts(m.target.rows));
        for cascade in &m.cascades {
            // A cascade of a DELETE deletes the children; for an UPDATE cascade
            // (ON UPDATE CASCADE) the children are updated — both follow `kind`.
            effect_by_table.insert(cascade.relation.clone(), kind.op_counts(cascade.rows));
        }
    } else {
        for e in &m.full_effect {
            effect_by_table.insert(e.relation.clone(), e.counts);
        }
    }

    let affected = Affected {
        by_table,
        cascade_by_table,
        pk_set_checksum,
        exact_pk_set_by_table,
        effect_by_table,
        total_rows,
    };

    let max_lock_mode = m
        .locks
        .iter()
        .map(|l| l.mode)
        .max()
        // A certified write always takes at least RowExclusiveLock; default to it
        // so the field is never under-reported if the backend returned no rows.
        .unwrap_or(LockMode::RowExclusiveLock);

    Ok(BlastRadius {
        proposal_id: proposal.id.clone(),
        clone_lsn: m.clone_lsn,
        staleness_lsn_bytes: m.staleness_lsn_bytes,
        target_identity,
        affected,
        triggers_fired: m.triggers_fired,
        locks: m.locks,
        max_lock_mode,
        duration_ms: m.duration_ms,
        wal_bytes: m.wal_bytes,
        constraint_violations: m.constraint_violations,
        // A certified UPDATE/DELETE with a captured pre-image + usable PK is
        // reversible by its typed inverse (§10.3). The pre-image capture itself
        // happens in the backend; reaching here means the PK set is computable.
        reversible: true,
        inverse_kind: kind.inverse_kind(),
        // We only reach assembly for a non-volatile statement (step 2 refused
        // otherwise), so the recorded predicate is deterministic.
        predicate_volatile: false,
    })
}

/// Verify the disclosed exact set is complete and hashes to the measured checksum.
fn verified_exact_keys(table: &AffectedTable) -> Result<Vec<PkTuple>, DryRunError> {
    let mut keys = table.exact_keys.clone();
    keys.sort();
    keys.dedup();
    if keys.len() as u64 != table.rows {
        return Err(DryRunError::Backend(format!(
            "exact PK set for `{}` has {} unique keys but rehearsal reported {} rows",
            table.relation,
            keys.len(),
            table.rows
        )));
    }
    let mut builder = PkSetBuilder::for_relation(&table.relation);
    for key in &keys {
        builder
            .push(key.clone())
            .map_err(|error| DryRunError::Backend(error.to_string()))?;
    }
    let disclosed = builder
        .finalize()
        .map_err(|error| DryRunError::Backend(error.to_string()))?;
    if table.checksum.as_ref() != Some(&disclosed) {
        return Err(DryRunError::Backend(format!(
            "exact PK set for `{}` does not match its rehearsal checksum",
            table.relation
        )));
    }
    Ok(keys)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proposal::{propose, propose_with_ttl};
    use pgb_core::{MockClock, PkSetBuilder, PkTuple, PkValue};

    /// A deterministic in-memory rehearsal backend for unit tests. It does not
    /// touch a DB; it returns a fixed [`Measurement`] so the engine's
    /// orchestration (refusals, assembly) is tested separately. The PostgreSQL
    /// backend is exercised by the env-gated integration tests.
    struct MockRehearsal {
        measurement: Measurement,
        /// Records the statement the engine asked us to rehearse (to assert the
        /// engine refuses *before* calling us on the volatile path).
        rehearsed: Option<String>,
        /// The single PK column name this backend reports for the
        /// self-determined-predicate gate (EPIC #91 PR-A). `None` ⇒ the engine
        /// skips the gate (default mock behavior, so the pre-existing tests that
        /// do not exercise the gate are unaffected); `Some("id")` ⇒ the gate runs.
        pk_column: Option<String>,
    }

    fn checksum_of(rel: &str, ids: &[i64]) -> PkChecksum {
        let mut b = PkSetBuilder::for_relation(rel);
        for &id in ids {
            b.push(PkTuple::single(PkValue::Int(id))).unwrap();
        }
        b.finalize().unwrap()
    }

    fn exact_keys(ids: &[i64]) -> Vec<PkTuple> {
        ids.iter()
            .map(|id| PkTuple::single(PkValue::Int(*id)))
            .collect()
    }

    impl MockRehearsal {
        fn with_target(rel: &str, ids: &[i64]) -> Self {
            MockRehearsal {
                measurement: Measurement {
                    target: AffectedTable {
                        relation: rel.into(),
                        checksum: Some(checksum_of(rel, ids)),
                        exact_keys: exact_keys(ids),
                        rows: ids.len() as u64,
                    },
                    cascades: vec![],
                    full_effect: vec![],
                    triggers_fired: vec![TriggerFired {
                        name: "orders_audit_ai".into(),
                        rows: ids.len() as u64,
                    }],
                    locks: vec![LockHeld {
                        relation: rel.into(),
                        mode: LockMode::RowExclusiveLock,
                        held_ms: 12,
                    }],
                    duration_ms: 13,
                    wal_bytes: 4096,
                    constraint_violations: vec![],
                    clone_lsn: "0/1A2B3C".into(),
                    staleness_lsn_bytes: 0,
                },
                rehearsed: None,
                pk_column: None,
            }
        }

        fn pk_less_target(rel: &str) -> Self {
            let mut m = Self::with_target(rel, &[1, 2, 3]);
            m.measurement.target.checksum = None;
            m
        }

        /// Opt this mock into the self-determined-predicate gate by reporting a
        /// single PK column name (EPIC #91 PR-A).
        fn with_pk_column(mut self, col: &str) -> Self {
            self.pk_column = Some(col.to_string());
            self
        }
    }

    impl Rehearsal for MockRehearsal {
        /// A stand-in `pg_proc` resolver for the unit tests: a small known-class
        /// table, `Unknown` (fail-closed) otherwise — matching how the real
        /// `pg_proc`-backed backend behaves for an unresolvable name.
        fn volatility_of(&mut self, name: &str) -> Volatility {
            let bare = name.rsplit('.').next().unwrap_or(name);
            match bare {
                "lower" | "upper" | "abs" | "length" => Volatility::Immutable,
                "random" | "clock_timestamp" | "nextval" | "timeofday" | "evil_now" => {
                    Volatility::Volatile
                }
                _ => Volatility::Unknown,
            }
        }

        fn self_determined_pk_column(&mut self, _target_relation: &str) -> Option<String> {
            self.pk_column.clone()
        }

        fn rehearse(
            &mut self,
            statement: &str,
            _kind: WriteKind,
            _target_relation: &str,
        ) -> Result<Measurement, String> {
            self.rehearsed = Some(statement.to_string());
            Ok(self.measurement.clone())
        }
    }

    #[test]
    fn classify_recognizes_update_and_delete() {
        assert_eq!(
            classify("UPDATE public.orders SET balance = 0").unwrap(),
            (WriteKind::Update, "public.orders".to_string())
        );
        assert_eq!(
            classify("DELETE FROM orders WHERE id = 1").unwrap(),
            (WriteKind::Delete, "public.orders".to_string())
        );
    }

    #[test]
    fn classify_refuses_ddl_and_truncate_and_insert() {
        assert!(matches!(
            classify("TRUNCATE public.orders"),
            Err(DryRunError::NotRehearsable(_))
        ));
        assert!(matches!(
            classify("DROP TABLE public.orders"),
            Err(DryRunError::NotRehearsable(_))
        ));
        assert!(matches!(
            classify("INSERT INTO public.orders(id) VALUES (1)"),
            Err(DryRunError::NotRehearsable(_))
        ));
        assert!(matches!(
            classify("SELECT 1"),
            Err(DryRunError::NotRehearsable(_))
        ));
    }

    #[test]
    fn marquee_no_where_update_assembles_blast_radius() {
        let clock = MockClock::new();
        let p = propose("UPDATE public.orders SET balance = 0", Some(5), &clock);
        let mut backend = MockRehearsal::with_target("public.orders", &[1, 2, 3, 4, 5]);
        let br = dry_run(&p, &mut backend, &clock).expect("dry-run should succeed");

        assert_eq!(br.proposal_id, p.id);
        assert_eq!(br.affected.by_table["public.orders"], 5);
        assert_eq!(br.affected.total_rows, 5);
        assert_eq!(br.affected.pk_set_checksum["public.orders"].len(), 71); // "sha256:" + 64
        assert!(br.affected.pk_set_checksum["public.orders"].starts_with("sha256:"));
        assert_eq!(br.inverse_kind, InverseKind::PreimageUpsert);
        assert!(br.reversible);
        assert!(!br.predicate_volatile);
        assert_eq!(br.max_lock_mode, LockMode::RowExclusiveLock);
        // The record round-trips through serde (the §10.1 wire contract).
        let json = serde_json::to_string(&br).unwrap();
        let back: BlastRadius = serde_json::from_str(&json).unwrap();
        assert_eq!(br, back);
    }

    #[test]
    fn volatile_predicate_is_refused_before_rehearsal() {
        let clock = MockClock::new();
        let p = propose(
            "UPDATE public.orders SET balance = 0 WHERE created > now()",
            None,
            &clock,
        );
        let mut backend = MockRehearsal::with_target("public.orders", &[1, 2, 3]);
        let err = dry_run(&p, &mut backend, &clock).unwrap_err();
        assert!(matches!(err, DryRunError::Volatile(_)));
        // The backend was NEVER asked to execute the volatile statement.
        assert!(
            backend.rehearsed.is_none(),
            "volatile statement must not reach the rehearsal backend"
        );
    }

    #[test]
    fn parenless_current_timestamp_is_refused_before_rehearsal() {
        // RED before the fix: the substring scan required `name(`, so the
        // parenless CURRENT_TIMESTAMP slipped past and was executed with
        // predicate_volatile:false. Now it is refused before the backend runs.
        let clock = MockClock::new();
        let p = propose(
            "UPDATE public.accounts SET balance = 0 WHERE owner < CURRENT_TIMESTAMP::text",
            None,
            &clock,
        );
        let mut backend = MockRehearsal::with_target("public.accounts", &[1, 2, 3]);
        let err = dry_run(&p, &mut backend, &clock).unwrap_err();
        assert!(
            matches!(
                err,
                DryRunError::Volatile(VolatileReason::NondeterministicKeyword(_))
            ),
            "got {err:?}"
        );
        assert!(
            backend.rehearsed.is_none(),
            "parenless CURRENT_TIMESTAMP must not reach the rehearsal backend"
        );
    }

    #[test]
    fn volatile_udf_is_refused_before_rehearsal_via_provolatile() {
        // RED before the fix: evil_now() is on no denylist, so the substring scan
        // executed it. Now the backend's pg_proc.provolatile='v' refuses it.
        let clock = MockClock::new();
        let p = propose(
            "UPDATE public.accounts SET balance = 0 WHERE owner > evil_now()::text",
            None,
            &clock,
        );
        let mut backend = MockRehearsal::with_target("public.accounts", &[1, 2, 3]);
        let err = dry_run(&p, &mut backend, &clock).unwrap_err();
        assert!(
            matches!(
                err,
                DryRunError::Volatile(VolatileReason::VolatileFunction(_))
            ),
            "got {err:?}"
        );
        assert!(
            backend.rehearsed.is_none(),
            "volatile UDF must not be rehearsed"
        );
    }

    #[test]
    fn immutable_function_predicate_still_proceeds() {
        // No over-refusal: lower() is IMMUTABLE → the dry-run runs as normal.
        let clock = MockClock::new();
        let p = propose(
            "UPDATE public.orders SET balance = 0 WHERE lower(owner) = 'x'",
            None,
            &clock,
        );
        let mut backend = MockRehearsal::with_target("public.orders", &[1, 2, 3]);
        let br = dry_run(&p, &mut backend, &clock).expect("immutable predicate proceeds");
        assert!(!br.predicate_volatile);
        assert!(
            backend.rehearsed.is_some(),
            "immutable predicate must be rehearsed"
        );
    }

    #[test]
    fn pk_less_target_is_refused_no_ctid_fallback() {
        let clock = MockClock::new();
        let p = propose("DELETE FROM public.event_log WHERE 1=1", None, &clock);
        let mut backend = MockRehearsal::pk_less_target("public.event_log");
        let err = dry_run(&p, &mut backend, &clock).unwrap_err();
        match err {
            DryRunError::PkLess(rel) => assert_eq!(rel, "public.event_log"),
            other => panic!("expected PkLess, got {other:?}"),
        }
    }

    #[test]
    fn expired_proposal_is_refused() {
        let clock = MockClock::starting_at(0);
        let p = propose_with_ttl("UPDATE public.orders SET x = 1", None, 100, &clock);
        clock.advance(100);
        let mut backend = MockRehearsal::with_target("public.orders", &[1]);
        assert!(matches!(
            dry_run(&p, &mut backend, &clock),
            Err(DryRunError::Expired(_))
        ));
    }

    #[test]
    fn cascade_rows_are_included_in_total_and_checksum_map() {
        let clock = MockClock::new();
        let p = propose(
            "DELETE FROM public.orders WHERE status = 'open'",
            None,
            &clock,
        );
        let mut backend = MockRehearsal::with_target("public.orders", &[2, 4]);
        backend.measurement.cascades = vec![AffectedTable {
            relation: "public.order_items".into(),
            checksum: Some(checksum_of("public.order_items", &[20, 21, 40, 41])),
            exact_keys: exact_keys(&[20, 21, 40, 41]),
            rows: 4,
        }];
        let br = dry_run(&p, &mut backend, &clock).unwrap();
        assert_eq!(br.affected.by_table["public.orders"], 2);
        assert_eq!(br.affected.cascade_by_table["public.order_items"], 4);
        assert_eq!(br.affected.total_rows, 6);
        assert_eq!(
            br.affected.exact_pk_set_by_table["public.orders"],
            exact_keys(&[2, 4])
        );
        assert_eq!(
            br.affected.exact_pk_set_by_table["public.order_items"],
            exact_keys(&[20, 21, 40, 41])
        );
        assert!(
            br.affected
                .pk_set_checksum
                .contains_key("public.order_items")
        );
        // With no measured full_effect, the footprint is synthesized from
        // target+cascades so the guarded apply always has something to reconcile —
        // keyed by the write's op type (a DELETE writes `del`, NOT a collapsed
        // total) so the channel reconciliation is well-formed.
        assert_eq!(br.affected.effect_by_table["public.orders"].del, 2);
        assert_eq!(br.affected.effect_by_table["public.orders"].upd, 0);
        assert_eq!(br.affected.effect_by_table["public.order_items"].del, 4);
    }

    #[test]
    fn incomplete_exact_key_disclosure_is_refused_fail_closed() {
        let clock = MockClock::new();
        let proposal = propose(
            "UPDATE public.orders SET x = 1 WHERE id IN (1, 2)",
            None,
            &clock,
        );
        let mut backend = MockRehearsal::with_target("public.orders", &[1, 2]);
        backend.measurement.target.exact_keys = exact_keys(&[1]);
        let error = dry_run(&proposal, &mut backend, &clock).unwrap_err();
        assert!(matches!(error, DryRunError::Backend(_)), "{error:?}");
    }

    #[test]
    fn full_effect_footprint_is_recorded_when_measured() {
        // When the backend measures the full pg_stat_xact_* footprint (target +
        // cascade + a trigger-written audit table), assemble records it verbatim
        // into effect_by_table — the symmetric prediction the apply reconciles.
        let clock = MockClock::new();
        let p = propose("DELETE FROM public.orders WHERE id = 1", None, &clock);
        let mut backend = MockRehearsal::with_target("public.orders", &[1]);
        backend.measurement.full_effect = vec![
            // target + cascade are DELETEs; the audit trigger INSERTs — recorded
            // per op type so the apply reconciles each channel.
            RelationEffect {
                relation: "public.orders".into(),
                counts: OpCounts::new(0, 0, 1),
            },
            RelationEffect {
                relation: "public.order_items".into(),
                counts: OpCounts::new(0, 0, 3),
            },
            RelationEffect {
                relation: "public.orders_audit".into(),
                counts: OpCounts::new(1, 0, 0),
            },
        ];
        let br = dry_run(&p, &mut backend, &clock).unwrap();
        assert_eq!(br.affected.effect_by_table["public.orders"].del, 1);
        assert_eq!(br.affected.effect_by_table["public.order_items"].del, 3);
        let audit = br.affected.effect_by_table["public.orders_audit"];
        assert_eq!(
            audit.ins, 1,
            "the trigger-written audit table's INSERT is in the measured footprint, typed as ins"
        );
        assert_eq!(audit.del, 0, "the audit table is INSERT-only, not deleted");
    }

    // =======================================================================
    //  Self-determined-predicate gate wired into dry_run (EPIC #91 PR-A).
    //  The gate runs ONLY when the backend reports a single PK column name
    //  (`with_pk_column`); it REFUSES a steerable predicate BEFORE rehearsal.
    // =======================================================================

    #[test]
    fn marquee_pk_modulo_predicate_reaches_rehearsal() {
        // THE MARQUEE: `WHERE id % 2 = 0` is PK-only → self-determined → ALLOWED
        // (reaches rehearsal). This must keep working so PR-B / the marquee don't
        // break.
        let clock = MockClock::new();
        let p = propose(
            "UPDATE public.accounts SET balance = 0 WHERE id % 2 = 0",
            None,
            &clock,
        );
        let mut backend =
            MockRehearsal::with_target("public.accounts", &[2, 4]).with_pk_column("id");
        let br = dry_run(&p, &mut backend, &clock).expect("PK-only predicate is self-determined");
        assert_eq!(br.proposal_id, p.id);
        assert!(
            backend.rehearsed.is_some(),
            "a self-determined predicate must reach the rehearsal backend"
        );
    }

    #[test]
    fn non_pk_column_predicate_is_refused_before_rehearsal() {
        // `WHERE status='cancelled'` references a mutable, steerable column → the
        // gate REFUSES it before rehearsal (an attacker could set a chosen
        // sensitive row's `status` to match between approval and apply).
        let clock = MockClock::new();
        let p = propose(
            "UPDATE public.accounts SET balance = 0 WHERE status = 'cancelled'",
            None,
            &clock,
        );
        let mut backend = MockRehearsal::with_target("public.accounts", &[1]).with_pk_column("id");
        let err = dry_run(&p, &mut backend, &clock).unwrap_err();
        assert!(
            matches!(
                err,
                DryRunError::NotSelfDetermined(NotSelfDetermined::NonPkColumn { .. })
            ),
            "got {err:?}"
        );
        assert!(
            backend.rehearsed.is_none(),
            "a steerable (non-PK-column) predicate must NOT reach the rehearsal backend"
        );
    }

    #[test]
    fn subquery_predicate_is_refused_before_rehearsal() {
        // `WHERE id IN (SELECT …)` — the row set is not pinned by the immutable PK
        // → REFUSED before rehearsal.
        let clock = MockClock::new();
        let p = propose(
            "DELETE FROM public.accounts WHERE id IN (SELECT account_id FROM public.flags)",
            None,
            &clock,
        );
        let mut backend = MockRehearsal::with_target("public.accounts", &[1]).with_pk_column("id");
        let err = dry_run(&p, &mut backend, &clock).unwrap_err();
        assert!(
            matches!(
                err,
                DryRunError::NotSelfDetermined(NotSelfDetermined::Subquery)
            ),
            "got {err:?}"
        );
        assert!(backend.rehearsed.is_none());
    }

    #[test]
    fn column_to_column_predicate_is_refused_before_rehearsal() {
        // `WHERE a = b` — a column-to-column comparison is steerable → REFUSED.
        let clock = MockClock::new();
        let p = propose(
            "UPDATE public.accounts SET balance = 0 WHERE owner = manager",
            None,
            &clock,
        );
        let mut backend = MockRehearsal::with_target("public.accounts", &[1]).with_pk_column("id");
        let err = dry_run(&p, &mut backend, &clock).unwrap_err();
        assert!(
            matches!(
                err,
                DryRunError::NotSelfDetermined(NotSelfDetermined::NonPkColumn { .. })
            ),
            "got {err:?}"
        );
        assert!(backend.rehearsed.is_none());
    }

    #[test]
    fn no_where_grant_path_is_refused_as_not_self_determined() {
        // A no-WHERE write is not a self-determined *predicate*; on the gated
        // (grant) path it is REFUSED so the absence of a WHERE is never a
        // self-determined bypass. (Magnitude is PR-B's cap; identity is here.)
        let clock = MockClock::new();
        let p = propose("UPDATE public.accounts SET balance = 0", None, &clock);
        let mut backend =
            MockRehearsal::with_target("public.accounts", &[1, 2, 3]).with_pk_column("id");
        let err = dry_run(&p, &mut backend, &clock).unwrap_err();
        assert!(
            matches!(
                err,
                DryRunError::NotSelfDetermined(NotSelfDetermined::Unclassifiable)
            ),
            "got {err:?}"
        );
        assert!(backend.rehearsed.is_none());
    }

    #[test]
    fn gate_is_skipped_when_backend_reports_no_pk_column() {
        // When the backend does NOT report a single PK column (default mock), the
        // gate is skipped and a non-PK-column predicate still reaches rehearsal —
        // proving the gate is gated on the backend's PK-column seam (the
        // single-int4-PK certify constraint + §10.2 PkLess cover the rest), and
        // that pre-existing non-gate tests are unaffected.
        let clock = MockClock::new();
        let p = propose(
            "UPDATE public.accounts SET balance = 0 WHERE status = 'cancelled'",
            None,
            &clock,
        );
        // No `.with_pk_column(...)` → pk_column = None → gate skipped.
        let mut backend = MockRehearsal::with_target("public.accounts", &[1, 2, 3]);
        let br = dry_run(&p, &mut backend, &clock)
            .expect("with no PK column reported, the self-determined gate is skipped");
        assert_eq!(br.proposal_id, p.id);
        assert!(backend.rehearsed.is_some());
    }

    #[test]
    fn gate_runs_after_volatility_and_shares_its_refusal() {
        // A volatile predicate is still caught (the volatility gate at step 3 fires
        // first); proving the new gate does not mask the existing volatility
        // refusal. `now()` against the PK column → Volatile refusal (step 3),
        // never reaching the self-determined step.
        let clock = MockClock::new();
        let p = propose(
            "UPDATE public.accounts SET balance = 0 WHERE id = 1 AND created > now()",
            None,
            &clock,
        );
        let mut backend = MockRehearsal::with_target("public.accounts", &[1]).with_pk_column("id");
        let err = dry_run(&p, &mut backend, &clock).unwrap_err();
        // `created` is non-PK AND `now()` is volatile; step 3 (volatility) runs
        // before step 3c, so this is the Volatile refusal — either way REFUSED
        // before rehearsal.
        assert!(
            matches!(err, DryRunError::Volatile(_)),
            "the volatility gate (step 3) fires before the self-determined gate, got {err:?}"
        );
        assert!(backend.rehearsed.is_none());
    }
}
