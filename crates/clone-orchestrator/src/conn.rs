//! PostgreSQL connection Adapters for rehearsal, guarded apply, and revert.
//! **Behind the `pg` feature.**
//!
//! The engines ([`crate::dry_run`], [`crate::apply`], [`crate::revert`]) are
//! DB-free: they own the *ordering and the guard decisions* and drive a
//! connection trait ([`Rehearsal`], [`ApplyConn`], [`RevertConn`]) that owns the
//! SQL. Integration tests and `pgb-applyd` share this implementation so catalog
//! identity, capture, generated SQL, and revert do not drift between test and
//! served paths. Its presence is not a production-write qualification.
//!
//! # Served v0.1 scope
//! The catalog-backed gate admits only the Exact-key Certified Write Envelope:
//! one ordinary heap table, one sole `int4` primary key (using its actual quoted
//! catalog name), literal-key `UPDATE`/`DELETE`, full-row pre-images, and the
//! relation/constraint/type exclusions in `capabilities.json`. PK updates,
//! triggers, cascades, RLS, partitions, generated/identity columns, secondary
//! indexes, and unsupported types are refused before candidate execution. The
//! lower-level traits retain broader measurement fields for tests/future work;
//! those fields do not expand the served envelope.

use std::collections::BTreeMap;

use postgres::error::SqlState;
use postgres::types::Type;
use postgres::{Client, Row, Transaction};
use sha2::{Digest, Sha256};

use pgb_core::blast_radius::{ConstraintViolation, OpCounts};
use pgb_core::inverse::ImageValue;
use pgb_core::{
    Clock, LockHeld, LockMode, PkSetBuilder, PkTuple, PkValue, RowIdentity, TriggerFired,
};

use crate::Volatility;
use crate::apply::{ApplyConn, ApplyError, CapturedRow, ForwardResult, RelationChange};
use crate::dry_run::{AffectedTable, Measurement, Rehearsal, RelationEffect, WriteKind};
use crate::revert::{RevertConn, RevertError, RevertRow};

/// The primary-key shape of a target relation, for the S5 #75 apply-shape gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PkShape {
    /// No primary key — left to the §10.2 `PkLess` refusal (a distinct message).
    NoPk,
    /// Exactly one `int4` PK column — the supported MVP reversible-apply shape.
    SingleInt4,
    /// A composite PK, or a single PK of a wider type (`int8`/`text`/`uuid`/…) the
    /// MVP apply path cannot reversibly carry — refused `NOT_REHEARSABLE`.
    Other,
}

/// Deep catalog-derived target Module used by certification, capture, and
/// recovery. It resolves the SQL target through PostgreSQL itself, then keeps the
/// exact catalog spellings together as one [`RowIdentity`].
#[derive(Debug, Clone)]
struct CertifiedTarget(RowIdentity);

impl CertifiedTarget {
    /// Resolve the supported single-int4 primary-key shape. `Ok(None)` means the
    /// relation exists but is PK-less; callers preserve the dedicated PK-less
    /// refusal. Everything else fails closed before candidate execution.
    fn resolve(client: &mut Client, relation: &str) -> Result<Option<Self>, String> {
        let catalog_relation = client
            .query_opt(
                r#"
                SELECT n.nspname, c.relname, c.oid
                FROM pg_class c
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE c.oid = to_regclass($1)
                "#,
                &[&relation],
            )
            .map_err(|e| e.to_string())?
            .ok_or_else(|| {
                format!("target relation `{relation}` does not resolve in pg_catalog")
            })?;
        let schema: String = catalog_relation.get(0);
        let table: String = catalog_relation.get(1);
        let relation_oid: u32 = catalog_relation.get(2);
        let keys = client
            .query(
                r#"
                SELECT a.attname, t.typname, a.attnum, a.atttypid
                FROM pg_index i
                JOIN pg_class c ON c.oid = i.indrelid
                JOIN pg_namespace n ON n.oid = c.relnamespace
                JOIN LATERAL unnest(i.indkey) WITH ORDINALITY AS k(attnum, ord) ON true
                JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum = k.attnum
                JOIN pg_type t ON t.oid = a.atttypid
                WHERE n.nspname = $1 AND c.relname = $2 AND i.indisprimary
                ORDER BY k.ord
                "#,
                &[&schema, &table],
            )
            .map_err(|e| e.to_string())?;
        match keys.as_slice() {
            [] => Ok(None),
            [key] if key.get::<_, String>(1) == "int4" => {
                let fingerprint = catalog_fingerprint(client, relation_oid)?;
                Ok(Some(CertifiedTarget(
                    RowIdentity::new(schema, table, key.get::<_, String>(0)).with_catalog_identity(
                        relation_oid,
                        key.get::<_, i16>(2),
                        key.get::<_, u32>(3),
                        fingerprint,
                    ),
                )))
            }
            _ => Err(format!(
                "target relation `{relation}` does not have exactly one int4 primary-key column"
            )),
        }
    }

    fn identity(&self) -> &RowIdentity {
        &self.0
    }

    /// Certify the deliberately tiny experimental write envelope. Every catalog
    /// fact is resolved before candidate execution; unknown/error is refusal.
    fn certify_envelope(
        client: &mut Client,
        statement: &str,
        kind: WriteKind,
        relation: &str,
    ) -> Result<Self, String> {
        let target = Self::resolve(client, relation)?.ok_or_else(|| {
            format!("target relation `{relation}` has no primary key (no ctid fallback)")
        })?;
        let shape = crate::write_envelope::certify_write_shape(statement, kind, target.identity())?;
        if shape.exact_keys().is_empty() {
            return Err("certified exact primary-key set is empty".into());
        }
        if kind == WriteKind::Update && shape.written_columns().is_empty() {
            return Err("certified UPDATE has no literal assignments".into());
        }
        target.certify_catalog_posture(client, shape.written_columns())?;
        Ok(target)
    }

    fn certify_catalog_posture(
        &self,
        client: &mut Client,
        written_columns: &[String],
    ) -> Result<(), String> {
        let identity = self.identity();
        let facts = client
            .query_opt(
                r#"
                SELECT
                    c.relkind::text,
                    c.relpersistence::text,
                    COALESCE(am.amname, ''),
                    c.relispartition,
                    c.relrowsecurity,
                    c.relforcerowsecurity,
                    EXISTS (
                        SELECT 1 FROM pg_inherits i
                        WHERE i.inhrelid = c.oid OR i.inhparent = c.oid
                    ) AS has_inheritance,
                    EXISTS (
                        SELECT 1 FROM pg_trigger t
                        WHERE t.tgrelid = c.oid AND NOT t.tgisinternal
                    ) AS has_user_triggers,
                    EXISTS (
                        SELECT 1 FROM pg_rewrite r
                        WHERE r.ev_class = c.oid AND r.rulename <> '_RETURN'
                    ) AS has_rules,
                    EXISTS (
                        SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid
                    ) AS has_policies,
                    EXISTS (
                        SELECT 1 FROM pg_attribute a
                        WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
                          AND (a.attgenerated <> '' OR a.attidentity <> '')
                    ) AS has_generated_or_identity,
                    EXISTS (
                        SELECT 1 FROM pg_constraint con
                        WHERE con.contype = 'f'
                          AND (con.conrelid = c.oid OR con.confrelid = c.oid)
                          AND (con.confupdtype IN ('c','n','d')
                            OR con.confdeltype IN ('c','n','d'))
                    ) AS has_mutating_referential_actions,
                    EXISTS (
                        SELECT 1 FROM pg_constraint con
                        WHERE con.conrelid = c.oid AND con.contype IN ('c','x')
                    ) AS has_check_or_exclusion_constraints,
                    EXISTS (
                        SELECT 1 FROM pg_index i
                        WHERE i.indrelid = c.oid
                          AND (i.indexprs IS NOT NULL OR i.indpred IS NOT NULL)
                    ) AS has_expression_or_partial_indexes,
                    EXISTS (
                        SELECT 1 FROM pg_index i
                        WHERE i.indrelid = c.oid AND NOT i.indisprimary
                    ) AS has_secondary_indexes
                FROM pg_class c
                JOIN pg_namespace n ON n.oid = c.relnamespace
                LEFT JOIN pg_am am ON am.oid = c.relam
                WHERE n.nspname = $1 AND c.relname = $2
                "#,
                &[&identity.schema(), &identity.table()],
            )
            .map_err(|error| format!("cannot resolve certified catalog posture: {error}"))?
            .ok_or_else(|| {
                format!(
                    "catalog-certified relation {} no longer resolves",
                    identity.qualified_sql()
                )
            })?;

        let relkind: String = facts.get(0);
        let persistence: String = facts.get(1);
        let table_access_method: String = facts.get(2);
        let is_partition: bool = facts.get(3);
        let rls: bool = facts.get(4);
        let force_rls: bool = facts.get(5);
        let inheritance: bool = facts.get(6);
        let triggers: bool = facts.get(7);
        let rules: bool = facts.get(8);
        let policies: bool = facts.get(9);
        let generated_or_identity: bool = facts.get(10);
        let mutating_referential_actions: bool = facts.get(11);
        let check_or_exclusion_constraints: bool = facts.get(12);
        let expression_or_partial_indexes: bool = facts.get(13);
        let secondary_indexes: bool = facts.get(14);

        if relkind != "r" || persistence != "p" {
            return Err(format!(
                "{} is not an ordinary permanent table (relkind={relkind}, relpersistence={persistence})",
                identity.qualified_sql()
            ));
        }
        if table_access_method != "heap" {
            return Err(format!(
                "custom table access method `{table_access_method}` is outside the certified write envelope"
            ));
        }
        if is_partition || inheritance {
            return Err(
                "partitions and table inheritance are outside the certified write envelope".into(),
            );
        }
        if triggers {
            return Err(
                "tables with user triggers are outside the certified write envelope".into(),
            );
        }
        if rules {
            return Err(
                "tables with rewrite rules are outside the certified write envelope".into(),
            );
        }
        if rls || force_rls || policies {
            return Err(
                "row-level security tables/policies are outside the certified write envelope"
                    .into(),
            );
        }
        if generated_or_identity {
            return Err(
                "generated or identity columns are outside the certified write envelope".into(),
            );
        }
        if mutating_referential_actions {
            return Err("foreign-key CASCADE/SET NULL/SET DEFAULT actions are outside the certified write envelope".into());
        }
        if check_or_exclusion_constraints {
            return Err(
                "CHECK and exclusion constraints are outside the certified write envelope".into(),
            );
        }
        if expression_or_partial_indexes || secondary_indexes {
            return Err(
                "secondary, expression, and partial indexes are outside the certified write envelope"
                    .into(),
            );
        }

        let columns = client
            .query(
                r#"
                SELECT a.attname, t.typname
                FROM pg_attribute a
                JOIN pg_class c ON c.oid = a.attrelid
                JOIN pg_namespace n ON n.oid = c.relnamespace
                JOIN pg_type t ON t.oid = a.atttypid
                WHERE n.nspname = $1 AND c.relname = $2
                  AND a.attnum > 0 AND NOT a.attisdropped
                ORDER BY a.attnum
                "#,
                &[&identity.schema(), &identity.table()],
            )
            .map_err(|error| format!("cannot resolve full-row column types: {error}"))?;
        if columns.is_empty() {
            return Err("target has no resolvable user columns".into());
        }
        for written in written_columns {
            if !columns
                .iter()
                .any(|row| row.get::<_, String>(0) == *written)
            {
                return Err(format!(
                    "UPDATE assignment column `{written}` does not resolve in pg_catalog"
                ));
            }
        }
        let unsupported: Vec<String> = columns
            .iter()
            .filter_map(|row| {
                let name: String = row.get(0);
                let kind: String = row.get(1);
                (!matches!(
                    kind.as_str(),
                    "int2" | "int4" | "int8" | "text" | "varchar" | "bpchar" | "name" | "bytea"
                ))
                .then_some(format!("{name}:{kind}"))
            })
            .collect();
        if !unsupported.is_empty() {
            return Err(format!(
                "full-row pre-image contains unsupported column types {unsupported:?}"
            ));
        }
        Ok(())
    }
}

/// Deterministic fingerprint of the relation shape and every executable
/// dependency that can affect an UPDATE/DELETE. OID/attnum/type are also stored
/// explicitly on [`RowIdentity`]; hashing the ordered catalog descriptions catches
/// in-place schema changes that preserve the relation OID.
fn catalog_fingerprint(client: &mut Client, relation_oid: u32) -> Result<String, String> {
    let mut hasher = Sha256::new();
    let relation = client
        .query_one(
            "SELECT c.relkind::text, c.relpersistence::text, c.relam, \
                    c.relrowsecurity, c.relforcerowsecurity, c.relispartition \
             FROM pg_class c WHERE c.oid = $1",
            &[&relation_oid],
        )
        .map_err(|error| error.to_string())?;
    absorb_catalog(&mut hasher, &relation.get::<_, String>(0));
    absorb_catalog(&mut hasher, &relation.get::<_, String>(1));
    hasher.update(relation.get::<_, u32>(2).to_be_bytes());
    for value in [
        relation.get::<_, bool>(3),
        relation.get::<_, bool>(4),
        relation.get::<_, bool>(5),
    ] {
        hasher.update([u8::from(value)]);
    }

    for row in client
        .query(
            "SELECT attnum, attname, atttypid, atttypmod, attcollation, attnotnull, \
                    attgenerated::text, attidentity::text \
             FROM pg_attribute WHERE attrelid = $1 AND attnum > 0 AND NOT attisdropped \
             ORDER BY attnum",
            &[&relation_oid],
        )
        .map_err(|error| error.to_string())?
    {
        hasher.update(row.get::<_, i16>(0).to_be_bytes());
        absorb_catalog(&mut hasher, &row.get::<_, String>(1));
        hasher.update(row.get::<_, u32>(2).to_be_bytes());
        hasher.update(row.get::<_, i32>(3).to_be_bytes());
        hasher.update(row.get::<_, u32>(4).to_be_bytes());
        hasher.update([u8::from(row.get::<_, bool>(5))]);
        absorb_catalog(&mut hasher, &row.get::<_, String>(6));
        absorb_catalog(&mut hasher, &row.get::<_, String>(7));
    }
    for query in [
        "SELECT contype::text || ':' || pg_get_constraintdef(oid, true) \
         FROM pg_constraint WHERE conrelid = $1 OR confrelid = $1 ORDER BY oid",
        "SELECT pg_get_indexdef(indexrelid) FROM pg_index WHERE indrelid = $1 ORDER BY indexrelid",
        "SELECT pg_get_triggerdef(oid, true) FROM pg_trigger \
         WHERE tgrelid = $1 AND NOT tgisinternal ORDER BY oid",
        "SELECT pg_get_ruledef(oid, true) FROM pg_rewrite \
         WHERE ev_class = $1 AND rulename <> '_RETURN' ORDER BY oid",
    ] {
        for row in client
            .query(query, &[&relation_oid])
            .map_err(|error| error.to_string())?
        {
            absorb_catalog(&mut hasher, &row.get::<_, String>(0));
        }
    }
    Ok(format!("sha256:{}", hex::encode(hasher.finalize())))
}

fn absorb_catalog(hasher: &mut Sha256, value: &str) {
    hasher.update((value.len() as u64).to_be_bytes());
    hasher.update(value.as_bytes());
}

// ===========================================================================
//  PgRehearsal — the §12 baseline in-txn rehearsal (clone.provider: none).
// ===========================================================================

/// The Development in-transaction baseline [`Rehearsal`]. Each `rehearse` opens
/// a transaction, measures runtime facts, and requests rollback. Ordinary
/// transactional table changes are undone; sequence, remote, filesystem, and
/// other external/non-transactional effects are not recalled by rollback.
///
/// What it measures, all inside the rolled-back txn:
/// - affected-PK set of the target (via `RETURNING <pk cols>`) → `core` checksum;
/// - cascade-affected child PKs for `ON DELETE CASCADE` FKs (captured pre-delete);
/// - triggers that fire for the op (`pg_trigger`);
/// - locks held on the target (`pg_locks`) — held until ROLLBACK (§12);
/// - WAL bytes (`pg_current_wal_insert_lsn()` delta across the forward op);
/// - duration (via the injected `core::Clock`);
/// - clone LSN + staleness (0 for the in-txn baseline running on prod itself).
pub struct PgRehearsal<'c, C: Clock> {
    client: &'c mut Client,
    clock: &'c C,
    /// Whether the **self-determined-predicate gate** (EPIC #91 PR-A) is enforced
    /// at dry-run/certify for this rehearsal. `false` (the default) ⇒ the gate is
    /// off, so the backend reports no PK column to the engine and the gate is
    /// skipped — the volatility/PK-less/blast-radius *preview* path is unchanged.
    /// `true` ⇒ the gate is enforced: the **grant-bound** prep path sets this so a
    /// steerable predicate is REFUSED before rehearsal. (The apply-path gate in
    /// `guarded_apply_with_grant` is always on; this flag governs the dry-run side.)
    gate_self_determined: bool,
}

impl<'c, C: Clock> PgRehearsal<'c, C> {
    /// Wrap a connection + injected clock as the baseline rehearsal backend. The
    /// self-determined-predicate gate is **off** by default (preview path); use
    /// [`with_self_determined_gate`](Self::with_self_determined_gate) to enforce it
    /// on the grant-bound prep path.
    pub fn new(client: &'c mut Client, clock: &'c C) -> Self {
        PgRehearsal {
            client,
            clock,
            gate_self_determined: false,
        }
    }

    /// Enable (or disable) the self-determined-predicate gate (EPIC #91 PR-A) for
    /// this rehearsal. The **grant-bound** prep path sets `true` so a steerable
    /// predicate (non-PK column / subquery / volatile fn) is REFUSED at
    /// dry-run/certify, before any rehearsal. The plain blast-radius *preview* path
    /// leaves it `false` (the immutable PK constraint is a grant-path requirement,
    /// not a precondition of previewing a write).
    pub fn with_self_determined_gate(mut self, enabled: bool) -> Self {
        self.gate_self_determined = enabled;
        self
    }

    /// Look up `pg_proc.provolatile` for `name`, folding overloads to the most
    /// volatile class. Reads `pg_proc` only (never executes the candidate).
    fn resolve_provolatile(&mut self, name: &str) -> Result<Volatility, String> {
        let (schema, proc_name) = match name.rsplit_once('.') {
            Some((s, p)) => (Some(s.to_string()), p.to_string()),
            None => (None, name.to_string()),
        };

        let sql = r#"
            SELECT
                bool_or(p.provolatile = 'v') AS any_volatile,
                count(*)                      AS n
            FROM pg_proc p
            JOIN pg_namespace n ON n.oid = p.pronamespace
            WHERE p.proname = $1
              AND ( $2::text IS NULL AND pg_function_is_visible(p.oid)
                    OR n.nspname = $2::text )
        "#;
        let row = self
            .client
            .query_one(sql, &[&proc_name, &schema])
            .map_err(|e| e.to_string())?;
        let n: i64 = row.get("n");
        if n == 0 {
            return Ok(Volatility::Unknown);
        }
        let any_volatile: bool = row.get("any_volatile");
        if any_volatile {
            Ok(Volatility::Volatile)
        } else {
            Ok(Volatility::Stable)
        }
    }

    /// Classify `relation`'s primary-key shape for the MVP reversible-apply gate
    /// (S5 #75). Reads `pg_index`/`pg_attribute`/`pg_type` only; never executes the
    /// candidate.
    ///
    /// - [`PkShape::NoPk`] — no primary key (left to the §10.2 `PkLess` refusal);
    /// - [`PkShape::SingleInt4`] — exactly one `int4` PK column (the supported shape);
    /// - [`PkShape::Other`] — a composite PK, or a single PK of a wider type
    ///   (`int8`/`text`/`uuid`/…) the apply path cannot reversibly carry.
    fn target_pk_int4_shape(&mut self, relation: &str) -> Result<PkShape, String> {
        match CertifiedTarget::resolve(self.client, relation) {
            Ok(Some(_)) => Ok(PkShape::SingleInt4),
            Ok(None) => Ok(PkShape::NoPk),
            Err(e) if e.contains("does not have exactly one int4") => Ok(PkShape::Other),
            Err(e) => Err(e),
        }
    }

    /// The **single primary-key column name** of `relation`, for the
    /// self-determined-predicate gate (EPIC #91 PR-A). Reads
    /// `pg_index`/`pg_attribute` only; never executes the candidate.
    ///
    /// Returns `Some(name)` iff the relation has a primary key of **exactly one**
    /// column (the MVP single-`int4`-PK shape `certify_apply_shape` already
    /// constrains writes to). Returns `None` for a composite or absent PK — those
    /// are refused by `certify_apply_shape` (`PkShape::Other`) / the §10.2 `PkLess`
    /// guard respectively, so the gate need not (and must not, without an
    /// unambiguous single PK column) fire here.
    fn single_pk_column_name(&mut self, relation: &str) -> Option<String> {
        Some(
            CertifiedTarget::resolve(self.client, relation)
                .ok()??
                .identity()
                .key_column()
                .to_string(),
        )
    }

    /// Of `columns`, those on `relation` whose type the MVP reversible-capture does
    /// **not** support losslessly (S5 #75). A column not found in `pg_attribute` is
    /// also returned (refuse rather than guess). Supported: `int2/4/8`,
    /// `text/varchar/bpchar/name`, `bytea`.
    fn uncapturable_columns(
        &mut self,
        relation: &str,
        columns: &[String],
    ) -> Result<Vec<String>, String> {
        let (schema, table) = split_relation(relation);
        let mut bad = Vec::new();
        for col in columns {
            let rows = self
                .client
                .query(
                    r#"
                    SELECT t.typname
                    FROM pg_attribute a
                    JOIN pg_class c ON c.oid = a.attrelid
                    JOIN pg_namespace n ON n.oid = c.relnamespace
                    JOIN pg_type t ON t.oid = a.atttypid
                    WHERE n.nspname = $1 AND c.relname = $2 AND a.attname = $3
                      AND a.attnum > 0 AND NOT a.attisdropped
                    "#,
                    &[&schema, &table, col],
                )
                .map_err(|e| e.to_string())?;
            let supported = match rows.first() {
                Some(r) => matches!(
                    r.get::<_, String>(0).as_str(),
                    "int2" | "int4" | "int8" | "text" | "varchar" | "bpchar" | "name" | "bytea"
                ),
                None => false, // unknown column → refuse
            };
            if !supported {
                bad.push(col.clone());
            }
        }
        Ok(bad)
    }
}

impl<C: Clock> Rehearsal for PgRehearsal<'_, C> {
    fn certified_row_identity(&mut self, target_relation: &str) -> Option<RowIdentity> {
        CertifiedTarget::resolve(self.client, target_relation)
            .ok()
            .flatten()
            .map(|target| target.0)
    }

    fn volatility_of(&mut self, name: &str) -> Volatility {
        match self.resolve_provolatile(name) {
            Ok(v) => v,
            Err(_) => Volatility::Unknown,
        }
    }

    fn certify_apply_shape(
        &mut self,
        statement: &str,
        kind: WriteKind,
        target_relation: &str,
    ) -> Option<String> {
        // (a) PK must be exactly ONE column of type `int4` (the MVP shape the
        //     PgApplyConn/PgRevertConn prove). A wider PK type / composite PK is
        //     refused cleanly here rather than surfacing as an apply-time backend
        //     error. A genuinely PK-LESS target is left to the existing §10.2
        //     `PkLess` refusal (a distinct, more specific message), so we do NOT
        //     refuse it here. A `pg_index`/`pg_attribute` read only — never the
        //     candidate.
        match self.target_pk_int4_shape(target_relation) {
            Ok(PkShape::SingleInt4) | Ok(PkShape::NoPk) => {}
            Ok(PkShape::Other) => {
                return Some(format!(
                    "target relation `{target_relation}` does not have a single `int4` \
                     primary key — the MVP reversible apply path is constrained to a \
                     single-`int4`-PK `UPDATE`/`DELETE` (a wider/composite PK is DEFERRED, \
                     fail-closed)"
                ));
            }
            Err(e) => {
                return Some(format!(
                    "could not resolve PK shape of `{target_relation}`: {e}"
                ));
            }
        }

        // The grant-bound rehearsal path opts into the tiny experimental write
        // envelope. Plain exploratory preview keeps the broader measurement path,
        // but cannot produce a grant/apply without passing this same certification.
        if self.gate_self_determined {
            return CertifiedTarget::certify_envelope(
                self.client,
                statement,
                kind,
                target_relation,
            )
            .err();
        }

        // (b) For an UPDATE, every SET-clause column must be losslessly capturable
        //     (so the typed-inverse can restore it byte-for-byte). A non-plain SET
        //     target or an unsupported column type is refused here, fail-closed.
        if kind == WriteKind::Update {
            let set_cols = match update_set_columns(statement) {
                Ok(c) => c,
                Err(e) => {
                    return Some(format!(
                        "cannot determine the UPDATE SET-clause columns (so reversibility \
                         cannot be certified): {e}"
                    ));
                }
            };
            if let Some(pk) = self.single_pk_column_name(target_relation)
                && set_cols.iter().any(|column| column == &pk)
            {
                return Some(format!(
                    "UPDATE assigns to primary-key column `{pk}` on `{target_relation}` — \
                     primary-key mutation is outside the certified write envelope"
                ));
            }
            match self.uncapturable_columns(target_relation, &set_cols) {
                Ok(bad) if !bad.is_empty() => {
                    return Some(format!(
                        "UPDATE writes column(s) {bad:?} on `{target_relation}` whose type the \
                         MVP reversible-capture does not support losslessly — refusing rather \
                         than commit an unrevertable write (S5 #75, fail-closed)"
                    ));
                }
                Ok(_) => {}
                Err(e) => {
                    return Some(format!(
                        "could not resolve SET-column types on `{target_relation}`: {e}"
                    ));
                }
            }
        }
        None
    }

    fn self_determined_pk_column(&mut self, target_relation: &str) -> Option<String> {
        // EPIC #91 PR-A: on the GRANT-BOUND path (gate enabled), hand the engine the
        // single PK column name so it can require the WHERE predicate to reference
        // ONLY that immutable PK. On the plain preview path (gate disabled, the
        // default) report no PK column so the engine skips the gate — the
        // volatility/PK-less/blast-radius preview is unchanged. A
        // `pg_index`/`pg_attribute` read; the candidate is never executed.
        if !self.gate_self_determined {
            return None;
        }
        self.single_pk_column_name(target_relation)
    }

    fn rehearse(
        &mut self,
        statement: &str,
        kind: WriteKind,
        target_relation: &str,
    ) -> Result<Measurement, String> {
        let clone_lsn = current_wal_lsn(self.client)?;

        let mut txn = self.client.transaction().map_err(|e| e.to_string())?;

        let xact_baseline = xact_raw(&mut txn)?;
        let pk_cols = pk_columns(&mut txn, target_relation)?;

        let cascades = if kind == WriteKind::Delete {
            capture_cascades(&mut txn, target_relation, statement)?
        } else {
            Vec::new()
        };

        let triggers_fired_names = trigger_names(&mut txn, target_relation, kind)?;

        let wal_before = txn_wal_lsn(&mut txn)?;
        let t0 = self.clock.monotonic_millis();
        let target = run_forward_capturing_pks(&mut txn, statement, target_relation, &pk_cols)?;
        let duration_ms = self.clock.monotonic_millis().saturating_sub(t0);
        let wal_after = txn_wal_lsn(&mut txn)?;
        let wal_bytes = wal_diff(&mut txn, &wal_before, &wal_after)?;

        let locks = locks_on(&mut txn, target_relation)?;
        let full_effect = xact_full_effect(&mut txn, &xact_baseline)?;

        let triggers_fired = triggers_fired_names
            .into_iter()
            .map(|name| TriggerFired {
                name,
                rows: target.rows,
            })
            .collect();

        // ALWAYS roll back — nothing persisted.
        txn.rollback().map_err(|e| e.to_string())?;

        Ok(Measurement {
            target,
            cascades,
            full_effect,
            triggers_fired,
            locks,
            duration_ms,
            wal_bytes,
            constraint_violations: Vec::<ConstraintViolation>::new(),
            clone_lsn,
            staleness_lsn_bytes: 0,
        })
    }
}

// ===========================================================================
//  PgApplyConn — the focused single-int-PK UPDATE/DELETE apply conn (#66 MVP).
// ===========================================================================

/// PostgreSQL [`ApplyConn`] for the guarded-apply engine. The served caller first
/// applies the catalog-backed Exact-key Certified Write Envelope. The engine owns
/// ordering and guard decisions; this Adapter owns SQL inside one apply transaction.
///
/// # Full-row pre-images
/// Both `UPDATE` and `DELETE` capture every restorable target column discovered
/// through `pg_attribute`, using the actual catalog-derived key name. The separate
/// `written_columns` set lets the engine verify coverage and refuse primary-key
/// mutation. Unsupported types and non-literal/non-plain assignments are rejected
/// by envelope certification before forward execution.
///
/// `forward_sql` is the exact certified write (for example, an `UPDATE` with a
/// literal PK `IN` list); `where_sql` is its predicate, used to recompute the affected-PK
/// set inside the txn (the apply-time drift re-check) and to capture pre-images.
pub struct PgApplyConn<'a> {
    client: &'a mut Client,
    forward_sql: String,
    where_sql: String,
    xact_baseline: BTreeMap<String, (i64, i64, i64)>,
    /// WAL insert LSN captured at `begin`, for the EPIC #91 PR-B WAL-byte cap
    /// (`xact_wal_bytes` reports the delta from here).
    wal_baseline_lsn: Option<String>,
    in_txn: bool,
    statement_timeout_ms: u64,
}

impl<'a> PgApplyConn<'a> {
    /// Build the apply conn for `forward_sql` over predicate `where_sql`.
    pub fn new(client: &'a mut Client, forward_sql: &str, where_sql: &str) -> Self {
        PgApplyConn {
            client,
            forward_sql: forward_sql.to_string(),
            where_sql: where_sql.to_string(),
            xact_baseline: BTreeMap::new(),
            wal_baseline_lsn: None,
            in_txn: false,
            statement_timeout_ms: 0,
        }
    }

    /// The full ordered column list of `relation` from `pg_attribute` (live,
    /// dropped/system columns excluded). Used to capture a DELETE's full-row
    /// pre-image so the re-insert restores every column.
    fn all_columns(&mut self, target: &RowIdentity) -> Result<Vec<String>, ApplyError> {
        let rows = self
            .client
            .query(
                r#"
                SELECT a.attname
                FROM pg_attribute a
                JOIN pg_class c ON c.oid = a.attrelid
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = $1 AND c.relname = $2
                  AND a.attnum > 0 AND NOT a.attisdropped
                ORDER BY a.attnum
                "#,
                &[&target.schema(), &target.table()],
            )
            .map_err(|e| ApplyError::Backend(e.to_string()))?;
        Ok(rows.iter().map(|r| r.get::<_, String>(0)).collect())
    }

    fn read_xact_raw(&mut self) -> Result<BTreeMap<String, (i64, i64, i64)>, ApplyError> {
        let rows = self
            .client
            .query(
                "SELECT schemaname || '.' || relname AS rel, \
                        n_tup_ins, n_tup_upd, n_tup_del \
                 FROM pg_stat_xact_user_tables",
                &[],
            )
            .map_err(|e| classify_apply(&e, self.statement_timeout_ms))?;
        let mut out = BTreeMap::new();
        for row in &rows {
            out.insert(
                row.get::<_, String>(0),
                (
                    row.get::<_, i64>(1),
                    row.get::<_, i64>(2),
                    row.get::<_, i64>(3),
                ),
            );
        }
        Ok(out)
    }
}

impl ApplyConn for PgApplyConn<'_> {
    fn create_restore_point(&mut self, label: &str) -> Result<String, ApplyError> {
        let row = self
            .client
            .query_one("SELECT pg_create_restore_point($1)::text", &[&label])
            .map_err(|e| ApplyError::Backend(e.to_string()))?;
        Ok(row.get(0))
    }

    fn begin(&mut self, timeout_ms: u64) -> Result<(), ApplyError> {
        // P2 (#87): open the apply txn at REPEATABLE READ (NOT the default READ
        // COMMITTED, NOT SERIALIZABLE). RR gives the whole apply ONE stable snapshot,
        // so the step-5 PK-set recompute, the `FOR UPDATE` pre-image capture, the
        // `RETURNING` write, and the `pg_stat_xact_*` reconciliation all observe a
        // consistent view — closing the READ COMMITTED window in which a row could
        // commit INTO the predicate between the capture and the write. RR + `FOR
        // UPDATE` first-updater-wins is the intended behavior: a concurrent change
        // the snapshot cannot serialize raises SQLSTATE 40001, which `classify_apply`
        // maps to `ApplyError::SerializationFailure` → abort (the engine ROLLBACKs).
        // SERIALIZABLE is deliberately NOT used (its extra predicate-locking buys
        // nothing here and would only widen the abort surface).
        self.client
            .batch_execute(&format!(
                "BEGIN ISOLATION LEVEL REPEATABLE READ; SET LOCAL statement_timeout = {timeout_ms};"
            ))
            .map_err(|e| classify_apply(&e, timeout_ms))?;
        self.in_txn = true;
        self.statement_timeout_ms = timeout_ms;
        self.xact_baseline = self.read_xact_raw()?;
        // EPIC #91 PR-B WAL-byte cap baseline: the WAL insert LSN at txn start. The
        // cap is enforced against the delta to this, the same `pg_current_wal_*`
        // measure the dry-run's `wal_bytes` records (so they are comparable).
        let row = self
            .client
            .query_one("SELECT pg_current_wal_insert_lsn()::text", &[])
            .map_err(|e| classify_apply(&e, timeout_ms))?;
        self.wal_baseline_lsn = Some(row.get::<_, String>(0));
        Ok(())
    }

    fn xact_wal_bytes(&mut self) -> Result<u64, ApplyError> {
        // The WAL bytes generated since `begin`, as the `pg_wal_lsn_diff` from the
        // captured baseline LSN to the current insert LSN. Fail-closed on a missing
        // baseline (begin not called) — refuse rather than under-report the cap.
        let before = self.wal_baseline_lsn.clone().ok_or_else(|| {
            ApplyError::Backend("WAL baseline not captured (begin not called)".into())
        })?;
        let after: String = self
            .client
            .query_one("SELECT pg_current_wal_insert_lsn()::text", &[])
            .map_err(|e| classify_apply(&e, self.statement_timeout_ms))?
            .get(0);
        let bytes: i64 = self
            .client
            .query_one(
                &format!(
                    "SELECT GREATEST(pg_wal_lsn_diff('{after}'::pg_lsn, '{before}'::pg_lsn), 0)::bigint"
                ),
                &[],
            )
            .map_err(|e| ApplyError::Backend(e.to_string()))?
            .get(0);
        Ok(bytes.max(0) as u64)
    }

    fn self_determined_pk_column(&mut self, relation: &str) -> Option<String> {
        // EPIC #91 PR-A apply-path defense in depth: report the single PK column
        // name so the grant-bound caller can structurally re-check that the WHERE
        // is pinned by the immutable PK before the apply txn opens. A
        // `pg_index`/`pg_attribute` read; the candidate is never executed. `None`
        // for a composite/absent PK (refused upstream).
        Some(
            CertifiedTarget::resolve(self.client, relation)
                .ok()??
                .identity()
                .key_column()
                .to_string(),
        )
    }

    fn certified_target(
        &mut self,
        kind: WriteKind,
        relation: &str,
    ) -> Result<RowIdentity, ApplyError> {
        // Resolve the exact relation first so a canonical quoted LOCK can be
        // acquired. In the production engine this method is called after BEGIN;
        // direct catalog-only callers remain supported for inspection tests.
        let resolved = CertifiedTarget::resolve(self.client, relation)
            .map_err(ApplyError::InvalidGrant)?
            .ok_or_else(|| {
                ApplyError::InvalidGrant(format!(
                    "target relation `{relation}` has no primary key (no ctid fallback)"
                ))
            })?;
        if self.in_txn {
            self.client
                .batch_execute(&format!(
                    "LOCK TABLE {} IN SHARE ROW EXCLUSIVE MODE",
                    resolved.identity().qualified_sql()
                ))
                .map_err(|error| ApplyError::Backend(error.to_string()))?;
        }
        // Re-resolve and perform every catalog exclusion while the DDL-conflicting
        // lock is held. Unknown or changed posture is refusal.
        let target =
            CertifiedTarget::certify_envelope(self.client, &self.forward_sql, kind, relation)
                .map_err(ApplyError::InvalidGrant)?;
        Ok(target.0)
    }

    fn apply_forward(
        &mut self,
        kind: WriteKind,
        target: &RowIdentity,
        _cascade: &[String],
    ) -> Result<ForwardResult, ApplyError> {
        // The tiny envelope captures a FULL ROW pre-image for both UPDATE and
        // DELETE. The written-column list remains separate so the engine can prove
        // UPDATE coverage and refuse PK mutation defense-in-depth.
        let written_columns: Vec<String> = match kind {
            WriteKind::Update => update_set_columns(&self.forward_sql).map_err(|e| {
                ApplyError::Backend(format!(
                    "cannot determine the UPDATE SET-clause columns to capture a \
                     reversible pre-image (fail-closed; S5 #75): {e}"
                ))
            })?,
            WriteKind::Delete => Vec::new(),
        };
        let image_cols = self.all_columns(target)?;
        if kind == WriteKind::Update
            && written_columns
                .iter()
                .any(|column| column == target.key_column())
        {
            return Err(ApplyError::InvalidGrant(format!(
                "UPDATE assigns to primary-key column `{}` — refused before forward execution",
                target.key_column()
            )));
        }
        // The select list is the actual catalog PK + every restorable target
        // column, de-duplicated and canonically quoted. The key is first.
        let mut select_cols: Vec<String> = vec![target.key_column().to_string()];
        for c in &image_cols {
            if c != target.key_column() && !select_cols.contains(c) {
                select_cols.push(c.clone());
            }
        }
        let select_list = select_cols
            .iter()
            .map(|c| quote_identifier(c))
            .collect::<Vec<_>>()
            .join(", ");

        let preimage_rows = self
            .client
            .query(
                &format!(
                    "SELECT {select_list} FROM {} WHERE {} ORDER BY {} FOR UPDATE",
                    target.qualified_sql(),
                    self.where_sql,
                    target.key_sql()
                ),
                &[],
            )
            .map_err(|e| classify_apply(&e, self.statement_timeout_ms))?;
        let relation = target.qualified_sql();
        let mut preimage: BTreeMap<i64, Vec<(String, ImageValue)>> = BTreeMap::new();
        for row in &preimage_rows {
            let id: i32 = row
                .try_get(0)
                .map_err(|e| ApplyError::Backend(format!("non-int4 PK on `{relation}`: {e}")))?;
            let mut image: Vec<(String, ImageValue)> = Vec::with_capacity(select_cols.len());
            for (i, col) in select_cols.iter().enumerate() {
                image.push((col.clone(), image_value_at(row, i)?));
            }
            preimage.insert(id as i64, image);
        }
        // Rebuild the parsed statement with RETURNING in the AST. Textual
        // concatenation is unsafe here: a trailing `--` comment can swallow an
        // appended clause while PostgreSQL still executes the mutation.
        let sql = statement_with_returning(&self.forward_sql, &select_cols)
            .map_err(ApplyError::InvalidGrant)?;
        let returned = self
            .client
            .query(&sql, &[])
            .map_err(|e| classify_apply(&e, self.statement_timeout_ms))?;
        let mut written = Vec::with_capacity(returned.len());
        for row in &returned {
            let id: i32 = row
                .try_get(0)
                .map_err(|e| ApplyError::Backend(format!("non-int4 PK on `{relation}`: {e}")))?;
            // FAIL-CLOSED pre-image seam (P1, #87). A `RETURNING` id that is NOT in
            // the `FOR UPDATE` pre-image snapshot is a row that committed INTO the
            // predicate between the capture and the write (a READ COMMITTED /
            // concurrent-insert TOCTOU). The earlier code substituted an id-only
            // image here, so a DELETE of such a row committed `reversible:true` with
            // an un-revertable restore (a re-insert holding only the PK, not the
            // row). We refuse instead: a written row with no complete captured
            // pre-image ABORTS the apply (ROLLBACK, no mutation) — a written row must
            // ALWAYS carry a full captured pre-image to be reversible.
            let before_image = match preimage.get(&(id as i64)) {
                Some(image) => image.clone(),
                None => {
                    return Err(ApplyError::MissingPreImage {
                        relation: relation.to_string(),
                        pk: format!("{id}"),
                    });
                }
            };
            written.push(CapturedRow {
                pk: PkTuple::single(PkValue::Int(id as i64)),
                before_image,
                after_image: if kind == WriteKind::Update {
                    select_cols
                        .iter()
                        .enumerate()
                        .map(|(index, column)| {
                            image_value_at(row, index).map(|value| (column.clone(), value))
                        })
                        .collect::<Result<Vec<_>, _>>()?
                } else {
                    Vec::new()
                },
            });
        }
        // Declare the written-column set so the engine's step-8b column-coverage
        // guard can verify every written column has a captured pre-image (S5 #75).
        // For an UPDATE this is the SET-clause targets; a DELETE re-inserts the whole
        // row (row-covered), so it declares none.
        let result = match kind {
            WriteKind::Update => {
                ForwardResult::new(target.clone(), written).with_written_columns(written_columns)
            }
            WriteKind::Delete => ForwardResult::new(target.clone(), written),
        };
        Ok(result)
    }

    fn xact_tuple_deltas(&mut self) -> Result<Vec<RelationChange>, ApplyError> {
        let after = self.read_xact_raw()?;
        let mut out = Vec::new();
        for (rel, (ins, upd, del)) in &after {
            let (b_ins, b_upd, b_del) = self.xact_baseline.get(rel).copied().unwrap_or((0, 0, 0));
            let d_ins = (ins - b_ins).max(0) as u64;
            let d_upd = (upd - b_upd).max(0) as u64;
            let d_del = (del - b_del).max(0) as u64;
            if d_ins + d_upd + d_del == 0 {
                continue;
            }
            out.push(RelationChange {
                relation: rel.clone(),
                ins: d_ins,
                upd: d_upd,
                del: d_del,
            });
        }
        out.sort_by(|a, b| a.relation.cmp(&b.relation));
        Ok(out)
    }

    fn commit(&mut self) -> Result<(), ApplyError> {
        self.client
            .batch_execute("COMMIT")
            .map_err(|e| ApplyError::Backend(e.to_string()))?;
        self.in_txn = false;
        Ok(())
    }

    fn rollback(&mut self) -> Result<(), ApplyError> {
        if self.in_txn {
            let _ = self.client.batch_execute("ROLLBACK");
            self.in_txn = false;
        }
        Ok(())
    }
}

/// Map a `postgres::Error` to the engine's [`ApplyError`], surfacing a
/// `statement_timeout` cancel and a `40001` serialization failure distinctly so
/// neither is conflated with a drift abort.
///
/// P2 (#87): under REPEATABLE READ the apply can hit SQLSTATE `40001`
/// (`T_R_SERIALIZATION_FAILURE`) — a first-updater-wins conflict on a `FOR UPDATE`
/// row, or a concurrent change the snapshot cannot serialize. It is classified as
/// [`ApplyError::SerializationFailure`] (previously it fell through to `Backend`).
/// Policy is **abort, do NOT retry**: a retry would burn the already-consumed
/// single-use §14.3 grant nonce and re-open the TOCTOU the grant binding closes.
fn classify_apply(e: &postgres::Error, timeout_ms: u64) -> ApplyError {
    match e.code() {
        Some(c) if c == &SqlState::QUERY_CANCELED => ApplyError::Timeout { timeout_ms },
        Some(c) if c == &SqlState::T_R_SERIALIZATION_FAILURE => ApplyError::SerializationFailure,
        _ => ApplyError::Backend(e.to_string()),
    }
}

// ===========================================================================
//  PgRevertConn — the UPDATE pre-image upsert + DELETE re-insert revert conn.
// ===========================================================================

/// The real-PG18 [`RevertConn`] for the typed-inverse revert (#37), generic over
/// the **captured pre-image columns** (S5 #75). An `UPDATE` inverse re-applies the
/// captured OLD values of exactly the columns the forward op wrote (`PreimageUpsert`,
/// keyed on the single-int PK); a `DELETE` inverse re-inserts the captured full-row
/// image. The columns are read from each [`RevertRow::before_image`] — NOT
/// hardcoded — so any single-int-PK write is restored regardless of which columns it
/// touched.
pub struct PgRevertConn<'a> {
    client: &'a mut Client,
    in_txn: bool,
}

impl<'a> PgRevertConn<'a> {
    /// Wrap a connection as the revert conn.
    pub fn new(client: &'a mut Client) -> Self {
        PgRevertConn {
            client,
            in_txn: false,
        }
    }

    fn lock_and_verify_identity(&mut self, expected: &RowIdentity) -> Result<(), RevertError> {
        if !expected.is_catalog_bound() {
            return Err(RevertError::Backend(format!(
                "recovery identity for {} is not catalog-bound",
                expected.qualified_sql()
            )));
        }
        let lookup = expected.qualified_sql();
        let resolved = CertifiedTarget::resolve(self.client, &lookup)
            .map_err(RevertError::Backend)?
            .ok_or_else(|| {
                RevertError::Backend(format!(
                    "recovery target {} no longer has the certified primary key",
                    expected.qualified_sql()
                ))
            })?;
        self.client
            .batch_execute(&format!(
                "LOCK TABLE {} IN SHARE ROW EXCLUSIVE MODE",
                resolved.identity().qualified_sql()
            ))
            .map_err(|error| RevertError::Backend(error.to_string()))?;
        let locked = CertifiedTarget::resolve(self.client, &lookup)
            .map_err(RevertError::Backend)?
            .ok_or_else(|| {
                RevertError::Backend(format!(
                    "recovery target {} disappeared while locking",
                    expected.qualified_sql()
                ))
            })?;
        if locked.identity() != expected {
            return Err(RevertError::Backend(format!(
                "recovery catalog identity drift: expected {expected:?}, current {:?}",
                locked.identity()
            )));
        }
        Ok(())
    }
}

impl RevertConn for PgRevertConn<'_> {
    fn begin(&mut self) -> Result<(), RevertError> {
        self.client
            .batch_execute("BEGIN")
            .map_err(|e| RevertError::Backend(e.to_string()))?;
        self.in_txn = true;
        Ok(())
    }

    fn restore_update(
        &mut self,
        identity: &RowIdentity,
        rows: &[RevertRow],
    ) -> Result<u64, RevertError> {
        self.lock_and_verify_identity(identity)?;
        let mut n = 0u64;
        for row in rows {
            let key = pk_int(row)?;
            // Restore every captured non-PK column, using the catalog-derived key
            // only to locate the row. Empty means malformed recovery material.
            let cols: Vec<&(String, ImageValue)> = row
                .before_image
                .iter()
                .filter(|(c, _)| c != identity.key_column())
                .collect();
            if cols.is_empty() {
                return Err(RevertError::Backend(format!(
                    "inverse row for `{}` {}={key} has no non-PK pre-image columns \
                     to restore (S5 #75: a reversible UPDATE must capture every written column)",
                    identity.qualified_sql(),
                    identity.key_column()
                )));
            }
            if row.after_image.is_empty() {
                return Err(RevertError::Backend(format!(
                    "inverse row for `{}` {}={key} has no post-image CAS guard",
                    identity.qualified_sql(),
                    identity.key_column()
                )));
            }
            let mut bind = BindBuilder::new();
            let mut set_list = Vec::with_capacity(cols.len());
            for (col, val) in cols.iter().map(|p| (&p.0, &p.1)) {
                let ph = bind.push(val.into());
                set_list.push(format!("{} = {ph}", quote_identifier(col)));
            }
            let key_ph = bind.push(SqlVal::Int(key).into());
            let mut cas = Vec::with_capacity(row.after_image.len());
            for (column, value) in &row.after_image {
                let placeholder = bind.push(value.into());
                cas.push(format!(
                    "{} IS NOT DISTINCT FROM {placeholder}",
                    quote_identifier(column)
                ));
            }
            let sql = format!(
                "UPDATE {} SET {} WHERE {} = {key_ph} AND {}",
                identity.qualified_sql(),
                set_list.join(", "),
                identity.key_sql(),
                cas.join(" AND ")
            );
            let updated = self
                .client
                .execute(&sql, &bind.params())
                .map_err(|e| RevertError::Backend(e.to_string()))?;
            n += updated;
        }
        Ok(n)
    }

    fn restore_insert(
        &mut self,
        identity: &RowIdentity,
        rows: &[RevertRow],
    ) -> Result<u64, RevertError> {
        self.lock_and_verify_identity(identity)?;
        let mut n = 0u64;
        for row in rows {
            // Re-insert EXACTLY the captured columns (the full-row image a DELETE
            // captured). Must be non-empty (the PK `id` is always present).
            if row.before_image.is_empty() {
                return Err(RevertError::Backend(format!(
                    "inverse row for `{}` has no pre-image columns to re-insert",
                    identity.qualified_sql()
                )));
            }
            let mut bind = BindBuilder::new();
            let mut cols = Vec::with_capacity(row.before_image.len());
            let mut placeholders = Vec::with_capacity(row.before_image.len());
            for (col, val) in &row.before_image {
                placeholders.push(bind.push(val.into()));
                cols.push(quote_identifier(col));
            }
            let sql = format!(
                "INSERT INTO {}({}) VALUES ({})",
                identity.qualified_sql(),
                cols.join(", "),
                placeholders.join(", ")
            );
            let inserted = self
                .client
                .execute(&sql, &bind.params())
                .map_err(|e| RevertError::Backend(e.to_string()))?;
            n += inserted;
        }
        Ok(n)
    }

    fn commit(&mut self) -> Result<(), RevertError> {
        self.client
            .batch_execute("COMMIT")
            .map_err(|e| RevertError::Backend(e.to_string()))?;
        self.in_txn = false;
        Ok(())
    }

    fn rollback(&mut self) -> Result<(), RevertError> {
        if self.in_txn {
            let _ = self.client.batch_execute("ROLLBACK");
            self.in_txn = false;
        }
        Ok(())
    }
}

/// A typed pre-image value owned for the duration of a revert statement, bound as
/// a libpq parameter. Reuses the typed [`ImageValue`] vocabulary (no stringly
/// re-encoding) so the restored value is byte-identical to the captured OLD tuple.
enum SqlVal {
    Int(i64),
    Text(String),
    Bytes(Vec<u8>),
}

impl SqlVal {
    /// Convert a captured non-NULL [`ImageValue`] into an owned, bindable parameter.
    /// A NULL is handled by [`BindBuilder::push`] as a SQL literal (not a param), so
    /// this is only reached for the three concrete kinds.
    fn from_concrete(v: &ImageValue) -> SqlVal {
        match v {
            PkValue::Int(i) => SqlVal::Int(*i),
            PkValue::Text(s) => SqlVal::Text(s.clone()),
            PkValue::Bytes(b) => SqlVal::Bytes(b.clone()),
            PkValue::Null => unreachable!("NULL is rendered as a literal, never a SqlVal"),
        }
    }

    /// Borrow as a `ToSql` parameter.
    fn as_sql(&self) -> &(dyn postgres::types::ToSql + Sync) {
        match self {
            SqlVal::Int(i) => i,
            SqlVal::Text(s) => s,
            SqlVal::Bytes(b) => b,
        }
    }
}

/// Accumulates the owned bound parameters of one revert statement and renders each
/// captured value's SQL placeholder, keeping parameter numbering and the owned
/// `Vec<SqlVal>` in lock-step. A NULL is emitted as the literal `NULL` (a constant,
/// no value binding) so it assigns to a column of any type; a concrete value is
/// bound as `$n`, with integers cast `$n::int8` so the server infers an `int8`
/// parameter type (which `i64` serializes to) and then assignment-casts it down to
/// the column's own width — without the cast, `i64` is rejected against the `int4`
/// parameter type the server would infer from an `int4` column.
struct BindBuilder {
    owned: Vec<SqlVal>,
}

impl BindBuilder {
    fn new() -> Self {
        BindBuilder { owned: Vec::new() }
    }

    /// Push a captured value, returning its SQL placeholder fragment.
    fn push(&mut self, v: ImageValueOrOwned) -> String {
        match v.into_image_or_sqlval() {
            None => "NULL".to_string(),
            Some(sql_val) => {
                let is_int = matches!(sql_val, SqlVal::Int(_));
                self.owned.push(sql_val);
                let n = self.owned.len();
                if is_int {
                    format!("${n}::int8")
                } else {
                    format!("${n}")
                }
            }
        }
    }

    /// The borrowed parameter slice for `Client::execute`.
    fn params(&self) -> Vec<&(dyn postgres::types::ToSql + Sync)> {
        self.owned.iter().map(|v| v.as_sql()).collect()
    }
}

/// Either a captured [`ImageValue`] reference or a directly-built [`SqlVal`] (the PK
/// `id`), accepted by [`BindBuilder::push`] so a NULL image becomes a literal while
/// concrete values are bound.
enum ImageValueOrOwned<'a> {
    Image(&'a ImageValue),
    Owned(SqlVal),
}

impl ImageValueOrOwned<'_> {
    fn into_image_or_sqlval(self) -> Option<SqlVal> {
        match self {
            ImageValueOrOwned::Image(PkValue::Null) => None,
            ImageValueOrOwned::Image(v) => Some(SqlVal::from_concrete(v)),
            ImageValueOrOwned::Owned(v) => Some(v),
        }
    }
}

impl<'a> From<&'a ImageValue> for ImageValueOrOwned<'a> {
    fn from(v: &'a ImageValue) -> Self {
        ImageValueOrOwned::Image(v)
    }
}

impl From<SqlVal> for ImageValueOrOwned<'_> {
    fn from(v: SqlVal) -> Self {
        ImageValueOrOwned::Owned(v)
    }
}

/// Extract the single integer PK value from a revert row (fail-closed on a
/// non-int / multi-col PK — outside the MVP shape).
fn pk_int(row: &RevertRow) -> Result<i64, RevertError> {
    match &row.pk.values()[0] {
        PkValue::Int(i) => Ok(*i),
        other => Err(RevertError::Backend(format!("bad pk {other:?}"))),
    }
}

// ===========================================================================
//  Shared catalog/measure helpers (used by PgRehearsal).
// ===========================================================================

/// The target's PK columns, in order. Empty ⇒ PK-less.
fn pk_columns(txn: &mut Transaction, relation: &str) -> Result<Vec<String>, String> {
    let (schema, table) = split_relation(relation);
    let rows = txn
        .query(
            r#"
            SELECT a.attname
            FROM pg_index i
            JOIN pg_class c   ON c.oid = i.indrelid
            JOIN pg_namespace n ON n.oid = c.relnamespace
            JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum = ANY(i.indkey)
            WHERE n.nspname = $1 AND c.relname = $2 AND i.indisprimary
            ORDER BY array_position(i.indkey, a.attnum)
            "#,
            &[&schema, &table],
        )
        .map_err(|e| e.to_string())?;
    Ok(rows.iter().map(|r| r.get::<_, String>(0)).collect())
}

/// Run the forward statement with `RETURNING <pk cols>` appended, collecting the
/// affected-PK set into a `core` checksum. PK-less ⇒ `checksum = None`.
fn run_forward_capturing_pks(
    txn: &mut Transaction,
    statement: &str,
    relation: &str,
    pk_cols: &[String],
) -> Result<AffectedTable, String> {
    if pk_cols.is_empty() {
        return Ok(AffectedTable {
            relation: relation.to_string(),
            checksum: None,
            exact_keys: Vec::new(),
            rows: 0,
        });
    }
    let sql = statement_with_returning(statement, pk_cols)?;
    let rows = txn.query(&sql, &[]).map_err(|e| e.to_string())?;

    let mut builder = PkSetBuilder::for_relation(relation);
    let mut exact_keys = Vec::with_capacity(rows.len());
    for row in &rows {
        let tuple = pk_tuple_from_row(row, pk_cols.len()).map_err(|e| e.to_string())?;
        builder.push(tuple.clone()).map_err(|e| e.to_string())?;
        exact_keys.push(tuple);
    }
    let checksum = builder.finalize().map_err(|e| e.to_string())?;
    Ok(AffectedTable {
        relation: relation.to_string(),
        checksum: Some(checksum),
        exact_keys,
        rows: rows.len() as u64,
    })
}

/// Parse one UPDATE/DELETE and attach a quoted RETURNING list in the AST.
/// Comments and statement terminators are never allowed to alter the generated
/// clause's position.
fn statement_with_returning(statement: &str, columns: &[String]) -> Result<String, String> {
    use sqlparser::ast::{Expr, Ident, SelectItem, Statement};
    use sqlparser::dialect::PostgreSqlDialect;
    use sqlparser::parser::Parser;

    if columns.is_empty() {
        return Err("RETURNING requires at least one catalog column".into());
    }
    let mut parsed = Parser::parse_sql(&PostgreSqlDialect {}, statement)
        .map_err(|error| format!("cannot parse write for RETURNING capture: {error}"))?;
    if parsed.len() != 1 {
        return Err("RETURNING capture requires exactly one statement".into());
    }
    let returning = columns
        .iter()
        .map(|column| {
            SelectItem::UnnamedExpr(Expr::Identifier(Ident::with_quote('"', column.clone())))
        })
        .collect();
    match &mut parsed[0] {
        Statement::Update(update) if update.returning.is_none() => {
            update.returning = Some(returning)
        }
        Statement::Delete(delete) if delete.returning.is_none() => {
            delete.returning = Some(returning)
        }
        Statement::Update(_) | Statement::Delete(_) => {
            return Err("caller-supplied RETURNING is outside the capture envelope".into());
        }
        _ => return Err("RETURNING capture accepts only UPDATE or DELETE".into()),
    }
    Ok(parsed.remove(0).to_string())
}

fn pk_tuple_from_row(row: &Row, n: usize) -> Result<PkTuple, pgb_core::ChecksumError> {
    let mut vals = Vec::with_capacity(n);
    for i in 0..n {
        vals.push(pk_value_at(row, i));
    }
    PkTuple::new(vals)
}

fn pk_value_at(row: &Row, i: usize) -> PkValue {
    let ty = row.columns()[i].type_().clone();
    match ty {
        Type::INT2 => PkValue::Int(row.get::<_, i16>(i) as i64),
        Type::INT4 => PkValue::Int(row.get::<_, i32>(i) as i64),
        Type::INT8 => PkValue::Int(row.get::<_, i64>(i)),
        Type::TEXT | Type::VARCHAR | Type::BPCHAR | Type::NAME => {
            PkValue::Text(row.get::<_, String>(i))
        }
        Type::BYTEA => PkValue::Bytes(row.get::<_, Vec<u8>>(i)),
        _ => PkValue::Text(text_fallback(row, i)),
    }
}

fn text_fallback(row: &Row, i: usize) -> String {
    row.try_get::<_, String>(i)
        .unwrap_or_else(|_| format!("<unprintable col {i}>"))
}

/// Capture column `i`'s value as a **lossless** typed [`ImageValue`] for the
/// reversible pre-image (S5 #75). Unlike [`pk_value_at`] (which is only ever used
/// for the PK and may text-fold an exotic key type for the checksum), a pre-image
/// value will be **written back** by the revert, so a lossy capture would silently
/// corrupt the restore. We therefore capture only types we can restore exactly
/// (`int2/4/8`, `text/varchar/bpchar/name`, `bytea`) and **fail closed**
/// ([`ApplyError::Backend`]) on anything else — refusing to commit a write whose
/// pre-image we cannot certifiably restore. A SQL `NULL` is captured faithfully as
/// [`PkValue::Null`] (the revert writes NULL back). (Widening the captured type set
/// is a separate, tested change — fail-closed until then.)
fn image_value_at(row: &Row, i: usize) -> Result<ImageValue, ApplyError> {
    let col = &row.columns()[i];
    let ty = col.type_().clone();
    let name = col.name().to_string();
    let v = match ty {
        Type::INT2 => row
            .try_get::<_, Option<i16>>(i)
            .map(|o| o.map(|x| PkValue::Int(x as i64)).unwrap_or(PkValue::Null)),
        Type::INT4 => row
            .try_get::<_, Option<i32>>(i)
            .map(|o| o.map(|x| PkValue::Int(x as i64)).unwrap_or(PkValue::Null)),
        Type::INT8 => row
            .try_get::<_, Option<i64>>(i)
            .map(|o| o.map(PkValue::Int).unwrap_or(PkValue::Null)),
        Type::TEXT | Type::VARCHAR | Type::BPCHAR | Type::NAME => row
            .try_get::<_, Option<String>>(i)
            .map(|o| o.map(PkValue::Text).unwrap_or(PkValue::Null)),
        Type::BYTEA => row
            .try_get::<_, Option<Vec<u8>>>(i)
            .map(|o| o.map(PkValue::Bytes).unwrap_or(PkValue::Null)),
        other => {
            return Err(ApplyError::Backend(format!(
                "column `{name}` has type `{other}` which the MVP reversible-capture \
                 does not support losslessly — fail-closed (S5 #75): refusing to commit a \
                 write whose pre-image cannot be certifiably restored"
            )));
        }
    };
    v.map_err(|e| ApplyError::Backend(format!("reading pre-image column `{name}`: {e}")))
}

/// Parse the **SET-clause target columns** of an `UPDATE` from `forward_sql`
/// (S5 #75 column coverage). Returns the column names the write mutates, so the
/// apply captures the pre-image of exactly those columns.
///
/// Fail-closed: a non-plain-column assignment target (a `SET (a,b) = (…)` tuple or
/// a sub-select form we cannot map to discrete columns), a parse failure, or a
/// non-UPDATE statement all return `Err` so the caller refuses to commit a write
/// whose written columns it cannot enumerate. AST-derived (not a text slice) so a
/// `SET` inside a string literal / sub-query cannot fool it.
fn update_set_columns(forward_sql: &str) -> Result<Vec<String>, String> {
    use sqlparser::ast::{AssignmentTarget, Statement};
    use sqlparser::dialect::PostgreSqlDialect;
    use sqlparser::parser::Parser;

    let dialect = PostgreSqlDialect {};
    let parsed =
        Parser::parse_sql(&dialect, forward_sql).map_err(|e| format!("parse error: {e}"))?;
    let update = match parsed.first() {
        Some(Statement::Update(u)) => u,
        _ => return Err("forward statement is not a plain UPDATE".to_string()),
    };
    if update.assignments.is_empty() {
        return Err("UPDATE has no SET assignments".to_string());
    }
    let mut cols = Vec::with_capacity(update.assignments.len());
    for a in &update.assignments {
        match &a.target {
            AssignmentTarget::ColumnName(name) => {
                // `schema.col` / `col` — the last identifier is the column.
                let col = name
                    .0
                    .last()
                    .and_then(|part| part.as_ident())
                    .map(|ident| ident.value.clone())
                    .ok_or_else(|| "empty SET column name".to_string())?;
                // `Ident::value` is the exact identifier spelling without SQL quote
                // delimiters, including mixed case and embedded quotes.
                cols.push(col);
            }
            AssignmentTarget::Tuple(_) => {
                return Err(
                    "tuple SET target `(a, b) = (…)` is not supported by the MVP \
                     reversible-capture (fail-closed)"
                        .to_string(),
                );
            }
        }
    }
    Ok(cols)
}

/// Capture cascade-deleted child PKs for `ON DELETE CASCADE` FKs referencing
/// `target`, scoped to the DELETE's predicate.
fn capture_cascades(
    txn: &mut Transaction,
    target: &str,
    delete_statement: &str,
) -> Result<Vec<AffectedTable>, String> {
    let (schema, table) = split_relation(target);
    let fks = txn
        .query(
            r#"
            SELECT cn.nspname AS child_schema, cc.relname AS child_table,
                   con.conkey, con.confkey
            FROM pg_constraint con
            JOIN pg_class pc ON pc.oid = con.confrelid
            JOIN pg_namespace pn ON pn.oid = pc.relnamespace
            JOIN pg_class cc ON cc.oid = con.conrelid
            JOIN pg_namespace cn ON cn.oid = cc.relnamespace
            WHERE con.contype = 'f' AND con.confdeltype = 'c'
              AND pn.nspname = $1 AND pc.relname = $2
            "#,
            &[&schema, &table],
        )
        .map_err(|e| e.to_string())?;

    let where_clause = extract_where(delete_statement);
    let mut out = Vec::new();
    for fk in &fks {
        let child_schema: String = fk.get(0);
        let child_table: String = fk.get(1);
        let child_rel = format!("{child_schema}.{child_table}");
        let child_pk = pk_columns(txn, &child_rel)?;
        if child_pk.is_empty() {
            out.push(AffectedTable {
                relation: child_rel,
                checksum: None,
                exact_keys: Vec::new(),
                rows: 0,
            });
            continue;
        }
        let fk_cols = fk_child_columns(txn, &child_rel, target)?;
        let parent_pk = pk_columns(txn, target)?;
        let join_on = fk_cols
            .iter()
            .zip(parent_pk.iter())
            .map(|(c, p)| format!("ch.\"{c}\" = pa.\"{p}\""))
            .collect::<Vec<_>>()
            .join(" AND ");
        let select_pk = child_pk
            .iter()
            .map(|c| format!("ch.\"{c}\""))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "SELECT {select_pk} FROM {child_rel} ch JOIN {target} pa ON {join_on} WHERE {where_clause}"
        );
        let rows = txn.query(&sql, &[]).map_err(|e| e.to_string())?;
        let mut b = PkSetBuilder::for_relation(&child_rel);
        let mut exact_keys = Vec::with_capacity(rows.len());
        for row in &rows {
            let tuple = pk_tuple_from_row(row, child_pk.len()).map_err(|e| e.to_string())?;
            b.push(tuple.clone()).map_err(|e| e.to_string())?;
            exact_keys.push(tuple);
        }
        out.push(AffectedTable {
            relation: child_rel,
            checksum: Some(b.finalize().map_err(|e| e.to_string())?),
            exact_keys,
            rows: rows.len() as u64,
        });
    }
    Ok(out)
}

/// The child-side FK columns referencing `parent`, in PK order.
fn fk_child_columns(
    txn: &mut Transaction,
    child_rel: &str,
    parent: &str,
) -> Result<Vec<String>, String> {
    let (cs, ct) = split_relation(child_rel);
    let (ps, pt) = split_relation(parent);
    let rows = txn
        .query(
            r#"
            SELECT a.attname
            FROM pg_constraint con
            JOIN pg_class cc ON cc.oid = con.conrelid
            JOIN pg_namespace cn ON cn.oid = cc.relnamespace
            JOIN pg_class pc ON pc.oid = con.confrelid
            JOIN pg_namespace pn ON pn.oid = pc.relnamespace
            JOIN LATERAL unnest(con.conkey) WITH ORDINALITY AS k(attnum, ord) ON true
            JOIN pg_attribute a ON a.attrelid = cc.oid AND a.attnum = k.attnum
            WHERE con.contype = 'f'
              AND cn.nspname = $1 AND cc.relname = $2
              AND pn.nspname = $3 AND pc.relname = $4
            ORDER BY k.ord
            "#,
            &[&cs, &ct, &ps, &pt],
        )
        .map_err(|e| e.to_string())?;
    Ok(rows.iter().map(|r| r.get::<_, String>(0)).collect())
}

/// Row-level trigger names that fire for `kind` on `relation`.
fn trigger_names(
    txn: &mut Transaction,
    relation: &str,
    kind: WriteKind,
) -> Result<Vec<String>, String> {
    let (schema, table) = split_relation(relation);
    let mask: i32 = match kind {
        WriteKind::Update => 16,
        WriteKind::Delete => 8,
    };
    let rows = txn
        .query(
            &format!(
                r#"
            SELECT t.tgname
            FROM pg_trigger t
            JOIN pg_class c ON c.oid = t.tgrelid
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = $1 AND c.relname = $2
              AND NOT t.tgisinternal
              AND (t.tgtype & 1) = 1
              AND (t.tgtype & {mask}) <> 0
            ORDER BY t.tgname
            "#
            ),
            &[&schema, &table],
        )
        .map_err(|e| e.to_string())?;
    Ok(rows.iter().map(|r| r.get::<_, String>(0)).collect())
}

/// Locks the current backend holds on `relation` (held until ROLLBACK; §12).
fn locks_on(txn: &mut Transaction, relation: &str) -> Result<Vec<LockHeld>, String> {
    let (schema, table) = split_relation(relation);
    let rows = txn
        .query(
            r#"
            SELECT l.mode
            FROM pg_locks l
            JOIN pg_class c ON c.oid = l.relation
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE l.locktype = 'relation'
              AND l.pid = pg_backend_pid()
              AND n.nspname = $1 AND c.relname = $2
            ORDER BY l.mode
            "#,
            &[&schema, &table],
        )
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for row in &rows {
        let mode_str: String = row.get(0);
        if let Some(mode) = parse_lock_mode(&mode_str) {
            out.push(LockHeld {
                relation: relation.to_string(),
                mode,
                held_ms: 0,
            });
        }
    }
    Ok(out)
}

/// Raw per-relation `(n_tup_ins, n_tup_upd, n_tup_del)` from
/// `pg_stat_xact_user_tables` (cumulative within the session).
fn xact_raw(txn: &mut Transaction) -> Result<BTreeMap<String, (i64, i64, i64)>, String> {
    let rows = txn
        .query(
            "SELECT schemaname || '.' || relname AS rel, \
                    n_tup_ins, n_tup_upd, n_tup_del \
             FROM pg_stat_xact_user_tables",
            &[],
        )
        .map_err(|e| e.to_string())?;
    Ok(rows
        .iter()
        .map(|r| {
            (
                r.get::<_, String>(0),
                (r.get::<_, i64>(1), r.get::<_, i64>(2), r.get::<_, i64>(3)),
            )
        })
        .collect())
}

/// The FULL per-relation, per-op-type in-txn change footprint as the DELTA
/// against `baseline` (SPEC §4 `pg_stat_xact_*`).
fn xact_full_effect(
    txn: &mut Transaction,
    baseline: &BTreeMap<String, (i64, i64, i64)>,
) -> Result<Vec<RelationEffect>, String> {
    let after = xact_raw(txn)?;
    let mut out = Vec::new();
    for (rel, (ins, upd, del)) in &after {
        let (b_ins, b_upd, b_del) = baseline.get(rel).copied().unwrap_or((0, 0, 0));
        let d_ins = (ins - b_ins).max(0) as u64;
        let d_upd = (upd - b_upd).max(0) as u64;
        let d_del = (del - b_del).max(0) as u64;
        if d_ins + d_upd + d_del > 0 {
            out.push(RelationEffect {
                relation: rel.clone(),
                counts: OpCounts::new(d_ins, d_upd, d_del),
            });
        }
    }
    out.sort_by(|a, b| a.relation.cmp(&b.relation));
    Ok(out)
}

fn parse_lock_mode(s: &str) -> Option<LockMode> {
    Some(match s {
        "AccessShareLock" => LockMode::AccessShareLock,
        "RowShareLock" => LockMode::RowShareLock,
        "RowExclusiveLock" => LockMode::RowExclusiveLock,
        "ShareUpdateExclusiveLock" => LockMode::ShareUpdateExclusiveLock,
        "ShareLock" => LockMode::ShareLock,
        "ShareRowExclusiveLock" => LockMode::ShareRowExclusiveLock,
        "ExclusiveLock" => LockMode::ExclusiveLock,
        "AccessExclusiveLock" => LockMode::AccessExclusiveLock,
        _ => return None,
    })
}

/// `pg_current_wal_lsn()` on a plain client.
pub fn current_wal_lsn(client: &mut Client) -> Result<String, String> {
    let row = client
        .query_one("SELECT pg_current_wal_lsn()::text", &[])
        .map_err(|e| e.to_string())?;
    Ok(row.get(0))
}

/// WAL **insert** position inside a txn (`pg_current_wal_insert_lsn()`).
fn txn_wal_lsn(txn: &mut Transaction) -> Result<String, String> {
    let row = txn
        .query_one("SELECT pg_current_wal_insert_lsn()::text", &[])
        .map_err(|e| e.to_string())?;
    Ok(row.get(0))
}

/// WAL bytes between two captured LSNs (`pg_wal_lsn_diff`).
fn wal_diff(txn: &mut Transaction, before: &str, after: &str) -> Result<u64, String> {
    if !is_valid_lsn(before) || !is_valid_lsn(after) {
        return Err(format!("invalid LSN literal: {before:?} / {after:?}"));
    }
    let row = txn
        .query_one(
            &format!(
                "SELECT GREATEST(pg_wal_lsn_diff('{after}'::pg_lsn, '{before}'::pg_lsn), 0)::bigint"
            ),
            &[],
        )
        .map_err(|e| e.to_string())?;
    let bytes: i64 = row.get(0);
    Ok(bytes.max(0) as u64)
}

fn is_valid_lsn(s: &str) -> bool {
    match s.split_once('/') {
        Some((hi, lo)) => {
            !hi.is_empty()
                && !lo.is_empty()
                && hi.chars().all(|c| c.is_ascii_hexdigit())
                && lo.chars().all(|c| c.is_ascii_hexdigit())
        }
        None => false,
    }
}

/// Split `schema.table` (default schema `public`).
fn split_relation(relation: &str) -> (String, String) {
    match relation.split_once('.') {
        Some((s, t)) => (s.to_string(), t.to_string()),
        None => ("public".to_string(), relation.to_string()),
    }
}

/// Quote an exact PostgreSQL catalog identifier, including embedded quotes.
fn quote_identifier(identifier: &str) -> String {
    format!("\"{}\"", identifier.replace('"', "\"\""))
}

/// Extract the top-level `WHERE` predicate of a `DELETE`/`UPDATE` from its parsed
/// AST and render it back to SQL. Returns `"true"` when there is no `WHERE`.
fn extract_where(statement: &str) -> String {
    use sqlparser::ast::{SetExpr, Statement};
    use sqlparser::dialect::PostgreSqlDialect;
    use sqlparser::parser::Parser;

    let dialect = PostgreSqlDialect {};
    let Ok(parsed) = Parser::parse_sql(&dialect, statement) else {
        return "true".to_string();
    };
    let selection = match parsed.first() {
        Some(Statement::Delete(d)) => d.selection.as_ref(),
        Some(Statement::Update(u)) => u.selection.as_ref(),
        Some(Statement::Query(q)) => match q.body.as_ref() {
            SetExpr::Select(s) => s.selection.as_ref(),
            _ => None,
        },
        _ => None,
    };
    match selection {
        Some(expr) => expr.to_string(),
        None => "true".to_string(),
    }
}
