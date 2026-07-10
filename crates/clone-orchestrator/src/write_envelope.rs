//! The tiny SQL shape accepted by the experimental certified write envelope.
//!
//! This Module is deliberately PostgreSQL-I/O-free: catalog certification lives
//! in the `conn` Adapter, while this implementation owns the one AST rule set
//! shared by grant-bound rehearsal and guarded apply.

use std::collections::BTreeSet;

use pgb_core::RowIdentity;
use sqlparser::ast::{
    AssignmentTarget, BinaryOperator, Expr, FromTable, Ident, Statement, TableFactor,
    UnaryOperator, Value,
};
use sqlparser::dialect::PostgreSqlDialect;
use sqlparser::parser::Parser;

use crate::dry_run::WriteKind;

/// Certified, closed SQL shape. The exact key set is retained so tests and future
/// approval material can consume the same parse result; callers currently need
/// only the exact UPDATE column set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CertifiedWriteShape {
    exact_keys: BTreeSet<i32>,
    written_columns: Vec<String>,
}

impl CertifiedWriteShape {
    pub(crate) fn exact_keys(&self) -> &BTreeSet<i32> {
        &self.exact_keys
    }

    pub(crate) fn written_columns(&self) -> &[String] {
        &self.written_columns
    }
}

/// Certify a single exact-key UPDATE/DELETE against catalog-derived identity.
pub(crate) fn certify_write_shape(
    sql: &str,
    kind: WriteKind,
    target: &RowIdentity,
) -> Result<CertifiedWriteShape, String> {
    let parsed = Parser::parse_sql(&PostgreSqlDialect {}, sql)
        .map_err(|error| format!("cannot parse certified write: {error}"))?;
    let [statement] = parsed.as_slice() else {
        return Err("certified write must contain exactly one statement".into());
    };

    let (selection, written_columns) = match (kind, statement) {
        (WriteKind::Update, Statement::Update(update)) => {
            if !update.table.joins.is_empty()
                || update.from.is_some()
                || update.returning.is_some()
                || update.output.is_some()
                || !update.order_by.is_empty()
                || update.limit.is_some()
            {
                return Err("UPDATE joins/FROM/RETURNING/ORDER BY/LIMIT are outside the certified write envelope".into());
            }
            certify_table_factor(&update.table.relation, target)?;
            let mut columns = Vec::with_capacity(update.assignments.len());
            if update.assignments.is_empty() {
                return Err("certified UPDATE must contain at least one assignment".into());
            }
            for assignment in &update.assignments {
                let column = match &assignment.target {
                    AssignmentTarget::ColumnName(name) => exact_object_name_tail(name)?,
                    AssignmentTarget::Tuple(_) => {
                        return Err(
                            "tuple UPDATE assignments are outside the certified write envelope"
                                .into(),
                        );
                    }
                };
                if column == target.key_column() {
                    return Err(format!(
                        "UPDATE assigns to primary-key column `{column}` — primary-key mutation is outside the certified write envelope"
                    ));
                }
                if !literal_assignment(&assignment.value) {
                    return Err(format!(
                        "UPDATE assignment to `{column}` is not a literal — expressions, functions, casts, DEFAULT, and column references are refused"
                    ));
                }
                if !columns.contains(&column) {
                    columns.push(column);
                }
            }
            let selection = update
                .selection
                .as_ref()
                .ok_or_else(|| "certified UPDATE requires an exact-key WHERE clause".to_string())?;
            (selection, columns)
        }
        (WriteKind::Delete, Statement::Delete(delete)) => {
            if !delete.tables.is_empty()
                || delete.using.is_some()
                || delete.returning.is_some()
                || delete.output.is_some()
                || !delete.order_by.is_empty()
                || delete.limit.is_some()
            {
                return Err("DELETE multi-table/USING/RETURNING/ORDER BY/LIMIT shapes are outside the certified write envelope".into());
            }
            let tables = match &delete.from {
                FromTable::WithFromKeyword(tables) | FromTable::WithoutKeyword(tables) => tables,
            };
            let [table] = tables.as_slice() else {
                return Err("certified DELETE must target exactly one table".into());
            };
            if !table.joins.is_empty() {
                return Err("DELETE joins are outside the certified write envelope".into());
            }
            certify_table_factor(&table.relation, target)?;
            let selection = delete
                .selection
                .as_ref()
                .ok_or_else(|| "certified DELETE requires an exact-key WHERE clause".to_string())?;
            (selection, Vec::new())
        }
        _ => return Err("statement kind does not match the certified UPDATE/DELETE kind".into()),
    };

    let exact_keys = exact_key_set(selection, target)?;
    Ok(CertifiedWriteShape {
        exact_keys,
        written_columns,
    })
}

fn certify_table_factor(factor: &TableFactor, target: &RowIdentity) -> Result<(), String> {
    let TableFactor::Table {
        name,
        alias,
        args,
        with_hints,
        version,
        with_ordinality,
        partitions,
        json_path,
        sample,
        index_hints,
    } = factor
    else {
        return Err("certified write target must be a plain table".into());
    };
    if alias.is_some()
        || args.is_some()
        || !with_hints.is_empty()
        || version.is_some()
        || *with_ordinality
        || !partitions.is_empty()
        || json_path.is_some()
        || sample.is_some()
        || !index_hints.is_empty()
    {
        return Err("target modifiers/aliases are outside the certified write envelope".into());
    }
    let parts: Vec<&Ident> = name
        .0
        .iter()
        .map(|part| {
            part.as_ident()
                .ok_or_else(|| "target contains a non-identifier name part".to_string())
        })
        .collect::<Result<_, _>>()?;
    let matches = match parts.as_slice() {
        [schema, table] => {
            identifier_resolves_to(schema, target.schema())
                && identifier_resolves_to(table, target.table())
        }
        _ => false,
    };
    if matches {
        Ok(())
    } else {
        Err(format!(
            "statement target does not match catalog-certified relation {}",
            target.qualified_sql()
        ))
    }
}

fn exact_object_name_tail(name: &sqlparser::ast::ObjectName) -> Result<String, String> {
    name.0
        .last()
        .and_then(|part| part.as_ident())
        .map(resolved_identifier)
        .ok_or_else(|| "assignment target is not a plain column identifier".to_string())
}

fn exact_key_set(expr: &Expr, target: &RowIdentity) -> Result<BTreeSet<i32>, String> {
    match expr {
        Expr::BinaryOp {
            left,
            op: BinaryOperator::Eq,
            right,
        } if is_key_ref(left, target) => Ok(BTreeSet::from([int4_literal(right)
            .ok_or_else(|| "primary-key equality must compare to an int4 literal".to_string())?])),
        Expr::BinaryOp {
            left,
            op: BinaryOperator::Eq,
            right,
        } if is_key_ref(right, target) => Ok(BTreeSet::from([int4_literal(left)
            .ok_or_else(|| "primary-key equality must compare to an int4 literal".to_string())?])),
        Expr::InList {
            expr,
            list,
            negated: false,
        } if is_key_ref(expr, target) && !list.is_empty() => {
            let mut keys = BTreeSet::new();
            for item in list {
                keys.insert(int4_literal(item).ok_or_else(|| {
                    "primary-key IN list must contain only int4 literals".to_string()
                })?);
            }
            Ok(keys)
        }
        _ => Err(format!(
            "WHERE must be exactly `{0} = <int4 literal>` or `{0} IN (<int4 literals>)`",
            target.key_column()
        )),
    }
}

fn is_key_ref(expr: &Expr, target: &RowIdentity) -> bool {
    match expr {
        Expr::Identifier(identifier) => identifier_resolves_to(identifier, target.key_column()),
        Expr::CompoundIdentifier(parts) => match parts.as_slice() {
            [table, column] => {
                identifier_resolves_to(table, target.table())
                    && identifier_resolves_to(column, target.key_column())
            }
            [schema, table, column] => {
                identifier_resolves_to(schema, target.schema())
                    && identifier_resolves_to(table, target.table())
                    && identifier_resolves_to(column, target.key_column())
            }
            _ => false,
        },
        _ => false,
    }
}

fn identifier_resolves_to(identifier: &Ident, catalog_name: &str) -> bool {
    resolved_identifier(identifier) == catalog_name
}

fn resolved_identifier(identifier: &Ident) -> String {
    if identifier.quote_style.is_some() {
        identifier.value.clone()
    } else {
        identifier.value.to_lowercase()
    }
}

fn int4_literal(expr: &Expr) -> Option<i32> {
    match expr {
        Expr::Value(value) => match &value.value {
            Value::Number(number, false) => number.parse().ok(),
            _ => None,
        },
        Expr::UnaryOp {
            op: UnaryOperator::Minus,
            expr,
        } => unsigned_int4(expr)?.checked_neg(),
        Expr::UnaryOp {
            op: UnaryOperator::Plus,
            expr,
        }
        | Expr::Nested(expr) => int4_literal(expr),
        _ => None,
    }
}

fn unsigned_int4(expr: &Expr) -> Option<i32> {
    match expr {
        Expr::Value(value) => match &value.value {
            Value::Number(number, false) => number.parse().ok(),
            _ => None,
        },
        _ => None,
    }
}

fn literal_assignment(expr: &Expr) -> bool {
    match expr {
        Expr::Value(value) => !matches!(value.value, Value::Placeholder(_)),
        Expr::UnaryOp {
            op: UnaryOperator::Minus | UnaryOperator::Plus,
            expr,
        } => unsigned_int4(expr).is_some(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target() -> RowIdentity {
        RowIdentity::new("public", "items", "item_id")
    }

    #[test]
    fn allows_only_exact_literal_key_sets() {
        let eq = certify_write_shape(
            "UPDATE public.items SET value = 'x' WHERE item_id = 7",
            WriteKind::Update,
            &target(),
        )
        .unwrap();
        assert_eq!(eq.exact_keys(), &BTreeSet::from([7]));
        assert_eq!(eq.written_columns(), &["value"]);

        let list = certify_write_shape(
            "DELETE FROM public.items WHERE item_id IN (3, -1, 3)",
            WriteKind::Delete,
            &target(),
        )
        .unwrap();
        assert_eq!(list.exact_keys(), &BTreeSet::from([-1, 3]));
    }

    #[test]
    fn refuses_broad_or_computed_predicates() {
        for predicate in [
            "item_id > 1",
            "item_id BETWEEN 1 AND 3",
            "item_id % 2 = 0",
            "abs(item_id) = 1",
            "item_id IN (SELECT item_id FROM public.items)",
            "item_id = 1 OR item_id = 2",
            "other.item_id = 1",
        ] {
            let sql = format!("DELETE FROM public.items WHERE {predicate}");
            assert!(certify_write_shape(&sql, WriteKind::Delete, &target()).is_err());
        }
    }

    #[test]
    fn refuses_non_literal_assignments_and_pk_updates() {
        for assignment in [
            "value = value || 'x'",
            "value = lower('X')",
            "value = 'x'::text",
            "value = DEFAULT",
            "value = $1",
            "item_id = 9",
        ] {
            let sql = format!("UPDATE public.items SET {assignment} WHERE item_id = 1");
            assert!(certify_write_shape(&sql, WriteKind::Update, &target()).is_err());
        }
    }

    #[test]
    fn quoted_identity_comparison_is_exact() {
        let target = RowIdentity::new("OddSchema", "Items", "ItemID");
        assert!(
            certify_write_shape(
                "UPDATE \"OddSchema\".\"Items\" SET value = 'x' WHERE \"ItemID\" = 1",
                WriteKind::Update,
                &target,
            )
            .is_ok()
        );
        assert!(
            certify_write_shape(
                "UPDATE \"OddSchema\".\"Items\" SET value = 'x' WHERE itemid = 1",
                WriteKind::Update,
                &target,
            )
            .is_err()
        );
    }

    #[test]
    fn unqualified_target_is_refused_so_search_path_cannot_retarget_apply() {
        assert!(
            certify_write_shape(
                "UPDATE items SET value = 'x' WHERE item_id = 1",
                WriteKind::Update,
                &target(),
            )
            .is_err()
        );
    }
}
