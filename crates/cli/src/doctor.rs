//! `pgb-cli doctor` — the **fail-closed BYO preflight** (SPEC §0.5, §3, §4, §12).
//!
//! Given the `policy.yaml` DSN targets plus out-of-band credentials, doctor checks
//! database-visible prerequisites before an evaluation. It cannot prove external
//! firewalls, cloud attachment identity, CNI enforcement, process isolation, or
//! alternate network paths; those require separate operator evidence. It checks:
//!
//!   1. **reachability** — the primary (+ optional replica + the `_meta` audit DB)
//!      accept a connection at the resolved target;
//!   2. **`pgb_agent` WALL-hardened** — NOT superuser, member-of-nothing (no
//!      predefined-role memberships), and no write grant anywhere (mirrors the
//!      `deploy/test/wall_matrix.sh` role-attribute + member-of-nothing rows);
//!   3. **`pgb_applier` DML-only** — NOT superuser, member-of-nothing, and has no
//!      persistent ownership, CREATE, TRUNCATE, or TRIGGER surface anywhere;
//!   4. **pg_hba origin restricted** — the agent role is permitted only from the
//!      proxy host. Unknown/open evidence is blocking in production-read and
//!      experimental-write, advisory only in explicit development posture;
//!   5. **`_meta` audit chain installed + verifying** — the hash-chained audit log
//!      is present and verifies (reuses the same `crates/audit` verify the daemons
//!      boot against).
//!
//! **Fail-closed:** any failed (or, for the load-bearing checks, indeterminate)
//! result makes the doctor exit non-zero with a structured report; it exits zero
//! ONLY when every load-bearing check passes. The catalog-result → verdict logic
//! is factored into the **pure** functions below so it is unit-tested without a
//! database; the binary (`crates/cli/src/main.rs`) is the thin shell that opens the
//! connections, runs the queries, and feeds the rows in. The env-gated
//! `crates/cli/tests/doctor_it.rs` proves the end-to-end fail-closed behavior
//! against a real hardened vs. un-hardened role.

use std::fmt;
use std::net::{IpAddr, Ipv6Addr};

use pgb_policy::Posture;

/// The status of a single preflight check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckStatus {
    /// The check passed.
    Pass,
    /// The check failed — the floor is NOT in place (fail-closed: this aborts).
    Fail,
    /// The check could not be determined (e.g. an unreadable catalog view). For a
    /// **load-bearing** check this is treated as a failure (fail-closed: absence of
    /// signal is least privilege); for an **advisory** check it is reported but does
    /// not by itself abort. Whether a `Warn` aborts is decided by
    /// [`CheckResult::advisory`].
    Warn,
}

impl fmt::Display for CheckStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CheckStatus::Pass => write!(f, "PASS"),
            CheckStatus::Fail => write!(f, "FAIL"),
            CheckStatus::Warn => write!(f, "WARN"),
        }
    }
}

/// One preflight check's outcome: a stable name, a status, a human detail, and
/// whether the check is **advisory** (a non-`Pass` is reported but does not abort).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckResult {
    /// A short, stable name (e.g. `agent_not_superuser`).
    pub name: String,
    /// The check's status.
    pub status: CheckStatus,
    /// A human-readable detail line (what was observed / why it failed).
    pub detail: String,
    /// Advisory checks (e.g. the best-effort pg_hba boundary) report a `Warn`
    /// without aborting; load-bearing checks abort on anything but `Pass`.
    pub advisory: bool,
}

impl CheckResult {
    /// A passing load-bearing check.
    pub fn pass(name: impl Into<String>, detail: impl Into<String>) -> CheckResult {
        CheckResult {
            name: name.into(),
            status: CheckStatus::Pass,
            detail: detail.into(),
            advisory: false,
        }
    }

    /// A failing load-bearing check.
    pub fn fail(name: impl Into<String>, detail: impl Into<String>) -> CheckResult {
        CheckResult {
            name: name.into(),
            status: CheckStatus::Fail,
            detail: detail.into(),
            advisory: false,
        }
    }

    /// An advisory check result (any status; a non-`Pass` does not abort).
    pub fn advisory(
        name: impl Into<String>,
        status: CheckStatus,
        detail: impl Into<String>,
    ) -> CheckResult {
        CheckResult {
            name: name.into(),
            status,
            detail: detail.into(),
            advisory: true,
        }
    }

    /// Whether this result, on its own, makes the doctor fail-closed: a non-`Pass`
    /// status on a NON-advisory check. (An advisory `Warn`/`Fail` is reported but
    /// does not abort.)
    pub fn is_blocking(&self) -> bool {
        !self.advisory && self.status != CheckStatus::Pass
    }
}

/// The full preflight report: the ordered per-check results.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DoctorReport {
    /// Every check, in the order they were run.
    pub checks: Vec<CheckResult>,
}

impl DoctorReport {
    /// An empty report.
    pub fn new() -> DoctorReport {
        DoctorReport { checks: Vec::new() }
    }

    /// Append a check result.
    pub fn push(&mut self, c: CheckResult) {
        self.checks.push(c);
    }

    /// Whether the overall preflight PASSED: **every load-bearing check passed**
    /// (advisory `Warn`/`Fail` do not flip this). Fail-closed: an empty report does
    /// NOT pass (there was nothing to prove the floor is in place).
    pub fn passed(&self) -> bool {
        !self.checks.is_empty() && !self.checks.iter().any(|c| c.is_blocking())
    }

    /// Render the report as a stable, line-per-check block for stdout/stderr.
    pub fn render(&self) -> String {
        let mut out = String::new();
        for c in &self.checks {
            let tag = if c.advisory && c.status != CheckStatus::Pass {
                format!("{} (advisory)", c.status)
            } else {
                c.status.to_string()
            };
            out.push_str(&format!("  [{tag:>16}] {}: {}\n", c.name, c.detail));
        }
        let verdict = if self.passed() {
            "doctor: DATABASE-VISIBLE PREFLIGHT PASSED — separately verify the external \
             firewall/security-group/NetworkPolicy and dedicated proxy process identity before \
             connecting an agent."
        } else {
            "doctor: PREFLIGHT FAILED (fail-closed) — do NOT point an agent at this database \
             until every check above passes."
        };
        out.push_str(verdict);
        out
    }
}

// ---------------------------------------------------------------------------
// The PURE catalog-result → verdict logic (DB-free, unit-tested). The binary
// runs the queries and passes the observed rows in.
// ---------------------------------------------------------------------------

/// The role-attribute row the doctor reads from `pg_roles` for a role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoleAttrs {
    /// `rolsuper` — superuser bit (must be `false` for a WALL/applier role).
    pub is_superuser: bool,
    /// `rolcreatedb`.
    pub can_create_db: bool,
    /// `rolcreaterole`.
    pub can_create_role: bool,
    /// `rolreplication`.
    pub can_replicate: bool,
    /// `rolbypassrls`.
    pub can_bypass_rls: bool,
}

/// Effective privileges PostgreSQL reports for one relation. Table-level ACLs
/// alone are insufficient: `GRANT INSERT(col)`, `UPDATE(col)`, or `SELECT(col)`
/// makes the operation reachable while `has_table_privilege` remains false.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EffectiveRelationPrivileges {
    /// Whole-relation SELECT.
    pub table_select: bool,
    /// Whole-relation INSERT.
    pub table_insert: bool,
    /// Whole-relation UPDATE.
    pub table_update: bool,
    /// DELETE has no column-level form.
    pub table_delete: bool,
    /// TRUNCATE has no column-level form.
    pub table_truncate: bool,
    /// TRIGGER permits attaching persistent trigger behavior to a relation.
    pub table_trigger: bool,
    /// SELECT on at least one column.
    pub any_column_select: bool,
    /// INSERT on at least one column.
    pub any_column_insert: bool,
    /// UPDATE on at least one column.
    pub any_column_update: bool,
}

impl EffectiveRelationPrivileges {
    /// Whether the role can read any part of the relation.
    pub fn can_read(self) -> bool {
        self.table_select || self.any_column_select
    }

    /// Whether the role can perform any persistent relation write.
    pub fn can_write(self) -> bool {
        self.table_insert
            || self.table_update
            || self.table_delete
            || self.table_truncate
            || self.table_trigger
            || self.any_column_insert
            || self.any_column_update
    }
}

/// Effective capabilities observed through the exact credential configured in
/// `PGB_MCP_META_READER_DSN`. This credential lives in the hostile MCP process;
/// on a dedicated `_meta` database its entire authority is one read surface.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct McpReaderCapabilities {
    /// Any superuser/role-management/replication/RLS-bypass bit.
    pub escalated: bool,
    /// Effective memberships (must be zero).
    pub memberships: i64,
    /// Table- or column-level SELECT on `pgb_audit.audit_log`.
    pub can_read_audit: bool,
    /// Any table- or column-level write on the authoritative chain.
    pub can_write_audit: bool,
    /// Any table- or column-level write on recovery material.
    pub can_write_recovery: bool,
    /// Any table- or column-level write on approval evidence.
    pub can_write_approvals: bool,
    /// Ownership of the authoritative schema.
    pub owns_schema: bool,
    /// Ownership of an authoritative relation.
    pub owns_table: bool,
    /// SELECT on any user relation other than the audit tail.
    pub can_read_other: bool,
    /// Persistent or temporary object creation capability.
    pub can_create_or_temp: bool,
    /// EXECUTE on any reachable user-created function/procedure.
    pub can_execute_user_code: bool,
}

/// Verdict for the exact hostile-process MCP credential.
pub fn check_mcp_meta_reader(role: &str, capabilities: McpReaderCapabilities) -> CheckResult {
    let c = capabilities;
    if !c.escalated
        && c.memberships == 0
        && c.can_read_audit
        && !c.can_write_audit
        && !c.can_write_recovery
        && !c.can_write_approvals
        && !c.owns_schema
        && !c.owns_table
        && !c.can_read_other
        && !c.can_create_or_temp
        && !c.can_execute_user_code
    {
        CheckResult::pass(
            "mcp_meta_reader_least_privilege",
            format!(
                "runtime MCP credential `{role}` can SELECT only the audit tail, owns no authoritative objects, cannot create objects/temporary state, and cannot execute reachable user-defined code (dedicated _meta database)"
            ),
        )
    } else {
        CheckResult::fail(
            "mcp_meta_reader_least_privilege",
            format!(
                "runtime MCP credential `{role}` is not confined to the dedicated _meta audit tail (escalated={}, memberships={}, read={}, audit_write={}, recovery_write={}, approval_write={}, owns_schema={}, owns_table={}, other_read={}, create_or_temp={}, reachable_user_code={})",
                c.escalated,
                c.memberships,
                c.can_read_audit,
                c.can_write_audit,
                c.can_write_recovery,
                c.can_write_approvals,
                c.owns_schema,
                c.owns_table,
                c.can_read_other,
                c.can_create_or_temp,
                c.can_execute_user_code,
            ),
        )
    }
}

/// Verify a role is **WALL-hardened** from its catalog attributes + its
/// predefined-role membership count + its count of write grants on user tables.
///
/// Fail-closed: ANY of {superuser, member-of-anything, ≥1 write grant,
/// createdb/createrole/replication/bypassrls} fails the check. This mirrors the
/// `deploy/test/wall_matrix.sh` role-attribute + member-of-nothing rows for
/// `pgb_agent` (the read WALL role).
pub fn check_agent_hardening(
    role: &str,
    attrs: Option<RoleAttrs>,
    membership_count: i64,
    write_grant_count: i64,
) -> Vec<CheckResult> {
    let mut out = Vec::new();
    let Some(a) = attrs else {
        out.push(CheckResult::fail(
            "agent_role_present",
            format!("role `{role}` does NOT exist (apply deploy/sql/10_hardened_role.sql)"),
        ));
        return out;
    };
    out.push(CheckResult::pass(
        "agent_role_present",
        format!("role `{role}` exists"),
    ));
    push_attr_checks(&mut out, role, &a);
    if membership_count == 0 {
        out.push(CheckResult::pass(
            "agent_member_of_nothing",
            format!("`{role}` is a member of no roles (no predefined-role grants)"),
        ));
    } else {
        out.push(CheckResult::fail(
            "agent_member_of_nothing",
            format!(
                "`{role}` is a member of {membership_count} role(s) — the WALL requires \
                 member-of-nothing (strip every pg_* predefined role)"
            ),
        ));
    }
    if write_grant_count == 0 {
        out.push(CheckResult::pass(
            "agent_no_write_grant",
            format!(
                "`{role}` holds NO table- or column-level INSERT/UPDATE/DELETE/TRUNCATE/TRIGGER grant on any user relation"
            ),
        ));
    } else {
        out.push(CheckResult::fail(
            "agent_no_write_grant",
            format!(
                "`{role}` holds {write_grant_count} table/column write surface(s) on user relations — the read \
                 WALL must have NO write grant anywhere"
            ),
        ));
    }
    out
}

/// Prove that a human-facing role label names the exact runtime principal.
/// A separately hardened dummy role must never satisfy preflight for a broader
/// role actually used by a daemon.
pub fn check_runtime_role(
    component: &str,
    declared_role: Option<&str>,
    runtime_role: &str,
) -> CheckResult {
    if runtime_role.is_empty() {
        return CheckResult::fail(
            format!("{component}_runtime_role"),
            format!(
                "no runtime role is configured for `{component}`; preflight cannot attest an unrelated default role"
            ),
        );
    }
    match declared_role {
        Some(declared) if declared != runtime_role => CheckResult::fail(
            format!("{component}_runtime_role"),
            format!(
                "declared role `{declared}` differs from runtime role `{runtime_role}`; refusing dummy-role attestation"
            ),
        ),
        Some(_) => CheckResult::pass(
            format!("{component}_runtime_role"),
            format!("declared and runtime role are both `{runtime_role}`"),
        ),
        None => CheckResult::pass(
            format!("{component}_runtime_role"),
            format!("inspecting runtime-selected role `{runtime_role}` directly"),
        ),
    }
}

/// Summarize PostgreSQL-native catalog validation of the readable relation
/// surface. `unsafe_objects` is produced by the live doctor query and contains
/// relations/types/hooks that could execute user code during a syntactic read.
pub fn check_read_semantics(role: &str, unsafe_objects: &[String]) -> CheckResult {
    if unsafe_objects.is_empty() {
        CheckResult::pass(
            "read_semantic_surface",
            format!(
                "every user relation readable by `{role}` is an ordinary heap table with built-in column types and no RLS/rules/inheritance/custom index semantics"
            ),
        )
    } else {
        CheckResult::fail(
            "read_semantic_surface",
            format!(
                "`{role}` can read unsupported semantic surface: {}",
                unsafe_objects.join(", ")
            ),
        )
    }
}

/// Verify the applier role is **DML-only**: NOT superuser, member-of-nothing, and
/// holds no persistent object-creation, ownership, TRUNCATE, or TRIGGER surface
/// anywhere in the database. It may mutate certified rows via DML grants but can
/// never change persistent behavior. Mirrors the `pgb_applier` posture.
pub fn check_applier_dml(
    role: &str,
    attrs: Option<RoleAttrs>,
    membership_count: i64,
    has_create_on_schema: bool,
) -> Vec<CheckResult> {
    let mut out = Vec::new();
    let Some(a) = attrs else {
        out.push(CheckResult::fail(
            "applier_role_present",
            format!("role `{role}` does NOT exist (apply deploy/sql/10_hardened_role.sql)"),
        ));
        return out;
    };
    out.push(CheckResult::pass(
        "applier_role_present",
        format!("role `{role}` exists"),
    ));
    push_attr_checks(&mut out, role, &a);
    if membership_count == 0 {
        out.push(CheckResult::pass(
            "applier_member_of_nothing",
            format!("`{role}` is a member of no roles"),
        ));
    } else {
        out.push(CheckResult::fail(
            "applier_member_of_nothing",
            format!(
                "`{role}` is a member of {membership_count} role(s) — the applier must be \
                     member-of-nothing"
            ),
        ));
    }
    if has_create_on_schema {
        out.push(CheckResult::fail(
            "applier_no_ddl",
            format!(
                "`{role}` has effective persistent DDL, TRUNCATE, TRIGGER, or object-ownership capability — the applier must be DML-only"
            ),
        ));
    } else {
        out.push(CheckResult::pass(
            "applier_no_ddl",
            format!(
                "`{role}` has no effective persistent DDL, TRUNCATE, TRIGGER, or object ownership"
            ),
        ));
    }
    out
}

/// The shared role-attribute checks (NOT superuser + the four escalation bits off).
fn push_attr_checks(out: &mut Vec<CheckResult>, role: &str, a: &RoleAttrs) {
    let name = format!("{role}_not_superuser");
    if a.is_superuser {
        out.push(CheckResult::fail(
            name,
            format!("`{role}` is SUPERUSER — the floor requires NOSUPERUSER"),
        ));
    } else {
        out.push(CheckResult::pass(name, format!("`{role}` is NOSUPERUSER")));
    }
    // The escalation bits (createdb / createrole / replication / bypassrls) must
    // all be off; collapse into one check with a precise detail on failure.
    let mut bad = Vec::new();
    if a.can_create_db {
        bad.push("CREATEDB");
    }
    if a.can_create_role {
        bad.push("CREATEROLE");
    }
    if a.can_replicate {
        bad.push("REPLICATION");
    }
    if a.can_bypass_rls {
        bad.push("BYPASSRLS");
    }
    let name = format!("{role}_no_escalation_attrs");
    if bad.is_empty() {
        out.push(CheckResult::pass(
            name,
            format!("`{role}` is NOCREATEDB/NOCREATEROLE/NOREPLICATION/NOBYPASSRLS"),
        ));
    } else {
        out.push(CheckResult::fail(
            name,
            format!(
                "`{role}` still has: {} (all must be cleared)",
                bad.join(", ")
            ),
        ));
    }
}

/// One `pg_hba_file_rules` row relevant to the agent boundary: the type, the
/// database/user lists, and the address (CIDR / keyword).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HbaRule {
    /// `type` — `host` / `local` / `hostssl` / …
    pub conn_type: String,
    /// The roles this rule applies to (the `user_name` array, lower-cased).
    pub user_name: Vec<String>,
    /// The address the rule matches (the catalog may return either a CIDR or an
    /// address with a separate netmask).
    pub address: String,
    /// The separate netmask reported by `pg_hba_file_rules`, when present.
    pub netmask: String,
    /// Authentication method. `reject` is a deny rule and must never be mistaken
    /// for a wide-open allow rule.
    pub auth_method: String,
    /// Parse/configuration error reported for this HBA line, if any.
    pub error: Option<String>,
}

/// Posture-aware pg_hba origin check (SPEC §3 layer 0): the agent role must not
/// be reachable from a wide-open origin.
///
/// In [`Posture::ProductionRead`] and [`Posture::ExperimentalWrite`], unreadable,
/// empty, invalid, or visibly open rules are load-bearing failures. Only explicit
/// [`Posture::Development`] keeps these results advisory. Correct broad `reject`
/// rules are excluded from the open-rule scan.
pub fn check_hba_boundary(
    agent_role: &str,
    hba_member_roles: &[String],
    rules: Option<&[HbaRule]>,
    posture: Posture,
    expected_proxy_cidr: Option<&str>,
) -> CheckResult {
    let Some(rules) = rules else {
        return hba_unproven(
            posture,
            "pg_hba_file_rules is not readable here (needs elevated privileges) — verify the \
             agent role is permitted ONLY from the proxy host out-of-band (deploy/hba/)"
                .to_string(),
        );
    };
    if rules.is_empty() {
        return hba_unproven(
            posture,
            "no readable pg_hba host rules — verify the agent-role boundary out-of-band \
             (deploy/hba/)"
                .to_string(),
        );
    }
    let invalid = rules.iter().filter(|r| r.error.is_some()).count();
    if invalid > 0 {
        return hba_unproven(
            posture,
            format!(
                "pg_hba_file_rules reports {invalid} invalid rule(s) — the agent-origin boundary \
                 cannot be established"
            ),
        );
    }
    let agent = agent_role.to_ascii_lowercase();
    let hba_member_roles: Vec<String> = hba_member_roles
        .iter()
        .map(|role| role.to_ascii_lowercase())
        .collect();
    let applicable: Vec<&HbaRule> = rules
        .iter()
        .filter(|r| {
            (r.conn_type == "host" || r.conn_type == "hostssl" || r.conn_type == "hostnossl")
                && !r.auth_method.eq_ignore_ascii_case("reject")
                && r.user_name.iter().any(|user| {
                    let user = user.to_ascii_lowercase();
                    user == agent
                        || user == "all"
                        || user.strip_prefix('+').is_some_and(|group| {
                            group == agent || hba_member_roles.iter().any(|role| role == group)
                        })
                })
        })
        .collect();
    if !posture.requires_verified_preflight() {
        let restricted = !applicable
            .iter()
            .any(|rule| hba_rule_matches_all_origins(rule));
        let status = if restricted {
            CheckStatus::Pass
        } else {
            CheckStatus::Warn
        };
        return CheckResult::advisory(
            "hba_origin_restricted",
            status,
            "development posture: HBA evidence is advisory",
        );
    }

    let Some(expected) = expected_proxy_cidr.map(str::trim) else {
        return hba_unproven(
            posture,
            "PGB_PROXY_SOURCE_CIDR is required to compare HBA rules with the dedicated proxy /32 or /128 origin".into(),
        );
    };
    let exact_host = expected.ends_with("/32") || expected.ends_with("/128");
    if !exact_host {
        return hba_unproven(
            posture,
            format!("configured proxy source `{expected}` is not an exact /32 or /128 host"),
        );
    }
    let all_exact_and_strong = !applicable.is_empty()
        && applicable.iter().all(|rule| {
            rule.conn_type == "hostssl"
                && hba_rule_matches_exact_origin(rule, expected)
                && rule.auth_method.eq_ignore_ascii_case("scram-sha-256")
        });
    if all_exact_and_strong {
        CheckResult::pass(
            "hba_origin_restricted",
            format!(
                "every HBA allow rule reaching `{agent_role}` is hostssl + SCRAM from exact proxy origin {expected}"
            ),
        )
    } else {
        hba_unproven(
            posture,
            format!(
                "HBA rules reaching `{agent_role}` are not exclusively hostssl + SCRAM from exact proxy origin {expected}"
            ),
        )
    }
}

fn hba_rule_matches_all_origins(rule: &HbaRule) -> bool {
    if matches!(rule.address.trim(), "0.0.0.0/0" | "::/0" | "::0/0" | "all") {
        return true;
    }
    matches!(
        (rule.address.trim(), rule.netmask.trim()),
        ("0.0.0.0", "0.0.0.0") | ("::", "::") | ("::0", "::0")
    )
}

/// Match an exact HBA origin whether PostgreSQL reports CIDR text in
/// `address` or splits the address and mask across both catalog columns.
fn hba_rule_matches_exact_origin(rule: &HbaRule, expected: &str) -> bool {
    if rule.address.trim() == expected {
        return true;
    }

    let Some((expected_address, expected_prefix)) = expected.rsplit_once('/') else {
        return false;
    };
    let Ok(expected_address) = expected_address.parse::<IpAddr>() else {
        return false;
    };
    let Ok(rule_address) = rule.address.trim().parse::<IpAddr>() else {
        return false;
    };
    if expected_address != rule_address {
        return false;
    }

    match (expected_address, expected_prefix, rule.netmask.trim()) {
        (IpAddr::V4(_), "32", "255.255.255.255") => true,
        (IpAddr::V6(_), "128", netmask) => netmask
            .parse::<Ipv6Addr>()
            .is_ok_and(|mask| mask.octets().iter().all(|octet| *octet == u8::MAX)),
        _ => false,
    }
}

/// Convert an unproven/open HBA observation into the posture-appropriate result.
fn hba_unproven(posture: Posture, detail: String) -> CheckResult {
    if posture.requires_verified_preflight() {
        CheckResult::fail(
            "hba_origin_restricted",
            format!("{detail} (blocking in {posture:?} posture)"),
        )
    } else {
        CheckResult::advisory("hba_origin_restricted", CheckStatus::Warn, detail)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hardened() -> RoleAttrs {
        RoleAttrs {
            is_superuser: false,
            can_create_db: false,
            can_create_role: false,
            can_replicate: false,
            can_bypass_rls: false,
        }
    }

    #[test]
    fn agent_hardened_passes_when_locked_down() {
        let checks = check_agent_hardening("pgb_agent", Some(hardened()), 0, 0);
        assert!(
            checks.iter().all(|c| c.status == CheckStatus::Pass),
            "{checks:?}"
        );
        // None blocking ⇒ the agent block passes.
        assert!(!checks.iter().any(|c| c.is_blocking()));
    }

    #[test]
    fn agent_superuser_fails_closed() {
        let mut a = hardened();
        a.is_superuser = true;
        let checks = check_agent_hardening("pgb_agent", Some(a), 0, 0);
        let su = checks
            .iter()
            .find(|c| c.name == "pgb_agent_not_superuser")
            .unwrap();
        assert_eq!(su.status, CheckStatus::Fail);
        assert!(su.is_blocking());
    }

    #[test]
    fn agent_member_of_a_predefined_role_fails_closed() {
        let checks = check_agent_hardening("pgb_agent", Some(hardened()), 1, 0);
        let m = checks
            .iter()
            .find(|c| c.name == "agent_member_of_nothing")
            .unwrap();
        assert_eq!(m.status, CheckStatus::Fail);
        assert!(m.is_blocking());
    }

    #[test]
    fn agent_with_a_write_grant_fails_closed() {
        let checks = check_agent_hardening("pgb_agent", Some(hardened()), 0, 3);
        let w = checks
            .iter()
            .find(|c| c.name == "agent_no_write_grant")
            .unwrap();
        assert_eq!(w.status, CheckStatus::Fail);
        assert!(w.is_blocking());
    }

    #[test]
    fn column_insert_and_update_are_effective_writes() {
        assert!(
            EffectiveRelationPrivileges {
                any_column_insert: true,
                ..Default::default()
            }
            .can_write()
        );
        assert!(
            EffectiveRelationPrivileges {
                any_column_update: true,
                ..Default::default()
            }
            .can_write()
        );
        assert!(!EffectiveRelationPrivileges::default().can_write());
    }

    #[test]
    fn trigger_is_an_effective_persistent_write_surface() {
        assert!(
            EffectiveRelationPrivileges {
                table_trigger: true,
                ..Default::default()
            }
            .can_write()
        );
    }

    #[test]
    fn column_select_is_an_effective_read_surface() {
        assert!(
            EffectiveRelationPrivileges {
                any_column_select: true,
                ..Default::default()
            }
            .can_read()
        );
        assert!(!EffectiveRelationPrivileges::default().can_read());
    }

    #[test]
    fn hostile_mcp_reader_is_confined_to_one_read_surface() {
        let safe = McpReaderCapabilities {
            can_read_audit: true,
            ..Default::default()
        };
        assert_eq!(
            check_mcp_meta_reader("pgb_audit_reader", safe).status,
            CheckStatus::Pass
        );
        for unsafe_capabilities in [
            McpReaderCapabilities {
                can_write_audit: true,
                ..safe
            },
            McpReaderCapabilities {
                can_write_recovery: true,
                ..safe
            },
            McpReaderCapabilities {
                can_write_approvals: true,
                ..safe
            },
            McpReaderCapabilities {
                can_read_other: true,
                ..safe
            },
            McpReaderCapabilities {
                can_create_or_temp: true,
                ..safe
            },
            McpReaderCapabilities {
                can_execute_user_code: true,
                ..safe
            },
        ] {
            assert_eq!(
                check_mcp_meta_reader("pgb_audit_reader", unsafe_capabilities).status,
                CheckStatus::Fail,
                "capability must fail closed: {unsafe_capabilities:?}"
            );
        }
    }

    #[test]
    fn missing_agent_role_fails_closed() {
        let checks = check_agent_hardening("pgb_agent", None, 0, 0);
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].status, CheckStatus::Fail);
        assert!(checks[0].is_blocking());
    }

    #[test]
    fn runtime_role_mismatch_cannot_be_hidden_by_a_dummy_role() {
        let check = check_runtime_role("proxy", Some("hardened_dummy"), "broad_owner");
        assert_eq!(check.status, CheckStatus::Fail);
        assert!(check.is_blocking());
        assert_eq!(
            check_runtime_role("proxy", Some("pgb_agent"), "pgb_agent").status,
            CheckStatus::Pass
        );
        let missing = check_runtime_role("applyd", None, "");
        assert_eq!(missing.status, CheckStatus::Fail);
        assert!(missing.detail.contains("no runtime role"));
    }

    #[test]
    fn unsupported_read_semantics_fail_closed() {
        assert_eq!(
            check_read_semantics("pgb_agent", &[]).status,
            CheckStatus::Pass
        );
        let check = check_read_semantics(
            "pgb_agent",
            &["public.v:view".into(), "public.t:custom-type".into()],
        );
        assert_eq!(check.status, CheckStatus::Fail);
        assert!(check.detail.contains("public.v:view"));
    }

    #[test]
    fn applier_dml_only_passes_when_no_create() {
        let checks = check_applier_dml("pgb_applier", Some(hardened()), 0, false);
        assert!(
            checks.iter().all(|c| c.status == CheckStatus::Pass),
            "{checks:?}"
        );
    }

    #[test]
    fn applier_with_create_on_schema_fails_closed() {
        let checks = check_applier_dml("pgb_applier", Some(hardened()), 0, true);
        let d = checks.iter().find(|c| c.name == "applier_no_ddl").unwrap();
        assert_eq!(d.status, CheckStatus::Fail);
        assert!(d.is_blocking());
    }

    #[test]
    fn applier_superuser_fails_closed() {
        let mut a = hardened();
        a.is_superuser = true;
        let checks = check_applier_dml("pgb_applier", Some(a), 0, false);
        assert!(checks.iter().any(|c| c.is_blocking()));
    }

    #[test]
    fn report_passes_only_when_all_load_bearing_checks_pass() {
        let mut r = DoctorReport::new();
        r.push(CheckResult::pass("a", "ok"));
        r.push(CheckResult::pass("b", "ok"));
        assert!(r.passed());
        // One blocking fail flips it.
        r.push(CheckResult::fail("c", "bad"));
        assert!(!r.passed());
    }

    #[test]
    fn empty_report_does_not_pass_fail_closed() {
        // Fail-closed: nothing proven ⇒ NOT a pass.
        assert!(!DoctorReport::new().passed());
    }

    #[test]
    fn advisory_warn_does_not_flip_the_verdict() {
        let mut r = DoctorReport::new();
        r.push(CheckResult::pass("a", "ok"));
        r.push(CheckResult::advisory(
            "hba",
            CheckStatus::Warn,
            "best-effort",
        ));
        // The advisory Warn is reported but does not abort.
        assert!(r.passed());
        assert!(r.render().contains("WARN (advisory)"));
    }

    fn hba_rule(address: &str, auth_method: &str) -> HbaRule {
        HbaRule {
            conn_type: "hostssl".to_string(),
            user_name: vec!["pgb_agent".to_string()],
            address: address.to_string(),
            netmask: String::new(),
            auth_method: auth_method.to_string(),
            error: None,
        }
    }

    #[test]
    fn hba_wide_open_rule_blocks_production_read() {
        let rules = vec![hba_rule("0.0.0.0/0", "scram-sha-256")];
        let c = check_hba_boundary(
            "pgb_agent",
            &[],
            Some(&rules),
            Posture::ProductionRead,
            Some("10.0.0.5/32"),
        );
        assert_eq!(c.status, CheckStatus::Fail);
        assert!(c.is_blocking(), "production evidence is load-bearing");
    }

    #[test]
    fn hba_wide_open_rule_warns_but_does_not_block_development() {
        let rules = vec![HbaRule {
            conn_type: "host".to_string(),
            user_name: vec!["pgb_agent".to_string()],
            address: "0.0.0.0/0".to_string(),
            netmask: String::new(),
            auth_method: "trust".to_string(),
            error: None,
        }];
        let c = check_hba_boundary("pgb_agent", &[], Some(&rules), Posture::Development, None);
        assert_eq!(c.status, CheckStatus::Warn);
        assert!(!c.is_blocking(), "advisory: does not abort");
    }

    #[test]
    fn hba_restricted_rule_passes_as_load_bearing_production_evidence() {
        let rules = vec![hba_rule("10.0.0.5/32", "scram-sha-256")];
        let c = check_hba_boundary(
            "pgb_agent",
            &[],
            Some(&rules),
            Posture::ProductionRead,
            Some("10.0.0.5/32"),
        );
        assert_eq!(c.status, CheckStatus::Pass);
        assert!(!c.advisory);
    }

    #[test]
    fn hba_catalog_address_and_netmask_pass_exact_origin() {
        let mut ipv4 = hba_rule("10.0.0.5", "scram-sha-256");
        ipv4.netmask = "255.255.255.255".to_string();
        assert_eq!(
            check_hba_boundary(
                "pgb_agent",
                &[],
                Some(&[ipv4]),
                Posture::ProductionRead,
                Some("10.0.0.5/32"),
            )
            .status,
            CheckStatus::Pass
        );

        let mut ipv6 = hba_rule("2001:db8::5", "scram-sha-256");
        ipv6.netmask = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".to_string();
        assert_eq!(
            check_hba_boundary(
                "pgb_agent",
                &[],
                Some(&[ipv6]),
                Posture::ProductionRead,
                Some("2001:db8::5/128"),
            )
            .status,
            CheckStatus::Pass
        );
    }

    #[test]
    fn hba_catalog_broad_netmask_cannot_pass_exact_origin() {
        let mut rule = hba_rule("10.0.0.5", "scram-sha-256");
        rule.netmask = "255.255.255.0".to_string();
        assert_eq!(
            check_hba_boundary(
                "pgb_agent",
                &[],
                Some(&[rule]),
                Posture::ProductionRead,
                Some("10.0.0.5/32"),
            )
            .status,
            CheckStatus::Fail
        );
    }

    #[test]
    fn hba_unreadable_blocks_production_but_warns_development() {
        let c = check_hba_boundary(
            "pgb_agent",
            &[],
            None,
            Posture::ProductionRead,
            Some("10.0.0.5/32"),
        );
        assert_eq!(c.status, CheckStatus::Fail);
        assert!(c.is_blocking());

        let c = check_hba_boundary("pgb_agent", &[], None, Posture::Development, None);
        assert_eq!(c.status, CheckStatus::Warn);
        assert!(!c.is_blocking());
    }

    #[test]
    fn broad_reject_rule_is_not_misclassified_as_open() {
        let rules = vec![hba_rule("0.0.0.0/0", "reject")];
        let c = check_hba_boundary(
            "pgb_agent",
            &[],
            Some(&rules),
            Posture::ProductionRead,
            Some("10.0.0.5/32"),
        );
        assert_eq!(
            c.status,
            CheckStatus::Fail,
            "a deny rule alone proves no usable proxy path"
        );
    }

    #[test]
    fn hba_parse_error_blocks_production() {
        let mut rule = hba_rule("10.0.0.5/32", "scram-sha-256");
        rule.error = Some("invalid connection type".to_string());
        let c = check_hba_boundary(
            "pgb_agent",
            &[],
            Some(&[rule]),
            Posture::ProductionRead,
            Some("10.0.0.5/32"),
        );
        assert_eq!(c.status, CheckStatus::Fail);
        assert!(c.is_blocking());
    }

    #[test]
    fn hba_group_rule_for_runtime_role_is_applicable() {
        let mut rule = hba_rule("0.0.0.0/0", "trust");
        rule.conn_type = "host".to_string();
        rule.user_name = vec!["+agent_login_group".to_string()];
        let c = check_hba_boundary(
            "pgb_agent",
            &["agent_login_group".to_string()],
            Some(&[rule]),
            Posture::ProductionRead,
            Some("10.0.0.5/32"),
        );
        assert_eq!(c.status, CheckStatus::Fail);
        assert!(c.is_blocking());
    }

    #[test]
    fn hba_group_rule_named_for_runtime_role_is_applicable_to_self() {
        let mut rule = hba_rule("0.0.0.0/0", "trust");
        rule.conn_type = "host".to_string();
        rule.user_name = vec!["+pgb_agent".to_string()];
        let c = check_hba_boundary(
            "pgb_agent",
            &[],
            Some(&[rule]),
            Posture::ProductionRead,
            Some("10.0.0.5/32"),
        );
        assert_eq!(c.status, CheckStatus::Fail);
    }
}
