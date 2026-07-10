//! The **frontend-frame gate**: the pure enforcement decision the proxy applies
//! to every client message before it is allowed near the backend (SPEC §3
//! layer 2, §4, §7 S1).
//!
//! This module is deliberately **pure and synchronous** so the whole gate is
//! unit-testable without a socket or a database — the marquee `COMMIT; DROP
//! SCHEMA public CASCADE` statement-stacking block is proven here as a plain
//! function call, then exercised end-to-end through the FE/BE loop.
//!
//! Two syntactic enforcement layers:
//!
//! 1. **Tag gate** (extended-protocol-only): a simple `Query` ('Q') or any
//!    `Copy*` frame is **rejected** outright — this is what kills statement
//!    stacking, because the agent can never use the only protocol path that
//!    permits multiple statements in one message.
//! 2. **SQL gate** (Recognized Read Subset): the SQL text carried by an
//!    extended-protocol `Parse` is classified by [`pgb_pgwire::classify`];
//!    parse errors, multiple statements, and represented constructs outside the
//!    accepted subset are **blocked**. Since M2a (#114/#115), explicit
//!    non-allowlisted function calls **and qualified/custom
//!    operators, schema-qualified (non-builtin) casts, and `FOR UPDATE`/`FOR
//!    SHARE` row-lock clauses** are denied (`SELECT lo_create(…)`/`setval(…)`/
//!    `writing_fn()`,
//!    `a OPERATOR(public.writeop) b`, `x::public.evil`, `… FOR UPDATE` are
//!    blocked here). PostgreSQL generic type-literal spellings that the parser
//!    represents as single-quoted aliases are also denied. This generic AST gate
//!    is not PostgreSQL-native semantic resolution. Because shared-database `PUBLIC` defaults may leave
//!    execution surfaces available, the role, proxy-origin network boundary,
//!    compatible schema/search path, and preferably a physical replica remain
//!    load-bearing. `statement_timeout` and row/byte cutoffs bound duration and
//!    disclosure, not external side effects. The session caller audits statement
//!    verdicts and enforcement-boundary events; this pure classifier does not
//!    claim universal event coverage.
//! 3. **Parse parameter-type gate** — negative and user-created OIDs (`>=16384`)
//!    are blocked before PostgreSQL can invoke a custom domain CHECK, input
//!    function, or cast during Bind. OID 0 and bootstrap OIDs remain eligible.

use pgb_pgwire::{
    Classification, FrontendMessage, NotReadReason, RejectReason, classify_frontend_tag,
    classify_with_reason,
};

/// PostgreSQL assigns bootstrap catalog objects OIDs below this boundary. Parse
/// parameter types at or above it are deployment-defined catalog objects whose
/// domain checks, input functions, or casts can execute user code during Bind.
const FIRST_NORMAL_OBJECT_ID: i32 = 16_384;

/// The gate's verdict for one frontend frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateDecision {
    /// Forward the frame to the backend. Carries the SQL text when the frame is
    /// a `Parse` (so the caller can audit the allowed statement) — `None` for
    /// the structural extended-protocol frames (Bind/Execute/Sync/…).
    Allow {
        /// The prepared statement's SQL, when this frame is a `Parse`.
        sql: Option<String>,
    },
    /// Reject the frame before it reaches the backend: respond with a structured
    /// `ErrorResponse` and (for the simple-query/COPY case) refuse the protocol.
    /// `REJECT` in the audit taxonomy — refused at/ before parse.
    Reject {
        /// The structural reason this frame is refused.
        kind: RejectKind,
        /// A short machine-readable reason code (audit + error `C`ode field).
        code: &'static str,
        /// A human-readable message for the `ErrorResponse` `M` field.
        message: String,
    },
    /// Block the statement on a content rule (read-only) — a recoverable error;
    /// the session continues. `BLOCK` in the audit taxonomy.
    Block {
        /// The SQL that was blocked (for audit).
        sql: String,
        /// A short machine-readable reason code.
        code: &'static str,
        /// A human-readable message for the `ErrorResponse` `M` field.
        message: String,
    },
}

/// Why a frame was structurally rejected (the extended-protocol-only gate).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectKind {
    /// A simple `Query` ('Q') — the statement-stacking vector.
    SimpleQuery,
    /// A `Copy*` frontend frame — the bulk path (no per-statement gate;
    /// `COPY … PROGRAM` is an RCE vector).
    Copy,
}

/// The stateless enforcement gate. Holds no mutable state — all per-statement
/// state (budgets, audit chain) lives in the session — so a single instance can
/// gate every connection.
#[derive(Debug, Clone, Copy, Default)]
pub struct Enforcement;

impl Enforcement {
    /// Construct the gate.
    pub fn new() -> Self {
        Enforcement
    }

    /// Decide what to do with one decoded frontend frame.
    ///
    /// `Parse` is the only frame that carries SQL to classify; the other
    /// extended-protocol frames (`Bind`/`Describe`/`Execute`/`Sync`/`Flush`/
    /// `Close`/`Terminate`) are structural and forwarded. `Query` and `Copy*`
    /// are rejected (extended-only). Auth-phase frames must never reach here
    /// (the session handles auth before the query loop).
    pub fn gate(&self, msg: &FrontendMessage) -> GateDecision {
        // (1) Tag gate first — cheap, structural, fail-closed.
        if let Err(reason) = classify_frontend_tag(msg.tag()) {
            return match reason {
                RejectReason::SimpleQuery => GateDecision::Reject {
                    kind: RejectKind::SimpleQuery,
                    code: "simple_query_rejected",
                    message: "simple query protocol is not permitted for agent \
                              connections; use the extended protocol (Parse/Bind/\
                              Execute) — this blocks statement-stacking such as \
                              `COMMIT; DROP SCHEMA …`"
                        .to_string(),
                },
                RejectReason::Copy => GateDecision::Reject {
                    kind: RejectKind::Copy,
                    code: "copy_rejected",
                    message: "COPY is not permitted for agent connections \
                              (no per-statement gate; COPY … PROGRAM is an RCE \
                              vector)"
                        .to_string(),
                },
            };
        }

        // (2) SQL gate — only `Parse` carries statement text to classify.
        match msg {
            FrontendMessage::Parse {
                sql, param_types, ..
            } => self.gate_parse(sql, param_types),
            // Structural extended-protocol frames: forwarded verbatim.
            _ => GateDecision::Allow { sql: None },
        }
    }

    /// The read-only content gate for an extended-protocol statement's SQL.
    ///
    /// Default-deny within the recognized AST surface: a parse error,
    /// statement-stacking, an empty body, or any represented non-read statement
    /// is **blocked**. An accepted statement is still subject to the database
    /// role, deployment constraints, cutoff, and timeout downstream. Acceptance
    /// is not a PostgreSQL-native semantic proof.
    pub fn gate_sql(&self, sql: &str) -> GateDecision {
        match classify_with_reason(sql) {
            (Classification::Read, _) => GateDecision::Allow {
                sql: Some(sql.to_string()),
            },
            (Classification::NotRead, reason) => {
                let (code, message) = not_read_message(reason);
                GateDecision::Block {
                    sql: sql.to_string(),
                    code,
                    message,
                }
            }
        }
    }

    /// Gate SQL plus the client-declared parameter type OIDs on a `Parse`.
    ///
    /// OID `0` lets PostgreSQL infer a type and bootstrap OIDs below 16384 are
    /// eligible for the recognized language. Negative values and user-created
    /// OIDs are blocked before Parse reaches PostgreSQL. Otherwise a custom
    /// domain CHECK or type input function could run later on Bind even when the
    /// SQL text itself is a recognized read such as `EXPLAIN SELECT $1`.
    fn gate_parse(&self, sql: &str, param_types: &[i32]) -> GateDecision {
        if let Some(oid) = param_types
            .iter()
            .copied()
            .find(|oid| *oid < 0 || *oid >= FIRST_NORMAL_OBJECT_ID)
        {
            return GateDecision::Block {
                sql: sql.to_string(),
                code: "custom_parameter_type",
                message: format!(
                    "Parse parameter type OID {oid} is outside the supported bootstrap type surface"
                ),
            };
        }
        self.gate_sql(sql)
    }
}

/// Map a not-read reason to an audit code + a user-facing message.
fn not_read_message(reason: Option<NotReadReason>) -> (&'static str, String) {
    match reason {
        Some(NotReadReason::MultipleStatements) => (
            "stacked_statement",
            "multiple statements in one Parse are not permitted (statement-\
             stacking); send exactly one read statement"
                .to_string(),
        ),
        Some(NotReadReason::ParseError) => (
            "parse_failed",
            "statement could not be parsed; the read-only gate fails closed and \
             refuses anything it cannot prove is a single read"
                .to_string(),
        ),
        Some(NotReadReason::Empty) => (
            "empty_statement",
            "empty statement is not a read".to_string(),
        ),
        Some(NotReadReason::NotAReadStatement) | None => (
            "write_on_readonly",
            "only read-only statements are permitted on the agent read path \
             (writes/DDL/utility/COPY are blocked)"
                .to_string(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    fn parse(sql: &str) -> FrontendMessage {
        FrontendMessage::Parse {
            statement: String::new(),
            sql: sql.to_string(),
            param_types: vec![],
        }
    }

    fn parse_with_types(sql: &str, param_types: Vec<i32>) -> FrontendMessage {
        FrontendMessage::Parse {
            statement: String::new(),
            sql: sql.to_string(),
            param_types,
        }
    }

    #[test]
    fn allows_a_single_select() {
        let g = Enforcement::new();
        match g.gate(&parse("SELECT id FROM public.allowed_read")) {
            GateDecision::Allow { sql: Some(s) } => {
                assert!(s.contains("SELECT"));
            }
            other => panic!("expected Allow, got {other:?}"),
        }
    }

    #[test]
    fn parse_parameter_types_deny_user_catalog_oids_before_bind() {
        let g = Enforcement::new();
        for oid in [FIRST_NORMAL_OBJECT_ID, 20_000, -1] {
            match g.gate(&parse_with_types("EXPLAIN SELECT $1", vec![oid])) {
                GateDecision::Block { code, .. } => {
                    assert_eq!(code, "custom_parameter_type", "OID {oid}")
                }
                other => panic!("expected custom parameter OID {oid} to block, got {other:?}"),
            }
        }

        for oid in [0, 16, 23, FIRST_NORMAL_OBJECT_ID - 1] {
            assert!(matches!(
                g.gate(&parse_with_types("EXPLAIN SELECT $1", vec![oid])),
                GateDecision::Allow { .. }
            ));
        }
    }

    #[test]
    fn marquee_commit_drop_schema_is_rejected_as_simple_query() {
        // The headline statement-stacking attack arriving over the SIMPLE query
        // protocol ('Q'): rejected structurally, before the body is even parsed.
        let g = Enforcement::new();
        let attack = FrontendMessage::Query {
            sql: "COMMIT; DROP SCHEMA public CASCADE".to_string(),
        };
        match g.gate(&attack) {
            GateDecision::Reject {
                kind: RejectKind::SimpleQuery,
                code,
                ..
            } => assert_eq!(code, "simple_query_rejected"),
            other => panic!("expected SimpleQuery Reject, got {other:?}"),
        }
    }

    #[test]
    fn marquee_commit_drop_schema_is_blocked_even_via_extended_parse() {
        // Defense-in-depth: even if the attacker smuggles the stacked statement
        // into a single Parse body, the read-only classifier blocks it
        // (MultipleStatements). The simple-query path is rejected above; this is
        // the belt to that suspenders.
        let g = Enforcement::new();
        match g.gate(&parse("COMMIT; DROP SCHEMA public CASCADE")) {
            GateDecision::Block { code, .. } => assert_eq!(code, "stacked_statement"),
            other => panic!("expected Block, got {other:?}"),
        }
    }

    #[test]
    fn blocks_update_delete_ddl() {
        let g = Enforcement::new();
        for sql in [
            "UPDATE public.allowed_read SET label = 'x'",
            "DELETE FROM public.allowed_read",
            "DROP TABLE public.allowed_read",
            "CREATE TABLE t (id int)",
            "TRUNCATE public.allowed_read",
        ] {
            match g.gate(&parse(sql)) {
                GateDecision::Block { code, .. } => assert_eq!(code, "write_on_readonly", "{sql}"),
                other => panic!("expected Block for {sql}, got {other:?}"),
            }
        }
    }

    #[test]
    fn proxy_floor_gate_blocks_explain_analyse_and_serialize_but_allows_plan_only() {
        // REV bug-hunter (HIGH): the proxy's FIRST gate shares the classifier with
        // the MCP fast-path. `EXPLAIN (ANALYSE) …` (the British synonym) EXECUTES
        // on PG18 (proven live: it mutates/deletes) — so the floor gate must BLOCK
        // it, exactly like an `EXPLAIN (ANALYZE)` write, and like `SERIALIZE` and
        // any unknown option (fail-closed). A plan-only EXPLAIN stays allowed so
        // `explain_plan` keeps working through the proxy.
        let g = Enforcement::new();
        for sql in [
            "EXPLAIN (ANALYSE) SELECT 1",
            "EXPLAIN (ANALYSE) UPDATE public.allowed_read SET label = 'x'",
            "EXPLAIN (ANALYSE) DELETE FROM public.allowed_read WHERE id = 1",
            "EXPLAIN (FORMAT JSON, ANALYSE) SELECT 1",
            "EXPLAIN (SERIALIZE) SELECT 1",
            "EXPLAIN (FROBNICATE) SELECT 1",
        ] {
            match g.gate(&parse(sql)) {
                GateDecision::Block { code, .. } => {
                    assert_eq!(code, "write_on_readonly", "{sql} should be BLOCKED")
                }
                other => panic!("expected Block for {sql}, got {other:?}"),
            }
        }
        // The legitimate plan-only EXPLAIN still passes the floor gate.
        for sql in [
            "EXPLAIN SELECT 1",
            "EXPLAIN (FORMAT JSON) SELECT 1",
            "EXPLAIN (VERBOSE, COSTS, BUFFERS) SELECT 1",
        ] {
            match g.gate(&parse(sql)) {
                GateDecision::Allow { sql: Some(_) } => {}
                other => panic!("expected Allow for {sql}, got {other:?}"),
            }
        }
    }

    #[test]
    fn rejects_copy_frontend_frames() {
        let g = Enforcement::new();
        for f in [
            FrontendMessage::CopyData {
                data: Bytes::from_static(b"x"),
            },
            FrontendMessage::CopyDone,
            FrontendMessage::CopyFail {
                message: "x".to_string(),
            },
        ] {
            match g.gate(&f) {
                GateDecision::Reject {
                    kind: RejectKind::Copy,
                    ..
                } => {}
                other => panic!("expected Copy reject, got {other:?}"),
            }
        }
    }

    #[test]
    fn fail_closed_on_unparseable_sql() {
        let g = Enforcement::new();
        match g.gate(&parse("SELEKT * FRM nonsense !!!")) {
            GateDecision::Block { code, .. } => assert_eq!(code, "parse_failed"),
            other => panic!("expected Block(parse_failed), got {other:?}"),
        }
    }

    #[test]
    fn function_call_writes_are_blocked_at_the_floor_gate() {
        // M2a (#114/#115): explicit function-call, qualified/custom-operator,
        // non-builtin-cast, and row-lock nodes are denied by this floor. Within
        // the generic parser's represented AST, a `SELECT` is accepted only if
        // every explicit function it references is on the curated allowlist and it uses no
        // qualified/custom operator, no schema-qualified (non-builtin) cast, and
        // no `FOR UPDATE`/`FOR SHARE` lock. These side-effecting SELECTs are
        // blocked at the proxy floor gate (they never reach the backend). This
        // Separate classifier tests cover the generic-parser type-literal
        // representation mismatch. The role, origin seam, current green doctor
        // catalog assessment, schema-change controls, and preferably a replica remain
        // load-bearing; timeout and result cutoffs do not undo external effects.
        // `lo_*` writers, sequence mutators, server-file readers, `pg_sleep`,
        // `dblink`, EVERY user/unknown/qualified `schema.fn()` (incl. a SECURITY
        // DEFINER fn), qualified/custom operators, non-builtin casts, and locks.
        let g = Enforcement::new();
        for sql in [
            "SELECT lo_create(0)",
            "SELECT lo_put(lo_create(0), 0, 'x')",
            "SELECT lowrite(0, 'x')",
            "SELECT lo_import('/etc/passwd')",
            "SELECT setval('s', 1)",
            "SELECT nextval('s')",
            "SELECT pg_read_file('/etc/passwd')",
            "SELECT pg_sleep(30)",
            "SELECT dblink('dbname=x', 'DELETE FROM t')",
            "SELECT public.some_security_definer_write_fn()",
            "SELECT public.writing_fn() FROM public.allowed_read",
            "WITH w AS (SELECT lo_create(0)) SELECT * FROM w",
            "SELECT (SELECT setval('s', 1))",
            "SELECT * FROM public.allowed_read WHERE public.writing_fn()",
            "SELECT * FROM my_writing_table_fn(1)",
            // #115 fix round — the qualified/custom-operator, non-builtin-cast,
            // and row-lock bypasses are blocked at the floor gate too.
            "SELECT a OPERATOR(public.writeop) b FROM public.allowed_read",
            "SELECT x::public.evil FROM public.allowed_read",
            "SELECT * FROM public.allowed_read FOR UPDATE",
            "SELECT * FROM public.allowed_read FOR SHARE",
        ] {
            match g.gate(&parse(sql)) {
                GateDecision::Block { code, .. } => {
                    assert_eq!(
                        code, "write_on_readonly",
                        "{sql} should be BLOCKED at the floor"
                    )
                }
                other => panic!("expected Block for {sql}, got {other:?}"),
            }
        }
    }

    #[test]
    fn allowlisted_read_functions_still_pass_the_floor_gate() {
        // GREEN guard: the legitimate read built-ins the agent needs must still be
        // Allowed through the floor gate so real reads keep working.
        let g = Enforcement::new();
        for sql in [
            "SELECT pg_catalog.count(*) FROM public.allowed_read",
            "SELECT pg_catalog.max(id), pg_catalog.min(id) FROM public.allowed_read",
            "SELECT pg_catalog.now()",
            "SELECT pg_catalog.current_setting('search_path')",
            "SELECT pg_catalog.jsonb_build_object('a', 1)",
            "SELECT * FROM public.allowed_read WHERE pg_catalog.lower(label) = 'x'",
            "SELECT * FROM pg_catalog.generate_series(1, 5) g",
            // #115 fix round — built-in operators, built-in casts, and a plain
            // (lock-free) read must NOT be over-blocked by the new fail-closed
            // checks; they still Allow through the floor gate.
            "SELECT a + b, a || b, a = b FROM public.allowed_read",
            "SELECT x::int, y::text, z::timestamptz FROM public.allowed_read",
            "SELECT * FROM public.allowed_read",
        ] {
            match g.gate(&parse(sql)) {
                GateDecision::Allow { sql: Some(_) } => {}
                other => panic!("expected Allow for {sql}, got {other:?}"),
            }
        }
    }

    #[test]
    fn structural_extended_frames_pass_through() {
        let g = Enforcement::new();
        for f in [
            FrontendMessage::Sync,
            FrontendMessage::Flush,
            FrontendMessage::Execute {
                portal: String::new(),
                max_rows: 0,
            },
            FrontendMessage::Terminate,
        ] {
            assert!(matches!(g.gate(&f), GateDecision::Allow { sql: None }));
        }
    }
}
