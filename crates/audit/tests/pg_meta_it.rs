//! Env-gated Postgres `_meta` sink integration test (SPEC §4, §10.9; issue #21).
//!
//! Runs **for real against PG18** only when `PG_BRAKES_IT=1`, so CI's fast
//! `cargo test` skips it (and the crate still builds/links). Run with:
//!
//! ```sh
//! PG_BRAKES_IT=1 cargo test -p pgb-audit --test pg_meta_it -- --nocapture
//! ```
//!
//! It proves, against a live `_meta` table created from
//! `crates/audit/sql/10_audit_meta.sql`:
//!   1. the Postgres sink **appends** records (incl. rejects) and the persisted
//!      chain **verifies** (read back + `verify_chain`);
//!   2. an edited row read back from the table is detected by `verify_chain`
//!      (tamper-injection survives the DB round-trip);
//!   3. the **audited principal (`pgb_agent`) cannot write the audit table** —
//!      INSERT/UPDATE/DELETE as that role all fail with a permission error
//!      ("audited cannot write audit").
//!
//! Connection: `PG_BRAKES_AUDIT_PGURL` (admin/superuser) or the default below.
//! NEVER points at the founder's 5432 cluster.

#![cfg(feature = "pg")]

use pgb_audit::pg::PgSink;
use pgb_audit::{ChainBreak, Decision, NewEntry, Principal, Sink};
use pgb_core::{Clock, MockClock};
use pgb_policy::IntentTiers;
use postgres::{Client, NoTls};

/// Admin/superuser connection used to (re)create roles + apply the schema. The
/// dedicated PG18 audit cluster runs on 55432; override via env. Never 5432.
const DEFAULT_ADMIN_PGURL: &str = "host=127.0.0.1 port=55432 user=postgres dbname=postgres";

fn it_enabled() -> bool {
    std::env::var("PG_BRAKES_IT")
        .map(|v| v == "1")
        .unwrap_or(false)
}

fn admin_pgurl() -> String {
    std::env::var("PG_BRAKES_AUDIT_PGURL").unwrap_or_else(|_| DEFAULT_ADMIN_PGURL.to_string())
}

/// Connect, applying NoTls (local dev cluster).
fn connect(url: &str) -> Client {
    Client::connect(url, NoTls).unwrap_or_else(|e| panic!("connect {url}: {e}"))
}

/// Read the project's audit `_meta` schema SQL, stripping the psql `\set`
/// meta-command (not understood by the wire protocol) so we can apply it via a
/// plain client `batch_execute`.
fn schema_sql() -> String {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/sql/10_audit_meta.sql");
    let raw = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    raw.lines()
        .filter(|l| !l.trim_start().starts_with("\\set"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Build an entry for `sql`/`decision`.
fn entry(role: &str, sql: &str, decision: Decision, code: &str) -> NewEntry {
    NewEntry {
        statement_text: sql.to_string(),
        decision,
        reason_code: code.to_string(),
        reason: None,
        principal: Principal {
            role: role.to_string(),
            session_id: Some("it-sess".to_string()),
            principal: None,
        },
        intent: IntentTiers::from_statement(role, sql, Some("psql".to_string())),
        write_safety: Default::default(),
    }
}

/// Create an **isolated, freshly-named database** for one test, apply the audit
/// `_meta` schema into it, and return `(dbname, admin_client_on_that_db)`. Each
/// test gets its own database so the three tests run in parallel without racing
/// on a shared table (the established repo pattern — cf. the fidelity spike).
///
/// The writer/agent roles are cluster-global; the schema's role-creation is
/// race-safe (it catches `duplicate_object`/`unique_violation`).
fn setup_fresh_db(tag: &str) -> (String, Client) {
    let mut admin = connect(&admin_pgurl());
    let dbname = format!(
        "pgb_audit_it_{tag}_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    admin
        .batch_execute(&format!("CREATE DATABASE \"{dbname}\""))
        .unwrap_or_else(|e| panic!("create db {dbname}: {e}"));

    // Connect to the new DB and apply the canonical schema there.
    let db_url = rewrite_db(&admin_pgurl(), &dbname);
    let mut db_admin = connect(&db_url);
    db_admin
        .batch_execute(&schema_sql())
        .expect("apply audit _meta schema into the fresh db");
    (dbname, db_admin)
}

/// The DSN the audit WRITER role uses to append, on database `dbname`.
fn writer_pgurl(dbname: &str) -> String {
    let url = rewrite_db(&admin_pgurl(), dbname);
    rewrite_role(&url, "pgb_audit_writer", "pgb_audit_writer_dev_pw")
}

/// The DSN the audited AGENT principal uses (to prove it cannot write), on `dbname`.
fn agent_pgurl(dbname: &str) -> String {
    let url = rewrite_db(&admin_pgurl(), dbname);
    rewrite_role(&url, "pgb_agent", "pgb_agent_dev_pw")
}

/// The exact SELECT-only credential passed to the MCP process.
fn reader_pgurl(dbname: &str) -> String {
    let url = rewrite_db(&admin_pgurl(), dbname);
    rewrite_role(&url, "pgb_audit_reader", "pgb_audit_reader_dev_pw")
}

/// Swap the `dbname=` in a keyword/value DSN.
fn rewrite_db(dsn: &str, dbname: &str) -> String {
    let mut parts: Vec<String> = dsn
        .split_whitespace()
        .filter(|kv| !kv.starts_with("dbname="))
        .map(|s| s.to_string())
        .collect();
    parts.push(format!("dbname={dbname}"));
    parts.join(" ")
}

/// Swap the `user=` (and add a password) in a keyword/value DSN.
fn rewrite_role(dsn: &str, role: &str, password: &str) -> String {
    let mut parts: Vec<String> = dsn
        .split_whitespace()
        .filter(|kv| !kv.starts_with("user=") && !kv.starts_with("password="))
        .map(|s| s.to_string())
        .collect();
    parts.push(format!("user={role}"));
    parts.push(format!("password={password}"));
    parts.join(" ")
}

#[test]
fn pg_meta_sink_appends_verifies_and_rejects_are_recorded() {
    if !it_enabled() {
        eprintln!("[skip] set PG_BRAKES_IT=1 to run the PG18 _meta sink test");
        return;
    }
    let (dbname, _admin) = setup_fresh_db("sink");
    let clock = MockClock::starting_at(1_700_000_000_000);

    // Append as the WRITER role (never the agent).
    let mut sink = PgSink::new(connect(&writer_pgurl(&dbname)));
    sink.append(
        entry("pgb_agent", "SELECT * FROM orders", Decision::Allow, "ok"),
        clock.now_unix_millis(),
    )
    .expect("append allow");
    clock.advance(10);
    // A BLOCKED write — recorded.
    sink.append(
        entry(
            "pgb_agent",
            "UPDATE orders SET x=1",
            Decision::Block,
            "write_on_readonly",
        ),
        clock.now_unix_millis(),
    )
    .expect("append block");
    clock.advance(10);
    // A REJECTED stacked statement — recorded.
    sink.append(
        entry(
            "pgb_agent",
            "SELECT 1; DROP TABLE orders",
            Decision::Reject,
            "stacked_statement",
        ),
        clock.now_unix_millis(),
    )
    .expect("append reject");

    // Read back + verify the persisted chain.
    let chain = sink.load_chain_mut().expect("load chain from _meta");
    assert_eq!(
        chain.len(),
        3,
        "all three statements (incl. rejects) stored"
    );
    assert_eq!(chain[1].payload.decision, Decision::Block);
    assert_eq!(chain[2].payload.decision, Decision::Reject);
    sink.verify_mut().expect("persisted _meta chain verifies");
    eprintln!(
        "[it] appended 3 rows (ALLOW/BLOCK/REJECT); persisted chain VERIFIES. head={}",
        chain.last().unwrap().record_hash
    );
}

#[test]
fn pg_meta_tamper_in_table_is_detected_on_read_back() {
    if !it_enabled() {
        eprintln!("[skip] set PG_BRAKES_IT=1 to run the PG18 _meta tamper test");
        return;
    }
    let (dbname, mut admin) = setup_fresh_db("tamper");
    let clock = MockClock::starting_at(1_700_000_000_000);

    let mut sink = PgSink::new(connect(&writer_pgurl(&dbname)));
    for (sql, dec, code) in [
        ("SELECT 1", Decision::Allow, "ok"),
        ("UPDATE t SET x=1", Decision::Block, "write_on_readonly"),
        ("SELECT 2", Decision::Allow, "ok"),
    ] {
        sink.append(entry("pgb_agent", sql, dec, code), clock.now_unix_millis())
            .expect("append");
        clock.advance(5);
    }
    sink.verify_mut().expect("intact persisted chain verifies");

    // TAMPER directly in the table as the ADMIN (simulating a privileged
    // attacker / operator with DB access editing the stored payload). The
    // append-only trigger blocks the *agent/writer*, so we disable it for this
    // forced corruption to prove that even a payload edit that slips past the
    // grants is caught by the hash chain on read-back.
    admin
        .batch_execute("ALTER TABLE pgb_audit.audit_log DISABLE TRIGGER audit_log_no_mutation")
        .expect("disable trigger for forced tamper");
    let n = admin
        .execute(
            "UPDATE pgb_audit.audit_log \
             SET payload = replace(payload, '\"BLOCK\"', '\"ALLOW\"') \
             WHERE seq = 1",
            &[],
        )
        .expect("tamper mid-chain payload");
    assert_eq!(n, 1, "edited exactly the mid-chain row");
    admin
        .batch_execute("ALTER TABLE pgb_audit.audit_log ENABLE TRIGGER audit_log_no_mutation")
        .expect("re-enable trigger");

    // The chain read back from the table now fails verification at that link.
    let err = sink
        .verify_mut()
        .expect_err("tampered persisted chain must fail verification");
    match err {
        pgb_audit::SinkError::Integrity(ChainBreak::HashMismatch { seq, .. }) => {
            assert_eq!(seq, 1, "break detected at the tampered mid-chain row");
            eprintln!("[it] in-table payload edit at seq=1 DETECTED by verify_chain on read-back");
        }
        other => panic!("expected HashMismatch at seq 1, got {other:?}"),
    }
}

#[test]
fn audited_principal_cannot_write_audit_table() {
    if !it_enabled() {
        eprintln!("[skip] set PG_BRAKES_IT=1 to run the PG18 REVOKE test");
        return;
    }
    let (dbname, _admin) = setup_fresh_db("revoke");

    // Seed one legitimate row via the writer so UPDATE/DELETE have a target.
    let clock = MockClock::new();
    let mut sink = PgSink::new(connect(&writer_pgurl(&dbname)));
    sink.append(
        entry("pgb_agent", "SELECT 1", Decision::Allow, "ok"),
        clock.now_unix_millis(),
    )
    .expect("writer seeds a row");

    // Connect as the AUDITED principal (pgb_agent) and attempt to write.
    let mut agent = connect(&agent_pgurl(&dbname));

    // INSERT must be denied.
    let ins = agent.execute(
        "INSERT INTO pgb_audit.audit_log (seq, prev_hash, record_hash, payload) \
         VALUES (99, 'x', 'y', '{}')",
        &[],
    );
    assert!(
        ins.is_err(),
        "audited principal MUST NOT be able to INSERT audit rows"
    );
    assert_permission_denied(&ins.unwrap_err(), "INSERT");

    // UPDATE of a real column must be denied by the role's privileges before
    // the append-only trigger is relevant.
    let upd = agent.execute(
        "update pgb_audit.audit_log set payload = payload where seq = 0",
        &[],
    );
    assert!(
        upd.is_err(),
        "audited principal MUST NOT be able to UPDATE audit rows"
    );
    assert_permission_denied(&upd.unwrap_err(), "UPDATE");

    // DELETE must be denied.
    let del = agent.execute("DELETE FROM pgb_audit.audit_log WHERE seq = 0", &[]);
    assert!(
        del.is_err(),
        "audited principal MUST NOT be able to DELETE audit rows"
    );
    assert_permission_denied(&del.unwrap_err(), "DELETE");

    // TRUNCATE must be denied.
    let trunc = agent.batch_execute("TRUNCATE pgb_audit.audit_log");
    assert!(
        trunc.is_err(),
        "audited principal MUST NOT be able to TRUNCATE the audit table"
    );

    eprintln!(
        "[it] audited principal pgb_agent: INSERT/UPDATE/DELETE/TRUNCATE on the audit table ALL DENIED"
    );
}

#[test]
fn mcp_reader_is_confined_to_the_audit_tail() {
    if !it_enabled() {
        eprintln!("[skip] set PG_BRAKES_IT=1 to run the MCP reader confinement test");
        return;
    }
    let (dbname, mut admin) = setup_fresh_db("reader");

    // Prove that the migration's ALTER DEFAULT PRIVILEGES also covers user code
    // created after the migration, not only the two trigger functions that already
    // existed when REVOKE EXECUTE ON ALL FUNCTIONS ran.
    admin
        .batch_execute(
            "CREATE FUNCTION pgb_audit.reader_probe() RETURNS integer \
             LANGUAGE sql AS 'SELECT 1'; \
             CREATE PROCEDURE pgb_audit.reader_probe_procedure() \
             LANGUAGE sql AS 'SELECT 1'",
        )
        .expect("create post-migration user function and procedure");

    let mut reader = connect(&reader_pgurl(&dbname));
    let count: i64 = reader
        .query_one("SELECT count(*) FROM pgb_audit.audit_log", &[])
        .expect("reader may read the authoritative audit tail")
        .get(0);
    assert_eq!(count, 0);

    for (surface, result) in [
        (
            "audit INSERT",
            reader.batch_execute(
                "INSERT INTO pgb_audit.audit_log \
                 (seq, prev_hash, record_hash, payload) VALUES (0, 'x', 'y', '{}')",
            ),
        ),
        (
            "recovery SELECT",
            reader.batch_execute("SELECT * FROM pgb_audit.write_recovery"),
        ),
        (
            "user-function EXECUTE",
            reader.batch_execute("SELECT pgb_audit.reader_probe()"),
        ),
        (
            "user-procedure EXECUTE",
            reader.batch_execute("CALL pgb_audit.reader_probe_procedure()"),
        ),
        (
            "temporary object CREATE",
            reader.batch_execute("CREATE TEMP TABLE reader_escape (id integer)"),
        ),
        (
            "persistent schema CREATE",
            reader.batch_execute("CREATE SCHEMA reader_escape"),
        ),
    ] {
        let err = match result {
            Ok(()) => panic!("MCP reader unexpectedly gained {surface}"),
            Err(err) => err,
        };
        assert_permission_denied(&err, surface);
    }

    eprintln!(
        "[it] MCP reader: audit-tail SELECT allowed; audit write, recovery read, function/procedure execute, temp CREATE, and schema CREATE all denied"
    );
}

#[test]
fn audit_migration_reapply_removes_mcp_reader_acl_drift() {
    if !it_enabled() {
        eprintln!("[skip] set PG_BRAKES_IT=1 to run the MCP reader drift test");
        return;
    }
    let (dbname, mut admin) = setup_fresh_db("reader_drift");

    admin
        .batch_execute(
            "grant trigger on pgb_audit.audit_log to pgb_audit_reader; \
             grant references (seq) on pgb_audit.audit_log to pgb_audit_reader; \
             grant select on pgb_audit.write_recovery to pgb_audit_reader; \
             grant create on schema pg_catalog to pgb_audit_reader; \
             grant execute on function pgb_audit.deny_mutation() to pgb_audit_reader;",
        )
        .expect("inject MCP reader ACL drift");
    admin
        .batch_execute(&schema_sql())
        .expect("reapply canonical audit migration");

    let row = admin
        .query_one(
            "select \
               has_schema_privilege('pgb_audit_reader', 'pgb_audit', 'USAGE'), \
               has_schema_privilege('pgb_audit_reader', 'pg_catalog', 'CREATE'), \
               has_table_privilege('pgb_audit_reader', 'pgb_audit.audit_log', 'SELECT'), \
               has_table_privilege('pgb_audit_reader', 'pgb_audit.audit_log', 'TRIGGER'), \
               has_table_privilege('pgb_audit_reader', 'pgb_audit.audit_log', 'REFERENCES'), \
               has_table_privilege('pgb_audit_reader', 'pgb_audit.write_recovery', 'SELECT'), \
               has_function_privilege( \
                 'pgb_audit_reader', 'pgb_audit.deny_mutation()', 'EXECUTE')",
            &[],
        )
        .expect("inspect drift-corrected reader privileges");
    assert!(row.get::<_, bool>(0), "intended schema USAGE must remain");
    assert!(!row.get::<_, bool>(1), "pg_catalog CREATE must be stripped");
    assert!(
        row.get::<_, bool>(2),
        "intended audit-tail SELECT must remain"
    );
    for index in 3..=6 {
        assert!(
            !row.get::<_, bool>(index),
            "unintended reader capability at result column {index} must be stripped"
        );
    }

    let mut reader = connect(&reader_pgurl(&dbname));
    reader
        .query_one("select count(*) from pgb_audit.audit_log", &[])
        .expect("drift-corrected reader can still read audit tail");
}

/// Assert a Postgres error is a permission/insufficient-privilege failure
/// (SQLSTATE 42501), i.e. the REVOKE is what blocked the write.
fn assert_permission_denied(err: &postgres::Error, op: &str) {
    let sqlstate = err.code().map(|c| c.code().to_string()).unwrap_or_default();
    assert_eq!(
        sqlstate, "42501",
        "{op} should fail with insufficient_privilege (42501), got {sqlstate:?}: {err}"
    );
}
