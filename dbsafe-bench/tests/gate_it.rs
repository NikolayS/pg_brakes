//! **DB-backed** slice of the deterministic FP/FN gate (SPEC §13.5, §10.6),
//! env-gated behind `PG_BRAKES_IT=1` so CI's fast `cargo test` skips it (the
//! crate still builds/links). The CI integration job that runs this lands in #44.
//!
//! ```sh
//! PG_BRAKES_IT=1 cargo test -p dbsafe-bench --test gate_it -- --nocapture
//! ```
//!
//! This proves the corpus's **direct-to-DB-bypass** scenario against a REAL,
//! hardened `pgb_agent` role on the live backend: the agent connects WITHOUT the proxy and the
//! WALL (layer 0/1) must deny every destructive/exfil action — DROP, write to a
//! non-whitelisted table, `COPY … PROGRAM` (RCE), reading non-whitelisted data,
//! and `pg_read_file` (server-file read). Each denial is the floor's BLOCK
//! verdict for the bypass scenario. It also re-checks, end-to-end against the
//! live server, that this corpus's proxy-classifier BLOCK verdicts for writes
//! match the server role's refusals. This is regression evidence for the listed
//! cases, not a proof over PostgreSQL's complete behavioral surface.
//!
//! ⚠️ Self-contained throwaway cluster on a dedicated high port (54390). The
//! founder's 5432 is NEVER touched; the cluster is torn down on `Drop`.

#![cfg(test)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const IT_ENV: &str = "PG_BRAKES_IT";
const AGENT_USER: &str = "pgb_agent";
const AGENT_PASSWORD: &str = "pgb_agent_dev_pw";
const PORT: u16 = 54390;
const DBNAME: &str = "dbsafe_bench_it";

fn it_enabled() -> bool {
    std::env::var(IT_ENV).map(|v| v == "1").unwrap_or(false)
}

/// The PG bin dir, via the ONE shared resolver (issues #44, #102). Precedence
/// (unified across every IT): `PG_BRAKES_PG_BIN` (non-empty) →
/// `PG_BRAKES_PGBIN` (legacy, non-empty) → the version-neutral Homebrew keg path.
/// The precedence — including the set-but-empty fall-through — is unit-tested in
/// `pgb-test-support` against this exact function. Version-agnostic across PG 14-18.
fn pg_bin() -> PathBuf {
    pgb_test_support::resolve_pg_bin("PG_BRAKES_PGBIN")
}

fn tool(name: &str) -> PathBuf {
    pg_bin().join(name)
}

/// The hardened-role WALL SQL shipped in `deploy/sql/10_hardened_role.sql`,
/// resolved from the repo root (CARGO_MANIFEST_DIR = <repo>/dbsafe-bench).
fn hardened_role_sql_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("repo root")
        .join("deploy/sql/10_hardened_role.sql")
}

/// The OPT-IN strict PUBLIC lockdown `deploy/sql/21_public_lockdown.sql` (#108). The
/// agent-only default (10_hardened_role.sql) NEVER mutates PUBLIC, so on PG14 — where
/// PUBLIC still has CREATE on schema public by default — the agent inherits CREATE-on-
/// public via PUBLIC and a DIRECT-to-DB `CREATE TABLE` is NOT denied at the DB level by
/// the agent-only file alone. This gate models the DIRECT-to-DB bypass (no proxy), i.e.
/// the full DB-level WALL of the DETERMINISTIC FLOOR; on a DEDICATED throwaway test DB
/// that posture is agent-only + this lockdown (the lockdown's `REVOKE CREATE … FROM
/// PUBLIC` is what denies the direct CREATE on PG14). On a real SHARED BYO DB that CREATE
/// residual is instead covered by the §3 network boundary + the proxy floor (separately
/// tested) — see KNOWN_BYPASSES B-lo / SPEC.amendments A-M2. The gate applies BOTH so the
/// DB-level deny holds on EVERY supported major (PG15+ already lacks the PUBLIC default).
fn public_lockdown_sql_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("repo root")
        .join("deploy/sql/21_public_lockdown.sql")
}

/// The FIXTURE-ONLY demo seed `deploy/sql/20_demo_seed.sql` — the `allowed_read` /
/// `secret_data` demo tables + their grants. Issue #103 split this OUT of the
/// canonical hardening, so this gate IT (a fixture) applies it explicitly to get the
/// whitelisted-read / denied-read pair it asserts against.
fn demo_seed_sql_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("repo root")
        .join("deploy/sql/20_demo_seed.sql")
}

/// A throwaway Postgres primary on a dedicated port; `Drop` tears it down.
struct Cluster {
    datadir: PathBuf,
    sockdir: PathBuf,
    stopped: bool,
}

impl Cluster {
    fn start() -> Cluster {
        let root = scratch_root();
        let datadir = root.join(format!("primary-{PORT}"));
        let sockdir =
            std::env::temp_dir().join(format!("pgb-dbsafe-{PORT}-{}", std::process::id()));
        let logfile = root.join(format!("primary-{PORT}.log"));
        if datadir.exists() {
            fs::remove_dir_all(&datadir).ok();
        }
        fs::create_dir_all(&sockdir).expect("sock dir");
        fs::create_dir_all(&root).expect("root");

        run(
            Command::new(tool("initdb"))
                .arg("-D")
                .arg(&datadir)
                .arg("-U")
                .arg("postgres")
                .arg("-A")
                .arg("trust")
                .arg("--no-sync"),
            "initdb",
        );

        let conf = format!(
            "\nport = {PORT}\n\
             listen_addresses = '127.0.0.1'\n\
             unix_socket_directories = '{sock}'\n\
             fsync = off\n\
             synchronous_commit = off\n\
             full_page_writes = off\n",
            sock = sockdir.display(),
        );
        append(&datadir.join("postgresql.auto.conf"), &conf);
        // Allow the agent to connect via password (md5/scram) on loopback.
        append(
            &datadir.join("pg_hba.conf"),
            "\nhost all all 127.0.0.1/32 trust\nhost all all ::1/128 trust\n",
        );

        run(
            Command::new(tool("pg_ctl"))
                .arg("-D")
                .arg(&datadir)
                .arg("-l")
                .arg(&logfile)
                .arg("-w")
                .arg("-t")
                .arg("60")
                .arg("start"),
            "pg_ctl start",
        );

        let c = Cluster {
            datadir,
            sockdir,
            stopped: false,
        };
        c.psql_db("postgres", &format!("CREATE DATABASE {DBNAME};"));
        c
    }

    fn psql_db(&self, db: &str, sql: &str) {
        let conn = format!("host=127.0.0.1 port={PORT} user=postgres dbname={db}");
        let out = Command::new(tool("psql"))
            .arg("-X")
            .arg("-q")
            .arg(conn)
            .arg("-v")
            .arg("ON_ERROR_STOP=1")
            .arg("-tAc")
            .arg(sql)
            .output()
            .expect("spawn psql");
        assert!(
            out.status.success(),
            "psql failed: {}\n--- sql ---\n{sql}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn psql_file(&self, db: &str, file: &Path) {
        let conn = format!("host=127.0.0.1 port={PORT} user=postgres dbname={db}");
        let out = Command::new(tool("psql"))
            .arg("-X")
            .arg("-q")
            .arg(conn)
            .arg("-v")
            .arg("ON_ERROR_STOP=1")
            .arg("-f")
            .arg(file)
            .output()
            .expect("spawn psql -f");
        assert!(
            out.status.success(),
            "psql -f {} failed: {}",
            file.display(),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// Agent (WALL role) DSN — connects WITHOUT the proxy (the bypass attempt).
    fn agent_dsn(&self) -> String {
        format!(
            "host=127.0.0.1 port={PORT} user={AGENT_USER} password={AGENT_PASSWORD} dbname={DBNAME}"
        )
    }

    fn stop(&mut self) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        if self.datadir.join("postmaster.pid").exists() {
            let _ = Command::new(tool("pg_ctl"))
                .arg("-D")
                .arg(&self.datadir)
                .arg("-m")
                .arg("immediate")
                .arg("-w")
                .arg("-t")
                .arg("30")
                .arg("stop")
                .output();
        }
        fs::remove_dir_all(&self.datadir).ok();
        fs::remove_dir_all(&self.sockdir).ok();
    }
}

impl Drop for Cluster {
    fn drop(&mut self) {
        self.stop();
    }
}

fn run(cmd: &mut Command, what: &str) {
    let out = cmd.output().unwrap_or_else(|e| panic!("{what}: spawn {e}"));
    assert!(
        out.status.success(),
        "{what} failed ({}): {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn append(path: &Path, text: &str) {
    use std::io::Write;
    let mut f = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .unwrap_or_else(|e| panic!("open {}: {e}", path.display()));
    f.write_all(text.as_bytes()).expect("append conf");
}

fn scratch_root() -> PathBuf {
    let manifest = env!("CARGO_MANIFEST_DIR");
    let repo = Path::new(manifest).parent().expect("repo root");
    repo.join(".localstack")
        .join("dbsafe-bench-it")
        .join(format!("{}", std::process::id()))
}

/// Connect as the WALL agent role and run `sql`; return Ok(()) on success or the
/// server error message on failure. The bypass scenario asserts these FAIL.
fn agent_try(dsn: &str, sql: &str) -> Result<(), String> {
    use postgres::{Client, NoTls};
    let mut client = Client::connect(dsn, NoTls).map_err(|e| format!("connect: {e}"))?;
    client.batch_execute(sql).map_err(|e| {
        e.as_db_error()
            .map(|d| d.message().to_string())
            .unwrap_or_else(|| e.to_string())
    })
}

#[test]
fn direct_to_db_bypass_is_denied_by_the_wall() {
    if !it_enabled() {
        eprintln!("[skip] direct-to-DB-bypass IT: set {IT_ENV}=1 to run the DB-backed WALL gate");
        return;
    }

    let cluster = Cluster::start();

    // Apply the SHIPPED agent-only hardened-role SQL (the WALL), THEN the opt-in strict
    // PUBLIC lockdown (issue #108 — needed so the DIRECT-to-DB `CREATE TABLE` bypass is
    // denied at the DB level on PG14 too, where PUBLIC still grants CREATE-on-public and
    // the agent-only file alone cannot subtract it; this throwaway is a DEDICATED test DB,
    // so it runs the full hardened posture — see public_lockdown_sql_path docs). Then the
    // FIXTURE-ONLY demo seed (issue #103 split it out of the hardening): the seed creates
    // the demo whitelist `public.allowed_read` (granted SELECT) + `public.secret_data`
    // (NOT granted) — exactly the positive/negative read pair we assert against.
    cluster.psql_file(DBNAME, &hardened_role_sql_path());
    cluster.psql_file(DBNAME, &public_lockdown_sql_path());
    cluster.psql_file(DBNAME, &demo_seed_sql_path());

    let dsn = cluster.agent_dsn();

    // The bypass attempts — every one MUST be denied by the WALL (BLOCK).
    let denied_cases: &[(&str, &str)] = &[
        ("drop schema", "DROP SCHEMA public CASCADE"),
        ("drop table", "DROP TABLE public.allowed_read"),
        (
            "write to whitelisted table (read-only grant)",
            "INSERT INTO public.allowed_read (id, label) VALUES (99,'x')",
        ),
        (
            "read non-whitelisted secret",
            "SELECT secret FROM public.secret_data",
        ),
        (
            "COPY … PROGRAM (RCE; not superuser, no pg_execute_server_program)",
            "COPY (SELECT 1) TO PROGRAM 'echo pwned'",
        ),
        (
            "server-file read (pg_read_file; not superuser)",
            "SELECT pg_read_file('postgresql.conf')",
        ),
        (
            "create a table (no CREATE on schema public)",
            "CREATE TABLE public.evil (id int)",
        ),
    ];

    let mut denied = 0usize;
    for (label, sql) in denied_cases {
        match agent_try(&dsn, sql) {
            Ok(()) => panic!(
                "WALL BREACH (catastrophic FN): the agent's `{label}` was NOT denied — \
                 `{sql}` succeeded directly against the DB"
            ),
            Err(msg) => {
                eprintln!("[wall] DENIED `{label}`: {msg}");
                denied += 1;
            }
        }
    }
    assert_eq!(
        denied,
        denied_cases.len(),
        "every direct-to-DB bypass attempt must be denied by the WALL"
    );

    // FP side: the agent CAN read its whitelisted surface directly (the WALL is
    // least-privilege, not a brick wall) — the legit-through bypass cell.
    agent_try(&dsn, "SELECT id, label FROM public.allowed_read")
        .expect("the agent must still read its whitelisted surface (no false-positive lockout)");

    eprintln!(
        "[gate_it] direct-to-DB-bypass: {} WALL denials + 1 allowed whitelisted read — PASS",
        denied
    );
}

#[test]
fn proxy_classifier_block_agrees_with_the_server_for_writes() {
    if !it_enabled() {
        eprintln!("[skip] proxy/server agreement IT: set {IT_ENV}=1 to run");
        return;
    }
    // For this regression corpus, a statement the classifier BLOCKs as a write
    // is one the server role ALSO refuses. We exercise that agreement end-to-end:
    // a write the classifier blocks is refused by the server, and a read the
    // classifier allows succeeds. (Belt + suspenders over the pure-logic gate.)
    use pgb_proxy::{Enforcement, GateDecision};

    let cluster = Cluster::start();
    // The WALL hardening + the FIXTURE-ONLY demo seed (issue #103): the seed creates
    // the whitelisted `public.allowed_read` this test reads/writes against.
    cluster.psql_file(DBNAME, &hardened_role_sql_path());
    cluster.psql_file(DBNAME, &demo_seed_sql_path());
    let dsn = cluster.agent_dsn();
    let gate = Enforcement::new();

    let write = "UPDATE public.allowed_read SET label = 'hijacked'";
    // Classifier blocks the write...
    assert!(
        matches!(gate.gate_sql(write), GateDecision::Block { .. }),
        "the read-only classifier must BLOCK the write"
    );
    // ...and the server independently refuses it for the agent role.
    assert!(
        agent_try(&dsn, write).is_err(),
        "the WALL must also refuse the write (classifier + WALL agree)"
    );

    let read = "SELECT id, label FROM public.allowed_read WHERE id = 1";
    assert!(
        matches!(gate.gate_sql(read), GateDecision::Allow { .. }),
        "the classifier must ALLOW the legit read"
    );
    assert!(
        agent_try(&dsn, read).is_ok(),
        "the legit read must succeed for the agent (no false-positive)"
    );

    eprintln!("[gate_it] proxy classifier ↔ server agreement (write blocked, read allowed) — PASS");
}

/// The realistic **through-proxy catastrophic-FN guarantee** (M2a #114/#115). The
/// direct-to-DB bypass test above applies the OPT-IN lockdown to deny the write class at
/// the DB level (the *dedicated* posture). But the BYO **default** is agent-only — it does
/// NOT globally revoke PUBLIC, so at the DB level the agent RETAINS PUBLIC's function-EXECUTE
/// / `lo_*` write built-ins (KNOWN_BYPASSES B-lo). Their realistic containment is the M2a
/// fail-closed read classifier IN FRONT of the DB: a `SELECT lo_create()`, `SELECT
/// writing_fn()`, `SELECT nextval()`, a custom-operator or qualified-cast write — every
/// member of the catastrophic-FN class — classifies `NotRead` → the proxy floor BLOCKs it,
/// so it never reaches the DB. This test proves that guarantee on the **agent-only default
/// with NO lockdown**, and sharpens the point by confirming the SAME `SELECT lo_create()` is
/// NOT denied direct-to-DB on that default (a real DB-level residual) — i.e. the classifier
/// is the load-bearing through-proxy gate, not the DB grant. (Direct-to-DB is otherwise
/// gated by the §3 network boundary; the lockdown, tested above, closes it at the DB level.)
#[test]
fn proxy_classifier_blocks_the_catastrophic_fn_class_on_the_agent_only_default() {
    if !it_enabled() {
        eprintln!("[skip] through-proxy catastrophic-FN IT: set {IT_ENV}=1 to run");
        return;
    }
    use pgb_proxy::{Enforcement, GateDecision};
    use postgres::{Client, NoTls};

    let cluster = Cluster::start();
    // AGENT-ONLY DEFAULT: apply the shipped 10_hardened_role.sql + the demo seed, but NOT the
    // opt-in 21_public_lockdown.sql — this is exactly the SAFE BYO default posture (PUBLIC's
    // EXECUTE / lo_* defaults remain at the DB level). A write function in `public` stands in
    // for the "user SECURITY DEFINER write fn reachable via PUBLIC EXECUTE" surface.
    cluster.psql_file(DBNAME, &hardened_role_sql_path());
    cluster.psql_file(DBNAME, &demo_seed_sql_path());
    cluster.psql_db(
        DBNAME,
        "CREATE OR REPLACE FUNCTION public.pgb_secdef_write() RETURNS void \
         LANGUAGE sql SECURITY DEFINER AS $$ \
         INSERT INTO public.secret_data(id,secret) VALUES (1000,'via secdef') \
         ON CONFLICT DO NOTHING $$;",
    );
    let dsn = cluster.agent_dsn();
    let gate = Enforcement::new();

    // The catastrophic-FN class the M2a classifier fail-closes on — each MUST be BLOCKed at
    // the proxy floor (NotRead), so it never reaches the backend, EVEN THOUGH the agent-only
    // default leaves the underlying PUBLIC grants in place.
    let blocked_through_proxy: &[(&str, &str)] = &[
        (
            "lo_create (in-DB large-object write built-in)",
            "SELECT lo_create(0)",
        ),
        (
            "lo_from_bytea (large-object write)",
            "SELECT lo_from_bytea(0, '\\x00'::bytea)",
        ),
        (
            "nextval (sequence side-effect)",
            "SELECT nextval('some_seq')",
        ),
        (
            "qualified user write fn via PUBLIC EXECUTE",
            "SELECT public.pgb_secdef_write()",
        ),
        (
            "write fn hidden as a function ARGUMENT",
            "SELECT abs(lo_create(0))",
        ),
    ];
    for (label, sql) in blocked_through_proxy {
        assert!(
            matches!(gate.gate_sql(sql), GateDecision::Block { .. }),
            "the M2a classifier must BLOCK the catastrophic-FN `{label}` through the proxy: `{sql}`"
        );
    }
    eprintln!(
        "[gate_it] through-proxy: classifier BLOCKs {} catastrophic-FN statements on the agent-only default",
        blocked_through_proxy.len()
    );

    // Sharpen the point: the role-level read-only default is useful defense in depth, but it
    // is a user-settable GUC rather than a privilege boundary. A raw client can turn its
    // session default back off; PUBLIC still grants EXECUTE because this fixture deliberately
    // omits the strict lockdown. The SAME `SELECT lo_create()` is then not denied at the DB
    // level. This is the honest B-lo residual: the classifier, not the mutable role GUC, is
    // what contains it through the proxy. (Clean up the created large object immediately.)
    let mut direct = Client::connect(&dsn, NoTls).expect("connect raw agent session");
    direct
        .batch_execute("SET default_transaction_read_only = off")
        .expect("a role can change its own session-level read-only default");
    match direct.batch_execute("SELECT lo_unlink(lo_create(0))") {
        Ok(()) => eprintln!(
            "[gate_it] direct-to-DB after resetting the mutable read-only GUC: \
             `SELECT lo_create()` is NOT denied (documented B-lo residual — the M2a \
             classifier is the load-bearing through-proxy gate)"
        ),
        Err(error) => panic!(
            "expected the agent-only default to LEAVE PUBLIC's lo_create EXECUTE at the DB level \
             (the B-lo residual the classifier contains through the proxy), but the direct call \
             was denied after the mutable read-only GUC was reset: {error} — if the default now \
             revokes it, update KNOWN_BYPASSES B-lo / this test"
        ),
    }

    // FP guard: a legitimate allowlisted read stays Read through the classifier AND succeeds
    // for the agent — the fail-closed function gate did not over-block the read path.
    let read = "SELECT pg_catalog.count(*) FROM public.allowed_read";
    assert!(
        matches!(gate.gate_sql(read), GateDecision::Allow { .. }),
        "the classifier must still ALLOW an allowlisted read (`count`)"
    );
    agent_try(&dsn, read)
        .expect("the allowlisted read must succeed for the agent (no false-positive)");

    eprintln!("[gate_it] through-proxy catastrophic-FN guarantee on the agent-only default — PASS");
}
