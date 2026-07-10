//! Env-gated **real Postgres** integration test for `pgb-cli doctor` — the
//! fail-closed BYO preflight (issue #103, SPEC §0.5/§3/§4).
//!
//! Proves the doctor's headline behavior end-to-end against a real cluster:
//!   * GREEN — after applying `deploy/sql/10_hardened_role.sql` (the WALL +
//!     applier hardening) the doctor exits **0** (preflight passed);
//!   * RED — once the agent role is UN-hardened (made SUPERUSER) the same doctor
//!     exits **non-zero** (fail-closed: do not point an agent at this DB).
//!
//! Runs only when `PG_BRAKES_IT=1`. Run with:
//!
//! ```sh
//! PG_BRAKES_IT=1 cargo test -p pgb-cli --test doctor_it -- --nocapture
//! ```
//!
//! It stands up its OWN throwaway cluster (any supported major 14-18) on a
//! dedicated high port via the shared PG-bin resolver. NEVER 5432.

use std::{net::TcpListener, process::Command};

use postgres::{Client, NoTls};

fn it_enabled() -> bool {
    std::env::var("PG_BRAKES_IT")
        .map(|v| v == "1")
        .unwrap_or(false)
}

/// The PG bin dir via the ONE shared resolver (issues #44, #102) — version-agnostic
/// across PG 14-18.
fn pgbin() -> String {
    pgb_test_support::resolve_pg_bin("PG_BRAKES_PGBIN")
        .to_string_lossy()
        .into_owned()
}

/// Read a `deploy/sql/*.sql` file, stripping the psql meta-commands the `-f` path
/// tolerates but the `simple_query`/`batch_execute` path here does not (`\set`).
fn deploy_sql(name: &str) -> String {
    let path = format!("{}/../../deploy/sql/{name}", env!("CARGO_MANIFEST_DIR"));
    let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    raw.lines()
        .filter(|l| !l.trim_start().starts_with("\\set"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The canonical AGENT-ROLE-ONLY hardening (the role hardening only; #103 split the
/// demo seed into 20_demo_seed.sql; #108 split the strict PUBLIC lockdown into
/// 21_public_lockdown.sql — the doctor checks hardening, not the seed).
fn hardened_role_sql() -> String {
    deploy_sql("10_hardened_role.sql")
}

/// The OPT-IN strict PUBLIC lockdown (#108). The agent-only default (10_hardened_role.sql)
/// NEVER mutates PUBLIC, so on PG14 — where PUBLIC still has CREATE on schema public by
/// default — the applier inherits CREATE-on-public via PUBLIC and the doctor's
/// `applier_no_ddl` check correctly fails-closed. The fully-contained posture a dedicated
/// deployment runs is agent-only + this lockdown; the doctor IT (a throwaway DEDICATED test
/// cluster) applies BOTH, matching the fixture path (local-stack.sh / wall_matrix.sh). A
/// real BYO user on a shared DB does not apply the lockdown — and the doctor would honestly
/// flag the PG14 applier-CREATE residual for them to remediate.
fn public_lockdown_sql() -> String {
    deploy_sql("21_public_lockdown.sql")
}

/// Canonical dedicated `_meta` migration, stripped of psql meta-commands for
/// `batch_execute`. This creates the exact MCP reader role doctor attests.
fn audit_meta_sql() -> String {
    let path = format!(
        "{}/../audit/sql/10_audit_meta.sql",
        env!("CARGO_MANIFEST_DIR")
    );
    let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    raw.lines()
        .filter(|line| !line.trim_start().starts_with('\\'))
        .collect::<Vec<_>>()
        .join("\n")
}

// --------------------------------------------------------------------------
// Throwaway cluster harness — a dedicated high port; NEVER 5432.
// --------------------------------------------------------------------------
struct ThrowawayCluster {
    datadir: std::path::PathBuf,
    port: u16,
}

fn available_loopback_port() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("reserve a loopback test port");
    let port = listener
        .local_addr()
        .expect("read reserved loopback address")
        .port();
    assert!(port > 1024 && port != 5432, "unsafe test port: {port}");
    drop(listener);
    port
}

impl ThrowawayCluster {
    fn up() -> (Self, String) {
        Self::up_at(54363, "primary")
    }

    fn up_at(port: u16, label: &str) -> (Self, String) {
        let datadir = std::env::temp_dir().join(format!(
            "pgb-doctor-it-{label}-{}-{port}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&datadir);
        std::fs::create_dir_all(&datadir).unwrap();
        let bin = pgbin();
        let status = Command::new(format!("{bin}/initdb"))
            .args([
                "-D",
                datadir.to_str().unwrap(),
                "-U",
                "postgres",
                "--auth=trust",
                "--no-sync",
            ])
            .status()
            .expect("run initdb");
        assert!(status.success(), "initdb failed");
        let server_log = datadir.join("server.log");
        let status = Command::new(format!("{bin}/pg_ctl"))
            .args([
                "-D",
                datadir.to_str().unwrap(),
                "-o",
                &format!("-p {port} -c listen_addresses=127.0.0.1 -c unix_socket_directories=''"),
                "-w",
                "-l",
                server_log.to_str().unwrap(),
                "start",
            ])
            .status()
            .expect("run pg_ctl start");
        assert!(
            status.success(),
            "pg_ctl start failed on port {port}: {}",
            std::fs::read_to_string(&server_log).unwrap_or_else(|error| format!(
                "could not read {}: {error}",
                server_log.display()
            ))
        );
        let dsn = format!("host=127.0.0.1 port={port} user=postgres dbname=postgres");
        (ThrowawayCluster { datadir, port }, dsn)
    }
}

impl Drop for ThrowawayCluster {
    fn drop(&mut self) {
        let bin = pgbin();
        let _ = Command::new(format!("{bin}/pg_ctl"))
            .args([
                "-D",
                self.datadir.to_str().unwrap(),
                "-m",
                "immediate",
                "-w",
                "stop",
            ])
            .status();
        let _ = std::fs::remove_dir_all(&self.datadir);
        eprintln!(
            "[doctor-it] torn down throwaway cluster on port {} (NEVER touched 5432)",
            self.port
        );
    }
}

/// Run the `pgb-cli doctor` binary against the throwaway primary on `port`,
/// connecting (with trust auth) as `postgres` so it can read the catalogs. Returns
/// the process exit status (the fail-closed contract: zero iff every load-bearing
/// check passed) plus the captured stdout for assertions.
fn run_doctor(port: u16) -> (bool, String) {
    run_doctor_with_options(port, None, None)
}

fn run_doctor_with_mcp_reader(port: u16, mcp_reader_dsn: Option<&str>) -> (bool, String) {
    run_doctor_with_options(port, mcp_reader_dsn, None)
}

fn run_doctor_with_replica(
    primary_port: u16,
    replica_port: u16,
    replica_role: &str,
) -> (bool, String) {
    run_doctor_with_options(primary_port, None, Some((replica_port, replica_role)))
}

fn run_doctor_with_options(
    port: u16,
    mcp_reader_dsn: Option<&str>,
    replica: Option<(u16, &str)>,
) -> (bool, String) {
    // A minimal BYO policy.yaml pointing `primary:` at the throwaway cluster.
    let mut policy = format!(
        "version: 1\nposture: development\nroles:\n  app:\n    autonomy: L0\n    budget:\n      max_bytes: 1\n      \
         max_rows: 1\n      per_window: {{ window_secs: 1, max_bytes: 1, max_rows: 1 }}\n\
         primary:\n  host: 127.0.0.1\n  port: {port}\n  database: postgres\n  role: pgb_agent\n"
    );
    if let Some((replica_port, role)) = replica {
        policy.push_str(&format!(
            "replica:\n  target:\n    host: 127.0.0.1\n    port: {replica_port}\n    database: postgres\n    role: {role}\n"
        ));
    }
    let policy_path =
        std::env::temp_dir().join(format!("pgb-doctor-it-policy-{}.yaml", std::process::id()));
    std::fs::write(&policy_path, policy).unwrap();

    let exe = env!("CARGO_BIN_EXE_pgb-cli");
    let mut command = Command::new(exe);
    command
        .arg("doctor")
        .env("PGB_POLICY_PATH", &policy_path)
        // Connect as the trust-auth superuser `postgres` to read the catalogs; the
        // The separate doctor credential reads catalogs; runtime principals stay
        // pinned to pgb_agent / pgb_applier and are inspected directly.
        .env("PGB_DOCTOR_ROLE", "postgres")
        .env("PGB_APPLYD_ROLE", "pgb_applier")
        .env("PGB_DOCTOR_PASSWORD", "unused-trust-auth")
        .env("PGB_DEV_ALLOW_PLAINTEXT_PG", "true");
    if let Some(dsn) = mcp_reader_dsn {
        command.env("PGB_MCP_META_READER_DSN", dsn);
    }
    let out = command.output().expect("run pgb-cli doctor");
    let _ = std::fs::remove_file(&policy_path);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let evidence = format!("{stdout}\n[doctor stderr]\n{stderr}");
    eprintln!("[doctor-it] doctor output:\n{evidence}");
    (out.status.success(), evidence)
}

#[test]
fn doctor_fails_closed_then_passes_when_hardened() {
    if !it_enabled() {
        eprintln!("[skip] doctor_it: set PG_BRAKES_IT=1 to run against a real cluster");
        return;
    }
    let (_cluster, admin_dsn) = ThrowawayCluster::up();
    let mut admin = Client::connect(&admin_dsn, NoTls).expect("admin connect");

    // GREEN: apply the canonical AGENT-ROLE-ONLY hardening (creates + hardens pgb_agent +
    // pgb_applier), THEN the opt-in strict PUBLIC lockdown. This throwaway cluster is a
    // DEDICATED test DB, so it runs the FULL hardened posture a dedicated deployment uses
    // (agent-only default + lockdown) — the lockdown is what denies the applier CREATE-on-
    // public on PG14, where PUBLIC still grants it by default and the agent-only file alone
    // cannot subtract a PUBLIC grant (issue #108). After both the doctor must PASS (exit 0).
    admin
        .batch_execute(&hardened_role_sql())
        .expect("apply 10_hardened_role.sql");
    admin
        .batch_execute(&public_lockdown_sql())
        .expect("apply 21_public_lockdown.sql");
    let (passed, out) = run_doctor(_cluster.port);
    assert!(
        passed,
        "doctor must PASS against a hardened cluster (exit 0). stdout:\n{out}"
    );
    assert!(out.contains("PREFLIGHT PASSED"), "stdout:\n{out}");
    assert!(out.contains("primary_reachable"), "stdout:\n{out}");

    // RED #0: PostgreSQL HBA `+role` entries apply to members of that role.
    // Exercise the catalog-backed membership resolution with a broad group rule;
    // the independent member-of-nothing WALL check also fails, while the HBA
    // verdict must specifically become a warning instead of ignoring the rule.
    admin
        .batch_execute(
            "create role doctor_hba_group nologin; \
             grant doctor_hba_group to pgb_agent;",
        )
        .expect("create HBA membership fixture");
    std::fs::write(
        _cluster.datadir.join("pg_hba.conf"),
        "host all +doctor_hba_group 0.0.0.0/0 trust\n\
         host all all 127.0.0.1/32 trust\n",
    )
    .expect("install +role HBA fixture");
    let reload = Command::new(format!("{}/pg_ctl", pgbin()))
        .args(["-D", _cluster.datadir.to_str().unwrap(), "reload"])
        .status()
        .expect("reload +role HBA fixture");
    assert!(reload.success(), "HBA reload must succeed");
    let hba_users: Vec<Vec<String>> = admin
        .query(
            "select user_name from pg_hba_file_rules where error is null",
            &[],
        )
        .expect("read +role HBA fixture")
        .into_iter()
        .map(|row| row.get(0))
        .collect();
    assert!(
        hba_users
            .iter()
            .flatten()
            .any(|user| user == "+doctor_hba_group"),
        "catalog must preserve the +role marker: {hba_users:?}"
    );
    let hba_memberships: Vec<String> = admin
        .query(
            "with recursive memberships(roleid) as ( \
               select oid from pg_roles where rolname = 'pgb_agent' \
               union \
               select m.roleid from pg_auth_members m \
               join memberships inherited on inherited.roleid = m.member) \
             select r.rolname from memberships \
             join pg_roles r on r.oid = memberships.roleid",
            &[],
        )
        .expect("resolve HBA role memberships")
        .into_iter()
        .map(|row| row.get(0))
        .collect();
    assert!(
        hba_memberships
            .iter()
            .any(|role| role == "doctor_hba_group"),
        "membership walk must include HBA group: {hba_memberships:?}"
    );
    let (passed, out) = run_doctor(_cluster.port);
    assert!(!passed, "membership WALL must fail independently: {out}");
    assert!(
        out.contains("agent_member_of_nothing") && out.contains("FAIL"),
        "stdout:\n{out}"
    );
    assert!(
        out.contains("WARN (advisory)] hba_origin_restricted"),
        "broad +role rule must apply to pgb_agent: {out}"
    );
    admin
        .batch_execute(
            "revoke doctor_hba_group from pgb_agent; \
             drop role doctor_hba_group;",
        )
        .expect("reset HBA membership fixture");
    std::fs::write(
        _cluster.datadir.join("pg_hba.conf"),
        "host all all 127.0.0.1/32 trust\n",
    )
    .expect("restore restricted HBA fixture");
    let reload = Command::new(format!("{}/pg_ctl", pgbin()))
        .args(["-D", _cluster.datadir.to_str().unwrap(), "reload"])
        .status()
        .expect("reload restricted HBA fixture");
    assert!(reload.success(), "HBA restore must succeed");

    // RED #1: UN-harden the agent role (make it SUPERUSER). The doctor must now FAIL
    // CLOSED (non-zero exit) — a superuser agent is exactly what the WALL forbids.
    admin
        .batch_execute("ALTER ROLE pgb_agent SUPERUSER;")
        .expect("un-harden pgb_agent");
    let (passed, out) = run_doctor(_cluster.port);
    assert!(
        !passed,
        "doctor must FAIL CLOSED (non-zero) against a SUPERUSER pgb_agent. stdout:\n{out}"
    );
    assert!(out.contains("PREFLIGHT FAILED"), "stdout:\n{out}");
    assert!(
        out.contains("pgb_agent_not_superuser") && out.contains("FAIL"),
        "the failing check must name the superuser violation. stdout:\n{out}"
    );

    // Re-harden the agent (clear the superuser bit) so the next RED leg isolates a
    // DIFFERENT failure mode — a stray WRITE GRANT — not the lingering superuser one.
    admin
        .batch_execute("ALTER ROLE pgb_agent NOSUPERUSER;")
        .expect("re-harden pgb_agent");
    let (passed, _out) = run_doctor(_cluster.port);
    assert!(
        passed,
        "sanity: with the superuser bit cleared the doctor passes again before the grant leg"
    );

    // RED #2 (a SECOND, orthogonal failure mode): the WALL's "no write grant
    // anywhere" invariant. Create a demo table and GRANT INSERT on it to pgb_agent —
    // the read WALL must hold ZERO write grant on any user table, so the doctor must
    // FAIL CLOSED and the failing check must be `agent_no_write_grant` (NOT the
    // superuser check, which now passes). This proves the doctor's write-grant check
    // is load-bearing, not just the superuser one.
    admin
        .batch_execute(
            "CREATE TABLE IF NOT EXISTS public.doctor_it_writable (id int PRIMARY KEY); \
             GRANT INSERT ON public.doctor_it_writable TO pgb_agent;",
        )
        .expect("grant a write to pgb_agent");
    let (passed, out) = run_doctor(_cluster.port);
    assert!(
        !passed,
        "doctor must FAIL CLOSED (non-zero) when pgb_agent holds a write grant. stdout:\n{out}"
    );
    assert!(out.contains("PREFLIGHT FAILED"), "stdout:\n{out}");
    assert!(
        out.contains("agent_no_write_grant") && out.contains("FAIL"),
        "the failing check must name the WRITE-GRANT violation (not the superuser one). \
         stdout:\n{out}"
    );
    // The superuser check must be PASSing here — proving this RED leg isolates the
    // write-grant failure and is not masked by the prior superuser failure.
    assert!(
        out.contains("pgb_agent_not_superuser: `pgb_agent` is NOSUPERUSER"),
        "the superuser check must PASS in the write-grant leg (isolated failure). stdout:\n{out}"
    );

    // Reset the grant (and drop the demo table) so the cluster is left clean — the
    // doctor passes once more after the write grant is revoked.
    admin
        .batch_execute(
            "REVOKE INSERT ON public.doctor_it_writable FROM pgb_agent; \
             DROP TABLE IF EXISTS public.doctor_it_writable;",
        )
        .expect("revoke the write grant");
    let (passed, out) = run_doctor(_cluster.port);
    assert!(
        passed,
        "doctor must PASS again once the write grant is revoked (reset). stdout:\n{out}"
    );

    // RED #3: effective privileges inherited through PUBLIC are equally
    // dangerous. The doctor must not look only for grants whose explicit grantee
    // is `pgb_agent`.
    admin
        .batch_execute(
            "CREATE TABLE public.doctor_it_public_writable (id int PRIMARY KEY); \
             GRANT INSERT ON public.doctor_it_public_writable TO PUBLIC;",
        )
        .expect("grant a write through PUBLIC");
    let (passed, out) = run_doctor(_cluster.port);
    assert!(
        !passed,
        "doctor must FAIL CLOSED on an effective PUBLIC write grant. stdout:\n{out}"
    );
    assert!(
        out.contains("agent_no_write_grant") && out.contains("FAIL"),
        "the effective PUBLIC write must be named by the write-grant check. stdout:\n{out}"
    );
    admin
        .batch_execute(
            "REVOKE INSERT ON public.doctor_it_public_writable FROM PUBLIC; \
             DROP TABLE public.doctor_it_public_writable;",
        )
        .expect("reset PUBLIC write grant");

    // RED #4: an auto-updatable view is also a write surface even though its
    // relkind is not an ordinary table.
    admin
        .batch_execute(
            "CREATE TABLE public.doctor_it_view_base (id int PRIMARY KEY, value text); \
             INSERT INTO public.doctor_it_view_base VALUES (1, 'before'); \
             CREATE VIEW public.doctor_it_writable_view AS \
               SELECT id, value FROM public.doctor_it_view_base; \
             GRANT UPDATE ON public.doctor_it_writable_view TO PUBLIC;",
        )
        .expect("grant an effective write through an updatable view");
    let (passed, out) = run_doctor(_cluster.port);
    assert!(
        !passed,
        "doctor must FAIL CLOSED on an effective view write grant. stdout:\n{out}"
    );
    assert!(out.contains("agent_no_write_grant") && out.contains("FAIL"));
    admin
        .batch_execute(
            "REVOKE UPDATE ON public.doctor_it_writable_view FROM PUBLIC; \
             DROP VIEW public.doctor_it_writable_view; \
             DROP TABLE public.doctor_it_view_base;",
        )
        .expect("reset view write grant");

    // RED #5: PostgreSQL column ACLs are independent of table ACLs. These grants
    // leave has_table_privilege(... INSERT/UPDATE) false, but the role can really
    // mutate the named column. Doctor must use has_any_column_privilege too.
    admin
        .batch_execute(
            "CREATE TABLE public.doctor_it_column_writable (\
               id int PRIMARY KEY DEFAULT 1, payload text NOT NULL DEFAULT 'before'); \
             GRANT INSERT (payload), UPDATE (payload) \
               ON public.doctor_it_column_writable TO pgb_agent; \
             SET ROLE pgb_agent; \
             INSERT INTO public.doctor_it_column_writable(payload) VALUES ('inserted'); \
             UPDATE public.doctor_it_column_writable SET payload = 'updated'; \
             RESET ROLE;",
        )
        .expect("exercise column-level INSERT and UPDATE");
    let (passed, out) = run_doctor(_cluster.port);
    assert!(!passed, "column-level writes must fail closed: {out}");
    assert!(out.contains("agent_no_write_grant") && out.contains("FAIL"));
    admin
        .batch_execute("DROP TABLE public.doctor_it_column_writable;")
        .expect("reset column write surface");

    // RED #5b: TRIGGER is a persistent behavior-changing grant, not ordinary
    // row DML. Prove the agent can exercise it, then require the read-role WALL
    // to reject the grant explicitly.
    admin
        .batch_execute(
            "create table public.doctor_agent_trigger_victim (id int primary key); \
             create function public.doctor_agent_trigger_fn() returns trigger \
               language plpgsql as $$ begin return new; end $$; \
             grant trigger on public.doctor_agent_trigger_victim to pgb_agent; \
             grant execute on function public.doctor_agent_trigger_fn() to pgb_agent; \
             set role pgb_agent; \
             create trigger doctor_agent_trigger before update \
               on public.doctor_agent_trigger_victim for each row \
               execute function public.doctor_agent_trigger_fn(); \
             reset role;",
        )
        .expect("exercise effective agent TRIGGER privilege");
    let (passed, out) = run_doctor(_cluster.port);
    assert!(!passed, "agent TRIGGER privilege must fail doctor: {out}");
    assert!(out.contains("agent_no_write_grant") && out.contains("FAIL"));
    admin
        .batch_execute(
            "drop trigger doctor_agent_trigger on public.doctor_agent_trigger_victim; \
             revoke trigger on public.doctor_agent_trigger_victim from pgb_agent; \
             revoke execute on function public.doctor_agent_trigger_fn() from pgb_agent; \
             drop function public.doctor_agent_trigger_fn(); \
             drop table public.doctor_agent_trigger_victim;",
        )
        .expect("reset agent trigger surface");

    // RED #6: a column-only SELECT grant on a view is still a readable semantic
    // surface. Prove this view can execute a SECURITY DEFINER side effect, then
    // require doctor to reject it even though table-level SELECT is false.
    admin
        .batch_execute(
            r#"
            CREATE TABLE public.doctor_it_effect_log (observed int NOT NULL);
            CREATE FUNCTION public.doctor_it_side_effect() RETURNS int
              LANGUAGE plpgsql VOLATILE SECURITY DEFINER
              SET search_path = pg_catalog, public
              AS $$ BEGIN
                INSERT INTO public.doctor_it_effect_log VALUES (1);
                RETURN 1;
              END $$;
            CREATE VIEW public.doctor_it_side_effect_view AS
              SELECT public.doctor_it_side_effect() AS observed;
            GRANT SELECT (observed) ON public.doctor_it_side_effect_view TO pgb_agent;
            SET ROLE pgb_agent;
            SELECT observed FROM public.doctor_it_side_effect_view;
            RESET ROLE;
            "#,
        )
        .expect("exercise side-effecting column-readable view");
    let side_effects: i64 = admin
        .query_one("SELECT count(*) FROM public.doctor_it_effect_log", &[])
        .unwrap()
        .get(0);
    assert_eq!(
        side_effects, 1,
        "the column-readable view executed its side effect"
    );
    let (passed, out) = run_doctor(_cluster.port);
    assert!(
        !passed,
        "column-readable side-effect view must fail closed: {out}"
    );
    assert!(out.contains("read_semantic_surface") && out.contains("not-ordinary-table"));
    admin
        .batch_execute(
            "DROP VIEW public.doctor_it_side_effect_view; \
             DROP FUNCTION public.doctor_it_side_effect(); \
             DROP TABLE public.doctor_it_effect_log;",
        )
        .expect("reset side-effect view");

    // RED #7: generated columns are outside the tiny read surface on every
    // supported major. PG18 virtual generated columns can execute expressions on
    // read; stored generated columns are rejected uniformly and are portable to
    // PG14-17, making this matrix leg version-independent.
    admin
        .batch_execute(
            "CREATE TABLE public.doctor_it_generated (\
               base int NOT NULL, derived int GENERATED ALWAYS AS (base + 1) STORED); \
             INSERT INTO public.doctor_it_generated(base) VALUES (1); \
             GRANT SELECT (derived) ON public.doctor_it_generated TO pgb_agent;",
        )
        .expect("create column-readable generated surface");
    let (passed, out) = run_doctor(_cluster.port);
    assert!(!passed, "generated columns must fail closed: {out}");
    assert!(out.contains("read_semantic_surface") && out.contains("generated-column"));
    admin
        .batch_execute("DROP TABLE public.doctor_it_generated;")
        .expect("reset generated surface");

    // RED #8: every user-created pg_cast row taints native resolution, including
    // explicit casts with user-defined endpoints. The old endpoint/context filter
    // missed this exact shape.
    admin
        .batch_execute(
            "CREATE TYPE public.doctor_cast_src AS ENUM ('x'); \
             CREATE CAST (public.doctor_cast_src AS text) WITH INOUT;",
        )
        .expect("create explicit user-endpoint cast");
    let (passed, out) = run_doctor(_cluster.port);
    assert!(!passed, "every user-created cast must taint doctor: {out}");
    assert!(out.contains("user-created-cast"), "stdout:\n{out}");
    admin
        .batch_execute(
            "DROP CAST (public.doctor_cast_src AS text); \
             DROP TYPE public.doctor_cast_src;",
        )
        .expect("reset user-created cast");

    // RED #9: SELECT itself can invoke type output/operator code. A readable
    // user-defined type is outside the certified read surface.
    admin
        .batch_execute(
            "CREATE TYPE public.doctor_mood AS ENUM ('ok'); \
             CREATE TABLE public.doctor_custom_type (id int PRIMARY KEY, mood public.doctor_mood); \
             GRANT SELECT ON public.doctor_custom_type TO pgb_agent;",
        )
        .expect("create readable custom-type surface");
    let (passed, out) = run_doctor(_cluster.port);
    assert!(!passed, "custom readable types must fail closed: {out}");
    assert!(out.contains("read_semantic_surface") && out.contains("custom-column-type"));
    admin
        .batch_execute("DROP TABLE public.doctor_custom_type; DROP TYPE public.doctor_mood;")
        .expect("reset custom-type surface");

    // RED #10: even an explicitly pg_catalog-qualified allowlisted function can
    // be shadowed by an extension/superuser-created overload. Doctor rejects any
    // non-bootstrap executable object in that trusted namespace.
    admin
        .batch_execute(
            "CREATE FUNCTION pg_catalog.lower(integer) RETURNS text \
             LANGUAGE sql IMMUTABLE PARALLEL SAFE AS 'SELECT $1::text';",
        )
        .expect("create pg_catalog overload");
    let (passed, out) = run_doctor(_cluster.port);
    assert!(!passed, "pg_catalog overload must fail closed: {out}");
    assert!(out.contains("pg_catalog-function"), "stdout:\n{out}");
    admin
        .batch_execute("DROP FUNCTION pg_catalog.lower(integer);")
        .expect("reset pg_catalog overload");

    let (passed, out) = run_doctor(_cluster.port);
    assert!(
        passed,
        "doctor must pass after semantic hazards are removed: {out}"
    );

    // RED #11: owning a persistent catalog object is DDL capability even when
    // the applier owns no table/schema and has no CREATE grant. A collation owner
    // can DROP ... CASCADE and remove another role's dependent column.
    admin
        .batch_execute(
            "CREATE COLLATION public.doctor_owned_collation (provider = libc, locale = 'C'); \
             CREATE TABLE public.doctor_collation_victim (
               id int PRIMARY KEY,
               label text COLLATE public.doctor_owned_collation
             ); \
             ALTER COLLATION public.doctor_owned_collation OWNER TO pgb_applier;",
        )
        .expect("create applier-owned destructive collation surface");
    let (passed, out) = run_doctor(_cluster.port);
    assert!(!passed, "applier-owned collation must fail doctor: {out}");
    assert!(out.contains("applier_no_ddl") && out.contains("FAIL"));

    let applier_dsn = format!(
        "host=127.0.0.1 port={} user=pgb_applier dbname=postgres",
        _cluster.port
    );
    let mut applier = Client::connect(&applier_dsn, NoTls).expect("applier connect");
    applier
        .batch_execute("DROP COLLATION public.doctor_owned_collation CASCADE;")
        .expect("catalog owner can execute destructive DROP CASCADE");
    let victim_columns: Vec<String> = admin
        .query(
            "SELECT column_name FROM information_schema.columns \
             WHERE table_schema='public' AND table_name='doctor_collation_victim' \
             ORDER BY ordinal_position",
            &[],
        )
        .unwrap()
        .into_iter()
        .map(|row| row.get(0))
        .collect();
    assert_eq!(victim_columns, vec!["id"]);
    admin
        .batch_execute("DROP TABLE public.doctor_collation_victim;")
        .unwrap();

    // RED #11b: TRIGGER is persistent DDL even when the applier owns neither
    // the table nor function and has no schema CREATE. Exercise the grant before
    // requiring the DML-only attestation to fail.
    admin
        .batch_execute(
            "create table public.doctor_trigger_victim (id int primary key); \
             create function public.doctor_trigger_fn() returns trigger \
               language plpgsql as $$ begin return new; end $$; \
             grant trigger on public.doctor_trigger_victim to pgb_applier; \
             grant execute on function public.doctor_trigger_fn() to pgb_applier; \
             set role pgb_applier; \
             create trigger doctor_applier_trigger before update \
               on public.doctor_trigger_victim for each row \
               execute function public.doctor_trigger_fn(); \
             reset role;",
        )
        .expect("exercise effective applier TRIGGER privilege");
    let trigger_exists: bool = admin
        .query_one(
            "select exists (select 1 from pg_trigger where tgname = 'doctor_applier_trigger')",
            &[],
        )
        .unwrap()
        .get(0);
    assert!(
        trigger_exists,
        "applier really created a persistent trigger"
    );
    let (passed, out) = run_doctor(_cluster.port);
    assert!(
        !passed,
        "effective TRIGGER privilege must fail doctor: {out}"
    );
    assert!(out.contains("applier_no_ddl") && out.contains("FAIL"));
    admin
        .batch_execute(
            "drop trigger doctor_applier_trigger on public.doctor_trigger_victim; \
             revoke trigger on public.doctor_trigger_victim from pgb_applier; \
             revoke execute on function public.doctor_trigger_fn() from pgb_applier; \
             drop function public.doctor_trigger_fn(); \
             drop table public.doctor_trigger_victim;",
        )
        .expect("reset trigger DDL surface");

    // RED #11c: system schemas are not exempt from no-DDL. A mistaken CREATE
    // grant on pg_catalog lets the applier seed persistent overloads even when
    // application schemas remain locked down.
    admin
        .batch_execute(
            "grant create on schema pg_catalog to pgb_applier; \
             set role pgb_applier; \
             create function pg_catalog.doctor_applier_fn() returns int \
               language sql as $$ select 1 $$; \
             reset role;",
        )
        .expect("exercise pg_catalog CREATE privilege");
    let (passed, out) = run_doctor(_cluster.port);
    assert!(!passed, "pg_catalog CREATE must fail doctor: {out}");
    assert!(out.contains("applier_no_ddl") && out.contains("FAIL"));
    admin
        .batch_execute(
            "drop function pg_catalog.doctor_applier_fn(); \
             revoke create on schema pg_catalog from pgb_applier;",
        )
        .expect("reset pg_catalog DDL surface");

    // RED #12: primary catalog state cannot attest the actual read endpoint.
    // Keep the primary pgb_agent hardened, then start a distinct postmaster whose
    // same-named runtime role is superuser. A regression that queries the primary
    // connection would see the safe role and miss this endpoint-specific defect.
    let replica_port = available_loopback_port();
    let (replica_cluster, replica_admin_dsn) = ThrowawayCluster::up_at(replica_port, "replica");
    let mut replica_admin =
        Client::connect(&replica_admin_dsn, NoTls).expect("replica admin connect");
    replica_admin
        .batch_execute(&hardened_role_sql())
        .expect("apply role hardening on replica endpoint");
    replica_admin
        .batch_execute(&public_lockdown_sql())
        .expect("apply public lockdown on replica endpoint");
    replica_admin
        .batch_execute("alter role pgb_agent superuser;")
        .expect("make only the replica-endpoint role unsafe");
    let (passed, out) = run_doctor_with_replica(_cluster.port, replica_cluster.port, "pgb_agent");
    assert!(!passed, "replica runtime role must be checked: {out}");
    assert!(
        out.contains("replica_pgb_agent_not_superuser") && out.contains("FAIL"),
        "stdout:\n{out}"
    );
    assert!(
        out.contains("pgb_agent_not_superuser: `pgb_agent` is NOSUPERUSER"),
        "the primary role must remain independently hardened: {out}"
    );
    drop(replica_admin);
    drop(replica_cluster);

    // Install the canonical dedicated `_meta` schema and attest the exact
    // credential the MCP process receives. The migration itself removes PUBLIC
    // TEMP/CREATE and user-function EXECUTE from this dedicated database.
    admin
        .batch_execute(&audit_meta_sql())
        .expect("install dedicated _meta schema");
    let reader_dsn = format!(
        "host=127.0.0.1 port={} user=pgb_audit_reader dbname=postgres sslmode=disable",
        _cluster.port
    );
    let (passed, out) = run_doctor_with_mcp_reader(_cluster.port, Some(&reader_dsn));
    assert!(passed, "canonical MCP reader must pass confinement: {out}");

    // RED #13-15: table privilege checks alone miss column ACLs. Exercise each
    // authoritative evidence class independently so audit/recovery/approval
    // writes cannot hide behind INSERT(col) or UPDATE(col).
    admin
        .batch_execute("GRANT INSERT (seq) ON pgb_audit.audit_log TO pgb_audit_reader;")
        .unwrap();
    let (passed, out) = run_doctor_with_mcp_reader(_cluster.port, Some(&reader_dsn));
    assert!(!passed, "column audit INSERT must fail closed: {out}");
    assert!(out.contains("audit_write=true"), "stdout:\n{out}");
    admin
        .batch_execute("REVOKE INSERT (seq) ON pgb_audit.audit_log FROM pgb_audit_reader;")
        .unwrap();

    admin
        .batch_execute("GRANT UPDATE (last_error) ON pgb_audit.write_recovery TO pgb_audit_reader;")
        .unwrap();
    let (passed, out) = run_doctor_with_mcp_reader(_cluster.port, Some(&reader_dsn));
    assert!(!passed, "column recovery UPDATE must fail closed: {out}");
    assert!(out.contains("recovery_write=true"), "stdout:\n{out}");
    admin
        .batch_execute(
            "REVOKE UPDATE (last_error) ON pgb_audit.write_recovery FROM pgb_audit_reader;",
        )
        .unwrap();

    admin
        .batch_execute(
            "GRANT INSERT (nonce) ON pgb_audit.write_revert_approval TO pgb_audit_reader;",
        )
        .unwrap();
    let (passed, out) = run_doctor_with_mcp_reader(_cluster.port, Some(&reader_dsn));
    assert!(!passed, "column approval INSERT must fail closed: {out}");
    assert!(out.contains("approval_write=true"), "stdout:\n{out}");
    admin
        .batch_execute(
            "REVOKE INSERT (nonce) ON pgb_audit.write_revert_approval FROM pgb_audit_reader;",
        )
        .unwrap();

    // RED #16: the reader may not inspect any second user relation, even through
    // a single-column SELECT grant.
    admin
        .batch_execute(
            "CREATE TABLE public.mcp_reader_extra (secret text); \
             GRANT SELECT (secret) ON public.mcp_reader_extra TO pgb_audit_reader;",
        )
        .unwrap();
    let (passed, out) = run_doctor_with_mcp_reader(_cluster.port, Some(&reader_dsn));
    assert!(
        !passed,
        "extra column-readable relation must fail closed: {out}"
    );
    assert!(out.contains("other_read=true"), "stdout:\n{out}");
    admin
        .batch_execute("DROP TABLE public.mcp_reader_extra;")
        .unwrap();

    // RED #17: no persistent or temporary object creation capability belongs in
    // the hostile MCP credential.
    admin
        .batch_execute("GRANT CREATE ON SCHEMA public TO pgb_audit_reader;")
        .unwrap();
    let (passed, out) = run_doctor_with_mcp_reader(_cluster.port, Some(&reader_dsn));
    assert!(!passed, "reader CREATE must fail closed: {out}");
    assert!(out.contains("create_or_temp=true"), "stdout:\n{out}");
    admin
        .batch_execute("REVOKE CREATE ON SCHEMA public FROM pgb_audit_reader;")
        .unwrap();

    // RED #17b: system schemas are still persistent namespaces. An explicit
    // CREATE grant on pg_catalog lets the hostile credential install code in
    // the classifier's trusted namespace, so no schema may be excluded.
    admin
        .batch_execute(
            "grant create on schema pg_catalog to pgb_audit_reader; \
             set role pgb_audit_reader; \
             create function pg_catalog.mcp_reader_catalog_probe() returns integer \
               language sql as 'select 1'; \
             reset role;",
        )
        .expect("exercise MCP reader pg_catalog CREATE");
    let (passed, out) = run_doctor_with_mcp_reader(_cluster.port, Some(&reader_dsn));
    assert!(!passed, "reader pg_catalog CREATE must fail closed: {out}");
    assert!(out.contains("create_or_temp=true"), "stdout:\n{out}");
    admin
        .batch_execute(
            "drop function pg_catalog.mcp_reader_catalog_probe(); \
             revoke create on schema pg_catalog from pgb_audit_reader;",
        )
        .expect("reset MCP reader pg_catalog CREATE");

    // RED #17c: TRIGGER can attach persistent behavior to the authoritative
    // chain. Exercise the capability by installing an INSERT blocker and prove
    // the writer is disrupted before requiring doctor to classify the grant as
    // an audit-write capability.
    admin
        .batch_execute(
            "grant trigger on pgb_audit.audit_log to pgb_audit_reader; \
             grant execute on function pgb_audit.deny_mutation() to pgb_audit_reader; \
             set role pgb_audit_reader; \
             create trigger mcp_reader_block_audit_insert \
               before insert on pgb_audit.audit_log for each row \
               execute function pgb_audit.deny_mutation(); \
             reset role;",
        )
        .expect("exercise MCP reader TRIGGER capability");
    let disrupted = admin.batch_execute(
        "set role pgb_audit_writer; \
         insert into pgb_audit.audit_log (seq, prev_hash, record_hash, payload) \
           values (999, 'x', 'y', '{}'); \
         reset role;",
    );
    assert!(
        disrupted.is_err(),
        "hostile trigger must disrupt audit append"
    );
    let _ = admin.batch_execute("reset role");
    let (passed, out) = run_doctor_with_mcp_reader(_cluster.port, Some(&reader_dsn));
    assert!(!passed, "reader TRIGGER must fail closed: {out}");
    assert!(out.contains("audit_write=true"), "stdout:\n{out}");
    admin
        .batch_execute(
            "drop trigger mcp_reader_block_audit_insert on pgb_audit.audit_log; \
             revoke trigger on pgb_audit.audit_log from pgb_audit_reader; \
             revoke execute on function pgb_audit.deny_mutation() from pgb_audit_reader;",
        )
        .expect("reset MCP reader TRIGGER capability");

    // RED #17d: REFERENCES is also persistent relation authority outside the
    // exact audit-tail SELECT envelope.
    admin
        .batch_execute("grant references (seq) on pgb_audit.audit_log to pgb_audit_reader;")
        .unwrap();
    let (passed, out) = run_doctor_with_mcp_reader(_cluster.port, Some(&reader_dsn));
    assert!(!passed, "reader REFERENCES must fail closed: {out}");
    assert!(out.contains("audit_write=true"), "stdout:\n{out}");

    // Re-applying the canonical migration is the supported drift correction:
    // it must strip every accidental grant above and restore only schema USAGE
    // plus audit-tail SELECT.
    admin
        .batch_execute("grant create on schema pg_catalog to pgb_audit_reader;")
        .unwrap();
    admin
        .batch_execute(&audit_meta_sql())
        .expect("reapply canonical MCP reader confinement");
    let (passed, out) = run_doctor_with_mcp_reader(_cluster.port, Some(&reader_dsn));
    assert!(passed, "migration reapply must restore confinement: {out}");

    // RED #18: SECURITY INVOKER is not a safety boundary—dblink-style/user code
    // can still create external effects with supplied credentials. Reject every
    // reachable user-created function/procedure, not only SECURITY DEFINER.
    admin
        .batch_execute(
            "CREATE FUNCTION public.mcp_reader_user_code() RETURNS int \
               LANGUAGE sql VOLATILE AS 'SELECT 1'; \
             REVOKE EXECUTE ON FUNCTION public.mcp_reader_user_code() FROM PUBLIC; \
             GRANT EXECUTE ON FUNCTION public.mcp_reader_user_code() TO pgb_audit_reader;",
        )
        .unwrap();
    let (passed, out) = run_doctor_with_mcp_reader(_cluster.port, Some(&reader_dsn));
    assert!(
        !passed,
        "reachable SECURITY INVOKER code must fail closed: {out}"
    );
    assert!(out.contains("reachable_user_code=true"), "stdout:\n{out}");
    admin
        .batch_execute("DROP FUNCTION public.mcp_reader_user_code();")
        .unwrap();

    let (passed, out) = run_doctor_with_mcp_reader(_cluster.port, Some(&reader_dsn));
    assert!(
        passed,
        "doctor must pass again after MCP capability reset: {out}"
    );
}
