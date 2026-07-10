//! pg_brakes warden binary (SPEC §3 layer 2, §4, §10.9) — a **running, audited**
//! out-of-band watchdog.
//!
//! The warden runs out-of-band from the inline proxy: it polls
//! `pg_stat_activity` / `pg_replication_slots` / replication lag on a
//! [`SystemClock`](pgb_core::SystemClock) cadence (poll 1–5s, SPEC §4), terminates
//! sessions selected by the dedicated agent-role/application predicate, evaluates
//! its local breaker model, and attempts to append resulting action records
//! (`WARDEN_TERMINATE` / `BREAKER_TRIP` / `SLOT_ALARM`) to the shared `_meta` hash
//! chain. Correct target/role isolation is a deployment prerequisite. The proxy
//! does not consume breaker state, so a trip does not shed new traffic.
//!
//! The decision logic lives in the `pgb_warden` library—targeting, slot/WAL
//! alarms, and local breaker transitions are unit-tested on a
//! [`MockClock`](pgb_core::MockClock); the live `PgActivitySource` / `PgKiller` and
//! `_meta` append path have env-gated PostgreSQL integration coverage
//! (`tests/warden_it.rs`). The config assembly + DSN building +
//! fail-closed policy load are unit-tested in the library
//! ([`WardenSettings::resolve`](pgb_warden::WardenSettings),
//! [`load_thresholds_fail_closed`](pgb_warden::load_thresholds_fail_closed)).
//! This `main()` is the thin shell that opens the live connections and drives
//! the loop.
//!
//! ## Configuration (12-factor; fail-closed)
//! - `PGB_POLICY_PATH` — path to `policy.yaml` (the `warden:` section is parsed +
//!   validated; a present-but-invalid section makes the binary refuse to start).
//!   The posture selects the observed target: Production Read requires
//!   `replica.target`; Experimental Write prefers that replica and otherwise uses
//!   `primary`; Development uses `primary`. **Required.**
//! - `PGB_WARDEN_HOST` / `PGB_WARDEN_PORT` / `PGB_WARDEN_DB` — rejected in
//!   Production Read and Experimental Write, which are pinned to the
//!   posture-selected policy target. Development requires the explicit
//!   `PGB_DEV_ALLOW_WARDEN_TARGET_OVERRIDE=true` opt-in.
//! - `PGB_WARDEN_ADMIN_ROLE` / `PGB_WARDEN_ADMIN_PASSWORD` — the admin role the
//!   warden polls + terminates as (password **required**, no literal default).
//! - `PGB_META_DSN` — optional full audit-writer DSN override. Otherwise the
//!   policy's `audit.target` supplies host/port/database/role; only Development
//!   may fall back to the observed target.
//! - `PGB_AUDIT_WRITER_PASSWORD` — required audit-writer secret. The writer role
//!   comes from `audit.target`; Development fallback may use
//!   `PGB_AUDIT_WRITER_ROLE`. It must never be the audited agent role.
//! - `PGB_PG_ROOT_CERT` / `PGSSLROOTCERT` — optional extra PEM trust bundle for
//!   the certificate/hostname-verified synchronous PostgreSQL connector.
//! - `PGB_DEV_ALLOW_PLAINTEXT_PG=true` — Development-only opt-in that appends
//!   `sslmode=disable`; production postures reject plaintext TCP.
//! - `PGB_WARDEN_READY_FILE` — optional readiness marker written atomically only
//!   after the first successful observed-and-audited tick.

// The live watchdog needs the PG seams + the `_meta` sink, both behind the
// default-on `pg` feature. The shipped binary always has it; a
// `--no-default-features` build (the CI feature-matrix) compiles a stub `main`
// that refuses to run a live loop, mirroring `pgb-audit`'s feature gating.
#[cfg(feature = "pg")]
use std::sync::Arc;

#[cfg(feature = "pg")]
use pgb_audit::Sink;
#[cfg(feature = "pg")]
use pgb_audit::pg::PgSink;
#[cfg(feature = "pg")]
use pgb_core::{Clock, SystemClock};
#[cfg(feature = "pg")]
use pgb_policy::PolicyConfig;
#[cfg(feature = "pg")]
use pgb_warden::{
    PgActivitySource, PgKiller, WardenLoop, WardenSettings, load_thresholds_fail_closed,
    publish_ready_file, run_loop_with_ready,
};

#[cfg(feature = "pg")]
fn run() -> Result<(), String> {
    // 1. Fail-closed config load: a missing/unreadable policy file or a
    //    present-but-invalid `warden:` section makes the warden REFUSE to start.
    let policy_path = std::env::var("PGB_POLICY_PATH").map_err(|_| {
        "PGB_POLICY_PATH is required (path to policy.yaml; the `warden:` section is \
         validated fail-closed)"
            .to_string()
    })?;
    let thresholds = load_thresholds_fail_closed(&policy_path)?;

    // The same policy.yaml carries the posture and typed database targets. Load
    // the full PolicyConfig so the warden observes the endpoint selected below,
    // not a conventional primary or a throwaway default.
    let policy = PolicyConfig::load_from_yaml(
        &std::fs::read_to_string(&policy_path)
            .map_err(|e| format!("cannot read policy.yaml `{policy_path}` (fail-closed): {e}"))?,
    )
    .map_err(|e| format!("invalid policy.yaml `{policy_path}` (fail-closed): {e}"))?;

    // 2. Resolve the posture-selected observed endpoint and independent audit
    //    target, plus their required secrets. Then open admin + writer connections.
    let observed_target = match policy.posture {
        pgb_policy::Posture::ProductionRead => policy.replica.target.as_ref().ok_or_else(|| {
            "production-read warden requires replica.target so it watches the sessions the proxy serves"
                .to_string()
        })?,
        pgb_policy::Posture::ExperimentalWrite => policy
            .replica
            .target
            .as_ref()
            .or(policy.primary.as_ref())
            .ok_or_else(|| "warden has no configured observed target".to_string())?,
        pgb_policy::Posture::Development => policy
            .primary
            .as_ref()
            .ok_or_else(|| "development warden requires primary target".to_string())?,
    };
    let settings = WardenSettings::resolve_for_posture(
        Some(observed_target),
        policy.audit.target.as_ref(),
        policy.posture,
        |k| std::env::var(k).ok(),
    )?;
    let allow_plaintext = matches!(policy.posture, pgb_policy::Posture::Development)
        && std::env::var("PGB_DEV_ALLOW_PLAINTEXT_PG")
            .ok()
            .is_some_and(|value| value.eq_ignore_ascii_case("true"));
    let development_dsn = |dsn: String| {
        if allow_plaintext {
            format!("{dsn} sslmode=disable")
        } else {
            dsn
        }
    };
    let observe_dsn = development_dsn(settings.observe_dsn());
    if !matches!(policy.posture, pgb_policy::Posture::Development) {
        pgb_pg_client::require_verified_or_local(&observe_dsn).map_err(|e| e.to_string())?;
    }
    let source = PgActivitySource::connect(&observe_dsn)?;
    let killer = PgKiller::connect(&observe_dsn)?;

    // The `_meta` audit chain is appended as the audit-WRITER role, never the
    // audited agent role ("the audited cannot write audit", SPEC §10.9).
    let writer_dsn = std::env::var("PGB_META_DSN")
        .ok()
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| development_dsn(settings.writer_dsn()));
    if !matches!(policy.posture, pgb_policy::Posture::Development) {
        pgb_pg_client::require_verified_or_local(&writer_dsn).map_err(|e| e.to_string())?;
    }
    let client = pgb_pg_client::connect(&writer_dsn).map_err(|e| e.to_string())?;
    let sink: Box<dyn Sink> = Box::new(PgSink::new(client));

    let clock: Arc<dyn Clock> = Arc::new(SystemClock::new());
    let session_id = format!("warden-{}", std::process::id());
    let ready_file = std::env::var("PGB_WARDEN_READY_FILE")
        .ok()
        .filter(|value| !value.is_empty())
        .map(std::path::PathBuf::from);

    eprintln!(
        "pgb-warden: live watchdog (SPEC §3/§4/§10.9) — watching {h}:{p}/{bdb} as `{ar}`, \
        auditing to {ah}:{ap}/{adb} as `{wr}`. poll_interval={}ms runaway_kill={}ms \
         slot_alarm={}B lag_trip={}B runaway_trip={} breaker_cooldown={}ms. Terminating ONLY \
         agent-tagged sessions; shared roles spared. (NEVER 5432.)",
        thresholds.poll_interval_millis,
        thresholds.max_query_runtime_millis,
        thresholds.slot_retained_wal_alarm_bytes,
        thresholds.breaker_lag_trip_bytes,
        thresholds.breaker_runaway_trip_count,
        thresholds.breaker_cooldown_millis,
        h = settings.host,
        p = settings.port,
        ah = settings.audit_host,
        ap = settings.audit_port,
        bdb = settings.backend_db,
        adb = settings.audit_db,
        ar = settings.admin_role,
        wr = settings.writer_role,
    );

    // 3. Drive WardenLoop over the live seams on the SystemClock cadence,
    //    auditing each emitted action. Never returns Ok under normal operation
    //    (the success type is uninhabited); only a fatal audit/DB error escapes.
    let wl = WardenLoop::new(source, killer, thresholds.clone());
    match run_loop_with_ready(
        wl,
        sink,
        &thresholds,
        clock.as_ref(),
        &session_id,
        move || {
            if let Some(path) = ready_file.as_deref() {
                publish_ready_file(path, std::process::id())?;
                eprintln!(
                    "pgb-warden: ready after one successful tick (marker `{}`)",
                    path.display()
                );
            }
            Ok(())
        },
    ) {
        Ok(never) => match never {},
        Err(e) => Err(e),
    }
}

#[cfg(feature = "pg")]
fn main() {
    if let Err(e) = run() {
        eprintln!("pgb-warden: fatal: {e}");
        std::process::exit(1);
    }
}

/// `--no-default-features` stub: without the `pg` feature there is no Postgres
/// client to open a live connection, so the watchdog cannot run. Refuse loudly
/// (fail-closed) rather than pretend to watch.
#[cfg(not(feature = "pg"))]
fn main() {
    eprintln!(
        "pgb-warden: built WITHOUT the `pg` feature — the live watchdog needs the \
         Postgres seams. Rebuild with default features (the shipped binary has them)."
    );
    std::process::exit(1);
}
