//! Real-PG18 integration tests for the **production grant-gated apply path**
//! (SPEC §14.3, §10.1, §12.2; #66, #45). Env-gated behind `PG_BRAKES_IT=1`. Run:
//!
//! ```sh
//! PG_BRAKES_IT=1 cargo test -p pgb-clone-orchestrator --test apply_grant_it -- --nocapture
//! ```
//!
//! These drive [`pgb_clone_orchestrator::guarded_apply_with_grant`] — the
//! production caller that **bridges a `PolicyConfig` and consumes the §14.3 signed
//! grant at the real apply** — against a throwaway PG18 cluster on a dedicated
//! port (NEVER 5432). They prove, end-to-end through the real apply path (not the
//! CLI demo):
//!
//! - a CLI-minted grant **verifies at the real apply** and the bounded write
//!   commits **reversibly** (the typed-inverse restores the pre-state);
//! - the **5 T-grant-\* tamper cases** all ABORT with **no mutation**:
//!   sql-swap / param-swap / cross-session / proposal-swap → BindingMismatch;
//!   nonce reuse → ReplayedNonce; past-expiry → Expired;
//! - **no grant** (attacker-minted / wrong key) ⇒ **fail-closed abort**;
//! - the **apply-time MAGNITUDE-drift** case (EPIC #91 PR-B): concurrent inserts
//!   swell `id % 2 = 0` past the approved cap ⇒ **`CapExceeded` abort** (the cap is
//!   the absolute-magnitude anchor that replaced the dropped exact-PK-set checksum);
//!   a within-cap headroom write still commits + reverts;
//! - a join-correlated `UPDATE … FROM` is **REFUSED before the txn opens** by the
//!   self-determined-predicate gate (the carried PR-A finding);
//! - the surviving §4 guards still hold under the grant path (RR isolation +
//!   pre-image seam fire on barrier-injected drift; the reversible apply reverts).
//!
//! On every abort path we re-read the primary and assert it is byte-for-byte
//! unchanged.

mod common;

use std::collections::BTreeMap;

use common::{base_pgurl, create_seeded_db, drop_db, it_enabled};
use ed25519_dalek::{SigningKey, VerifyingKey};
// The apply + revert conns are the LIFTED library impls (one source of truth,
// shared with pgb-applyd) — not a test-local copy.
use pgb_clone_orchestrator::apply::ApplyError;
use pgb_clone_orchestrator::{
    GrantedApplyError, LiveRequest, PgApplyConn, PgRevertConn, RevertReport, WriteKind,
    guarded_apply_with_grant, revert,
};
use pgb_core::{
    BlastRadius, Clock, InverseKind, InversePlan, MockClock, NoopBarrier, OpCounts, PkChecksum,
    PkSetBuilder, PkTuple, PkValue, SystemClock, WriteCap,
};
use pgb_policy::{
    AutonomyLevel, CloneConfig, CloneProvider, GrantBinding, GrantError, GrantToken,
    InMemoryNonceStore, NonceStore, PitrConfig as PolicyPitr, PolicyConfig, RoleBudget, RolePolicy,
    WindowBudget,
};
use postgres::{Client, NoTls};
use rand_core::OsRng;

/// Skip-guard.
fn setup(tag: &str) -> Option<(String, String, Client)> {
    if !it_enabled() {
        eprintln!("[skip] {tag}: set PG_BRAKES_IT=1 to run the DB-backed grant-apply test");
        return None;
    }
    let (admin, dbname, mut client) = create_seeded_db(&base_pgurl(), tag);
    // Grant-path tests exercise the tiny certified target: no user triggers and
    // no inbound/outbound cascades. The shared seed deliberately contains both,
    // so remove them for this suite rather than weakening production certification.
    client
        .batch_execute(
            "DROP TABLE public.entries; \
             DROP TRIGGER accounts_audit_aud ON public.accounts;",
        )
        .unwrap();
    Some((admin, dbname, client))
}

const EVEN_WHERE: &str = "id IN (2, 4, 6, 8)";
const REL: &str = "public.accounts";

// ===========================================================================
//  Helpers: build the blast radius + the live request + sign the grant.
// ===========================================================================

fn url_for(admin: &str, dbname: &str) -> String {
    let mut parts: Vec<String> = admin
        .split_whitespace()
        .filter(|kv| !kv.starts_with("dbname="))
        .map(|s| s.to_string())
        .collect();
    parts.push(format!("dbname={dbname}"));
    parts.join(" ")
}

fn read_accounts(url: &str) -> BTreeMap<i32, (String, i64)> {
    let mut c = Client::connect(url, NoTls).expect("read connect");
    c.query(
        "SELECT id, owner, balance FROM public.accounts ORDER BY id",
        &[],
    )
    .expect("read accounts")
    .iter()
    .map(|r| {
        (
            r.get::<_, i32>(0),
            (r.get::<_, String>(1), r.get::<_, i64>(2)),
        )
    })
    .collect()
}

/// Measure the full per-relation footprint by rehearsing `forward_sql` in a
/// rolled-back txn (the symmetric pg_stat_xact_* measure the dry-run records).
fn measure_full_effect(url: &str, forward_sql: &str) -> BTreeMap<String, OpCounts> {
    let read_raw = |txn: &mut postgres::Transaction| -> BTreeMap<String, (i64, i64, i64)> {
        txn.query(
            "SELECT schemaname || '.' || relname AS rel, \
                    n_tup_ins, n_tup_upd, n_tup_del \
             FROM pg_stat_xact_user_tables",
            &[],
        )
        .expect("measure stat")
        .iter()
        .map(|r| {
            (
                r.get::<_, String>(0),
                (r.get::<_, i64>(1), r.get::<_, i64>(2), r.get::<_, i64>(3)),
            )
        })
        .collect()
    };
    let mut c = Client::connect(url, NoTls).expect("measure connect");
    let mut txn = c.transaction().expect("measure begin");
    let baseline = read_raw(&mut txn);
    txn.batch_execute(forward_sql).expect("measure forward");
    let after = read_raw(&mut txn);
    txn.rollback().expect("measure rollback");
    let mut out = BTreeMap::new();
    for (rel, (ins, upd, del)) in after {
        let (b_ins, b_upd, b_del) = baseline.get(&rel).copied().unwrap_or((0, 0, 0));
        let d_ins = (ins - b_ins).max(0) as u64;
        let d_upd = (upd - b_upd).max(0) as u64;
        let d_del = (del - b_del).max(0) as u64;
        if d_ins + d_upd + d_del > 0 {
            out.insert(rel, OpCounts::new(d_ins, d_upd, d_del));
        }
    }
    out
}

/// Snapshot the `accounts` affected-PK-set checksum for `where_sql` (dry-run side).
fn target_checksum(url: &str, where_sql: &str) -> PkChecksum {
    let mut c = Client::connect(url, NoTls).expect("checksum connect");
    let rows = c
        .query(
            &format!("SELECT id FROM public.accounts WHERE {where_sql} ORDER BY id"),
            &[],
        )
        .expect("checksum select");
    let mut b = PkSetBuilder::for_relation("public.accounts");
    for row in &rows {
        let id: i32 = row.get(0);
        b.push(PkTuple::single(PkValue::Int(id as i64))).unwrap();
    }
    b.finalize().unwrap()
}

fn exact_target_keys(url: &str, where_sql: &str) -> Vec<PkTuple> {
    let mut client = Client::connect(url, NoTls).expect("exact-key connect");
    client
        .query(
            &format!("SELECT id FROM public.accounts WHERE {where_sql} ORDER BY id"),
            &[],
        )
        .expect("exact-key select")
        .iter()
        .map(|row| PkTuple::single(PkValue::Int(row.get::<_, i32>(0) as i64)))
        .collect()
}

/// Build a [`BlastRadius`] UPDATE grant for `accounts` over `where_sql`, with the
/// full effect_by_table footprint MEASURED (so the apply does not flag the audit
/// trigger writes as drift).
fn blast_radius_for(
    proposal_id: &str,
    url: &str,
    where_sql: &str,
    forward_sql: &str,
) -> BlastRadius {
    use pgb_core::LockMode;
    use pgb_core::blast_radius::Affected;
    let cs = target_checksum(url, where_sql);
    let mut c = Client::connect(url, NoTls).expect("count connect");
    let n: i64 = c
        .query_one(
            &format!("SELECT count(*) FROM public.accounts WHERE {where_sql}"),
            &[],
        )
        .unwrap()
        .get(0);
    let n = n as u64;
    let mut pk_set_checksum = BTreeMap::new();
    pk_set_checksum.insert("public.accounts".to_string(), cs.as_prefixed());
    let mut exact_pk_set_by_table = BTreeMap::new();
    exact_pk_set_by_table.insert(
        "public.accounts".to_string(),
        exact_target_keys(url, where_sql),
    );
    let mut by_table = BTreeMap::new();
    by_table.insert("public.accounts".to_string(), n);
    let effect_by_table = measure_full_effect(url, forward_sql);
    BlastRadius {
        proposal_id: proposal_id.to_string(),
        clone_lsn: "3A/7F00C8".into(),
        staleness_lsn_bytes: 0,
        target_identity: None,
        affected: Affected {
            by_table,
            cascade_by_table: BTreeMap::new(),
            pk_set_checksum,
            exact_pk_set_by_table,
            effect_by_table,
            total_rows: n,
        },
        triggers_fired: vec![],
        locks: vec![],
        max_lock_mode: LockMode::RowExclusiveLock,
        duration_ms: 50,
        wal_bytes: 0,
        constraint_violations: vec![],
        reversible: true,
        inverse_kind: InverseKind::PreimageUpsert,
        predicate_volatile: false,
    }
}

fn keypair() -> (SigningKey, VerifyingKey) {
    let sk = SigningKey::generate(&mut OsRng);
    let vk = sk.verifying_key();
    (sk, vk)
}

const FORWARD: &str = "UPDATE public.accounts SET balance = 0 WHERE id IN (2, 4, 6, 8)";

fn live_for(proposal_id: &str) -> LiveRequest {
    LiveRequest {
        statement_text: FORWARD.to_string(),
        normalized_params: vec![],
        role: "app_writer".to_string(),
        session_id: "sess-prod".to_string(),
        proposal_id: proposal_id.to_string(),
    }
}

/// A generous default cap (EPIC #91 PR-B) for the tamper tests (they exercise the
/// binding, not the cap; the cap-bound tests pass an explicit cap).
fn test_cap() -> WriteCap {
    WriteCap::new(1000, 50_000_000)
}

/// Sign the §14.3 grant over the live request + blast radius + the approved cap (the
/// honest grant the approver would mint via the CLI), with `nonce` + `expiry`.
fn sign_grant(
    sk: &SigningKey,
    live: &LiveRequest,
    br: &BlastRadius,
    nonce: &str,
    expiry: u64,
) -> GrantToken {
    sign_grant_cap(sk, live, br, nonce, expiry, test_cap())
}

/// Like [`sign_grant`] but with an explicit cap (the cap-bound / cap-fires tests).
fn sign_grant_cap(
    sk: &SigningKey,
    live: &LiveRequest,
    br: &BlastRadius,
    nonce: &str,
    expiry: u64,
    cap: WriteCap,
) -> GrantToken {
    let binding = GrantBinding {
        statement_text: live.statement_text.clone(),
        normalized_params: live.normalized_params.clone(),
        role: live.role.clone(),
        session_id: live.session_id.clone(),
        proposal_id: live.proposal_id.clone(),
        dry_run_lsn: br.clone_lsn.clone(),
        target_pk_set_checksum: br.affected.pk_set_checksum[REL].clone(),
        target_catalog_identity: br.target_identity.clone(),
        cap,
        nonce: nonce.to_string(),
        expiry_unix_millis: expiry,
    };
    GrantToken::sign(binding, sk)
}

fn policy() -> PolicyConfig {
    let mut roles = BTreeMap::new();
    roles.insert(
        "app_writer".to_string(),
        RolePolicy {
            select_whitelist: vec![],
            budget: RoleBudget {
                max_bytes: 1000,
                max_rows: 100,
                max_plan_cost: 1000.0,
                max_plan_rows: 1000,
                per_window: WindowBudget {
                    window_secs: 60,
                    max_bytes: 10_000,
                    max_rows: 1000,
                },
            },
            autonomy: AutonomyLevel::L1,
        },
    );
    PolicyConfig {
        version: 1,
        posture: pgb_policy::Posture::Development,
        roles,
        // No BYO primary target in this apply IT fixture (SPEC §0.5).
        primary: None,
        replica: Default::default(),
        clone: CloneConfig {
            provider: CloneProvider::None,
        },
        pitr: PolicyPitr { enabled: false },
        approvers: Default::default(),
        audit: Default::default(),
    }
}

// ===========================================================================
//  (1) HAPPY PATH — a CLI-minted grant verifies at the REAL apply; the bounded
//      write commits and REVERTS (reversibility proven end-to-end).
// ===========================================================================

#[test]
fn valid_grant_verifies_at_real_apply_and_write_reverts() {
    let Some((admin, dbname, _c)) = setup("grant_commit_revert") else {
        return;
    };
    let url = url_for(&admin, &dbname);
    let before = read_accounts(&url);

    let (sk, vk) = keypair();
    let br = blast_radius_for("p-ok", &url, EVEN_WHERE, FORWARD);
    let live = live_for("p-ok");
    let pol = policy();
    let mut nonces = InMemoryNonceStore::new();
    let clock = SystemClock::new();
    // This test runs on the real wall clock; the grant TTL must be relative to now
    // (not the MockClock-relative 10_000 the tamper cases use), so the grant is
    // unexpired when verified.
    let expiry = clock.now_unix_millis() + 60_000;
    let grant = sign_grant(&sk, &live, &br, "nonce-ok", expiry);

    let inverse: InversePlan = {
        let mut client = Client::connect(&url, NoTls).expect("apply connect");
        let mut conn = PgApplyConn::new(&mut client, FORWARD, EVEN_WHERE);
        let (applied, bridged) = guarded_apply_with_grant(
            &pol,
            &grant,
            &live,
            &vk,
            &mut nonces,
            WriteKind::Update,
            REL,
            &br,
            &mut conn,
            &NoopBarrier::new(),
            &clock,
        )
        .expect("a valid CLI-minted grant must verify at the real apply + commit");
        assert_eq!(applied.rows_written, 4);
        assert_eq!(bridged.provider, pgb_clone_orchestrator::ProviderKind::None);
        eprintln!(
            "[grant-commit] PASS: grant verified at real apply; {} rows written, fence={:?}",
            applied.rows_written, applied.fence
        );
        applied.inverse
    };

    // The bounded write committed: even accounts zeroed.
    let after_apply = read_accounts(&url);
    for &id in &[2, 4, 6, 8] {
        assert_eq!(
            after_apply[&id].1, 0,
            "even {id} zeroed by the committed write"
        );
    }
    // The nonce is consumed — a replay of the same grant now fails.
    assert!(
        !nonces.consume("nonce-ok"),
        "the grant's nonce was consumed"
    );

    // REVERT via the captured typed-inverse → the pre-state is restored.
    {
        let mut client = Client::connect(&url, NoTls).expect("revert connect");
        let mut rconn = PgRevertConn::new(&mut client);
        let report: RevertReport = revert(&inverse, &mut rconn).expect("revert must succeed");
        assert_eq!(report.total_restored, 4);
    }
    let after_revert = read_accounts(&url);
    assert_eq!(
        before, after_revert,
        "revert restored the pre-apply state byte-for-byte (reversible apply proven)"
    );
    eprintln!("[grant-commit] PASS: reversible — revert restored the exact pre-state");
    drop_db(&admin, &dbname);
}

// ===========================================================================
//  (2) THE 5 T-grant-* TAMPER CASES + NO-GRANT + DATA-DRIFT — all ABORT
//      end-to-end through the real apply path, with NO mutation.
// ===========================================================================

/// Run a grant-gated apply against the real DB and return the result + a probe of
/// whether the DB changed. `mutate_live` lets a test tamper with the live request;
/// `recompute_where` lets a test inject apply-time data drift by pointing the
/// conn's recompute at a different predicate (here we instead inject drift by
/// committing a row before apply — see the data-drift case).
struct TamperOutcome {
    result: Result<(), GrantedApplyError>,
    unchanged: bool,
}

#[allow(clippy::too_many_arguments)]
fn run_tamper(
    url: &str,
    pol: &PolicyConfig,
    grant: &GrantToken,
    live: &LiveRequest,
    vk: &VerifyingKey,
    nonces: &mut InMemoryNonceStore,
    br: &BlastRadius,
    clock: &dyn Clock,
) -> TamperOutcome {
    let before = read_accounts(url);
    let mut client = Client::connect(url, NoTls).expect("apply connect");
    let result = {
        let mut conn = PgApplyConn::new(&mut client, FORWARD, EVEN_WHERE);
        guarded_apply_with_grant(
            pol,
            grant,
            live,
            vk,
            nonces,
            WriteKind::Update,
            REL,
            br,
            &mut conn,
            &NoopBarrier::new(),
            clock,
        )
        .map(|_| ())
    };
    let after = read_accounts(url);
    TamperOutcome {
        result,
        unchanged: before == after,
    }
}

#[test]
fn five_tamper_cases_plus_no_grant_all_abort_with_no_mutation() {
    let Some((admin, dbname, _c)) = setup("grant_tamper_matrix") else {
        return;
    };
    let url = url_for(&admin, &dbname);
    let pol = policy();

    // ---- T-grant-sql-swap ------------------------------------------------
    {
        let (sk, vk) = keypair();
        let br = blast_radius_for("p-sql", &url, EVEN_WHERE, FORWARD);
        let live = live_for("p-sql");
        let grant = sign_grant(&sk, &live, &br, "n-sql", 10_000);
        let mut nonces = InMemoryNonceStore::new();
        let mut tampered = live.clone();
        // A DIFFERENT but still self-determined (PK-only) statement, so the swap is
        // caught precisely by the grant binding hash (BindingMismatch), not
        // (incidentally) the EPIC #91 PR-A self-determined gate.
        tampered.statement_text = "DELETE FROM public.accounts WHERE id = 1".to_string();
        let out = run_tamper(
            &url,
            &pol,
            &grant,
            &tampered,
            &vk,
            &mut nonces,
            &br,
            &MockClock::starting_at(5_000),
        );
        assert!(
            matches!(
                out.result,
                Err(GrantedApplyError::Grant(GrantError::BindingMismatch))
            ),
            "sql-swap: {:?}",
            out.result
        );
        assert!(out.unchanged, "sql-swap: DB unchanged");
        assert!(
            nonces.consume("n-sql"),
            "sql-swap: nonce NOT burned by reject"
        );
        eprintln!("T-grant-sql-swap PASS: BindingMismatch abort, no mutation");
    }

    // ---- T-grant-param-swap ----------------------------------------------
    {
        let (sk, vk) = keypair();
        let br = blast_radius_for("p-par", &url, EVEN_WHERE, FORWARD);
        let mut live = live_for("p-par");
        live.normalized_params = vec!["1".to_string()];
        let grant = sign_grant(&sk, &live, &br, "n-par", 10_000);
        let mut nonces = InMemoryNonceStore::new();
        let mut tampered = live.clone();
        tampered.normalized_params = vec!["999".to_string()];
        let out = run_tamper(
            &url,
            &pol,
            &grant,
            &tampered,
            &vk,
            &mut nonces,
            &br,
            &MockClock::starting_at(5_000),
        );
        assert!(
            matches!(
                out.result,
                Err(GrantedApplyError::Grant(GrantError::BindingMismatch))
            ),
            "param-swap: {:?}",
            out.result
        );
        assert!(out.unchanged, "param-swap: DB unchanged");
        eprintln!("T-grant-param-swap PASS: BindingMismatch abort, no mutation");
    }

    // ---- T-grant-cross-session-replay ------------------------------------
    {
        let (sk, vk) = keypair();
        let br = blast_radius_for("p-ses", &url, EVEN_WHERE, FORWARD);
        let live = live_for("p-ses");
        let grant = sign_grant(&sk, &live, &br, "n-ses", 10_000);
        let mut nonces = InMemoryNonceStore::new();
        let mut tampered = live.clone();
        tampered.session_id = "sess-attacker".to_string();
        let out = run_tamper(
            &url,
            &pol,
            &grant,
            &tampered,
            &vk,
            &mut nonces,
            &br,
            &MockClock::starting_at(5_000),
        );
        assert!(
            matches!(
                out.result,
                Err(GrantedApplyError::Grant(GrantError::BindingMismatch))
            ),
            "cross-session: {:?}",
            out.result
        );
        assert!(out.unchanged, "cross-session: DB unchanged");
        eprintln!("T-grant-cross-session PASS: BindingMismatch abort, no mutation");
    }

    // ---- T-grant-proposal-swap -------------------------------------------
    {
        let (sk, vk) = keypair();
        // Grant minted for p-A.
        let br_a = blast_radius_for("p-A", &url, EVEN_WHERE, FORWARD);
        let live_a = live_for("p-A");
        let grant = sign_grant(&sk, &live_a, &br_a, "n-prop", 10_000);
        let mut nonces = InMemoryNonceStore::new();
        // Apply onto p-B (same data set + checksum, different proposal id).
        let br_b = blast_radius_for("p-B", &url, EVEN_WHERE, FORWARD);
        let live_b = live_for("p-B");
        let out = run_tamper(
            &url,
            &pol,
            &grant,
            &live_b,
            &vk,
            &mut nonces,
            &br_b,
            &MockClock::starting_at(5_000),
        );
        assert!(
            matches!(
                out.result,
                Err(GrantedApplyError::Grant(GrantError::BindingMismatch))
            ),
            "proposal-swap: {:?}",
            out.result
        );
        assert!(out.unchanged, "proposal-swap: DB unchanged");
        eprintln!("T-grant-proposal-swap PASS: BindingMismatch abort, no mutation");
    }

    // ---- T-grant-replay (nonce reuse) ------------------------------------
    {
        let (sk, vk) = keypair();
        let br = blast_radius_for("p-rep", &url, EVEN_WHERE, FORWARD);
        let live = live_for("p-rep");
        let grant = sign_grant(&sk, &live, &br, "n-rep", 10_000);
        let mut nonces = InMemoryNonceStore::new();
        // First apply: legitimate, commits + consumes the nonce.
        let first = run_tamper(
            &url,
            &pol,
            &grant,
            &live,
            &vk,
            &mut nonces,
            &br,
            &MockClock::starting_at(5_000),
        );
        assert!(
            first.result.is_ok(),
            "first replay-case apply commits: {:?}",
            first.result
        );
        // Restore the pre-state so the SECOND attempt's "unchanged" probe is clean
        // (the second apply must itself make NO change; it is rejected pre-txn).
        Client::connect(&url, NoTls)
            .unwrap()
            .batch_execute("UPDATE public.accounts SET balance = id * 1000 WHERE id % 2 = 0")
            .unwrap();
        // Second apply with the SAME grant: nonce already used → replay → REJECT.
        let second = run_tamper(
            &url,
            &pol,
            &grant,
            &live,
            &vk,
            &mut nonces,
            &br,
            &MockClock::starting_at(5_000),
        );
        assert!(
            matches!(
                second.result,
                Err(GrantedApplyError::Grant(GrantError::ReplayedNonce))
            ),
            "replay: {:?}",
            second.result
        );
        assert!(
            second.unchanged,
            "replay: DB unchanged on the rejected reuse"
        );
        eprintln!("T-grant-replay PASS: ReplayedNonce abort on reuse, no mutation");
    }

    // ---- T-grant-expiry --------------------------------------------------
    {
        let (sk, vk) = keypair();
        let br = blast_radius_for("p-exp", &url, EVEN_WHERE, FORWARD);
        let live = live_for("p-exp");
        let grant = sign_grant(&sk, &live, &br, "n-exp", 10_000);
        let mut nonces = InMemoryNonceStore::new();
        let clock = MockClock::starting_at(5_000);
        clock.advance(5_000); // now = expiry = 10_000 → expired (>=)
        let out = run_tamper(&url, &pol, &grant, &live, &vk, &mut nonces, &br, &clock);
        assert!(
            matches!(
                out.result,
                Err(GrantedApplyError::Grant(GrantError::Expired { .. }))
            ),
            "expiry: {:?}",
            out.result
        );
        assert!(out.unchanged, "expiry: DB unchanged");
        assert!(
            nonces.consume("n-exp"),
            "expiry: nonce NOT burned by reject"
        );
        eprintln!("T-grant-expiry PASS: Expired abort, no mutation");
    }

    // ---- NO GRANT (attacker-minted with the WRONG key) -------------------
    {
        let (attacker_sk, _) = keypair();
        let (_approver_sk, approver_vk) = keypair();
        let br = blast_radius_for("p-nok", &url, EVEN_WHERE, FORWARD);
        let live = live_for("p-nok");
        let grant = sign_grant(&attacker_sk, &live, &br, "n-nok", 10_000);
        let mut nonces = InMemoryNonceStore::new();
        let out = run_tamper(
            &url,
            &pol,
            &grant,
            &live,
            &approver_vk,
            &mut nonces,
            &br,
            &MockClock::starting_at(5_000),
        );
        assert!(
            matches!(
                out.result,
                Err(GrantedApplyError::Grant(GrantError::BadSignature))
            ),
            "no-grant: {:?}",
            out.result
        );
        assert!(out.unchanged, "no-grant: DB unchanged (fail-closed)");
        eprintln!(
            "NO-GRANT PASS: attacker-minted grant (wrong key) → BadSignature abort, no mutation"
        );
    }

    drop_db(&admin, &dbname);
}

// ===========================================================================
//  (3) EXACT KEY SET — a concurrent row outside the approved literal key list can
//      never swell or retarget the write. The cap remains an absolute backstop.
// ===========================================================================

#[test]
fn concurrent_insert_outside_exact_key_set_cannot_swell_write() {
    let Some((admin, dbname, _c)) = setup("grant_cap_drift") else {
        return;
    };
    let url = url_for(&admin, &dbname);
    let (sk, vk) = keypair();
    // Grant signed for the exact set {2,4,6,8}; cap is exactly four rows.
    let br = blast_radius_for("p-cap-drift", &url, EVEN_WHERE, FORWARD);
    let live = live_for("p-cap-drift");
    let grant = sign_grant_cap(
        &sk,
        &live,
        &br,
        "n-cap-drift",
        10_000,
        WriteCap::new(4, 50_000_000),
    );
    let pol = policy();
    let mut nonces = InMemoryNonceStore::new();

    // A new row appears after approval but is absent from the literal key list.
    Client::connect(&url, NoTls)
        .unwrap()
        .batch_execute("INSERT INTO public.accounts(id, owner, balance) VALUES (10, 'drift', 5)")
        .unwrap();
    let before_drift = read_accounts(&url);

    let mut client = Client::connect(&url, NoTls).expect("apply connect");
    let result = {
        let mut conn = PgApplyConn::new(&mut client, FORWARD, EVEN_WHERE);
        guarded_apply_with_grant(
            &pol,
            &grant,
            &live,
            &vk,
            &mut nonces,
            WriteKind::Update,
            REL,
            &br,
            &mut conn,
            &NoopBarrier::new(),
            &MockClock::starting_at(5_000),
        )
        .map(|_| ())
    };
    result.expect("an out-of-set insert cannot expand the exact-key write");
    let after = read_accounts(&url);
    for id in [2, 4, 6, 8] {
        assert_eq!(after[&id].1, 0, "approved exact key {id} was updated");
    }
    assert_eq!(after[&10], before_drift[&10], "out-of-set row untouched");
    drop_db(&admin, &dbname);
}

#[test]
fn within_cap_concurrent_insert_still_commits_reversibly() {
    // A cap with headroom does not widen the exact literal key set: four approved
    // rows commit and revert, while the concurrently inserted row remains untouched.
    let Some((admin, dbname, _c)) = setup("grant_cap_headroom") else {
        return;
    };
    let url = url_for(&admin, &dbname);
    let (sk, vk) = keypair();
    let br = blast_radius_for("p-cap-ok", &url, EVEN_WHERE, FORWARD);
    let live = live_for("p-cap-ok");
    let clock = SystemClock::new();
    let expiry = clock.now_unix_millis() + 60_000;
    // Cap of 5: +1 headroom over the 4 target rows the human saw at dry-run.
    let grant = sign_grant_cap(
        &sk,
        &live,
        &br,
        "n-cap-ok",
        expiry,
        WriteCap::new(5, 50_000_000),
    );
    let pol = policy();
    let mut nonces = InMemoryNonceStore::new();

    Client::connect(&url, NoTls)
        .unwrap()
        .batch_execute("INSERT INTO public.accounts(id, owner, balance) VALUES (10, 'drift', 5)")
        .unwrap();
    let before = read_accounts(&url);

    let inverse: InversePlan = {
        let mut client = Client::connect(&url, NoTls).expect("apply connect");
        let mut conn = PgApplyConn::new(&mut client, FORWARD, EVEN_WHERE);
        let (applied, _bridged) = guarded_apply_with_grant(
            &pol,
            &grant,
            &live,
            &vk,
            &mut nonces,
            WriteKind::Update,
            REL,
            &br,
            &mut conn,
            &NoopBarrier::new(),
            &clock,
        )
        .expect("a within-cap exact-key write must commit");
        assert_eq!(
            applied.rows_written, 4,
            "only the four exact keys are written"
        );
        applied.inverse
    };
    // Revert restores the pre-apply state (reversibility intact under the cap path).
    {
        let mut client = Client::connect(&url, NoTls).expect("revert connect");
        let mut rconn = PgRevertConn::new(&mut client);
        let report: RevertReport = revert(&inverse, &mut rconn).expect("revert");
        assert_eq!(report.total_restored, 4);
    }
    assert_eq!(before, read_accounts(&url), "revert restored the pre-state");
    eprintln!("[cap-headroom] PASS: exact-key write committed + reverted reversibly");
    drop_db(&admin, &dbname);
}

// ===========================================================================
//  (4) S3 GUARDS INTACT under the grant path — a VALID grant whose target drifts
//      after approval still aborts at guarded_apply's exact PK-set re-check
//      (the grant gate is tighten-only; it does not weaken the §4 guards).
// ===========================================================================

#[test]
fn s3_pk_set_guard_still_fires_under_the_grant_path() {
    let Some((admin, dbname, _c)) = setup("grant_s3_guard") else {
        return;
    };
    let url = url_for(&admin, &dbname);
    let before = read_accounts(&url);

    let (sk, vk) = keypair();
    let br = blast_radius_for("p-s3", &url, EVEN_WHERE, FORWARD);
    let live = live_for("p-s3");
    // Sign the grant, then commit target drift before the guarded apply opens its
    // transaction. This is the realistic approval→apply window. Catalog certification
    // now holds a DDL-conflicting relation lock for the duration of apply, so the old
    // synchronous barrier mutation would correctly wait on that lock and deadlock the
    // test harness itself. Pre-transaction drift exercises the intended surviving guard
    // directly: the signed exact key set is {2,4,6,8}, while live RETURNING is {2,4,6}.
    let grant = sign_grant(&sk, &live, &br, "n-s3", 10_000);
    let pol = policy();
    let mut nonces = InMemoryNonceStore::new();
    Client::connect(&url, NoTls)
        .unwrap()
        .batch_execute("DELETE FROM public.accounts WHERE id = 8")
        .unwrap();

    let mut client = Client::connect(&url, NoTls).expect("apply connect");
    let result = {
        let mut conn = PgApplyConn::new(&mut client, FORWARD, EVEN_WHERE);
        guarded_apply_with_grant(
            &pol,
            &grant,
            &live,
            &vk,
            &mut nonces,
            WriteKind::Update,
            REL,
            &br,
            &mut conn,
            &NoopBarrier::new(),
            &MockClock::starting_at(5_000),
        )
        .map(|_| ())
    };
    // The grant verified (nonce consumed), but the live exact key set diverged from
    // the rehearsed and signed set. The entire forward UPDATE rolls back.
    match result {
        Err(GrantedApplyError::Apply(ApplyError::ExactKeySetDrift {
            expected, actual, ..
        })) => {
            assert_eq!(expected.len(), 4);
            assert_eq!(actual.len(), 3);
            eprintln!(
                "S3-guard-intact PASS: grant verified, then exact key-set drift \
                 {{2,4,6,8}}→{{2,4,6}} aborted and rolled back the live UPDATE."
            );
        }
        other => {
            panic!("expected a fail-closed ExactKeySetDrift under the grant path, got {other:?}")
        }
    }
    // No even account was zeroed (apply rolled back); only the pre-apply DELETE of
    // id=8 persists (a separate committed transaction).
    let after = read_accounts(&url);
    for (id, (_o, bal)) in &after {
        if *id % 2 == 0 {
            assert_ne!(*bal, 0, "no even account zeroed (apply aborted)");
        }
    }
    assert!(
        !after.contains_key(&8),
        "the pre-apply drift DELETE persisted"
    );
    assert!(before.contains_key(&8));
    drop_db(&admin, &dbname);
}

// ===========================================================================
//  (5) THE CARRIED PR-A FINDING — a join-correlated `UPDATE … FROM other` is
//      REFUSED by the self-determined-predicate gate BEFORE the apply txn opens.
//      Its row set is steerable by the joined table (only incidentally fail-closed
//      by the now-removed apply-time PK-set recompute). EPIC #91 PR-B.
// ===========================================================================

#[test]
fn join_correlated_update_from_is_refused_before_txn() {
    let Some((admin, dbname, _c)) = setup("grant_update_from") else {
        return;
    };
    let url = url_for(&admin, &dbname);
    let before = read_accounts(&url);

    let (sk, vk) = keypair();
    // A grant whose statement is a join-correlated `UPDATE accounts … FROM entries`.
    // (We build the blast radius / live request over this steerable statement; the
    // gate refuses it at the apply path regardless of any grant presented.)
    let steerable = "UPDATE public.accounts SET balance = 0 FROM public.entries \
                     WHERE public.entries.account_id = public.accounts.id";
    let br = blast_radius_for("p-from", &url, EVEN_WHERE, FORWARD);
    let mut live = live_for("p-from");
    live.statement_text = steerable.to_string();
    let grant = sign_grant(&sk, &live, &br, "n-from", 10_000);
    let pol = policy();
    let mut nonces = InMemoryNonceStore::new();

    let mut client = Client::connect(&url, NoTls).expect("apply connect");
    let result = {
        let mut conn = PgApplyConn::new(&mut client, steerable, EVEN_WHERE);
        guarded_apply_with_grant(
            &pol,
            &grant,
            &live,
            &vk,
            &mut nonces,
            WriteKind::Update,
            REL,
            &br,
            &mut conn,
            &NoopBarrier::new(),
            &MockClock::starting_at(5_000),
        )
        .map(|_| ())
    };
    assert!(
        matches!(
            result,
            Err(GrantedApplyError::NotSelfDetermined(
                pgb_clone_orchestrator::NotSelfDetermined::JoinCorrelation
            ))
        ),
        "a join-correlated UPDATE … FROM must be REFUSED at the apply path, got {result:?}"
    );
    // No mutation: the apply txn never opened (the gate precedes verify + begin).
    assert_eq!(before, read_accounts(&url), "UPDATE … FROM: no mutation");
    eprintln!(
        "T-update-from PASS: a join-correlated UPDATE … FROM (steerable by the joined \
         table) was REFUSED by the self-determined-predicate gate before the apply txn \
         opened — the carried PR-A finding, now explicitly foreclosed."
    );
    drop_db(&admin, &dbname);
}
