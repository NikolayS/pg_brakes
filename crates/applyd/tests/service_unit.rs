//! DB-free unit tests for the `pgb-applyd` write-safety service (the FakeCore
//! production peer). These drive [`pgb_applyd::Service`] with an in-memory
//! audit sink + a scripted `MockRehearsal` / `MockConn` (no DB), proving:
//!
//! 1. **happy path** — propose → dry_run → request_elevation → approve → apply
//!    commits the bounded write through the §4 grant-gated floor;
//! 2. the **5 T-grant tamper cases** surface as the right JSON-RPC error CODES
//!    (`GRANT_REJECTED` for sql/param/session/proposal swap + replay + expiry,
//!    and the no-grant / wrong-key path), all fail-closed with NO mutation;
//! 3. the **stored-proposal re-derivation invariant** — the `apply` RPC carries
//!    only `{proposal_id, confirm_rows, confirm_token}`, so a tampered apply-time
//!    field is impossible: the service pins statement/role/session from its OWN
//!    stored record, and a grant minted for a DIFFERENT (statement/session)
//!    cannot be applied via a swapped record.
//!
//! The §4 guards + the grant crypto are REUSED (not reimplemented); these tests
//! assert the service's wiring + the recoverable error contract.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use rand_core::OsRng;

use pgb_applyd::recovery::{
    InMemoryRecoveryStore, RecoveryError, RecoveryState, RecoveryStore, RevertApprovalEvidence,
    inverse_digest,
};
use pgb_applyd::{ApplyAdapters, ErrorCode, Service};
use pgb_audit::{InMemorySink, SharedSink};
use pgb_cli::{ApprovalFlow, InMemoryNonceStore, RecordingWebhookSender};
use pgb_clone_orchestrator::apply::{
    ApplyConn, ApplyError, CapturedRow, ForwardResult, RelationChange,
};
use pgb_clone_orchestrator::dry_run::{
    AffectedTable, Measurement, Rehearsal, RelationEffect, WriteKind,
};
use pgb_clone_orchestrator::{RecoveryJournal, RevertConn, RevertError, RevertRow, Volatility};
use pgb_core::blast_radius::OpCounts;
use pgb_core::{
    ApplyBarrier, Clock, LockHeld, LockMode, MockClock, NoopBarrier, PkSetBuilder, PkTuple,
    PkValue, RowIdentity, TriggerFired,
};
use pgb_policy::{GrantToken, revert_approval_message};

const REL: &str = "public.accounts";
const FORWARD: &str = "UPDATE public.accounts SET balance = 0 WHERE id % 2 = 0";
const IDS: &[i64] = &[2, 4, 6, 8];

type Svc = Service<RecordingWebhookSender, InMemoryNonceStore, InMemoryNonceStore>;

fn keypair() -> (SigningKey, VerifyingKey) {
    let sk = SigningKey::generate(&mut OsRng);
    let vk = sk.verifying_key();
    (sk, vk)
}

fn policy() -> pgb_policy::PolicyConfig {
    use pgb_policy::{
        AutonomyLevel, CloneConfig, CloneProvider, PitrConfig as PolicyPitr, PolicyConfig,
        RoleBudget, RolePolicy, WindowBudget,
    };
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
        // No BYO primary target in this service unit fixture (SPEC §0.5).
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

/// Build a fresh service whose §4 floor verifies grants against `vk`. The flow's
/// own verifying key is the same `vk` (unused for apply — the floor verifies);
/// the in-memory sink is shared between the flow and the apply-path record.
fn service(vk: VerifyingKey) -> Svc {
    let sink = SharedSink::new(InMemorySink::new());
    let flow = ApprovalFlow::new(
        sink.clone(),
        RecordingWebhookSender::new(),
        vk,
        InMemoryNonceStore::new(),
    );
    Service::new(
        flow,
        sink,
        InMemoryNonceStore::new(),
        vk,
        policy(),
        "app_writer",
    )
}

// ---- the scripted DB-free backends ----------------------------------------

/// A `MockRehearsal` that measures the `IDS` UPDATE footprint (so dry_run yields
/// a real-shaped BlastRadius without a DB).
struct MockRehearsal {
    rel: String,
    ids: Vec<i64>,
}
impl MockRehearsal {
    fn new(rel: &str, ids: &[i64]) -> Self {
        MockRehearsal {
            rel: rel.to_string(),
            ids: ids.to_vec(),
        }
    }
}
impl Rehearsal for MockRehearsal {
    fn certified_row_identity(&mut self, _target_relation: &str) -> Option<RowIdentity> {
        Some(
            RowIdentity::new("public", "accounts", "id").with_catalog_identity(
                16_384,
                1,
                23,
                "sha256:service-unit-accounts-v1",
            ),
        )
    }

    fn volatility_of(&mut self, _name: &str) -> Volatility {
        // The happy-path predicate `id % 2 = 0` has no function; the engine never
        // calls this. Default to Immutable-equivalent (Stable) for safety.
        Volatility::Stable
    }
    fn rehearse(
        &mut self,
        _statement: &str,
        _kind: WriteKind,
        target_relation: &str,
    ) -> Result<Measurement, String> {
        let mut b = PkSetBuilder::for_relation(target_relation);
        for &id in &self.ids {
            b.push(PkTuple::single(PkValue::Int(id))).unwrap();
        }
        let checksum = b.finalize().unwrap();
        Ok(Measurement {
            target: AffectedTable {
                relation: target_relation.to_string(),
                checksum: Some(checksum),
                rows: self.ids.len() as u64,
                exact_keys: self
                    .ids
                    .iter()
                    .map(|&id| PkTuple::single(PkValue::Int(id)))
                    .collect(),
            },
            cascades: vec![],
            full_effect: vec![RelationEffect {
                relation: self.rel.clone(),
                counts: OpCounts::new(0, self.ids.len() as u64, 0),
            }],
            triggers_fired: vec![TriggerFired {
                name: "accounts_audit_aud".into(),
                rows: self.ids.len() as u64,
            }],
            locks: vec![LockHeld {
                relation: target_relation.to_string(),
                mode: LockMode::RowExclusiveLock,
                held_ms: 0,
            }],
            duration_ms: 5,
            wal_bytes: 128,
            constraint_violations: vec![],
            clone_lsn: "3A/7F00C8".into(),
            staleness_lsn_bytes: 0,
        })
    }
}

/// A scripted in-memory `ApplyConn` (mirrors the apply_grant.rs unit mock).
#[derive(Default)]
struct MockConnInner {
    written_ids: Vec<i64>,
    began: bool,
    committed: bool,
    rolled_back: bool,
    fail_commit: bool,
}
#[derive(Clone)]
struct MockConn(Arc<Mutex<MockConnInner>>);
impl MockConn {
    fn new(_rel: &str, ids: &[i64]) -> Self {
        MockConn(Arc::new(Mutex::new(MockConnInner {
            written_ids: ids.to_vec(),
            ..Default::default()
        })))
    }
    fn inner(&self) -> std::sync::MutexGuard<'_, MockConnInner> {
        self.0.lock().unwrap()
    }

    fn failing_commit(self) -> Self {
        self.inner().fail_commit = true;
        self
    }
}
impl ApplyConn for MockConn {
    fn create_restore_point(&mut self, _label: &str) -> Result<String, ApplyError> {
        Ok("0/16B6358".into())
    }
    fn begin(&mut self, _timeout_ms: u64) -> Result<(), ApplyError> {
        self.inner().began = true;
        Ok(())
    }
    fn certified_target(
        &mut self,
        _kind: WriteKind,
        _relation: &str,
    ) -> Result<RowIdentity, ApplyError> {
        Ok(
            RowIdentity::new("public", "accounts", "id").with_catalog_identity(
                16_384,
                1,
                23,
                "sha256:service-unit-accounts-v1",
            ),
        )
    }
    fn apply_forward(
        &mut self,
        _kind: WriteKind,
        target: &RowIdentity,
        _cascade: &[String],
    ) -> Result<ForwardResult, ApplyError> {
        let ids = self.inner().written_ids.clone();
        let written = ids
            .iter()
            .map(|&id| CapturedRow {
                pk: PkTuple::single(PkValue::Int(id)),
                before_image: vec![
                    ("id".into(), PkValue::Int(id)),
                    ("owner".into(), PkValue::Text(format!("owner-{id}"))),
                    ("balance".into(), PkValue::Int(id * 1000)),
                ],
                after_image: vec![
                    ("id".into(), PkValue::Int(id)),
                    ("owner".into(), PkValue::Text(format!("owner-{id}"))),
                    ("balance".into(), PkValue::Int(id * 1000)),
                ],
            })
            .collect();
        Ok(ForwardResult::new(target.clone(), written))
    }
    fn xact_tuple_deltas(&mut self) -> Result<Vec<RelationChange>, ApplyError> {
        let n = self.inner().written_ids.len() as u64;
        Ok(vec![RelationChange {
            relation: REL.into(),
            ins: 0,
            upd: n,
            del: 0,
        }])
    }
    fn commit(&mut self) -> Result<(), ApplyError> {
        if self.inner().fail_commit {
            return Err(ApplyError::Backend(
                "injected lost COMMIT acknowledgement".into(),
            ));
        }
        self.inner().committed = true;
        Ok(())
    }
    fn rollback(&mut self) -> Result<(), ApplyError> {
        self.inner().rolled_back = true;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecoveryFault {
    None,
    MarkApplied,
    MarkReverted,
}

struct FaultRecoveryStore {
    inner: InMemoryRecoveryStore,
    fault: RecoveryFault,
}

impl FaultRecoveryStore {
    fn new(fault: RecoveryFault) -> Self {
        Self {
            inner: InMemoryRecoveryStore::new(),
            fault,
        }
    }

    fn state(&self, recovery_id: &str) -> Option<RecoveryState> {
        self.inner.state(recovery_id)
    }
}

impl RecoveryJournal for FaultRecoveryStore {
    fn persist_before_commit(
        &mut self,
        proposal_id: &str,
        inverse: &pgb_core::InversePlan,
    ) -> Result<(), ApplyError> {
        self.inner.persist_before_commit(proposal_id, inverse)
    }
}

impl RecoveryStore for FaultRecoveryStore {
    fn mark_applied(&mut self, recovery_id: &str) -> Result<(), RecoveryError> {
        if self.fault == RecoveryFault::MarkApplied {
            return Err(RecoveryError::Backend(
                "injected mark_applied failure".into(),
            ));
        }
        self.inner.mark_applied(recovery_id)
    }

    fn record_revert_approval(
        &mut self,
        approval: &RevertApprovalEvidence,
    ) -> Result<(), RecoveryError> {
        self.inner.record_revert_approval(approval)
    }

    fn begin_revert(
        &mut self,
        recovery_id: &str,
        approval_nonce: &str,
    ) -> Result<pgb_applyd::recovery::RecoveryMaterial, RecoveryError> {
        self.inner.begin_revert(recovery_id, approval_nonce)
    }

    fn mark_reverted(&mut self, recovery_id: &str) -> Result<(), RecoveryError> {
        if self.fault == RecoveryFault::MarkReverted {
            return Err(RecoveryError::Backend(
                "injected mark_reverted failure".into(),
            ));
        }
        self.inner.mark_reverted(recovery_id)
    }

    fn mark_revert_failed(&mut self, recovery_id: &str, error: &str) -> Result<(), RecoveryError> {
        self.inner.mark_revert_failed(recovery_id, error)
    }

    fn ensure_no_ambiguous(&mut self) -> Result<(), RecoveryError> {
        self.inner.ensure_no_ambiguous()
    }
}

#[derive(Default)]
struct MockRevertInner {
    began: bool,
    committed: bool,
    rolled_back: bool,
    fail_commit: bool,
}

#[derive(Clone, Default)]
struct MockRevertConn(Arc<Mutex<MockRevertInner>>);

impl MockRevertConn {
    fn inner(&self) -> std::sync::MutexGuard<'_, MockRevertInner> {
        self.0.lock().unwrap()
    }

    fn failing_commit() -> Self {
        let conn = Self::default();
        conn.inner().fail_commit = true;
        conn
    }
}

impl RevertConn for MockRevertConn {
    fn begin(&mut self) -> Result<(), RevertError> {
        self.inner().began = true;
        Ok(())
    }

    fn restore_update(
        &mut self,
        _identity: &RowIdentity,
        rows: &[RevertRow],
    ) -> Result<u64, RevertError> {
        Ok(rows.len() as u64)
    }

    fn restore_insert(
        &mut self,
        _identity: &RowIdentity,
        rows: &[RevertRow],
    ) -> Result<u64, RevertError> {
        Ok(rows.len() as u64)
    }

    fn commit(&mut self) -> Result<(), RevertError> {
        if self.inner().fail_commit {
            return Err(RevertError::Backend(
                "injected lost COMMIT acknowledgement".into(),
            ));
        }
        self.inner().committed = true;
        Ok(())
    }

    fn rollback(&mut self) -> Result<(), RevertError> {
        self.inner().rolled_back = true;
        Ok(())
    }
}

// ---- a helper that runs propose→dry_run→elevate→approve and returns ids -----

struct Approved {
    proposal_id: String,
    confirm_token: String,
    total_rows: u64,
}

/// Run the lifecycle up to (and including) approve, returning what apply needs.
/// `session` is the proposal's session (the requester); `approver` differs.
fn approve_through(
    svc: &mut Svc,
    sk: &SigningKey,
    clock: &dyn Clock,
    statement: &str,
    session: &str,
    nonce: &str,
) -> Approved {
    let proposed = svc
        .propose(
            statement,
            Some(IDS.len() as u64),
            "app_writer",
            session,
            clock,
        )
        .expect("propose");
    let mut rehearsal = MockRehearsal::new(REL, IDS);
    let dry = svc
        .dry_run(&proposed.proposal_id, &mut rehearsal, clock)
        .expect("dry_run");
    let req = svc
        .request_elevation(&proposed.proposal_id, "raise the bound", clock)
        .expect("request_elevation");
    let inspection = svc
        .inspect_approval(&req.request_id, "operator-1", nonce, 60_000, clock)
        .expect("inspect_approval");
    let grant = GrantToken::sign(inspection.binding, sk);
    svc.approve_signed(
        &req.request_id,
        "operator-1",
        grant.binding,
        &grant.signature_hex,
        "test-evidence",
        clock,
    )
    .expect("approve");
    Approved {
        proposal_id: proposed.proposal_id,
        confirm_token: dry.confirm_token,
        total_rows: dry.total_rows,
    }
}

/// Open and inspect a fresh request without approving it, so negative approval
/// tests can submit malformed evidence against a real stored binding.
fn inspected_request(
    svc: &mut Svc,
    clock: &dyn Clock,
    nonce: &str,
) -> (String, pgb_applyd::protocol::InspectApprovalResult) {
    let proposed = svc
        .propose(
            FORWARD,
            Some(IDS.len() as u64),
            "app_writer",
            "sess-negative",
            clock,
        )
        .expect("propose");
    let mut rehearsal = MockRehearsal::new(REL, IDS);
    svc.dry_run(&proposed.proposal_id, &mut rehearsal, clock)
        .expect("dry_run");
    let request = svc
        .request_elevation(&proposed.proposal_id, "change CHG-42", clock)
        .expect("request_elevation");
    let inspection = svc
        .inspect_approval(&request.request_id, "operator-1", nonce, 60_000, clock)
        .expect("inspect_approval");
    (request.request_id, inspection)
}

fn run_apply(
    svc: &mut Svc,
    proposal_id: &str,
    confirm_rows: u64,
    token: Option<&str>,
    conn: &mut MockConn,
    barrier: &dyn ApplyBarrier,
    clock: &dyn Clock,
) -> Result<pgb_applyd::protocol::ApplyResult, pgb_applyd::RpcError> {
    let mut recovery = InMemoryRecoveryStore::new();
    svc.apply(
        proposal_id,
        confirm_rows,
        token,
        ApplyAdapters::new(conn, &mut recovery, barrier, clock),
    )
}

fn run_apply_with_recovery(
    svc: &mut Svc,
    approved: &Approved,
    conn: &mut MockConn,
    recovery: &mut dyn RecoveryStore,
    clock: &dyn Clock,
) -> Result<pgb_applyd::protocol::ApplyResult, pgb_applyd::RpcError> {
    svc.apply(
        &approved.proposal_id,
        approved.total_rows,
        Some(&approved.confirm_token),
        ApplyAdapters::new(conn, recovery, &NoopBarrier::new(), clock),
    )
}

fn signed_revert_approval(
    svc: &Svc,
    signing_key: &SigningKey,
    recovery_id: &str,
    nonce: &str,
    clock: &dyn Clock,
) -> RevertApprovalEvidence {
    let expiry = clock.now_unix_millis() + 60_000;
    let message = revert_approval_message(recovery_id, "operator-1", nonce, expiry);
    let signature = hex::encode(signing_key.sign(&message).to_bytes());
    svc.authorize_revert(recovery_id, "operator-1", nonce, expiry, &signature, clock)
        .expect("signed revert approval")
}

#[test]
fn approval_inspection_discloses_full_canonical_proposal() {
    let (_sk, vk) = keypair();
    let clock = MockClock::starting_at(5_000);
    let mut svc = service(vk);
    let (request_id, inspection) = inspected_request(&mut svc, &clock, "nonce-inspect");

    assert_eq!(inspection.request_id, request_id);
    assert_eq!(inspection.approver_id, "operator-1");
    assert_eq!(inspection.reason, "change CHG-42");
    assert_eq!(inspection.binding.statement_text, FORWARD);
    assert_eq!(inspection.binding.role, "app_writer");
    assert_eq!(inspection.binding.nonce, "nonce-inspect");
    assert!(
        inspection
            .binding
            .target_pk_set_checksum
            .starts_with("sha256:")
    );
    assert_eq!(inspection.exact_pk_set.len(), IDS.len());
    assert!(
        inspection
            .binding
            .target_catalog_identity
            .as_ref()
            .is_some_and(RowIdentity::is_catalog_bound),
        "operator sees the catalog-bound target identity"
    );
    assert_eq!(
        inspection.binding_hash,
        inspection.binding.binding_hash_hex()
    );
}

#[test]
fn malformed_signature_and_swapped_binding_are_refused_without_resolving_request() {
    let (sk, vk) = keypair();
    let clock = MockClock::starting_at(5_000);
    let mut svc = service(vk);
    let (request_id, inspection) = inspected_request(&mut svc, &clock, "nonce-malformed");

    let malformed = svc
        .approve_signed(
            &request_id,
            "operator-1",
            inspection.binding.clone(),
            "not-a-signature",
            "CHG-42",
            &clock,
        )
        .unwrap_err();
    assert_eq!(malformed.data.code, ErrorCode::GrantRejected.as_str());

    let mut swapped = inspection.binding.clone();
    swapped
        .statement_text
        .push_str(" /* swapped after inspection */");
    let swapped = GrantToken::sign(swapped, &sk);
    let mismatch = svc
        .approve_signed(
            &request_id,
            "operator-1",
            swapped.binding,
            &swapped.signature_hex,
            "CHG-42",
            &clock,
        )
        .unwrap_err();
    assert_eq!(mismatch.data.code, ErrorCode::GrantRejected.as_str());

    // Both refusals leave the pending request usable for the exact inspected
    // binding; malformed evidence cannot consume or replace it.
    let valid = GrantToken::sign(inspection.binding, &sk);
    let replay = valid.clone();
    svc.approve_signed(
        &request_id,
        "operator-1",
        valid.binding,
        &valid.signature_hex,
        "CHG-42",
        &clock,
    )
    .expect("exact inspected binding remains approvable");
    let second = svc
        .approve_signed(
            &request_id,
            "operator-1",
            replay.binding,
            &replay.signature_hex,
            "CHG-42",
            &clock,
        )
        .unwrap_err();
    assert_eq!(second.data.code, ErrorCode::ProposalNotFound.as_str());
}

#[test]
fn grant_ttl_above_daemon_hard_max_is_refused() {
    let (_sk, vk) = keypair();
    let clock = MockClock::starting_at(5_000);
    let mut svc = service(vk);
    let proposed = svc
        .propose(
            FORWARD,
            Some(IDS.len() as u64),
            "app_writer",
            "sess-ttl",
            &clock,
        )
        .unwrap();
    let mut rehearsal = MockRehearsal::new(REL, IDS);
    svc.dry_run(&proposed.proposal_id, &mut rehearsal, &clock)
        .unwrap();
    let request = svc
        .request_elevation(&proposed.proposal_id, "change CHG-TTL", &clock)
        .unwrap();

    let err = svc
        .inspect_approval(
            &request.request_id,
            "operator-1",
            "nonce-long",
            pgb_applyd::service::MAX_GRANT_TTL_MILLIS + 1,
            &clock,
        )
        .unwrap_err();
    assert_eq!(err.data.code, ErrorCode::GrantRejected.as_str());
}

#[test]
fn caller_cannot_propose_a_role_other_than_daemon_execution_role() {
    let (_sk, vk) = keypair();
    let clock = MockClock::starting_at(5_000);
    let mut svc = service(vk);

    let err = svc
        .propose(
            FORWARD,
            Some(IDS.len() as u64),
            "attacker_supplied_role",
            "sess-role",
            &clock,
        )
        .unwrap_err();
    assert_eq!(err.data.code, ErrorCode::NotRehearsable.as_str());
}

#[test]
fn revert_approval_is_signed_bound_and_time_boxed() {
    let (sk, vk) = keypair();
    let svc = service(vk);
    let clock = MockClock::starting_at(5_000);
    let message = revert_approval_message("recovery-p-1", "operator-1", "nonce-r1", 6_000);
    let signature = hex::encode(sk.sign(&message).to_bytes());

    let approved = svc
        .authorize_revert(
            "recovery-p-1",
            "operator-1",
            "nonce-r1",
            6_000,
            &signature,
            &clock,
        )
        .expect("valid signed approval");
    assert_eq!(approved.nonce, "nonce-r1");

    let tampered = svc
        .authorize_revert(
            "recovery-p-other",
            "operator-1",
            "nonce-r1",
            6_000,
            &signature,
            &clock,
        )
        .unwrap_err();
    assert_eq!(tampered.data.code, ErrorCode::GrantRejected.as_str());

    clock.advance(1_000);
    let expired = svc
        .authorize_revert(
            "recovery-p-1",
            "operator-1",
            "nonce-r1",
            6_000,
            &signature,
            &clock,
        )
        .unwrap_err();
    assert_eq!(expired.data.code, ErrorCode::GrantRejected.as_str());
}

#[test]
fn revert_approval_cannot_exceed_daemon_ttl_ceiling() {
    let (sk, vk) = keypair();
    let svc = service(vk);
    let clock = MockClock::starting_at(5_000);
    let expiry = 5_000 + pgb_applyd::service::MAX_GRANT_TTL_MILLIS + 1;
    let message = revert_approval_message("recovery-p-1", "operator-1", "nonce-long", expiry);
    let signature = hex::encode(sk.sign(&message).to_bytes());
    let error = svc
        .authorize_revert(
            "recovery-p-1",
            "operator-1",
            "nonce-long",
            expiry,
            &signature,
            &clock,
        )
        .unwrap_err();
    assert_eq!(error.data.code, ErrorCode::GrantRejected.as_str());
    assert!(error.message.contains("lifetime ceiling"));
}

// ===========================================================================
//  (1) HAPPY PATH
// ===========================================================================

#[test]
fn lifecycle_propose_dry_run_approve_apply_commits() {
    let (sk, vk) = keypair();
    let clock = MockClock::starting_at(5_000);
    let mut svc = service(vk);
    let a = approve_through(&mut svc, &sk, &clock, FORWARD, "sess-a", "nonce-ok");

    let mut conn = MockConn::new(REL, IDS);
    let probe = conn.clone();
    let res = run_apply(
        &mut svc,
        &a.proposal_id,
        a.total_rows,
        Some(&a.confirm_token),
        &mut conn,
        &NoopBarrier::new(),
        &clock,
    )
    .expect("the grant-gated apply must commit");
    assert!(res.applied);
    assert_eq!(res.rows_written, 4);
    assert!(res.reversible);
    assert!(probe.inner().committed, "the bounded write committed");

    // The proposal is consumed (single-use): a replay is PROPOSAL_NOT_FOUND.
    let mut conn2 = MockConn::new(REL, IDS);
    let err = run_apply(
        &mut svc,
        &a.proposal_id,
        a.total_rows,
        Some(&a.confirm_token),
        &mut conn2,
        &NoopBarrier::new(),
        &clock,
    )
    .unwrap_err();
    assert_eq!(err.data.code, ErrorCode::ProposalNotFound.as_str());
}

// ===========================================================================
//  (2) confirm_rows / confirm_token forcing function
// ===========================================================================

#[test]
fn apply_without_matching_confirm_rows_blocks() {
    let (sk, vk) = keypair();
    let clock = MockClock::starting_at(5_000);
    let mut svc = service(vk);
    let a = approve_through(&mut svc, &sk, &clock, FORWARD, "sess-a", "nonce-c");

    let mut conn = MockConn::new(REL, IDS);
    let err = run_apply(
        &mut svc,
        &a.proposal_id,
        a.total_rows + 1, // wrong count
        Some(&a.confirm_token),
        &mut conn,
        &NoopBarrier::new(),
        &clock,
    )
    .unwrap_err();
    assert_eq!(err.data.code, ErrorCode::ConfirmMismatch.as_str());
    assert!(err.data.retryable);
    assert!(
        !conn.inner().began,
        "no apply txn opened on a confirm mismatch"
    );
}

#[test]
fn apply_with_wrong_confirm_token_blocks() {
    let (sk, vk) = keypair();
    let clock = MockClock::starting_at(5_000);
    let mut svc = service(vk);
    let a = approve_through(&mut svc, &sk, &clock, FORWARD, "sess-a", "nonce-t");

    let mut conn = MockConn::new(REL, IDS);
    let err = run_apply(
        &mut svc,
        &a.proposal_id,
        a.total_rows,
        Some("ct-bogus"),
        &mut conn,
        &NoopBarrier::new(),
        &clock,
    )
    .unwrap_err();
    assert_eq!(err.data.code, ErrorCode::ConfirmMismatch.as_str());
}

// ===========================================================================
//  (3) NO GRANT → APPROVAL_REQUIRED (recoverable)
// ===========================================================================

#[test]
fn apply_without_a_grant_is_approval_required() {
    let (_sk, vk) = keypair();
    let clock = MockClock::starting_at(5_000);
    let mut svc = service(vk);
    // propose + dry_run but DO NOT approve.
    let proposed = svc
        .propose(
            FORWARD,
            Some(IDS.len() as u64),
            "app_writer",
            "sess-a",
            &clock,
        )
        .unwrap();
    let mut rehearsal = MockRehearsal::new(REL, IDS);
    let dry = svc
        .dry_run(&proposed.proposal_id, &mut rehearsal, &clock)
        .unwrap();

    let mut conn = MockConn::new(REL, IDS);
    let err = run_apply(
        &mut svc,
        &proposed.proposal_id,
        dry.total_rows,
        Some(&dry.confirm_token),
        &mut conn,
        &NoopBarrier::new(),
        &clock,
    )
    .unwrap_err();
    assert_eq!(err.data.code, ErrorCode::ApprovalRequired.as_str());
    assert!(err.data.retryable, "approval-required is recoverable");
    assert!(!conn.inner().began, "no apply txn opened without a grant");
}

// ===========================================================================
//  (4) THE STORED-PROPOSAL RE-DERIVATION INVARIANT (the issue #67 headline)
// ===========================================================================

#[test]
fn apply_rederives_from_stored_record_a_grant_for_a_different_session_cannot_apply() {
    // Two proposals exist with the SAME statement but DIFFERENT sessions. A grant
    // is approved for proposal-A (session sess-a). The agent tries to apply
    // proposal-B (session sess-b) — but apply takes only a proposal_id, so the
    // service re-derives the LiveRequest from proposal-B's STORED record
    // (session sess-b). proposal-B has NO grant → APPROVAL_REQUIRED. The grant for
    // A can NEVER be redirected onto B by any apply-time field, because there are
    // no apply-time fields to redirect.
    let (sk, vk) = keypair();
    let clock = MockClock::starting_at(5_000);
    let mut svc = service(vk);

    // Approve a grant for proposal-A (sess-a).
    let _a = approve_through(&mut svc, &sk, &clock, FORWARD, "sess-a", "nonce-a");

    // Propose B (same SQL, session sess-b) + dry_run, but DO NOT approve B.
    let proposed_b = svc
        .propose(
            FORWARD,
            Some(IDS.len() as u64),
            "app_writer",
            "sess-b",
            &clock,
        )
        .unwrap();
    let mut rehearsal = MockRehearsal::new(REL, IDS);
    let dry_b = svc
        .dry_run(&proposed_b.proposal_id, &mut rehearsal, &clock)
        .unwrap();

    // Apply B: the service re-derives from B's record (sess-b, no grant).
    let mut conn = MockConn::new(REL, IDS);
    let err = run_apply(
        &mut svc,
        &proposed_b.proposal_id,
        dry_b.total_rows,
        Some(&dry_b.confirm_token),
        &mut conn,
        &NoopBarrier::new(),
        &clock,
    )
    .unwrap_err();
    assert_eq!(
        err.data.code,
        ErrorCode::ApprovalRequired.as_str(),
        "B has no grant; the A grant cannot be redirected because apply takes only a proposal_id"
    );
    assert!(!conn.inner().began);
}

// ===========================================================================
//  (5) APPLY-TIME MAGNITUDE DRIFT over the approved CAP → BLAST_DRIFT
//      (EPIC #91 PR-B — replaces the dropped data-drift-via-checksum tamper).
// ===========================================================================

#[test]
fn apply_time_magnitude_drift_over_cap_is_blast_drift_no_mutation() {
    // The dry-run measured 4 rows ({2,4,6,8}); applyd pre-fills the cap from that
    // footprint + 10% headroom → max_rows = 5. By apply time concurrent inserts have
    // swelled the predicate so the live write touches 6 rows. The §4 floor enforces
    // the approved cap INSIDE the apply txn: live 6 > cap 5 → CapExceeded → BLAST_DRIFT
    // (a recoverable magnitude-drift code; re-propose / re-approve with a larger cap),
    // no mutation. This is the absolute-magnitude anchor that replaced the dropped
    // exact-PK-set checksum.
    let (sk, vk) = keypair();
    let clock = MockClock::starting_at(5_000);
    let mut svc = service(vk);
    let a = approve_through(&mut svc, &sk, &clock, FORWARD, "sess-a", "nonce-d");

    // Apply with a conn whose live write touches 6 rows (over the cap of 5).
    let mut conn = MockConn::new(REL, &[2, 4, 6, 8, 10, 12]);
    let err = run_apply(
        &mut svc,
        &a.proposal_id,
        a.total_rows, // confirm_rows still matches the dry-run total (4)
        Some(&a.confirm_token),
        &mut conn,
        &NoopBarrier::new(),
        &clock,
    )
    .unwrap_err();
    assert_eq!(
        err.data.code,
        ErrorCode::BlastDrift.as_str(),
        "an over-cap live write must be BLAST_DRIFT (CapExceeded), got {:?}",
        err.data
    );
    assert!(
        !conn.inner().committed,
        "no mutation on over-cap magnitude drift"
    );
}

// ===========================================================================
//  (6) TAMPER — nonce replay across two proposals with the SAME nonce
// ===========================================================================

#[test]
fn replayed_nonce_is_grant_rejected() {
    // Approve proposal-A (nonce N), apply it (consumes N). Approve proposal-B with
    // the SAME nonce N, apply it → the apply-time nonce store rejects the reuse →
    // GRANT_REJECTED.
    let (sk, vk) = keypair();
    let clock = MockClock::starting_at(5_000);
    let mut svc = service(vk);

    let a = approve_through(&mut svc, &sk, &clock, FORWARD, "sess-a", "shared-nonce");
    let mut conn_a = MockConn::new(REL, IDS);
    run_apply(
        &mut svc,
        &a.proposal_id,
        a.total_rows,
        Some(&a.confirm_token),
        &mut conn_a,
        &NoopBarrier::new(),
        &clock,
    )
    .expect("first apply commits");
    assert!(conn_a.inner().committed);

    let b = approve_through(&mut svc, &sk, &clock, FORWARD, "sess-b", "shared-nonce");
    let mut conn_b = MockConn::new(REL, IDS);
    let err = run_apply(
        &mut svc,
        &b.proposal_id,
        b.total_rows,
        Some(&b.confirm_token),
        &mut conn_b,
        &NoopBarrier::new(),
        &clock,
    )
    .unwrap_err();
    assert_eq!(err.data.code, ErrorCode::GrantRejected.as_str());
    assert!(!conn_b.inner().committed, "no mutation on nonce replay");
}

// ===========================================================================
//  (7) TAMPER — expired grant → GRANT_REJECTED
// ===========================================================================

#[test]
fn expired_grant_is_grant_rejected() {
    let (sk, vk) = keypair();
    let clock = MockClock::starting_at(5_000);
    let mut svc = service(vk);
    // Approve with a SHORT grant TTL, then advance the clock past it.
    let proposed = svc
        .propose(
            FORWARD,
            Some(IDS.len() as u64),
            "app_writer",
            "sess-a",
            &clock,
        )
        .unwrap();
    let mut rehearsal = MockRehearsal::new(REL, IDS);
    let dry = svc
        .dry_run(&proposed.proposal_id, &mut rehearsal, &clock)
        .unwrap();
    let req = svc
        .request_elevation(&proposed.proposal_id, "raise", &clock)
        .unwrap();
    let inspection = svc
        .inspect_approval(&req.request_id, "operator-1", "nonce-exp", 1_000, &clock)
        .unwrap();
    let grant = GrantToken::sign(inspection.binding, &sk);
    svc.approve_signed(
        &req.request_id,
        "operator-1",
        grant.binding,
        &grant.signature_hex,
        "test-expiry",
        &clock,
    )
    .unwrap();

    clock.advance(2_000); // grant expired (TTL was 1_000)
    let mut conn = MockConn::new(REL, IDS);
    let err = run_apply(
        &mut svc,
        &proposed.proposal_id,
        dry.total_rows,
        Some(&dry.confirm_token),
        &mut conn,
        &NoopBarrier::new(),
        &clock,
    )
    .unwrap_err();
    assert_eq!(err.data.code, ErrorCode::GrantRejected.as_str());
    assert!(!conn.inner().committed);
}

// ===========================================================================
//  (8) TAMPER — operator self-approval refused (the agent can't self-authorize)
// ===========================================================================

#[test]
fn self_approval_is_refused() {
    let (_sk, vk) = keypair();
    let clock = MockClock::starting_at(5_000);
    let mut svc = service(vk);
    let proposed = svc
        .propose(
            FORWARD,
            Some(IDS.len() as u64),
            "app_writer",
            "sess-a",
            &clock,
        )
        .unwrap();
    let mut rehearsal = MockRehearsal::new(REL, IDS);
    svc.dry_run(&proposed.proposal_id, &mut rehearsal, &clock)
        .unwrap();
    let req = svc
        .request_elevation(&proposed.proposal_id, "raise", &clock)
        .unwrap();
    // The approver id EQUALS the requester (sess-a) → self-approval refused.
    let err = svc
        .inspect_approval(&req.request_id, "sess-a", "nonce-self", 60_000, &clock)
        .unwrap_err();
    assert_eq!(err.data.code, ErrorCode::GrantRejected.as_str());
}

// ===========================================================================
//  (9) wrong approver key refused at approve (the floor's trust root)
// ===========================================================================

#[test]
fn approve_with_a_foreign_key_is_refused() {
    let (_real_sk, vk) = keypair();
    let (foreign_sk, _) = keypair();
    let clock = MockClock::starting_at(5_000);
    let mut svc = service(vk);
    let proposed = svc
        .propose(
            FORWARD,
            Some(IDS.len() as u64),
            "app_writer",
            "sess-a",
            &clock,
        )
        .unwrap();
    let mut rehearsal = MockRehearsal::new(REL, IDS);
    svc.dry_run(&proposed.proposal_id, &mut rehearsal, &clock)
        .unwrap();
    let req = svc
        .request_elevation(&proposed.proposal_id, "raise", &clock)
        .unwrap();
    // Sign with a key that is NOT the configured approver pubkey → refused.
    let inspection = svc
        .inspect_approval(&req.request_id, "operator-1", "nonce-f", 60_000, &clock)
        .unwrap();
    let grant = GrantToken::sign(inspection.binding, &foreign_sk);
    let err = svc
        .approve_signed(
            &req.request_id,
            "operator-1",
            grant.binding,
            &grant.signature_hex,
            "test-foreign-key",
            &clock,
        )
        .unwrap_err();
    assert_eq!(err.data.code, ErrorCode::GrantRejected.as_str());
}

// ===========================================================================
//  (10) refusals: non-rehearsable shape at propose; the audit chain records
// ===========================================================================

#[test]
fn non_rehearsable_statement_is_refused_at_propose() {
    let (_sk, vk) = keypair();
    let clock = MockClock::starting_at(5_000);
    let mut svc = service(vk);
    let err = svc
        .propose(
            "TRUNCATE public.accounts",
            None,
            "app_writer",
            "sess-a",
            &clock,
        )
        .unwrap_err();
    assert_eq!(err.data.code, ErrorCode::NotRehearsable.as_str());
}

// ===========================================================================
//  (S5 #76, item 1) STRUCTURAL/DRY-RUN REFUSALS ARE AUDITED. A refused propose
//  (e.g. the "delete a DB"/TRUNCATE headline) and a dry_run refusal must each
//  leave a verifiable BLOCK record on the SHARED `_meta` chain — SPEC §3/§10
//  "rejects recorded". Before this fix they left ZERO audit trace.
// ===========================================================================

#[test]
fn refused_propose_leaves_a_verifiable_meta_block_record() {
    let (_sk, vk) = keypair();
    let clock = MockClock::starting_at(5_000);
    let mut svc = service(vk);

    // The "delete a DB"/TRUNCATE structural refusal headline.
    let stmt = "TRUNCATE public.accounts";
    let err = svc
        .propose(stmt, None, "app_writer", "sess-a", &clock)
        .unwrap_err();
    assert_eq!(err.data.code, ErrorCode::NotRehearsable.as_str());

    // The refusal is AUDITED: a BLOCK record carrying the reason_code + the
    // verbatim statement now exists on the shared chain.
    let records = svc.audit_records(50).expect("load audit chain");
    let refusal = records
        .iter()
        .find(|r| r.payload.decision == pgb_audit::Decision::Block)
        .expect("a refused propose must append a BLOCK record to _meta (item 1)");
    assert_eq!(
        refusal.payload.reason_code,
        ErrorCode::NotRehearsable.as_str(),
        "the refusal reason_code is recorded"
    );
    assert!(
        refusal.payload.statement_text.contains("TRUNCATE"),
        "the refused statement is captured verbatim: {:?}",
        refusal.payload.statement_text
    );
    assert_eq!(
        refusal.payload.principal.role, "app_writer",
        "the principal is recorded"
    );
    pgb_audit::verify_chain(&records).expect("the chain with the refusal record verifies");
}

#[test]
fn refused_dry_run_leaves_a_verifiable_meta_block_record() {
    let (_sk, vk) = keypair();
    let clock = MockClock::starting_at(5_000);
    let mut svc = service(vk);

    // A well-formed UPDATE proposes fine, but dry_run refuses a VOLATILE
    // predicate (now()) — fail-closed. That refusal must be audited too.
    let stmt = "UPDATE public.accounts SET balance = 0 WHERE owner < now()::text";
    let proposed = svc
        .propose(stmt, Some(1), "app_writer", "sess-a", &clock)
        .expect("propose accepts the shape; volatility is caught at dry_run");

    // `now()` is caught as a nondeterministic keyword by the AST-walk BEFORE any
    // DB rehearsal, so a plain MockRehearsal suffices — dry_run refuses.
    let mut rehearsal = MockRehearsal::new(REL, IDS);
    let err = svc
        .dry_run(&proposed.proposal_id, &mut rehearsal, &clock)
        .unwrap_err();
    assert_eq!(err.data.code, ErrorCode::Volatile.as_str());

    let records = svc.audit_records(50).expect("load audit chain");
    let refusal = records
        .iter()
        .find(|r| {
            r.payload.decision == pgb_audit::Decision::Block
                && r.payload.reason_code == ErrorCode::Volatile.as_str()
        })
        .expect("a refused dry_run must append a BLOCK record to _meta (item 1)");
    assert!(
        refusal.payload.statement_text.contains("now()"),
        "the refused statement is captured: {:?}",
        refusal.payload.statement_text
    );
    pgb_audit::verify_chain(&records).expect("the chain with the dry_run refusal verifies");
}

#[test]
fn full_lifecycle_is_audited_to_the_shared_chain() {
    let (sk, vk) = keypair();
    let clock = MockClock::starting_at(5_000);
    let mut svc = service(vk);
    let a = approve_through(&mut svc, &sk, &clock, FORWARD, "sess-a", "nonce-aud");
    let mut conn = MockConn::new(REL, IDS);
    run_apply(
        &mut svc,
        &a.proposal_id,
        a.total_rows,
        Some(&a.confirm_token),
        &mut conn,
        &NoopBarrier::new(),
        &clock,
    )
    .unwrap();

    let records = svc.audit_records(50).expect("load audit chain");
    // Proposal acceptance, isolated rehearsal, request_elevation (BLOCK),
    // operator inspection + grant (ALLOW), and apply committed (ALLOW) all
    // share one authoritative chain.
    let codes: Vec<&str> = records
        .iter()
        .map(|r| r.payload.reason_code.as_str())
        .collect();
    assert!(codes.contains(&"proposal_recorded"), "{codes:?}");
    assert!(codes.contains(&"rehearsal_certified"), "{codes:?}");
    assert!(codes.contains(&"approval_required"), "{codes:?}");
    assert!(codes.contains(&"approval_inspected"), "{codes:?}");
    assert!(codes.contains(&"grant_signed"), "{codes:?}");
    assert!(codes.contains(&"apply_committed"), "{codes:?}");
    let grant = records
        .iter()
        .find(|record| record.payload.reason_code == "grant_signed")
        .expect("grant audit record exists");
    assert_eq!(
        grant.payload.principal.principal.as_deref(),
        Some("operator-1"),
        "the authoritative approval record carries structured operator identity"
    );
    // The chain verifies within-chain (one shared genesis).
    pgb_audit::verify_chain(&records).expect("the lifecycle chain verifies");
}

// ===========================================================================
//  (S5 #76, item 4) WRITE-PATH INTENT TIERS ARE POPULATED. The apply-committed
//  `_meta` record must carry NON-EMPTY T0–T2 intent (was IntentTiers::default()
//  — empty). RiskEngine stays a stub=Allow per §15.1; this is capture/log only.
// ===========================================================================

#[test]
fn apply_committed_meta_record_carries_populated_intent_tiers() {
    let (sk, vk) = keypair();
    let clock = MockClock::starting_at(5_000);
    let mut svc = service(vk);
    // Annotate the statement so T1 also captures the intent annotation.
    let annotated = "/* intent: zero even balances ticket: OPS-9 actor: claude */ \
                     UPDATE public.accounts SET balance = 0 WHERE id % 2 = 0";
    let a = approve_through(&mut svc, &sk, &clock, annotated, "sess-intent", "nonce-it");
    let mut conn = MockConn::new(REL, IDS);
    run_apply(
        &mut svc,
        &a.proposal_id,
        a.total_rows,
        Some(&a.confirm_token),
        &mut conn,
        &NoopBarrier::new(),
        &clock,
    )
    .expect("apply commits");

    let records = svc.audit_records(50).expect("load audit chain");
    let committed = records
        .iter()
        .find(|r| r.payload.reason_code == "apply_committed")
        .expect("apply_committed record exists");
    let intent = &committed.payload.intent;
    // T0: the role is captured (NOT empty).
    assert_eq!(intent.t0.role, "app_writer", "T0 role populated");
    // T1: the SQL class + verbatim statement + the parsed annotation.
    assert_eq!(
        intent.t1.statement_class.as_deref(),
        Some("UPDATE"),
        "T1 statement_class populated"
    );
    assert!(
        intent.t1.statement_text.contains("UPDATE public.accounts"),
        "T1 statement_text populated"
    );
    assert_eq!(
        intent.t1.annotation.intent.as_deref(),
        Some("zero even balances"),
        "T1 intent annotation parsed"
    );
    assert_eq!(intent.t1.annotation.ticket.as_deref(), Some("OPS-9"));
    // The whole record must NOT be the empty default.
    assert_ne!(
        *intent,
        pgb_policy::IntentTiers::default(),
        "the write-path intent must NOT be the empty default (item 4)"
    );
}

// ===========================================================================
//  (S5 #75) APPLY-PATH AUDIT FAIL-CLOSED — an apply does NOT report success
//  without a recorded `_meta` row. With an injected sink that fails the
//  `apply_committed` append, the apply surfaces AUDIT_FAILED.
// ===========================================================================

/// A sink that delegates to an [`InMemorySink`] but **fails** the append whose
/// `reason_code` matches `fail_on` — modeling a `_meta` chain that cannot persist
/// the apply-committed record (a backend outage at the worst moment). All other
/// appends (request_elevation / grant_signed) succeed, so the lifecycle reaches
/// apply normally and only the apply-path audit append fails.
#[derive(Clone)]
struct FailOnReasonSink {
    inner: Arc<Mutex<InMemorySink>>,
    fail_on: String,
}

impl FailOnReasonSink {
    fn new(fail_on: &str) -> Self {
        FailOnReasonSink {
            inner: Arc::new(Mutex::new(InMemorySink::new())),
            fail_on: fail_on.to_string(),
        }
    }
}

impl pgb_audit::Sink for FailOnReasonSink {
    fn append(
        &mut self,
        entry: pgb_audit::NewEntry,
        timestamp_ms: u64,
    ) -> Result<pgb_audit::AuditRecord, pgb_audit::SinkError> {
        if entry.reason_code == self.fail_on {
            return Err(pgb_audit::SinkError::Backend(format!(
                "injected failure on reason_code `{}`",
                self.fail_on
            )));
        }
        self.inner.lock().unwrap().append(entry, timestamp_ms)
    }

    fn load_chain(&self) -> Result<Vec<pgb_audit::AuditRecord>, pgb_audit::SinkError> {
        self.inner.lock().unwrap().load_chain()
    }
}

#[derive(Clone, Default)]
struct FailLoadSink {
    inner: Arc<Mutex<InMemorySink>>,
}

impl pgb_audit::Sink for FailLoadSink {
    fn append(
        &mut self,
        entry: pgb_audit::NewEntry,
        timestamp_ms: u64,
    ) -> Result<pgb_audit::AuditRecord, pgb_audit::SinkError> {
        self.inner.lock().unwrap().append(entry, timestamp_ms)
    }

    fn load_chain(&self) -> Result<Vec<pgb_audit::AuditRecord>, pgb_audit::SinkError> {
        Err(pgb_audit::SinkError::Backend(
            "injected authoritative audit read failure".into(),
        ))
    }
}

fn service_with_sink(vk: VerifyingKey, sink: SharedSink) -> Svc {
    let flow = ApprovalFlow::new(
        sink.clone(),
        RecordingWebhookSender::new(),
        vk,
        InMemoryNonceStore::new(),
    );
    Service::new(
        flow,
        sink,
        InMemoryNonceStore::new(),
        vk,
        policy(),
        "app_writer",
    )
}

#[test]
fn authoritative_audit_read_failure_is_propagated_not_rendered_as_empty() {
    let (_sk, vk) = keypair();
    let svc = service_with_sink(vk, SharedSink::new(FailLoadSink::default()));
    let error = svc
        .audit_records(50)
        .expect_err("audit backend outage must not look like an empty chain");
    assert!(
        error
            .to_string()
            .contains("injected authoritative audit read failure")
    );
}

#[test]
fn apply_does_not_report_success_when_the_audit_append_fails() {
    let (sk, vk) = keypair();
    let clock = MockClock::starting_at(5_000);
    // The sink fails ONLY the apply-committed append; everything before succeeds.
    let sink = SharedSink::new(FailOnReasonSink::new("apply_committed"));
    let mut svc = service_with_sink(vk, sink);
    let a = approve_through(&mut svc, &sk, &clock, FORWARD, "sess-a", "nonce-audfail");

    let mut conn = MockConn::new(REL, IDS);
    let probe = conn.clone();
    let mut recovery = FaultRecoveryStore::new(RecoveryFault::None);
    let err = run_apply_with_recovery(&mut svc, &a, &mut conn, &mut recovery, &clock)
        .expect_err("a failed apply-committed audit append MUST NOT report success");

    // FAIL-CLOSED: the apply is reported as AUDIT_FAILED, not a clean success.
    assert_eq!(
        err.data.code,
        ErrorCode::AuditFailed.as_str(),
        "an apply whose audit append failed must surface AUDIT_FAILED (not Ok), got {err:?}"
    );
    // The deterministic write itself still committed (separate connection — the
    // honest MVP ordering; documented in `audit_apply`). The point is the SERVICE
    // does not silently claim success: there is NO apply_committed audit record.
    assert!(
        probe.inner().committed,
        "the write committed before the audit append failed (the honest ordering caveat)"
    );
    let recovery_id = format!("recovery-{}", a.proposal_id);
    assert_eq!(
        recovery.state(&recovery_id),
        Some(RecoveryState::Staged),
        "a missing definitive post-commit audit record must leave explicit STAGED ambiguity"
    );
    let records = svc.audit_records(50).expect("load audit chain");
    let has_committed = records
        .iter()
        .any(|r| r.payload.reason_code == "apply_committed");
    assert!(
        !has_committed,
        "no apply_committed record was persisted, yet the call did NOT report success — \
         the fail-closed contract holds (no silent unaudited success)"
    );
    assert!(
        records
            .iter()
            .any(|record| record.payload.reason_code == "apply_precommit_intent"),
        "durable pre-commit evidence remains even when the final append fails"
    );
}

#[test]
fn apply_precommit_and_final_records_bind_the_same_recovery_inverse() {
    let (sk, vk) = keypair();
    let clock = MockClock::starting_at(5_000);
    let mut svc = service(vk);
    let approved = approve_through(
        &mut svc,
        &sk,
        &clock,
        FORWARD,
        "sess-bound-intent",
        "nonce-bound-intent",
    );
    let mut conn = MockConn::new(REL, IDS);
    let mut recovery = FaultRecoveryStore::new(RecoveryFault::None);
    let (result, inverse) = svc
        .apply_returning_inverse(
            &approved.proposal_id,
            approved.total_rows,
            Some(&approved.confirm_token),
            ApplyAdapters::new(&mut conn, &mut recovery, &NoopBarrier::new(), &clock),
        )
        .expect("apply commits and finalizes");
    let digest = inverse_digest(&inverse).unwrap();
    assert_eq!(
        recovery.state(&result.recovery_id),
        Some(RecoveryState::Applied)
    );

    let records = svc.audit_records(100).expect("load audit chain");
    let intent_pos = records
        .iter()
        .position(|record| record.payload.reason_code == "apply_precommit_intent")
        .expect("pre-commit intent record");
    let committed_pos = records
        .iter()
        .position(|record| record.payload.reason_code == "apply_committed")
        .expect("definitive committed record");
    assert!(
        intent_pos < committed_pos,
        "intent must precede commit evidence"
    );
    for record in [&records[intent_pos], &records[committed_pos]] {
        assert_eq!(
            record.payload.write_safety.dry_run_id.as_deref(),
            Some(approved.proposal_id.as_str())
        );
        assert_eq!(
            record.payload.write_safety.recovery_id.as_deref(),
            Some(result.recovery_id.as_str())
        );
        assert_eq!(
            record.payload.write_safety.inverse_digest.as_deref(),
            Some(digest.as_str())
        );
    }
}

#[test]
fn apply_precommit_audit_failure_rolls_back_and_preserves_staged_evidence() {
    let (sk, vk) = keypair();
    let clock = MockClock::starting_at(5_000);
    let sink = SharedSink::new(FailOnReasonSink::new("apply_precommit_intent"));
    let mut svc = service_with_sink(vk, sink);
    let approved = approve_through(
        &mut svc,
        &sk,
        &clock,
        FORWARD,
        "sess-precommit-fail",
        "nonce-precommit-fail",
    );
    let mut conn = MockConn::new(REL, IDS);
    let probe = conn.clone();
    let mut recovery = FaultRecoveryStore::new(RecoveryFault::None);
    let error = run_apply_with_recovery(&mut svc, &approved, &mut conn, &mut recovery, &clock)
        .expect_err("missing pre-commit intent must abort apply");
    assert_eq!(error.data.code, ErrorCode::RecoveryFailed.as_str());
    assert!(probe.inner().rolled_back);
    assert!(!probe.inner().committed);
    let recovery_id = format!("recovery-{}", approved.proposal_id);
    assert_eq!(recovery.state(&recovery_id), Some(RecoveryState::Staged));
    assert!(
        !svc.audit_records(100)
            .expect("load audit chain")
            .iter()
            .any(|record| record.payload.reason_code == "apply_committed")
    );
}

#[test]
fn apply_recovery_finalization_failure_keeps_staged_after_truthful_commit_audit() {
    let (sk, vk) = keypair();
    let clock = MockClock::starting_at(5_000);
    let mut svc = service(vk);
    let approved = approve_through(
        &mut svc,
        &sk,
        &clock,
        FORWARD,
        "sess-finalize-fail",
        "nonce-finalize-fail",
    );
    let mut conn = MockConn::new(REL, IDS);
    let probe = conn.clone();
    let mut recovery = FaultRecoveryStore::new(RecoveryFault::MarkApplied);
    let error = run_apply_with_recovery(&mut svc, &approved, &mut conn, &mut recovery, &clock)
        .expect_err("mark_applied failure cannot return clean success");
    assert_eq!(error.data.code, ErrorCode::RecoveryFailed.as_str());
    assert!(probe.inner().committed);
    let recovery_id = format!("recovery-{}", approved.proposal_id);
    assert_eq!(recovery.state(&recovery_id), Some(RecoveryState::Staged));
    let codes = svc
        .audit_records(100)
        .expect("load audit chain")
        .into_iter()
        .map(|record| record.payload.reason_code)
        .collect::<Vec<_>>();
    let committed = codes
        .iter()
        .position(|code| code == "apply_committed")
        .unwrap();
    let finalize = codes
        .iter()
        .position(|code| code == "recovery_finalize_failed")
        .unwrap();
    assert!(committed < finalize);
}

#[test]
fn apply_lost_commit_acknowledgement_is_recovery_ambiguity_not_blast_drift() {
    let (sk, vk) = keypair();
    let clock = MockClock::starting_at(5_000);
    let mut svc = service(vk);
    let approved = approve_through(
        &mut svc,
        &sk,
        &clock,
        FORWARD,
        "sess-commit-unknown",
        "nonce-commit-unknown",
    );
    let mut conn = MockConn::new(REL, IDS).failing_commit();
    let mut recovery = FaultRecoveryStore::new(RecoveryFault::None);
    let error = run_apply_with_recovery(&mut svc, &approved, &mut conn, &mut recovery, &clock)
        .expect_err("lost COMMIT acknowledgement is ambiguous");
    assert_eq!(error.data.code, ErrorCode::RecoveryFailed.as_str());
    assert!(error.message.contains("COMMIT OUTCOME UNKNOWN"));
    let recovery_id = format!("recovery-{}", approved.proposal_id);
    assert_eq!(recovery.state(&recovery_id), Some(RecoveryState::Staged));
    let records = svc.audit_records(100).expect("load audit chain");
    assert!(
        records
            .iter()
            .any(|record| record.payload.reason_code == "apply_precommit_intent")
    );
    assert!(
        !records
            .iter()
            .any(|record| record.payload.reason_code == "apply_committed")
    );
    assert!(
        records
            .iter()
            .any(|record| record.payload.reason_code == "apply_commit_ambiguous")
    );
}

#[test]
fn revert_final_audit_failure_leaves_reverting_and_never_records_revert_failed() {
    let (sk, vk) = keypair();
    let clock = MockClock::starting_at(5_000);
    let sink = SharedSink::new(FailOnReasonSink::new("revert_committed"));
    let mut svc = service_with_sink(vk, sink);
    let approved = approve_through(
        &mut svc,
        &sk,
        &clock,
        FORWARD,
        "sess-revert-audit-fail",
        "nonce-apply-revert-audit-fail",
    );
    let mut apply_conn = MockConn::new(REL, IDS);
    let mut recovery = FaultRecoveryStore::new(RecoveryFault::None);
    let applied =
        run_apply_with_recovery(&mut svc, &approved, &mut apply_conn, &mut recovery, &clock)
            .expect("apply before revert");
    let approval = signed_revert_approval(
        &svc,
        &sk,
        &applied.recovery_id,
        "nonce-revert-audit-fail",
        &clock,
    );
    let mut revert_conn = MockRevertConn::default();
    let probe = revert_conn.clone();
    let error = svc
        .execute_revert(&approval, &mut recovery, &mut revert_conn, &clock)
        .expect_err("failed final revert audit cannot return success");
    assert_eq!(error.data.code, ErrorCode::AuditFailed.as_str());
    assert!(probe.inner().committed, "primary revert already committed");
    assert_eq!(
        recovery.state(&applied.recovery_id),
        Some(RecoveryState::Reverting)
    );
    let codes = svc
        .audit_records(100)
        .expect("load audit chain")
        .into_iter()
        .map(|record| record.payload.reason_code)
        .collect::<Vec<_>>();
    assert!(codes.iter().any(|code| code == "revert_precommit_intent"));
    assert!(!codes.iter().any(|code| code == "revert_failed"));
}

#[test]
fn committed_revert_with_recovery_finalization_failure_is_not_revert_failed() {
    let (sk, vk) = keypair();
    let clock = MockClock::starting_at(5_000);
    let mut svc = service(vk);
    let approved = approve_through(
        &mut svc,
        &sk,
        &clock,
        FORWARD,
        "sess-revert-finalize-fail",
        "nonce-apply-revert-finalize-fail",
    );
    let mut apply_conn = MockConn::new(REL, IDS);
    let mut recovery = FaultRecoveryStore::new(RecoveryFault::MarkReverted);
    let applied =
        run_apply_with_recovery(&mut svc, &approved, &mut apply_conn, &mut recovery, &clock)
            .expect("apply before revert");
    let approval = signed_revert_approval(
        &svc,
        &sk,
        &applied.recovery_id,
        "nonce-revert-finalize-fail",
        &clock,
    );
    let mut revert_conn = MockRevertConn::default();
    let probe = revert_conn.clone();
    let error = svc
        .execute_revert(&approval, &mut recovery, &mut revert_conn, &clock)
        .expect_err("mark_reverted failure cannot return success");
    assert_eq!(error.data.code, ErrorCode::RecoveryFailed.as_str());
    assert!(probe.inner().committed);
    assert_eq!(
        recovery.state(&applied.recovery_id),
        Some(RecoveryState::Reverting)
    );
    let codes = svc
        .audit_records(100)
        .expect("load audit chain")
        .into_iter()
        .map(|record| record.payload.reason_code)
        .collect::<Vec<_>>();
    assert!(codes.iter().any(|code| code == "revert_committed"));
    assert!(codes.iter().any(|code| code == "revert_finalize_failed"));
    assert!(!codes.iter().any(|code| code == "revert_failed"));
}

#[test]
fn revert_lost_commit_acknowledgement_preserves_reverting_ambiguity() {
    let (sk, vk) = keypair();
    let clock = MockClock::starting_at(5_000);
    let mut svc = service(vk);
    let approved = approve_through(
        &mut svc,
        &sk,
        &clock,
        FORWARD,
        "sess-revert-commit-unknown",
        "nonce-apply-revert-commit-unknown",
    );
    let mut apply_conn = MockConn::new(REL, IDS);
    let mut recovery = FaultRecoveryStore::new(RecoveryFault::None);
    let applied =
        run_apply_with_recovery(&mut svc, &approved, &mut apply_conn, &mut recovery, &clock)
            .expect("apply before revert");
    let approval = signed_revert_approval(
        &svc,
        &sk,
        &applied.recovery_id,
        "nonce-revert-commit-unknown",
        &clock,
    );
    let mut revert_conn = MockRevertConn::failing_commit();
    let error = svc
        .execute_revert(&approval, &mut recovery, &mut revert_conn, &clock)
        .expect_err("lost revert COMMIT acknowledgement is ambiguous");
    assert_eq!(error.data.code, ErrorCode::RecoveryFailed.as_str());
    assert!(error.message.contains("COMMIT OUTCOME UNKNOWN"));
    assert_eq!(
        recovery.state(&applied.recovery_id),
        Some(RecoveryState::Reverting)
    );
    let codes = svc
        .audit_records(100)
        .expect("load audit chain")
        .into_iter()
        .map(|record| record.payload.reason_code)
        .collect::<Vec<_>>();
    assert!(codes.iter().any(|code| code == "revert_commit_ambiguous"));
    assert!(!codes.iter().any(|code| code == "revert_failed"));
}

#[test]
fn revert_precommit_audit_failure_never_opens_primary_transaction() {
    let (sk, vk) = keypair();
    let clock = MockClock::starting_at(5_000);
    let sink = SharedSink::new(FailOnReasonSink::new("revert_precommit_intent"));
    let mut svc = service_with_sink(vk, sink);
    let approved = approve_through(
        &mut svc,
        &sk,
        &clock,
        FORWARD,
        "sess-revert-precommit-fail",
        "nonce-apply-revert-precommit-fail",
    );
    let mut apply_conn = MockConn::new(REL, IDS);
    let mut recovery = FaultRecoveryStore::new(RecoveryFault::None);
    let applied =
        run_apply_with_recovery(&mut svc, &approved, &mut apply_conn, &mut recovery, &clock)
            .expect("apply before revert");
    let approval = signed_revert_approval(
        &svc,
        &sk,
        &applied.recovery_id,
        "nonce-revert-precommit-fail",
        &clock,
    );
    let mut revert_conn = MockRevertConn::default();
    let probe = revert_conn.clone();
    let error = svc
        .execute_revert(&approval, &mut recovery, &mut revert_conn, &clock)
        .expect_err("missing pre-commit revert intent must abort");
    assert_eq!(error.data.code, ErrorCode::AuditFailed.as_str());
    assert!(!probe.inner().began);
    assert_eq!(
        recovery.state(&applied.recovery_id),
        Some(RecoveryState::Applied),
        "safe pre-BEGIN failure releases the receipt for a fresh signed retry"
    );
}
