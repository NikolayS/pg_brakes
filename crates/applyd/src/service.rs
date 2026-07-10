//! The `pgb-applyd` Experimental Write service. It holds the
//! propose→dry_run→approve→apply lifecycle
//! STATE in-process, TTL'd via an injected [`Clock`], and drives the merged
//! grant-gated apply floor ([`guarded_apply_with_grant`]) for writes.
//!
//! # What it owns
//! - **proposal records** (`{statement, role, session_id, expected_rows}`), TTL'd;
//! - the **cached [`BlastRadius`]** per proposal (from the real dry-run);
//! - **elevation requests**, canonical operator inspections, and externally
//!   signed §14.3 **grants** (held in-process — the grant NEVER crosses to the
//!   agent and the private signing key NEVER enters applyd);
//! - the **[`NonceStore`]** + the approver **[`VerifyingKey`]** (the apply-time
//!   trust roots) + the **[`PolicyConfig`]**;
//! - a shared audit sink for covered request/inspection/approval/apply records.
//!   Final write records are appended separately from primary commit and are not
//!   atomically co-committed.
//!
//! # The security-critical invariant (issue #67)
//! At [`Service::apply`] the [`LiveRequest`] is re-derived from the **STORED
//! proposal record**, NEVER from apply-time params. The `apply` RPC carries only
//! `{proposal_id, confirm_rows, confirm_token}`, so the RPC Interface accepts no
//! replacement statement/role/session. The service pins those fields from its
//! record, and the binding hash + `verify_for_apply` (inside
//! [`guarded_apply_with_grant`]) reject any divergence.
//!
//! # DB-free core
//! The service owns the STATE and the ORDERING; the DB connections are passed in
//! per call ([`Service::dry_run`] takes a `&mut dyn Rehearsal`, [`Service::apply`]
//! a `&mut dyn ApplyConn`). This is the same seam the engine uses — so the unit
//! tests drive a `MockRehearsal`/`MockConn` and the binary/integration tests drive
//! the PostgreSQL Adapters. Grant crypto and guards are reused, not
//! reimplemented here.

use std::collections::BTreeMap;

use ed25519_dalek::{Signature, VerifyingKey};

use pgb_audit::record::{Principal as AuditPrincipal, WriteSafetyRefs};
use pgb_audit::{Decision, IntentTiers, NewEntry, SharedSink, Sink};
use pgb_cli::request::Proposal as RequestProposal;
use pgb_cli::webhook::WebhookSender;
use pgb_cli::{ApprovalAuthority, ApprovalFlow, ApprovalRequest, NonceStore, Principal, RequestId};
use pgb_clone_orchestrator::apply::ApplyConn;
use pgb_clone_orchestrator::{
    ApplyError, DryRunError, GrantedApplyError, LiveRequest, Proposal, RecoveryJournal, Rehearsal,
    RevertConn, RevertError, WriteKind, classify, dry_run, guarded_apply_with_grant_and_recovery,
    propose, revert,
};
use pgb_core::{ApplyBarrier, BlastRadius, Clock, InversePlan};
use pgb_policy::revert_approval_message;
use pgb_policy::{GrantBinding, GrantError, GrantToken, PolicyConfig};

use crate::protocol::{
    ApplyResult, ApproveResult, DryRunResult, ErrorCode, InspectApprovalResult, ProposeResult,
    RequestElevationResult, RevertResult, RpcError,
};
use crate::recovery::{
    RecoveryMaterial, RecoveryStore, RevertApprovalEvidence, inverse_digest, recovery_id_for,
};

/// Default approval-request lifetime (5 minutes). The separate hard ceiling
/// below permits an operator to request more time explicitly, but stale requests
/// are short-lived by default.
pub const DEFAULT_REQUEST_TTL_MILLIS: u64 = 5 * 60 * 1_000;

/// Hard upper bound on every operator grant, independently re-checked when the
/// signed evidence returns to the daemon. A client cannot extend this limit by
/// forging an absolute expiry or bypassing the inspection call.
pub const MAX_GRANT_TTL_MILLIS: u64 = 30 * 60 * 1_000;

/// Per-call database and deterministic-time Adapters for an apply workflow.
/// Grouping them keeps the public workflow Interface small while preserving
/// injectable seams for adversarial tests.
pub struct ApplyAdapters<'a> {
    conn: &'a mut dyn ApplyConn,
    recovery: &'a mut dyn RecoveryStore,
    barrier: &'a dyn ApplyBarrier,
    clock: &'a dyn Clock,
}

impl<'a> ApplyAdapters<'a> {
    /// Bind the four runtime Adapters once for one apply attempt.
    pub fn new(
        conn: &'a mut dyn ApplyConn,
        recovery: &'a mut dyn RecoveryStore,
        barrier: &'a dyn ApplyBarrier,
        clock: &'a dyn Clock,
    ) -> Self {
        Self {
            conn,
            recovery,
            barrier,
            clock,
        }
    }
}

/// Recovery journal used by the service's committing apply path. The complete
/// inverse is first staged in the durable Recovery Store, then a hash-chained
/// intent record bound to `{proposal_id, recovery_id, inverse_digest}` is
/// appended. Both happen while the primary transaction is still open; either
/// failure aborts that transaction. They are separate `_meta` transactions and
/// are deliberately not described as an atomic cross-database commit.
struct AuditedRecoveryJournal<'a> {
    inner: &'a mut dyn RecoveryStore,
    sink: SharedSink,
    live: &'a LiveRequest,
    clock: &'a dyn Clock,
}

impl RecoveryJournal for AuditedRecoveryJournal<'_> {
    fn persist_before_commit(
        &mut self,
        proposal_id: &str,
        inverse: &InversePlan,
    ) -> Result<(), ApplyError> {
        self.inner.persist_before_commit(proposal_id, inverse)?;
        let recovery_id = recovery_id_for(proposal_id);
        let digest = inverse_digest(inverse).map_err(|error| {
            ApplyError::Recovery(format!(
                "pre-commit intent digest failed after recovery staging: {error}"
            ))
        })?;
        let entry = NewEntry {
            statement_text: self.live.statement_text.clone(),
            decision: Decision::Allow,
            reason_code: "apply_precommit_intent".into(),
            reason: Some(format!(
                "authorized apply intent staged before primary commit; proposal={proposal_id}; \
                 recovery={recovery_id}; inverse_digest={digest}"
            )),
            principal: AuditPrincipal {
                role: self.live.role.clone(),
                session_id: Some(self.live.session_id.clone()),
                principal: None,
            },
            intent: IntentTiers::from_statement(
                &self.live.role,
                &self.live.statement_text,
                Some("applyd".into()),
            ),
            write_safety: WriteSafetyRefs {
                dry_run_id: Some(proposal_id.to_string()),
                blast_radius_ref: None,
                recovery_id: Some(recovery_id),
                inverse_digest: Some(digest),
            },
        };
        self.sink
            .append(entry, self.clock.now_unix_millis())
            .map(|_| ())
            .map_err(|error| {
                ApplyError::Recovery(format!(
                    "durable pre-commit audit intent append failed after recovery staging: {error}"
                ))
            })
    }
}

/// A stored proposal record — the binding facts the apply re-derives from. The
/// `role`/`session_id` are pinned HERE at propose time so the apply can NEVER be
/// presented a different role/session (the issue #67 invariant).
#[derive(Debug, Clone)]
struct ProposalRecord {
    proposal: Proposal,
    role: String,
    session_id: String,
    kind: WriteKind,
    relation: String,
    /// Filled at dry_run: the real measured blast radius + the confirm token.
    dry_run: Option<DryRunState>,
}

/// The cached dry-run state for a proposal (the real `BlastRadius` + the token).
#[derive(Debug, Clone)]
struct DryRunState {
    blast_radius: BlastRadius,
    total_rows: u64,
    confirm_token: String,
}

/// Owned snapshot of one still-pending approval request and the metadata the
/// service keeps beside the generic approval-flow store.
#[derive(Debug, Clone)]
struct PendingApproval {
    proposal_id: String,
    request: ApprovalRequest,
    reason: String,
}

/// The exact binding returned to one operator by `inspect_approval`. Approval
/// accepts only this inspected payload, preventing an alternate locally signed
/// binding from skipping the inspection step.
#[derive(Debug, Clone)]
struct InspectedApproval {
    approver_id: String,
    binding: GrantBinding,
}

/// Experimental Write service. Generic over the
/// [`WebhookSender`], the apply-time [`NonceStore`] the §4 floor consumes, and
/// the flow's own (apply-unused) nonce store. The audit sink is the cloneable
/// [`SharedSink`] so covered flow/apply records target one `_meta` chain. Final
/// records are not atomically co-committed with primary mutations.
pub struct Service<W: WebhookSender, NA: NonceStore, NF: NonceStore> {
    /// The approval flow owns request creation/storage. applyd performs operator
    /// inspection and validates externally signed evidence itself; the §4 floor
    /// (`guarded_apply_with_grant`) performs apply-time verify+nonce-consume.
    flow: ApprovalFlow<SharedSink, W, NF>,
    /// A clone of the SAME shared sink, for the apply-path audit record.
    sink: SharedSink,
    /// The apply-time nonce store the §4 floor consumes (the replay-defense root).
    apply_nonces: NA,
    /// The approver public key the §4 floor verifies grants against.
    verifying_key: VerifyingKey,
    /// The policy bridged onto the apply (clone.provider + pitr).
    policy: PolicyConfig,
    /// The only database role this daemon is configured to execute as. Proposal
    /// role is an asserted invariant, not caller-selected metadata.
    execution_role: String,
    /// Proposal records, keyed by proposal id (TTL'd via the clock).
    proposals: BTreeMap<String, ProposalRecord>,
    /// Grants minted by approve, keyed by proposal id.
    grants: BTreeMap<String, GrantToken>,
    /// Map request id → proposal id (so approve can find the proposal).
    request_to_proposal: BTreeMap<String, String>,
    /// Human reason associated with each pending request.
    request_reasons: BTreeMap<String, String>,
    /// Last canonical binding actually disclosed to each pending request's
    /// operator. Approval must return this exact payload.
    inspected_approvals: BTreeMap<String, InspectedApproval>,
    /// Monotonic counter for unique request ids.
    next_request: u64,
}

impl<W: WebhookSender, NA: NonceStore, NF: NonceStore> Service<W, NA, NF> {
    /// Build the service from its parts. `flow` already wraps the shared sink +
    /// webhook + the flow's verifying key/nonce store; `sink` is a clone of the
    /// SAME shared sink for the apply-path record; `apply_nonces` +
    /// `verifying_key` are the approval/apply trust roots. `execution_role` is
    /// the daemon's actual database role and every proposal must match it.
    pub fn new(
        flow: ApprovalFlow<SharedSink, W, NF>,
        sink: SharedSink,
        apply_nonces: NA,
        verifying_key: VerifyingKey,
        policy: PolicyConfig,
        execution_role: impl Into<String>,
    ) -> Self {
        Service {
            flow,
            sink,
            apply_nonces,
            verifying_key,
            policy,
            execution_role: execution_role.into(),
            proposals: BTreeMap::new(),
            grants: BTreeMap::new(),
            request_to_proposal: BTreeMap::new(),
            request_reasons: BTreeMap::new(),
            inspected_approvals: BTreeMap::new(),
            next_request: 0,
        }
    }

    /// **`propose`** — mint a TTL'd proposal, pinning the role/session into the
    /// stored record (the apply re-derives from these, never from apply-time
    /// params). Classifies the statement up front so a non-rehearsable shape is
    /// refused here (default-deny) before any DB touch.
    pub fn propose(
        &mut self,
        sql: &str,
        expected_rows: Option<u64>,
        role: &str,
        session_id: &str,
        clock: &dyn Clock,
    ) -> Result<ProposeResult, RpcError> {
        if self.execution_role.trim().is_empty() || role != self.execution_role {
            let refusal = ErrorCode::NotRehearsable.error(format!(
                "proposal role `{role}` does not match applyd execution role `{}`",
                self.execution_role
            ));
            return Err(self.audit_refusal_then(sql, role, session_id, refusal, clock));
        }
        // Classify up front: refuse a non-certified shape (DDL/TRUNCATE/…) now.
        // S5 #76 item 1: a structural refusal (the "delete a DB"/DROP/TRUNCATE
        // headline) must leave a verifiable BLOCK record on the shared `_meta`
        // chain (SPEC §3/§10 "rejects recorded") — fail-closed.
        let (kind, relation) = match classify(sql) {
            Ok(kr) => kr,
            Err(e) => {
                let refusal = dry_run_error_to_rpc(e);
                return Err(self.audit_refusal_then(sql, role, session_id, refusal, clock));
            }
        };
        let proposal = propose(sql, expected_rows, clock);
        let id = proposal.id.clone();
        let ttl = proposal.ttl_millis;
        self.proposals.insert(
            id.clone(),
            ProposalRecord {
                proposal,
                role: role.to_string(),
                session_id: session_id.to_string(),
                kind,
                relation,
                dry_run: None,
            },
        );
        if let Err(error) = self.audit_decision(
            sql,
            role,
            session_id,
            None,
            Some(&id),
            Decision::Allow,
            "proposal_recorded",
            Some(format!(
                "write proposal {id} accepted for operator-provisioned rehearsal"
            )),
            clock,
        ) {
            self.proposals.remove(&id);
            return Err(ErrorCode::AuditFailed.error(format!(
                "proposal was accepted in memory but its audit record could not be appended: {error}"
            )));
        }
        Ok(ProposeResult {
            proposal_id: id,
            ttl_millis: ttl,
        })
    }

    /// **`dry_run`** — rehearse the proposal on `rehearsal` (the real in-txn
    /// measurement) → cache the §10.1 [`BlastRadius`] + mint a confirm token. A
    /// volatile / PK-less / non-rehearsable refusal surfaces as the matching
    /// recoverable error code (fail-closed).
    pub fn dry_run(
        &mut self,
        proposal_id: &str,
        rehearsal: &mut dyn Rehearsal,
        clock: &dyn Clock,
    ) -> Result<DryRunResult, RpcError> {
        let record = self
            .proposals
            .get(proposal_id)
            .filter(|r| !r.proposal.is_expired(clock))
            .ok_or_else(proposal_not_found)?;
        let proposal = record.proposal.clone();
        let relation = record.relation.clone();
        // Captured up front so a dry_run REFUSAL can be audited with the proposal's
        // own {statement, role, session} (S5 #76 item 1).
        let statement = record.proposal.statement.clone();
        let role = record.role.clone();
        let session_id = record.session_id.clone();

        // The real dry-run (refuses volatile / PK-less / non-rehearsable). A
        // refusal must leave a verifiable BLOCK record on the shared `_meta` chain
        // (SPEC §3/§10 "rejects recorded") — fail-closed.
        let blast_radius = match dry_run(&proposal, rehearsal, clock) {
            Ok(br) => br,
            Err(e) => {
                let refusal = dry_run_error_to_rpc(e);
                return Err(self.audit_refusal_then(
                    &statement,
                    &role,
                    &session_id,
                    refusal,
                    clock,
                ));
            }
        };
        let total_rows = blast_radius.affected.total_rows;
        let pk_set_checksum = match blast_radius
            .affected
            .pk_set_checksum
            .get(&relation)
            .cloned()
        {
            Some(c) => c,
            None => {
                let refusal =
                    ErrorCode::PkLess.error(format!("no pk_set_checksum for target `{relation}`"));
                return Err(self.audit_refusal_then(
                    &statement,
                    &role,
                    &session_id,
                    refusal,
                    clock,
                ));
            }
        };
        let exact_pk_set = match blast_radius
            .affected
            .exact_pk_set_by_table
            .get(&relation)
            .cloned()
        {
            Some(keys) => keys,
            None => {
                let refusal = ErrorCode::NotRehearsable.error(format!(
                    "dry-run has no verified exact PK set for target `{relation}`"
                ));
                return Err(self.audit_refusal_then(
                    &statement,
                    &role,
                    &session_id,
                    refusal,
                    clock,
                ));
            }
        };
        if exact_pk_set.is_empty() {
            let refusal = ErrorCode::NotRehearsable.error(format!(
                "certified exact-key write resolves to no live rows on `{relation}`"
            ));
            return Err(self.audit_refusal_then(&statement, &role, &session_id, refusal, clock));
        }
        if !blast_radius
            .target_identity
            .as_ref()
            .is_some_and(pgb_core::RowIdentity::is_catalog_bound)
        {
            let refusal = ErrorCode::NotRehearsable.error(format!(
                "dry-run lacks catalog-bound target identity for `{relation}`"
            ));
            return Err(self.audit_refusal_then(&statement, &role, &session_id, refusal, clock));
        }
        let reversible = blast_radius.reversible;
        let confirm_token = format!("ct-{proposal_id}-{total_rows}");

        self.audit_decision(
            &statement,
            &role,
            &session_id,
            None,
            Some(proposal_id),
            Decision::Allow,
            "rehearsal_certified",
            Some(format!(
                "rehearsal target certified {total_rows} exact rows; checksum {pk_set_checksum}"
            )),
            clock,
        )
        .map_err(|error| {
            ErrorCode::AuditFailed.error(format!(
                "rehearsal completed but its audit record could not be appended: {error}"
            ))
        })?;

        // Cache the measured blast radius on the record.
        if let Some(rec) = self.proposals.get_mut(proposal_id) {
            rec.dry_run = Some(DryRunState {
                blast_radius,
                total_rows,
                confirm_token: confirm_token.clone(),
            });
        }

        Ok(DryRunResult {
            total_rows,
            pk_set_checksum,
            exact_pk_set,
            reversible,
            confirm_token,
        })
    }

    /// **`request_elevation`** — open an `APPROVAL_REQUIRED` ticket for a dry-run
    /// proposal (SPEC §14.3). The ticket binds to the STORED proposal record
    /// (role/session/checksum), so the later grant authorizes exactly this
    /// proposal. A structural/irreversible op is refused by the flow's gate.
    pub fn request_elevation(
        &mut self,
        proposal_id: &str,
        reason: &str,
        clock: &dyn Clock,
    ) -> Result<RequestElevationResult, RpcError> {
        let record = self
            .proposals
            .get(proposal_id)
            .filter(|r| !r.proposal.is_expired(clock))
            .ok_or_else(proposal_not_found)?;
        let dry = record.dry_run.as_ref().ok_or_else(|| {
            ErrorCode::ConfirmMismatch.error("dry_run the proposal before elevating")
        })?;

        let req_proposal = binding_proposal(record, dry);
        let cap = req_proposal.cap;
        // EPIC #91 PR-B §4 disclosure: the side-effecting triggers the write fires.
        // Surfaced to the human at approval as a first-class fact (a trigger may write
        // a relation OUTSIDE the captured inverse — e.g. an audit table — whose effect
        // the typed-inverse does not undo).
        let side_effecting_triggers: Vec<String> = dry
            .blast_radius
            .triggers_fired
            .iter()
            .filter(|t| t.rows > 0)
            .map(|t| t.name.clone())
            .collect();
        let exact_pk_set =
            dry.blast_radius.affected.exact_pk_set_by_table[&record.relation].clone();
        let pk_set_checksum = dry.blast_radius.affected.pk_set_checksum[&record.relation].clone();
        let op = operation_for(record, dry);
        let requester_id = record.session_id.clone();

        self.next_request += 1;
        let request_id = format!("req-{:08x}", self.next_request);
        let id = RequestId(request_id.clone());

        let outcome = self
            .flow
            .request_elevation(
                id,
                req_proposal,
                requester_id,
                &op,
                DEFAULT_REQUEST_TTL_MILLIS,
                clock,
            )
            .map_err(elevation_error_to_rpc)?;

        self.request_to_proposal
            .insert(request_id.clone(), proposal_id.to_string());
        self.request_reasons
            .insert(request_id.clone(), reason.to_string());

        Ok(RequestElevationResult {
            request_id,
            ttl_millis: outcome
                .contract
                .expires_at_unix_millis
                .saturating_sub(clock.now_unix_millis()),
            cap_max_rows: cap.max_rows,
            cap_max_wal_bytes: cap.max_wal_bytes,
            side_effecting_triggers,
            exact_pk_set,
            pk_set_checksum,
        })
    }

    /// **`inspect_approval`** (operator hop, phase one) — return the complete
    /// canonical proposal binding and exact typed key set before any signature
    /// exists. The daemon fixes the absolute expiry, enforces the request and
    /// hard-TTL deadlines, and remembers exactly what was disclosed.
    pub fn inspect_approval(
        &mut self,
        request_id: &str,
        approver_id: &str,
        nonce: &str,
        grant_ttl_millis: u64,
        clock: &dyn Clock,
    ) -> Result<InspectApprovalResult, RpcError> {
        let pending = self.pending_approval(request_id, clock)?;
        authorize_operator(approver_id, &pending.request.requester_id)?;
        if nonce.trim().is_empty() {
            return Err(ErrorCode::GrantRejected.error("grant nonce must be non-empty"));
        }
        validate_grant_ttl(grant_ttl_millis)?;

        let now = clock.now_unix_millis();
        let requested_expiry = now.checked_add(grant_ttl_millis).ok_or_else(|| {
            ErrorCode::GrantRejected.error("grant expiry overflows Unix milliseconds")
        })?;
        let request_expiry = pending.request.expires_at();
        let expiry = requested_expiry.min(request_expiry);
        if expiry <= now {
            return Err(ErrorCode::GrantRejected.error("approval request has expired"));
        }

        let binding = pending
            .request
            .proposal
            .to_binding(nonce.to_string(), expiry);
        if binding.role != self.execution_role {
            return Err(ErrorCode::GrantRejected.error(format!(
                "approval role `{}` does not match applyd execution role `{}`",
                binding.role, self.execution_role
            )));
        }
        if !binding
            .target_catalog_identity
            .as_ref()
            .is_some_and(pgb_core::RowIdentity::is_catalog_bound)
        {
            return Err(ErrorCode::GrantRejected
                .error("approval binding lacks a catalog-bound target identity"));
        }

        let binding_hash = binding.binding_hash_hex();
        self.audit_decision(
            &pending.request.proposal.statement_text,
            &pending.request.proposal.role,
            &pending.request.proposal.session_id,
            Some(approver_id),
            Some(&pending.proposal_id),
            Decision::Allow,
            "approval_inspected",
            Some(format!(
                "approver `{approver_id}` inspected request {request_id}; binding {binding_hash}"
            )),
            clock,
        )
        .map_err(|e| {
            ErrorCode::AuditFailed.error(format!("approval inspection audit append failed: {e}"))
        })?;
        self.inspected_approvals.insert(
            request_id.to_string(),
            InspectedApproval {
                approver_id: approver_id.to_string(),
                binding: binding.clone(),
            },
        );

        Ok(InspectApprovalResult {
            request_id: request_id.to_string(),
            approver_id: approver_id.to_string(),
            reason: pending.reason,
            request_expires_at_unix_millis: request_expiry,
            max_grant_ttl_millis: MAX_GRANT_TTL_MILLIS,
            exact_pk_set: pending.request.proposal.exact_pk_set,
            binding,
            binding_hash,
        })
    }

    /// **`approve`** (operator hop, phase two) — accept only externally signed
    /// grant evidence. Private signing-key material never enters this module.
    /// The configured authority, pending request, previously inspected canonical
    /// binding, hard TTL, request deadline, signature, and execution role are all
    /// re-validated before the grant becomes usable by `apply`.
    pub fn approve_signed(
        &mut self,
        request_id: &str,
        approver_id: &str,
        binding: GrantBinding,
        signature_hex: &str,
        confirmation_evidence: &str,
        clock: &dyn Clock,
    ) -> Result<ApproveResult, RpcError> {
        let pending = self.pending_approval(request_id, clock)?;
        authorize_operator(approver_id, &pending.request.requester_id)?;
        if confirmation_evidence.trim().is_empty() {
            return Err(ErrorCode::GrantRejected
                .error("explicit operator confirmation evidence is required"));
        }
        if binding.nonce.trim().is_empty() {
            return Err(ErrorCode::GrantRejected.error("grant nonce must be non-empty"));
        }

        let now = clock.now_unix_millis();
        if binding.expiry_unix_millis <= now {
            return Err(ErrorCode::GrantRejected.error("signed grant has expired"));
        }
        let remaining_ttl = binding.expiry_unix_millis.saturating_sub(now);
        validate_grant_ttl(remaining_ttl)?;
        if binding.expiry_unix_millis > pending.request.expires_at() {
            return Err(
                ErrorCode::GrantRejected.error("signed grant outlives its approval request")
            );
        }
        if binding.role != self.execution_role {
            return Err(ErrorCode::GrantRejected.error(format!(
                "signed role `{}` does not match applyd execution role `{}`",
                binding.role, self.execution_role
            )));
        }

        let expected = pending
            .request
            .proposal
            .to_binding(binding.nonce.clone(), binding.expiry_unix_millis);
        if binding != expected {
            return Err(ErrorCode::GrantRejected
                .error("signed binding does not match the stored approval request"));
        }
        let inspected = self.inspected_approvals.get(request_id).ok_or_else(|| {
            ErrorCode::GrantRejected.error("inspect the approval before submitting a signature")
        })?;
        if inspected.approver_id != approver_id || inspected.binding != binding {
            return Err(ErrorCode::GrantRejected
                .error("signed binding does not match what this operator inspected"));
        }

        let grant = GrantToken {
            binding: binding.clone(),
            signature_hex: signature_hex.to_string(),
        };
        grant.verify_signature(&self.verifying_key).map_err(|e| {
            ErrorCode::GrantRejected.error(format!(
                "grant signature does not verify against the configured approval authority: {e}"
            ))
        })?;

        let binding_hash = binding.binding_hash_hex();
        self.audit_decision(
            &pending.request.proposal.statement_text,
            &pending.request.proposal.role,
            &pending.request.proposal.session_id,
            Some(approver_id),
            Some(&pending.proposal_id),
            Decision::Allow,
            "grant_signed",
            Some(format!(
                "approver `{approver_id}` submitted signed grant for request {request_id}; \
                 evidence `{confirmation_evidence}`; binding {binding_hash}"
            )),
            clock,
        )
        .map_err(|e| {
            ErrorCode::AuditFailed.error(format!("grant approval audit append failed: {e}"))
        })?;

        let proposal_id = pending.proposal_id;
        self.grants.insert(proposal_id.clone(), grant);
        // One accepted grant resolves every pending ticket for this proposal.
        // The generic flow store remains immutable through its public Interface,
        // so these owner maps are the service's single-use enforcement seam.
        let invalidated_requests: Vec<String> = self
            .request_to_proposal
            .iter()
            .filter(|(_, id)| *id == &proposal_id)
            .map(|(request_id, _)| request_id.clone())
            .collect();
        for invalidated in invalidated_requests {
            self.request_to_proposal.remove(&invalidated);
            self.request_reasons.remove(&invalidated);
            self.inspected_approvals.remove(&invalidated);
        }

        Ok(ApproveResult {
            request_id: request_id.to_string(),
            nonce: binding.nonce,
            binding_hash,
            expiry_unix_millis: binding.expiry_unix_millis,
        })
    }

    /// Verify a signed, time-boxed operator approval for one Recovery Receipt.
    /// Durable nonce consumption is performed by [`RecoveryStore`] immediately
    /// after this check, so replay remains impossible across daemon restarts.
    pub fn authorize_revert(
        &self,
        recovery_id: &str,
        approver_id: &str,
        nonce: &str,
        expiry_unix_millis: u64,
        signature_hex: &str,
        clock: &dyn Clock,
    ) -> Result<RevertApprovalEvidence, RpcError> {
        if recovery_id.is_empty() || approver_id.is_empty() || nonce.is_empty() {
            return Err(ErrorCode::GrantRejected
                .error("revert approval identity, approver, and nonce must be non-empty"));
        }
        let now = clock.now_unix_millis();
        if now >= expiry_unix_millis {
            return Err(ErrorCode::GrantRejected.error("revert approval has expired"));
        }
        if expiry_unix_millis.saturating_sub(now) > MAX_GRANT_TTL_MILLIS {
            return Err(ErrorCode::GrantRejected.error(format!(
                "revert approval exceeds the hard {MAX_GRANT_TTL_MILLIS}ms lifetime ceiling"
            )));
        }
        let bytes = hex::decode(signature_hex).map_err(|_| {
            ErrorCode::GrantRejected.error("revert approval signature is not valid hex")
        })?;
        let raw: [u8; 64] = bytes.as_slice().try_into().map_err(|_| {
            ErrorCode::GrantRejected.error("revert approval signature must be 64 bytes")
        })?;
        let signature = Signature::from_bytes(&raw);
        let message = revert_approval_message(recovery_id, approver_id, nonce, expiry_unix_millis);
        self.verifying_key
            .verify_strict(&message, &signature)
            .map_err(|_| {
                ErrorCode::GrantRejected.error(
                    "revert approval signature does not verify against the configured approver key",
                )
            })?;
        Ok(RevertApprovalEvidence {
            recovery_id: recovery_id.to_string(),
            approver_id: approver_id.to_string(),
            nonce: nonce.to_string(),
            expiry_unix_millis,
            signature_hex: signature_hex.to_ascii_lowercase(),
        })
    }

    /// Append one revert lifecycle event, binding it to the durable Recovery
    /// Receipt and inverse digest whenever verified material is available.
    fn audit_revert_event(
        &mut self,
        approval: &RevertApprovalEvidence,
        material: Option<&RecoveryMaterial>,
        decision: Decision,
        reason_code: &str,
        reason: String,
        clock: &dyn Clock,
    ) -> Result<(), RpcError> {
        let digest = material
            .map(|material| inverse_digest(&material.inverse))
            .transpose()
            .map_err(|error| {
                ErrorCode::RecoveryFailed.error(format!(
                    "could not bind revert audit evidence to the verified inverse: {error}"
                ))
            })?;
        let execution_role = self.execution_role.clone();
        self.audit_decision_with_safety(
            &format!("REVERT RECOVERY {}", approval.recovery_id),
            &execution_role,
            "operator-revert",
            Some(&approval.approver_id),
            decision,
            reason_code,
            Some(reason),
            WriteSafetyRefs {
                dry_run_id: material.map(|material| material.proposal_id.clone()),
                blast_radius_ref: None,
                recovery_id: Some(approval.recovery_id.clone()),
                inverse_digest: digest,
            },
            clock,
        )
        .map_err(|error| {
            ErrorCode::AuditFailed.error(format!(
                "revert audit append `{reason_code}` failed: {error}"
            ))
        })
    }

    /// Execute one approved revert with durable intent and explicit ambiguous
    /// states around the non-atomic primary/`_meta` boundary.
    pub fn execute_revert(
        &mut self,
        approval: &RevertApprovalEvidence,
        recovery: &mut dyn RecoveryStore,
        conn: &mut dyn RevertConn,
        clock: &dyn Clock,
    ) -> Result<RevertResult, RpcError> {
        if let Err(error) = recovery.record_revert_approval(approval) {
            let rpc = ErrorCode::GrantRejected.error(format!(
                "signed revert approval was already used or could not be persisted: {error}"
            ));
            self.audit_revert_event(
                approval,
                None,
                Decision::Block,
                "revert_refused",
                rpc.message.clone(),
                clock,
            )?;
            return Err(rpc);
        }

        let material = match recovery.begin_revert(&approval.recovery_id, &approval.nonce) {
            Ok(material) => material,
            Err(error) => {
                let rpc = ErrorCode::RevertFailed.error(error.to_string());
                self.audit_revert_event(
                    approval,
                    None,
                    Decision::Block,
                    "revert_failed",
                    rpc.message.clone(),
                    clock,
                )?;
                return Err(rpc);
            }
        };

        // Authoritative intent is durable before the primary revert transaction
        // opens and is bound to the verified inverse. If the append fails, no
        // primary mutation has occurred; release APPLIED for a fresh approval
        // when possible, otherwise preserve REVERTING as explicit ambiguity.
        if let Err(audit_error) = self.audit_revert_event(
            approval,
            Some(&material),
            Decision::Allow,
            "revert_precommit_intent",
            "authorized revert intent recorded before primary transaction".into(),
            clock,
        ) {
            return match recovery.mark_revert_failed(
                &approval.recovery_id,
                "pre-commit revert intent could not be audited",
            ) {
                Ok(()) => Err(audit_error),
                Err(state_error) => Err(ErrorCode::AuditFailed.error(format!(
                    "{}; recovery release also failed: {state_error}; state remains REVERTING and \
                     requires reconciliation",
                    audit_error.message
                ))),
            };
        }

        match revert(&material.inverse, conn) {
            Ok(report) => {
                // The definitive success event is post-commit and cannot roll the
                // primary transaction back. Append it before REVERTING→REVERTED;
                // sink failure therefore leaves explicit REVERTING ambiguity and
                // can never be mislabeled `revert_failed`.
                self.audit_revert_event(
                    approval,
                    Some(&material),
                    Decision::Allow,
                    "revert_committed",
                    format!("{} rows restored", report.total_restored),
                    clock,
                )?;
                if let Err(state_error) = recovery.mark_reverted(&approval.recovery_id) {
                    let reason = format!(
                        "revert committed and was audited, but its Recovery Receipt could not be \
                         finalized: {state_error}; state remains ambiguous"
                    );
                    self.audit_revert_event(
                        approval,
                        Some(&material),
                        Decision::Block,
                        "revert_finalize_failed",
                        reason.clone(),
                        clock,
                    )?;
                    return Err(ErrorCode::RecoveryFailed.error(reason));
                }
                Ok(RevertResult {
                    reverted: true,
                    recovery_id: approval.recovery_id.clone(),
                    rows_restored: report.total_restored,
                })
            }
            Err(error @ RevertError::CommitOutcomeUnknown(_)) => {
                let reason = format!(
                    "{error}; preserving REVERTING because the primary commit outcome is unknown"
                );
                self.audit_revert_event(
                    approval,
                    Some(&material),
                    Decision::Block,
                    "revert_commit_ambiguous",
                    reason.clone(),
                    clock,
                )?;
                Err(ErrorCode::RecoveryFailed.error(reason))
            }
            Err(error) => {
                let reason = error.to_string();
                let state_result = recovery.mark_revert_failed(&approval.recovery_id, &reason);
                let audited_reason = match &state_result {
                    Ok(()) => reason.clone(),
                    Err(state_error) => format!(
                        "revert transaction failed ({reason}) and recovery state could not be \
                         released: {state_error}"
                    ),
                };
                self.audit_revert_event(
                    approval,
                    Some(&material),
                    Decision::Block,
                    "revert_failed",
                    audited_reason.clone(),
                    clock,
                )?;
                if state_result.is_err() {
                    return Err(ErrorCode::RecoveryFailed.error(audited_reason));
                }
                Err(ErrorCode::RevertFailed.error(reason))
            }
        }
    }

    /// **`apply`** — apply a dry-run + approved proposal under the §4 grant-gated
    /// floor. The agent presents ONLY `{proposal_id, confirm_rows, confirm_token}`:
    /// the [`LiveRequest`] is re-derived from the STORED record (statement, params,
    /// role, session, proposal_id), so the agent can never swap what is applied.
    ///
    /// Order (fail-closed):
    /// 1. proposal live + dry-run done (else `PROPOSAL_NOT_FOUND` / `CONFIRM_MISMATCH`);
    /// 2. `confirm_rows` matches the dry-run total + token matches (the forcing fn);
    /// 3. a grant exists (else `APPROVAL_REQUIRED`);
    /// 4. [`guarded_apply_with_grant`] — verifies the grant (binding/nonce/expiry)
    ///    AND runs the §4 guards (apply-time PK-set re-check); any divergence
    ///    REJECTS with `GRANT_REJECTED`/`BLAST_DRIFT` and **no mutation**.
    pub fn apply(
        &mut self,
        proposal_id: &str,
        confirm_rows: u64,
        confirm_token: Option<&str>,
        adapters: ApplyAdapters<'_>,
    ) -> Result<ApplyResult, RpcError> {
        self.apply_returning_inverse(proposal_id, confirm_rows, confirm_token, adapters)
            .map(|(res, _inverse)| res)
    }

    /// As [`Service::apply`], but also returns the **captured typed-inverse** the
    /// apply produced (the §10.3 [`pgb_core::InversePlan`]). The wire `apply`
    /// discards it; the in-process IT uses it to drive the REAL revert and prove
    /// the apply was reversible (the captured inverse restores the pre-state),
    /// rather than reconstructing the inverse out-of-band.
    pub fn apply_returning_inverse(
        &mut self,
        proposal_id: &str,
        confirm_rows: u64,
        confirm_token: Option<&str>,
        adapters: ApplyAdapters<'_>,
    ) -> Result<(ApplyResult, pgb_core::InversePlan), RpcError> {
        let ApplyAdapters {
            conn,
            recovery,
            barrier,
            clock,
        } = adapters;
        let record = match self
            .proposals
            .get(proposal_id)
            .filter(|r| !r.proposal.is_expired(clock))
            .cloned()
        {
            Some(record) => record,
            None => {
                let error = proposal_not_found();
                self.audit_boundary_refusal("APPLY PROPOSAL", proposal_id, None, &error, clock)?;
                return Err(error);
            }
        };
        let live = LiveRequest {
            statement_text: record.proposal.statement.clone(),
            normalized_params: vec![],
            role: record.role.clone(),
            session_id: record.session_id.clone(),
            proposal_id: proposal_id.to_string(),
        };
        let dry = match record.dry_run.clone() {
            Some(dry) => dry,
            None => {
                let error = ErrorCode::ConfirmMismatch
                    .error("apply requires a prior dry_run to establish the guard");
                return Err(self.audit_apply_refusal(&live, error, clock));
            }
        };

        // (2) confirm_rows forcing function (SPEC §4): the caller must confirm the
        //     dry-run's affected row count, and the token must match.
        if confirm_rows != dry.total_rows {
            let error = ErrorCode::ConfirmMismatch.error(format!(
                "confirm_rows {confirm_rows} != dry-run affected rows {}",
                dry.total_rows
            ));
            return Err(self.audit_apply_refusal(&live, error, clock));
        }
        if let Some(token) = confirm_token
            && token != dry.confirm_token
        {
            let error =
                ErrorCode::ConfirmMismatch.error("confirm_token does not match the dry-run token");
            return Err(self.audit_apply_refusal(&live, error, clock));
        }

        // (3) a grant must exist (else the apply is blocked pending approval).
        let grant = match self.grants.get(proposal_id).cloned() {
            Some(grant) => grant,
            None => {
                let error =
                    ErrorCode::ApprovalRequired.error("no approved grant for this proposal");
                return Err(self.audit_apply_refusal(&live, error, clock));
            }
        };

        // (4) The LiveRequest above was re-derived from the STORED record —
        //     NEVER from apply-time params. This is the issue #67 invariant.
        let kind = record.kind;
        let relation = record.relation.clone();
        let blast_radius = dry.blast_radius.clone();

        // The §4 grant-gated floor: verify (binding/nonce/expiry) + the §4
        // guards. The journal stages the inverse and appends authoritative
        // pre-commit intent evidence before the primary COMMIT is permitted.
        let result = {
            let mut journal = AuditedRecoveryJournal {
                inner: recovery,
                sink: self.sink.clone(),
                live: &live,
                clock,
            };
            guarded_apply_with_grant_and_recovery(
                &self.policy,
                &grant,
                &live,
                &self.verifying_key,
                &mut self.apply_nonces,
                kind,
                &relation,
                &blast_radius,
                conn,
                &mut journal,
                barrier,
                clock,
            )
        };

        match result {
            Ok((applied, _bridged)) => {
                let recovery_id = recovery_id_for(proposal_id);
                // Single-use: consume the proposal + grant so neither replays.
                self.proposals.remove(proposal_id);
                self.grants.remove(proposal_id);
                let reversible = applied.inverse.kind == pgb_core::InverseKind::PreimageUpsert
                    || !applied.inverse.rows.is_empty();
                let digest = inverse_digest(&applied.inverse).map_err(|error| {
                    ErrorCode::RecoveryFailed.error(format!(
                        "the bounded write committed but its staged inverse digest could not be \
                         re-derived for finalization: {error}"
                    ))
                })?;
                // The definitive success append is necessarily post-commit and
                // non-atomic. Keep the Recovery Store STAGED until this append
                // succeeds: if the sink fails, STAGED is explicit ambiguity and
                // blocks subsequent writes instead of leaving a clean APPLIED row
                // with no definitive audit outcome.
                self.audit_apply_with_recovery(
                    &live,
                    Decision::Allow,
                    "apply_committed",
                    Some(format!(
                        "{} rows committed (reversible)",
                        applied.rows_written
                    )),
                    &recovery_id,
                    &digest,
                    clock,
                )
                .map_err(|e| {
                    ErrorCode::AuditFailed.error(format!(
                        "the bounded write committed but its audit record could not be \
                         appended to the _meta chain: {e}; recovery remains STAGED and \
                         requires reconciliation"
                    ))
                })?;
                // Only a fully audited committed apply advances to APPLIED. This
                // transition is still a separate transaction; failure leaves
                // STAGED and is recorded without retracting the truthful
                // `apply_committed` fact above.
                if let Err(e) = recovery.mark_applied(&recovery_id) {
                    let message = format!(
                        "the bounded write committed and was audited, but recovery finalization \
                         failed: {e}; recovery outcome remains ambiguous"
                    );
                    self.audit_apply_with_recovery(
                        &live,
                        Decision::Block,
                        "recovery_finalize_failed",
                        Some(message.clone()),
                        &recovery_id,
                        &digest,
                        clock,
                    )
                    .map_err(|ae| {
                        ErrorCode::AuditFailed.error(format!(
                            "{message}; additionally the finalization failure could not be \
                             audited: {ae}"
                        ))
                    })?;
                    return Err(ErrorCode::RecoveryFailed.error(message));
                }
                Ok((
                    ApplyResult {
                        applied: true,
                        rows_written: applied.rows_written,
                        reversible,
                        recovery_id,
                    },
                    applied.inverse,
                ))
            }
            Err(e) => {
                let rpc = granted_apply_error_to_rpc(&e);
                let commit_ambiguous = matches!(
                    e,
                    GrantedApplyError::Apply(ApplyError::CommitOutcomeUnknown(_))
                );
                let audit_code = if commit_ambiguous {
                    "apply_commit_ambiguous"
                } else {
                    &rpc.data.code
                };
                // A pre-commit refusal/abort or an ambiguous COMMIT acknowledgement
                // is itself evidence. Never call the latter an ordinary failed
                // apply: its STAGED Recovery Receipt remains load-bearing.
                self.audit_apply(
                    &live,
                    Decision::Block,
                    audit_code,
                    Some(rpc.message.clone()),
                    clock,
                )
                .map_err(|ae| {
                    ErrorCode::AuditFailed.error(format!(
                        "an apply outcome ({audit_code}) could not be audited to the _meta \
                         chain: {ae}"
                    ))
                })?;
                Err(rpc)
            }
        }
    }

    /// Append one apply-path audit record to the SAME shared `_meta` chain the flow
    /// uses (so the full lifecycle is on one chain). **Fail-closed (S5 #75):** the
    /// append `Result` is surfaced (not swallowed) — a failed append is fatal to the
    /// guarantee that every apply decision leaves tamper-evident evidence, matching
    /// the warden (`run.rs` "fatal") and proxy (`session.rs` `?`).
    ///
    /// # Ordering caveat (honest disclosure)
    /// The `_meta` chain is a **separate connection** from the apply txn, so no
    /// audit row is co-committed atomically with the deterministic write. The
    /// [`AuditedRecoveryJournal`] appends bound intent before primary commit; the
    /// definitive `apply_committed` event is appended after commit. A final append
    /// failure therefore cannot undo the mutation: the caller receives
    /// `AUDIT_FAILED` and the Recovery Store remains explicitly `STAGED` for
    /// reconciliation. There is no cross-database atomicity claim.
    fn audit_apply(
        &mut self,
        live: &LiveRequest,
        decision: Decision,
        reason_code: &str,
        reason: Option<String>,
        clock: &dyn Clock,
    ) -> Result<(), pgb_audit::SinkError> {
        self.audit_decision(
            &live.statement_text,
            &live.role,
            &live.session_id,
            None,
            Some(&live.proposal_id),
            decision,
            reason_code,
            reason,
            clock,
        )
    }

    /// Append a post-commit/finalization record bound to the same durable
    /// Recovery Receipt and typed-inverse digest as the pre-commit intent.
    #[allow(clippy::too_many_arguments)]
    fn audit_apply_with_recovery(
        &mut self,
        live: &LiveRequest,
        decision: Decision,
        reason_code: &str,
        reason: Option<String>,
        recovery_id: &str,
        inverse_digest: &str,
        clock: &dyn Clock,
    ) -> Result<(), pgb_audit::SinkError> {
        self.audit_decision_with_safety(
            &live.statement_text,
            &live.role,
            &live.session_id,
            None,
            decision,
            reason_code,
            reason,
            WriteSafetyRefs {
                dry_run_id: Some(live.proposal_id.clone()),
                blast_radius_ref: None,
                recovery_id: Some(recovery_id.to_string()),
                inverse_digest: Some(inverse_digest.to_string()),
            },
            clock,
        )
    }

    fn audit_apply_refusal(
        &mut self,
        live: &LiveRequest,
        refusal: RpcError,
        clock: &dyn Clock,
    ) -> RpcError {
        match self.audit_apply(
            live,
            Decision::Block,
            &refusal.data.code,
            Some(refusal.message.clone()),
            clock,
        ) {
            Ok(()) => refusal,
            Err(error) => ErrorCode::AuditFailed.error(format!(
                "an apply was refused ({}) but its audit record could not be appended: {error}",
                refusal.data.code
            )),
        }
    }

    /// Audit a protocol-boundary refusal that has no live stored statement
    /// (for example an unknown Recovery Receipt or proposal id). This keeps
    /// malformed/replayed operator attempts in the authoritative chain without
    /// inventing SQL that was never proposed.
    pub fn audit_boundary_refusal(
        &mut self,
        action: &str,
        reference: &str,
        principal_id: Option<&str>,
        refusal: &RpcError,
        clock: &dyn Clock,
    ) -> Result<(), RpcError> {
        let statement = format!("{action} {reference}");
        let role = self.execution_role.clone();
        self.audit_decision(
            &statement,
            &role,
            "applyd-boundary",
            principal_id,
            Some(reference),
            Decision::Block,
            &refusal.data.code,
            Some(refusal.message.clone()),
            clock,
        )
        .map_err(|error| {
            ErrorCode::AuditFailed.error(format!(
                "a boundary refusal ({}) could not be appended to the audit chain: {error}",
                refusal.data.code
            ))
        })
    }

    /// Append ONE decision record to the shared `_meta` chain, from the raw
    /// `{statement, role, session}` in hand (no [`LiveRequest`] required). This is
    /// the path the **structural/dry-run REFUSALS** use (S5 #76, item 1): a refused
    /// `propose`/`dry_run` would otherwise leave ZERO audit trace, violating SPEC
    /// §3/§10 "rejects recorded". It is the same fail-closed append the apply path
    /// uses — the `Result` is surfaced, never swallowed.
    ///
    /// The write-path [`IntentTiers`] are POPULATED from the statement (S5 #76,
    /// item 4): `IntentTiers::from_statement` derives T0 (role) + T1 (SQL class +
    /// any `/* intent: … */` annotation). RiskEngine stays a stub = Allow per
    /// §15.1 — this is capture/log only.
    #[allow(clippy::too_many_arguments)]
    fn audit_decision(
        &mut self,
        statement_text: &str,
        role: &str,
        session_id: &str,
        principal_id: Option<&str>,
        proposal_id: Option<&str>,
        decision: Decision,
        reason_code: &str,
        reason: Option<String>,
        clock: &dyn Clock,
    ) -> Result<(), pgb_audit::SinkError> {
        self.audit_decision_with_safety(
            statement_text,
            role,
            session_id,
            principal_id,
            decision,
            reason_code,
            reason,
            WriteSafetyRefs {
                dry_run_id: proposal_id.map(str::to_string),
                blast_radius_ref: None,
                ..WriteSafetyRefs::default()
            },
            clock,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn audit_decision_with_safety(
        &mut self,
        statement_text: &str,
        role: &str,
        session_id: &str,
        principal_id: Option<&str>,
        decision: Decision,
        reason_code: &str,
        reason: Option<String>,
        write_safety: WriteSafetyRefs,
        clock: &dyn Clock,
    ) -> Result<(), pgb_audit::SinkError> {
        let entry = NewEntry {
            statement_text: statement_text.to_string(),
            decision,
            reason_code: reason_code.to_string(),
            reason,
            principal: AuditPrincipal {
                role: role.to_string(),
                session_id: Some(session_id.to_string()),
                principal: principal_id.map(str::to_string),
            },
            // S5 #76 item 4: populate the write-path intent tiers from the data in
            // hand (was `IntentTiers::default()` — empty). `application_name` is the
            // daemon ("applyd") since the write path has no session GUC to read.
            intent: IntentTiers::from_statement(role, statement_text, Some("applyd".into())),
            write_safety,
        };
        self.sink.append(entry, clock.now_unix_millis()).map(|_| ())
    }

    /// Audit a structural/dry-run REFUSAL, then return the appropriate error.
    /// **Fail-closed (item 1):** if the audit append itself fails, the caller is
    /// told the operation failed via `AUDIT_FAILED` rather than getting the
    /// (now-unrecorded) refusal — no enforcement decision is silently lost. The
    /// `_meta` append uses the cross-process-serialized path (item 2).
    fn audit_refusal_then(
        &mut self,
        statement_text: &str,
        role: &str,
        session_id: &str,
        refusal: RpcError,
        clock: &dyn Clock,
    ) -> RpcError {
        // The refusal's own stable code is the reason_code we record.
        let reason_code = refusal.data.code.clone();
        let reason = Some(refusal.message.clone());
        match self.audit_decision(
            statement_text,
            role,
            session_id,
            None,
            None,
            Decision::Block,
            &reason_code,
            reason,
            clock,
        ) {
            Ok(()) => refusal,
            Err(e) => ErrorCode::AuditFailed.error(format!(
                "a write proposal was refused ({reason_code}) but the refusal could not be \
                 appended to the _meta chain: {e}"
            )),
        }
    }

    /// Resolve one request through both owner maps and the generic flow store,
    /// then prove its recorded proposal still equals the daemon's canonical
    /// proposal + dry-run state. Returning an owned snapshot keeps later audit
    /// and state transitions borrow-safe without weakening the comparison.
    fn pending_approval(
        &self,
        request_id: &str,
        clock: &dyn Clock,
    ) -> Result<PendingApproval, RpcError> {
        let proposal_id = self
            .request_to_proposal
            .get(request_id)
            .cloned()
            .ok_or_else(|| ErrorCode::ProposalNotFound.error("no such pending approval request"))?;
        let reason = self
            .request_reasons
            .get(request_id)
            .cloned()
            .ok_or_else(|| {
                ErrorCode::GrantRejected.error("approval request reason metadata is missing")
            })?;
        let request = self
            .flow
            .store()
            .pending_for_approval(&RequestId(request_id.to_string()), clock)
            .map_err(|e| ErrorCode::ProposalNotFound.error(e.to_string()))?
            .clone();
        if request.proposal.proposal_id != proposal_id {
            return Err(ErrorCode::GrantRejected
                .error("approval request maps to a different stored proposal"));
        }
        let record = self
            .proposals
            .get(&proposal_id)
            .filter(|record| !record.proposal.is_expired(clock))
            .ok_or_else(proposal_not_found)?;
        if record.role != self.execution_role {
            return Err(ErrorCode::GrantRejected.error(format!(
                "stored proposal role `{}` does not match applyd execution role `{}`",
                record.role, self.execution_role
            )));
        }
        let dry = record.dry_run.as_ref().ok_or_else(|| {
            ErrorCode::GrantRejected.error("stored approval proposal has no dry-run binding")
        })?;
        let canonical = binding_proposal(record, dry);
        if request.proposal != canonical {
            return Err(ErrorCode::GrantRejected
                .error("approval request binding differs from canonical stored proposal state"));
        }

        Ok(PendingApproval {
            proposal_id,
            request,
            reason,
        })
    }

    /// Read the audit tail (oldest-first), up to `limit` (most-recent window).
    /// Delegates to the shared sink (the canonical `_meta` chain).
    pub fn audit_records(
        &self,
        limit: usize,
    ) -> Result<Vec<pgb_audit::AuditRecord>, pgb_audit::SinkError> {
        let all = self.sink.load_chain()?;
        let start = all.len().saturating_sub(limit);
        Ok(all[start..].to_vec())
    }

    /// The forward SQL + the WHERE predicate for a live proposal, re-derived from
    /// the STORED record (the binary's `PgApplyConn` needs both: the full forward
    /// statement to run, and the predicate to recompute the affected-PK set +
    /// capture pre-images). Returns `None` for an unknown/expired proposal so the
    /// caller fail-closes with `PROPOSAL_NOT_FOUND`.
    ///
    /// This is part of the issue #67 invariant: the SQL the conn runs comes from
    /// the service's own record, never from apply-time params.
    pub fn apply_sql_for(&self, proposal_id: &str, clock: &dyn Clock) -> Option<(String, String)> {
        let record = self
            .proposals
            .get(proposal_id)
            .filter(|r| !r.proposal.is_expired(clock))?;
        let statement = record.proposal.statement.clone();
        let where_sql = extract_where(&statement);
        Some((statement, where_sql))
    }
}

// ---- helpers: build the binding source + the certified op -------------------

/// Enforce the independent-human gate without accepting a caller-controlled
/// principal kind. This RPC is operator-only, so the only supplied identity is
/// always represented as an approver and still cannot equal the requester.
fn authorize_operator(approver_id: &str, requester_id: &str) -> Result<(), RpcError> {
    if approver_id.trim().is_empty() || approver_id.trim() != approver_id {
        return Err(ErrorCode::GrantRejected
            .error("approver identity must be non-empty and have no surrounding whitespace"));
    }
    ApprovalAuthority
        .authorize(&Principal::approver(approver_id), requester_id)
        .map_err(|e| ErrorCode::GrantRejected.error(e.to_string()))
}

/// Validate both requested and signed remaining grant lifetimes against the
/// daemon's hard policy ceiling.
fn validate_grant_ttl(ttl_millis: u64) -> Result<(), RpcError> {
    if ttl_millis == 0 || ttl_millis > MAX_GRANT_TTL_MILLIS {
        return Err(ErrorCode::GrantRejected.error(format!(
            "grant TTL must be between 1ms and {MAX_GRANT_TTL_MILLIS}ms"
        )));
    }
    Ok(())
}

/// The default ROW-cap headroom (EPIC #91 PR-B): the dry-run's measured row
/// footprint, +10%, pre-filled as the suggested `max_rows`. The row count is a
/// precise, low-noise measure (the same `pg_stat_xact_*` deltas at dry-run and
/// apply), so a tight headroom is right. The approver may tighten/raise per §14.2.
const DEFAULT_ROW_HEADROOM: f64 = 0.10;

/// The default WAL-byte cap headroom — deliberately **generous** (a 4× multiplier
/// plus a floor). The dry-run measures WAL on a **rolled-back** rehearsal, which
/// systematically UNDER-counts a committed apply's WAL (commit records, full-page
/// writes, `FOR UPDATE` heap-lock WAL, checkpoint timing). A tight WAL cap would
/// false-positive on that normal commit overhead; the WAL cap is a backstop against
/// **pathological** WAL blowup, not a precise pin (that is the row cap's job).
const DEFAULT_WAL_HEADROOM: f64 = 3.0; // → 4× the measured WAL
/// A WAL-cap floor so a tiny / zero dry-run WAL measure still admits a normal small
/// commit's overhead (64 KiB).
const DEFAULT_WAL_FLOOR_BYTES: u64 = 64 * 1024;

/// Build the §14.3 [`RequestProposal`] (the flow's binding source) from the
/// stored record + the cached dry-run.
fn binding_proposal(record: &ProposalRecord, dry: &DryRunState) -> RequestProposal {
    // Bind the exact target checksum and pre-fill the approver-authorized cap:
    // `max_rows` from the dry-run footprint + 10%, and `max_wal_bytes` generously
    // (4× + a 64 KiB floor) since a rolled-back rehearsal under-measures commit WAL.
    let rows_cap = dry
        .blast_radius
        .suggested_cap(DEFAULT_ROW_HEADROOM)
        .max_rows;
    let wal_cap = dry
        .blast_radius
        .suggested_cap(DEFAULT_WAL_HEADROOM)
        .max_wal_bytes
        .max(DEFAULT_WAL_FLOOR_BYTES);
    let cap = pgb_core::WriteCap::new(rows_cap, wal_cap);
    RequestProposal {
        proposal_id: record.proposal.id.clone(),
        statement_text: record.proposal.statement.clone(),
        normalized_params: vec![],
        role: record.role.clone(),
        session_id: record.session_id.clone(),
        dry_run_lsn: dry.blast_radius.clone_lsn.clone(),
        target_pk_set_checksum: dry
            .blast_radius
            .affected
            .pk_set_checksum
            .get(&record.relation)
            .cloned()
            .expect("dry-run state is stored only after target checksum validation"),
        target_catalog_identity: dry.blast_radius.target_identity.clone(),
        exact_pk_set: dry.blast_radius.affected.exact_pk_set_by_table[&record.relation].clone(),
        cap,
    }
}

/// The certified [`Operation`] behind a dry-run record, so the elevation gate can
/// refuse a structural/irreversible op.
fn operation_for(record: &ProposalRecord, dry: &DryRunState) -> pgb_core::inverse::Operation {
    use pgb_core::inverse::Operation;
    let has_preimage = dry.blast_radius.reversible;
    match record.kind {
        WriteKind::Update => Operation::Update {
            has_preimage,
            has_pk: true,
        },
        WriteKind::Delete => Operation::Delete {
            has_preimage,
            has_pk: true,
        },
    }
}

/// Extract the top-level `WHERE` predicate of a `DELETE`/`UPDATE` from its parsed
/// AST and render it back to SQL (`"true"` when there is no `WHERE`). The
/// `PgApplyConn` uses this to recompute the affected-PK set + capture pre-images
/// on the exact predicate the proposal carries. AST-derived (not a text slice) so
/// a `WHERE` inside a subquery / string literal cannot fool it.
pub fn extract_where(statement: &str) -> String {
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

// ---- error translations: engine/flow errors → the recoverable contract ------

fn proposal_not_found() -> RpcError {
    ErrorCode::ProposalNotFound.error("no live proposal with that id (unknown or TTL-expired)")
}

/// Map a [`DryRunError`] to the matching recoverable code.
fn dry_run_error_to_rpc(e: DryRunError) -> RpcError {
    match e {
        DryRunError::Volatile(r) => ErrorCode::Volatile.error(r.to_string()),
        DryRunError::PkLess(rel) => {
            ErrorCode::PkLess.error(format!("target relation `{rel}` has no primary key"))
        }
        DryRunError::NotRehearsable(m) => ErrorCode::NotRehearsable.error(m),
        // EPIC #91 PR-A: a steerable (non-self-determined) predicate is a
        // NOT_REHEARSABLE-class refusal (the same recoverable contract as the other
        // certify-time structural refusals).
        DryRunError::NotSelfDetermined(r) => ErrorCode::NotRehearsable.error(format!(
            "predicate is not self-determined (steerable); restrict the WHERE to the \
             primary key + literals: {r}"
        )),
        DryRunError::Expired(id) => {
            ErrorCode::ProposalNotFound.error(format!("proposal `{id}` expired"))
        }
        DryRunError::Backend(m) => {
            ErrorCode::NotRehearsable.error(format!("rehearsal failed: {m}"))
        }
    }
}

/// Map a [`GrantedApplyError`] to the matching recoverable code. Grant
/// verification failures → `GRANT_REJECTED`; an apply-time magnitude over-cap or
/// effect drift → `BLAST_DRIFT`; anything else fail-closed.
fn granted_apply_error_to_rpc(e: &GrantedApplyError) -> RpcError {
    match e {
        GrantedApplyError::Grant(GrantError::BindingMismatch) => ErrorCode::GrantRejected
            .error("grant binding mismatch (statement/param/session/proposal/cap swap)"),
        GrantedApplyError::Grant(g) => ErrorCode::GrantRejected.error(g.to_string()),
        // EPIC #91 PR-B: the live write's magnitude exceeded the approved cap — a
        // recoverable drift (re-propose / re-approve with a larger cap). → BLAST_DRIFT.
        GrantedApplyError::Apply(ApplyError::Recovery(_) | ApplyError::CommitOutcomeUnknown(_)) => {
            ErrorCode::RecoveryFailed.error(e.to_string())
        }
        GrantedApplyError::Apply(ApplyError::CapExceeded { .. }) => {
            ErrorCode::BlastDrift.error(e.to_string())
        }
        GrantedApplyError::Apply(a) => ErrorCode::BlastDrift.error(a.to_string()),
        GrantedApplyError::Inconsistent(m) => {
            ErrorCode::GrantRejected.error(format!("inconsistent grant binding: {m}"))
        }
        // EPIC #91 PR-A apply-path defense in depth: a steerable predicate is
        // rejected before the apply txn opens. Surfaced as GRANT_REJECTED (a
        // grant-path refusal) — a grant for such a statement should never have been
        // minted (the dry-run gate refuses it before approval).
        GrantedApplyError::NotSelfDetermined(r) => ErrorCode::GrantRejected
            .error(format!("predicate is not self-determined (steerable): {r}")),
    }
}

/// Map an elevation refusal to the recoverable contract.
fn elevation_error_to_rpc(e: pgb_cli::ElevationError) -> RpcError {
    match e {
        pgb_cli::ElevationError::Refused(r) => {
            ErrorCode::NotRehearsable.error(format!("structural/irreversible op refused: {r}"))
        }
        pgb_cli::ElevationError::Request(r) => ErrorCode::ProposalNotFound.error(r.to_string()),
    }
}
