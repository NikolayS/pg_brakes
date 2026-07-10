//! Durable write-ahead recovery material for guarded writes.
//!
//! The primary write transaction and `_meta` database cannot be atomically
//! committed together. This Module therefore uses an explicit state machine:
//! persist the complete typed inverse as `STAGED` before primary commit, mark it
//! `APPLIED` only after commit returns **and** the definitive audit event is
//! appended, and permit an operator revert only from `APPLIED`. A leftover
//! `STAGED` row is intentionally ambiguous and blocks new write processing until
//! an operator reconciles it.

use std::collections::BTreeMap;

use pgb_clone_orchestrator::{ApplyError, RecoveryJournal};
use pgb_core::InversePlan;
use sha2::{Digest, Sha256};

/// Prefix used for stable, non-secret recovery handles.
const RECOVERY_ID_PREFIX: &str = "recovery-";

/// A persisted recovery record's lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryState {
    /// Inverse is durable; primary commit outcome is not yet certified.
    Staged,
    /// Primary commit returned success; operator revert is available.
    Applied,
    /// One operator currently owns the revert attempt.
    Reverting,
    /// Revert committed successfully.
    Reverted,
    /// The primary write was proven not to have committed.
    Aborted,
}

impl RecoveryState {
    fn parse(value: &str) -> Result<Self, RecoveryError> {
        match value {
            "STAGED" => Ok(Self::Staged),
            "APPLIED" => Ok(Self::Applied),
            "REVERTING" => Ok(Self::Reverting),
            "REVERTED" => Ok(Self::Reverted),
            "ABORTED" => Ok(Self::Aborted),
            other => Err(RecoveryError::Corrupt(format!(
                "unknown recovery state `{other}`"
            ))),
        }
    }
}

/// Verified recovery material returned to the operator-only revert workflow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryMaterial {
    /// Stable recovery handle.
    pub recovery_id: String,
    /// Proposal whose write produced this inverse.
    pub proposal_id: String,
    /// Hash-verified typed inverse.
    pub inverse: InversePlan,
}

/// Signed operator approval persisted before an inverse can be acquired.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevertApprovalEvidence {
    /// Recovery Receipt being authorized.
    pub recovery_id: String,
    /// Human/operator principal that signed.
    pub approver_id: String,
    /// Globally single-use nonce.
    pub nonce: String,
    /// Wall-clock expiry bound into the signature.
    pub expiry_unix_millis: u64,
    /// Ed25519 signature over [`revert_approval_message`].
    pub signature_hex: String,
}

/// Fail-closed recovery persistence or lifecycle error.
#[derive(Debug, thiserror::Error)]
pub enum RecoveryError {
    /// Serialization/deserialization of typed recovery material failed.
    #[error("recovery serialization failed: {0}")]
    Serialization(#[from] serde_json::Error),
    /// The `_meta` repository failed.
    #[error("recovery repository failed: {0}")]
    Backend(String),
    /// No recovery row exists for the handle.
    #[error("recovery `{0}` was not found")]
    NotFound(String),
    /// The requested state transition is not permitted.
    #[error("recovery `{recovery_id}` is {actual:?}; expected {expected:?}")]
    InvalidState {
        /// Recovery handle.
        recovery_id: String,
        /// Required current state.
        expected: RecoveryState,
        /// Actual current state.
        actual: RecoveryState,
    },
    /// Stored JSON no longer matches its staged integrity digest.
    #[error("recovery `{0}` failed inverse integrity verification")]
    HashMismatch(String),
    /// Stored fields cannot be interpreted safely.
    #[error("corrupt recovery record: {0}")]
    Corrupt(String),
    /// Ambiguous pre-commit records require operator reconciliation.
    #[error("ambiguous recovery material exists ({0:?}); refusing new writes until reconciled")]
    AmbiguousState(Vec<String>),
}

/// Repository Interface used by apply and operator-only revert workflows.
pub trait RecoveryStore: RecoveryJournal {
    /// Mark the pre-commit staged record as a committed, revertible write.
    fn mark_applied(&mut self, recovery_id: &str) -> Result<(), RecoveryError>;
    /// Append signed operator approval evidence. The nonce is unique and may
    /// never be overwritten, providing durable single-use semantics.
    fn record_revert_approval(
        &mut self,
        approval: &RevertApprovalEvidence,
    ) -> Result<(), RecoveryError>;
    /// Verify an `APPLIED` inverse and atomically acquire it for revert.
    fn begin_revert(
        &mut self,
        recovery_id: &str,
        approval_nonce: &str,
    ) -> Result<RecoveryMaterial, RecoveryError>;
    /// Record successful completion of the revert.
    fn mark_reverted(&mut self, recovery_id: &str) -> Result<(), RecoveryError>;
    /// Release a failed revert for a future operator attempt, preserving evidence.
    fn mark_revert_failed(&mut self, recovery_id: &str, error: &str) -> Result<(), RecoveryError>;
    /// Refuse write processing while a prior primary commit outcome is ambiguous.
    fn ensure_no_ambiguous(&mut self) -> Result<(), RecoveryError>;
}

/// Stable recovery handle derived from the already-unique proposal handle.
pub fn recovery_id_for(proposal_id: &str) -> String {
    format!("{RECOVERY_ID_PREFIX}{proposal_id}")
}

fn serialize_inverse(inverse: &InversePlan) -> Result<(String, String), RecoveryError> {
    let json = serde_json::to_string(inverse)?;
    let digest = Sha256::digest(json.as_bytes());
    Ok((json, format!("sha256:{}", hex::encode(digest))))
}

/// Digest of the canonical serialized typed inverse used by the durable
/// recovery repository. Audit intent records use this exact helper so their
/// binding cannot drift from `write_recovery.inverse_hash`.
pub fn inverse_digest(inverse: &InversePlan) -> Result<String, RecoveryError> {
    serialize_inverse(inverse).map(|(_, digest)| digest)
}

fn decode_verified(
    recovery_id: &str,
    json: &str,
    expected_hash: &str,
) -> Result<InversePlan, RecoveryError> {
    let actual = format!("sha256:{}", hex::encode(Sha256::digest(json.as_bytes())));
    if actual != expected_hash {
        return Err(RecoveryError::HashMismatch(recovery_id.to_string()));
    }
    Ok(serde_json::from_str(json)?)
}

/// PostgreSQL `_meta` Adapter for [`RecoveryStore`].
pub struct PgRecoveryStore<'a> {
    client: &'a mut postgres::Client,
}

impl<'a> PgRecoveryStore<'a> {
    /// Wrap an authenticated `pgb_audit_writer` connection.
    pub fn new(client: &'a mut postgres::Client) -> Self {
        Self { client }
    }

    fn state(&mut self, recovery_id: &str) -> Result<RecoveryState, RecoveryError> {
        let row = self
            .client
            .query_opt(
                "SELECT state FROM pgb_audit.write_recovery WHERE recovery_id = $1",
                &[&recovery_id],
            )
            .map_err(|e| RecoveryError::Backend(e.to_string()))?
            .ok_or_else(|| RecoveryError::NotFound(recovery_id.to_string()))?;
        RecoveryState::parse(row.get::<_, String>(0).as_str())
    }

    fn transition(
        &mut self,
        recovery_id: &str,
        from: RecoveryState,
        to: RecoveryState,
        error: Option<&str>,
    ) -> Result<(), RecoveryError> {
        let changed = match to {
            RecoveryState::Applied if from == RecoveryState::Staged => self.client.execute(
                "UPDATE pgb_audit.write_recovery \
                 SET state = 'APPLIED', applied_at = now(), last_error = NULL \
                 WHERE recovery_id = $1 AND state = 'STAGED'",
                &[&recovery_id],
            ),
            RecoveryState::Reverting => self.client.execute(
                "UPDATE pgb_audit.write_recovery SET state = 'REVERTING', last_error = NULL \
                 WHERE recovery_id = $1 AND state = 'APPLIED'",
                &[&recovery_id],
            ),
            RecoveryState::Reverted => self.client.execute(
                "UPDATE pgb_audit.write_recovery \
                 SET state = 'REVERTED', reverted_at = now(), last_error = NULL \
                 WHERE recovery_id = $1 AND state = 'REVERTING'",
                &[&recovery_id],
            ),
            RecoveryState::Applied if from == RecoveryState::Reverting => self.client.execute(
                "UPDATE pgb_audit.write_recovery SET state = 'APPLIED', last_error = $2 \
                 WHERE recovery_id = $1 AND state = 'REVERTING'",
                &[&recovery_id, &error],
            ),
            _ => {
                return Err(RecoveryError::Corrupt(format!(
                    "unsupported transition {from:?} -> {to:?}"
                )));
            }
        }
        .map_err(|e| RecoveryError::Backend(e.to_string()))?;
        if changed == 1 {
            return Ok(());
        }
        let actual = self.state(recovery_id)?;
        Err(RecoveryError::InvalidState {
            recovery_id: recovery_id.to_string(),
            expected: from,
            actual,
        })
    }
}

impl RecoveryJournal for PgRecoveryStore<'_> {
    fn persist_before_commit(
        &mut self,
        proposal_id: &str,
        inverse: &InversePlan,
    ) -> Result<(), ApplyError> {
        let recovery_id = recovery_id_for(proposal_id);
        let (json, hash) = serialize_inverse(inverse)
            .map_err(|e| ApplyError::Recovery(format!("durable recovery staging failed: {e}")))?;
        self.client
            .execute(
                "INSERT INTO pgb_audit.write_recovery \
                 (recovery_id, proposal_id, inverse_json, inverse_hash, state) \
                 VALUES ($1, $2, $3, $4, 'STAGED')",
                &[&recovery_id, &proposal_id, &json, &hash],
            )
            .map_err(|e| ApplyError::Recovery(format!("durable recovery staging failed: {e}")))?;
        Ok(())
    }
}

impl RecoveryStore for PgRecoveryStore<'_> {
    fn mark_applied(&mut self, recovery_id: &str) -> Result<(), RecoveryError> {
        self.transition(
            recovery_id,
            RecoveryState::Staged,
            RecoveryState::Applied,
            None,
        )
    }

    fn record_revert_approval(
        &mut self,
        approval: &RevertApprovalEvidence,
    ) -> Result<(), RecoveryError> {
        let expiry = i64::try_from(approval.expiry_unix_millis).map_err(|_| {
            RecoveryError::Corrupt("revert approval expiry exceeds PostgreSQL bigint".into())
        })?;
        self.client
            .execute(
                "INSERT INTO pgb_audit.write_revert_approval \
                 (nonce, recovery_id, approver_id, expiry_millis, signature_hex) \
                 VALUES ($1, $2, $3, $4, $5)",
                &[
                    &approval.nonce,
                    &approval.recovery_id,
                    &approval.approver_id,
                    &expiry,
                    &approval.signature_hex,
                ],
            )
            .map_err(|e| {
                RecoveryError::Backend(format!("could not persist single-use revert approval: {e}"))
            })?;
        Ok(())
    }

    fn begin_revert(
        &mut self,
        recovery_id: &str,
        approval_nonce: &str,
    ) -> Result<RecoveryMaterial, RecoveryError> {
        let approved: bool = self
            .client
            .query_one(
                "SELECT EXISTS (SELECT 1 FROM pgb_audit.write_revert_approval \
                 WHERE recovery_id = $1 AND nonce = $2)",
                &[&recovery_id, &approval_nonce],
            )
            .map_err(|e| RecoveryError::Backend(e.to_string()))?
            .get(0);
        if !approved {
            return Err(RecoveryError::Corrupt(format!(
                "no durable signed approval `{approval_nonce}` for `{recovery_id}`"
            )));
        }
        let row = self
            .client
            .query_opt(
                "SELECT proposal_id, inverse_json, inverse_hash, state \
                 FROM pgb_audit.write_recovery WHERE recovery_id = $1",
                &[&recovery_id],
            )
            .map_err(|e| RecoveryError::Backend(e.to_string()))?
            .ok_or_else(|| RecoveryError::NotFound(recovery_id.to_string()))?;
        let proposal_id: String = row.get(0);
        let json: String = row.get(1);
        let hash: String = row.get(2);
        let actual = RecoveryState::parse(row.get::<_, String>(3).as_str())?;
        if actual != RecoveryState::Applied {
            return Err(RecoveryError::InvalidState {
                recovery_id: recovery_id.to_string(),
                expected: RecoveryState::Applied,
                actual,
            });
        }
        let inverse = decode_verified(recovery_id, &json, &hash)?;
        self.transition(
            recovery_id,
            RecoveryState::Applied,
            RecoveryState::Reverting,
            None,
        )?;
        Ok(RecoveryMaterial {
            recovery_id: recovery_id.to_string(),
            proposal_id,
            inverse,
        })
    }

    fn mark_reverted(&mut self, recovery_id: &str) -> Result<(), RecoveryError> {
        self.transition(
            recovery_id,
            RecoveryState::Reverting,
            RecoveryState::Reverted,
            None,
        )
    }

    fn mark_revert_failed(&mut self, recovery_id: &str, error: &str) -> Result<(), RecoveryError> {
        self.transition(
            recovery_id,
            RecoveryState::Reverting,
            RecoveryState::Applied,
            Some(error),
        )
    }

    fn ensure_no_ambiguous(&mut self) -> Result<(), RecoveryError> {
        let ids = self
            .client
            .query(
                "SELECT state || ':' || recovery_id FROM pgb_audit.write_recovery \
                 WHERE state IN ('STAGED', 'REVERTING') ORDER BY recovery_id",
                &[],
            )
            .map_err(|e| RecoveryError::Backend(e.to_string()))?
            .into_iter()
            .map(|row| row.get::<_, String>(0))
            .collect::<Vec<_>>();
        if ids.is_empty() {
            Ok(())
        } else {
            Err(RecoveryError::AmbiguousState(ids))
        }
    }
}

#[derive(Debug, Clone)]
struct MemoryRecord {
    proposal_id: String,
    json: String,
    hash: String,
    state: RecoveryState,
    last_error: Option<String>,
}

/// In-memory Adapter used by DB-free tests. It exercises the same state machine
/// and integrity verification as the PostgreSQL Adapter.
#[derive(Debug, Default)]
pub struct InMemoryRecoveryStore {
    rows: BTreeMap<String, MemoryRecord>,
    approvals: BTreeMap<String, RevertApprovalEvidence>,
}

impl InMemoryRecoveryStore {
    /// Construct an empty repository.
    pub fn new() -> Self {
        Self::default()
    }

    /// State inspection for focused tests.
    pub fn state(&self, recovery_id: &str) -> Option<RecoveryState> {
        self.rows.get(recovery_id).map(|row| row.state)
    }
}

impl RecoveryJournal for InMemoryRecoveryStore {
    fn persist_before_commit(
        &mut self,
        proposal_id: &str,
        inverse: &InversePlan,
    ) -> Result<(), ApplyError> {
        let recovery_id = recovery_id_for(proposal_id);
        if self.rows.contains_key(&recovery_id) {
            return Err(ApplyError::Recovery(format!(
                "durable recovery staging failed: duplicate `{recovery_id}`"
            )));
        }
        let (json, hash) = serialize_inverse(inverse)
            .map_err(|e| ApplyError::Recovery(format!("durable recovery staging failed: {e}")))?;
        self.rows.insert(
            recovery_id,
            MemoryRecord {
                proposal_id: proposal_id.to_string(),
                json,
                hash,
                state: RecoveryState::Staged,
                last_error: None,
            },
        );
        Ok(())
    }
}

impl RecoveryStore for InMemoryRecoveryStore {
    fn mark_applied(&mut self, recovery_id: &str) -> Result<(), RecoveryError> {
        let row = self
            .rows
            .get_mut(recovery_id)
            .ok_or_else(|| RecoveryError::NotFound(recovery_id.to_string()))?;
        transition_memory(
            recovery_id,
            row,
            RecoveryState::Staged,
            RecoveryState::Applied,
        )
    }

    fn record_revert_approval(
        &mut self,
        approval: &RevertApprovalEvidence,
    ) -> Result<(), RecoveryError> {
        if !self.rows.contains_key(&approval.recovery_id) {
            return Err(RecoveryError::NotFound(approval.recovery_id.clone()));
        }
        if self.approvals.contains_key(&approval.nonce) {
            return Err(RecoveryError::Backend(format!(
                "revert approval nonce `{}` was already consumed",
                approval.nonce
            )));
        }
        self.approvals
            .insert(approval.nonce.clone(), approval.clone());
        Ok(())
    }

    fn begin_revert(
        &mut self,
        recovery_id: &str,
        approval_nonce: &str,
    ) -> Result<RecoveryMaterial, RecoveryError> {
        if self
            .approvals
            .get(approval_nonce)
            .is_none_or(|approval| approval.recovery_id != recovery_id)
        {
            return Err(RecoveryError::Corrupt(format!(
                "no durable signed approval `{approval_nonce}` for `{recovery_id}`"
            )));
        }
        let row = self
            .rows
            .get_mut(recovery_id)
            .ok_or_else(|| RecoveryError::NotFound(recovery_id.to_string()))?;
        let inverse = decode_verified(recovery_id, &row.json, &row.hash)?;
        transition_memory(
            recovery_id,
            row,
            RecoveryState::Applied,
            RecoveryState::Reverting,
        )?;
        Ok(RecoveryMaterial {
            recovery_id: recovery_id.to_string(),
            proposal_id: row.proposal_id.clone(),
            inverse,
        })
    }

    fn mark_reverted(&mut self, recovery_id: &str) -> Result<(), RecoveryError> {
        let row = self
            .rows
            .get_mut(recovery_id)
            .ok_or_else(|| RecoveryError::NotFound(recovery_id.to_string()))?;
        transition_memory(
            recovery_id,
            row,
            RecoveryState::Reverting,
            RecoveryState::Reverted,
        )
    }

    fn mark_revert_failed(&mut self, recovery_id: &str, error: &str) -> Result<(), RecoveryError> {
        let row = self
            .rows
            .get_mut(recovery_id)
            .ok_or_else(|| RecoveryError::NotFound(recovery_id.to_string()))?;
        transition_memory(
            recovery_id,
            row,
            RecoveryState::Reverting,
            RecoveryState::Applied,
        )?;
        row.last_error = Some(error.to_string());
        Ok(())
    }

    fn ensure_no_ambiguous(&mut self) -> Result<(), RecoveryError> {
        let ids = self
            .rows
            .iter()
            .filter(|(_, row)| {
                matches!(row.state, RecoveryState::Staged | RecoveryState::Reverting)
            })
            .map(|(id, row)| format!("{:?}:{id}", row.state))
            .collect::<Vec<_>>();
        if ids.is_empty() {
            Ok(())
        } else {
            Err(RecoveryError::AmbiguousState(ids))
        }
    }
}

fn transition_memory(
    recovery_id: &str,
    row: &mut MemoryRecord,
    from: RecoveryState,
    to: RecoveryState,
) -> Result<(), RecoveryError> {
    if row.state != from {
        return Err(RecoveryError::InvalidState {
            recovery_id: recovery_id.to_string(),
            expected: from,
            actual: row.state,
        });
    }
    row.state = to;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pgb_core::inverse::InversePlanBuilder;
    use pgb_core::{InverseKind, RowIdentity};

    fn inverse() -> InversePlan {
        InversePlanBuilder::new("public.widgets", InverseKind::PreimageUpsert)
            .row_identity(
                "public.widgets",
                RowIdentity::new("public", "widgets", "widget_id"),
            )
            .build()
    }

    fn approval(recovery_id: &str, nonce: &str) -> RevertApprovalEvidence {
        RevertApprovalEvidence {
            recovery_id: recovery_id.to_string(),
            approver_id: "operator-1".into(),
            nonce: nonce.into(),
            expiry_unix_millis: 10_000,
            signature_hex: "00".repeat(64),
        }
    }

    #[test]
    fn in_memory_lifecycle_is_single_use_and_fail_closed() {
        let mut store = InMemoryRecoveryStore::new();
        store.persist_before_commit("p-1", &inverse()).unwrap();
        let id = recovery_id_for("p-1");
        assert_eq!(store.state(&id), Some(RecoveryState::Staged));
        assert!(matches!(
            store.ensure_no_ambiguous(),
            Err(RecoveryError::AmbiguousState(_))
        ));
        store.mark_applied(&id).unwrap();
        store.record_revert_approval(&approval(&id, "n-1")).unwrap();
        assert!(store.record_revert_approval(&approval(&id, "n-1")).is_err());
        assert_eq!(store.begin_revert(&id, "n-1").unwrap().inverse, inverse());
        store.mark_reverted(&id).unwrap();
        assert!(matches!(
            store.begin_revert(&id, "n-1"),
            Err(RecoveryError::InvalidState { .. })
        ));
    }

    #[test]
    fn failed_revert_returns_to_applied_for_operator_retry() {
        let mut store = InMemoryRecoveryStore::new();
        store.persist_before_commit("p-2", &inverse()).unwrap();
        let id = recovery_id_for("p-2");
        store.mark_applied(&id).unwrap();
        store.record_revert_approval(&approval(&id, "n-2")).unwrap();
        store.begin_revert(&id, "n-2").unwrap();
        store.mark_revert_failed(&id, "constraint drift").unwrap();
        assert_eq!(store.state(&id), Some(RecoveryState::Applied));
        store.record_revert_approval(&approval(&id, "n-3")).unwrap();
        assert!(store.begin_revert(&id, "n-3").is_ok());
    }
}
