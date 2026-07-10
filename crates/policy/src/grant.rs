//! The §14.3 signed, single-use, time-boxed, **proposal-bound** grant token.
//!
//! This is the load-bearing TOCTOU-safe authorization artifact (SPEC §14.3).
//! When a human approves a blocked action, the CLI emits a grant whose
//! signature commits to a **binding hash** over *exactly*:
//!
//! ```text
//! { statement_text, normalized_params, role, session/principal id,
//!   proposal_id, dry_run_lsn, target_pk_set_checksum,
//!   cap{max_rows,max_wal_bytes}, nonce, expiry }
//! ```
//!
//! At apply time the apply path re-derives the binding hash from the **live**
//! request and re-verifies the signature + the single-use nonce + the expiry
//! against the injected [`Clock`]. Any divergence — a swapped statement, swapped
//! prepared params, a replay onto a different session, a reused nonce, an expired
//! TTL, **or a swapped/absent cap** — makes [`GrantToken::verify_for_apply`]
//! **REJECT**. The binding hash is the reason statement-text-plus-cap alone is
//! insufficient (round-3 fix): it pins the *principal* and *session* too, defeating
//! cross-session replay.
//!
//! ## Exact identity plus absolute magnitude
//!
//! The tiny write envelope admits only literal equality/`IN` predicates on an
//! immutable int4 primary key. The statement fixes the possible key set;
//! the operator-provisioned rehearsal target records the actual typed set and its checksum. v3 signs
//! that checksum alongside the approved [`WriteCap`], which is enforced inside
//! the apply transaction. A swapped key set or raised cap fails closed.
//!
//! **Status.** This token is re-verified in the served Experimental Write path:
//! `pgb_clone_orchestrator::guarded_apply_with_grant`
//! (`crates/clone-orchestrator/src/apply_grant.rs`) re-derives the live binding from
//! the live request plus the rehearsal checksum and approved `cap`, then calls
//! [`GrantToken::verify_for_apply`] **before** any apply txn opens — no valid grant
//! ⇒ fail-closed abort, no mutation. The cap is then enforced **inside** the apply
//! txn against the live magnitude. The native MCP/applyd workflow invokes this
//! caller over the served transport; Production Read posture omits that workflow.
//!
//! Cryptography: Ed25519 via `ed25519-dalek` v2 (BSD-3-Clause). The signed
//! message is the 32-byte SHA-256 binding hash; verification uses
//! `verify_strict` (rejects the small-order / malleable signatures `verify`
//! would accept).

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use pgb_core::{Clock, RowIdentity, WriteCap};

/// The exact set of fields the grant's signature binds to (SPEC §14.3).
///
/// Field order here is **load-bearing**: [`binding_hash`](Self::binding_hash)
/// serializes each field with an explicit length prefix in this fixed order, so
/// the hash is stable across runs/machines and collision-resistant against
/// field-boundary ambiguity (no two distinct field tuples can produce the same
/// byte stream).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantBinding {
    /// The exact statement text the approver authorized.
    pub statement_text: String,
    /// The normalized prepared-statement parameters (canonical form), in order.
    pub normalized_params: Vec<String>,
    /// The database role the statement runs as.
    pub role: String,
    /// The session / principal id the grant is bound to (defeats cross-session
    /// replay).
    pub session_id: String,
    /// The proposal id this grant authorizes.
    pub proposal_id: String,
    /// The LSN of the clone the dry-run ran against.
    pub dry_run_lsn: String,
    /// Checksum of the exact target PK set observed on the configured rehearsal target.
    /// The human-facing approval discloses the corresponding typed keys; this
    /// digest binds that reviewed set into the signed grant.
    pub target_pk_set_checksum: String,
    /// Catalog identity/fingerprint of the rehearsed target object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_catalog_identity: Option<RowIdentity>,
    /// The **absolute apply-time cap** (EPIC #91 PR-B) the human approved — the
    /// absolute magnitude anchor. Bound into the signature, so a swapped or
    /// raised cap fails the binding-hash check closed.
    pub cap: WriteCap,
    /// A single-use nonce (uniqueness enforced by the verifier's nonce store).
    pub nonce: String,
    /// Expiry as a unix-millis instant; compared against
    /// [`Clock::now_unix_millis`].
    pub expiry_unix_millis: u64,
}

/// A domain separator mixed into the hash so a grant binding can never collide
/// with some other SHA-256 pre-image used elsewhere in the system.
///
/// **v4** adds the catalog-bound target identity/fingerprint.
/// Bumping the domain makes every v1/v2 token fail closed.
pub const BINDING_DOMAIN: &[u8] = b"pg_brakes.grant.binding.v4";

/// Canonical, domain-separated message an operator signs to authorize one
/// durable recovery attempt.
pub fn revert_approval_message(
    recovery_id: &str,
    approver_id: &str,
    nonce: &str,
    expiry_unix_millis: u64,
) -> Vec<u8> {
    let mut out = b"pg_brakes/revert-approval/v1\0".to_vec();
    for field in [recovery_id, approver_id, nonce] {
        out.extend_from_slice(&(field.len() as u64).to_be_bytes());
        out.extend_from_slice(field.as_bytes());
    }
    out.extend_from_slice(&expiry_unix_millis.to_be_bytes());
    out
}

impl GrantBinding {
    /// Compute the canonical, stable, collision-resistant binding hash.
    ///
    /// Each field is absorbed as `len_be_u64 ∥ bytes` (length-prefixed) in a
    /// fixed order, behind a domain-separator. Length-prefixing means a value
    /// like `("ab", "c")` can never serialize to the same bytes as `("a",
    /// "bc")`, so distinct field tuples always yield distinct pre-images.
    pub fn binding_hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(BINDING_DOMAIN);

        absorb_str(&mut h, &self.statement_text);
        // The params vector: count, then each element length-prefixed. The
        // count prevents `["a","b"]` colliding with `["ab"]`-style ambiguity.
        h.update((self.normalized_params.len() as u64).to_be_bytes());
        for p in &self.normalized_params {
            absorb_str(&mut h, p);
        }
        absorb_str(&mut h, &self.role);
        absorb_str(&mut h, &self.session_id);
        absorb_str(&mut h, &self.proposal_id);
        absorb_str(&mut h, &self.dry_run_lsn);
        absorb_str(&mut h, &self.target_pk_set_checksum);
        match &self.target_catalog_identity {
            Some(identity) => {
                h.update([1]);
                absorb_str(&mut h, identity.schema());
                absorb_str(&mut h, identity.table());
                absorb_str(&mut h, identity.key_column());
                h.update(identity.relation_oid().unwrap_or_default().to_be_bytes());
                h.update(identity.key_attnum().unwrap_or_default().to_be_bytes());
                h.update(identity.key_type_oid().unwrap_or_default().to_be_bytes());
                absorb_str(&mut h, identity.catalog_fingerprint().unwrap_or_default());
            }
            None => h.update([0]),
        }
        // The approved cap (EPIC #91 PR-B) — both ceilings, fixed-width big-endian,
        // in this fixed order. A swapped/raised `max_rows` or `max_wal_bytes` changes
        // the hash, so the cap is as tamper-evident as every other bound field.
        h.update(self.cap.max_rows.to_be_bytes());
        h.update(self.cap.max_wal_bytes.to_be_bytes());
        absorb_str(&mut h, &self.nonce);
        h.update(self.expiry_unix_millis.to_be_bytes());

        h.finalize().into()
    }

    /// The binding hash in the `"sha256:<hex>"` form for logging / audit.
    pub fn binding_hash_hex(&self) -> String {
        format!("sha256:{}", hex::encode(self.binding_hash()))
    }
}

/// Length-prefix and absorb a string into the hasher.
fn absorb_str(h: &mut Sha256, s: &str) {
    h.update((s.len() as u64).to_be_bytes());
    h.update(s.as_bytes());
}

/// A signed grant token (SPEC §14.3).
///
/// Holds the binding and the Ed25519 signature over its [`binding_hash`]. It is
/// inert without the verifier's public key, nonce store, and clock — see
/// [`GrantToken::verify_for_apply`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantToken {
    /// The bound fields.
    pub binding: GrantBinding,
    /// Ed25519 signature over `binding.binding_hash()` (64 bytes, hex-encoded
    /// for transport).
    pub signature_hex: String,
}

impl GrantToken {
    /// Sign a binding with the approver's signing key, producing a token.
    pub fn sign(binding: GrantBinding, signing_key: &SigningKey) -> GrantToken {
        let sig: Signature = signing_key.sign(&binding.binding_hash());
        GrantToken {
            binding,
            signature_hex: hex::encode(sig.to_bytes()),
        }
    }

    /// Verify just the **signature** over the current binding (no nonce / clock
    /// checks). Used internally by [`verify_for_apply`](Self::verify_for_apply);
    /// exposed for tests that isolate the cryptographic binding.
    pub fn verify_signature(&self, verifying_key: &VerifyingKey) -> Result<(), GrantError> {
        let sig_bytes =
            hex::decode(&self.signature_hex).map_err(|_| GrantError::MalformedSignature)?;
        let sig_arr: [u8; 64] = sig_bytes
            .as_slice()
            .try_into()
            .map_err(|_| GrantError::MalformedSignature)?;
        let sig = Signature::from_bytes(&sig_arr);
        verifying_key
            // `verify_strict` rejects malleable / small-order signatures that
            // the plain `verify` would accept.
            .verify_strict(&self.binding.binding_hash(), &sig)
            .map_err(|_| GrantError::BadSignature)
    }

    /// **Re-verify-at-apply** — the entry point used by the served Experimental
    /// Write path before its apply transaction opens.
    ///
    /// `live` is the binding re-derived from the *current* request (live
    /// statement text, live prepared params, live session id, the approved cap,
    /// …). This must equal the signed binding, the signature must verify, the
    /// nonce must be unused, and the grant must not be expired against `clock`.
    ///
    /// On success the nonce is **consumed** in `nonces` so a second apply with
    /// the same token is a replay and fails. Fail-closed: every check rejects.
    pub fn verify_for_apply(
        &self,
        live: &GrantBinding,
        verifying_key: &VerifyingKey,
        nonces: &mut dyn NonceStore,
        clock: &dyn Clock,
    ) -> Result<(), GrantError> {
        // 1. Signature over the *signed* binding must be valid. This proves the
        //    binding wasn't tampered with after signing.
        self.verify_signature(verifying_key)?;

        // 2. The live request must match the signed binding **exactly**. A
        //    mismatch is the SQL-swap / param-swap / cross-session / cap-swap
        //    family — compare the binding hashes (covers every bound field). A v1
        //    token also lands here: its signature was made over the `…v1` domain +
        //    the old field set, so its hash cannot equal a v2-derived live binding.
        if live.binding_hash() != self.binding.binding_hash() {
            return Err(GrantError::BindingMismatch);
        }

        // 3. Expiry — read time only through the injected clock (no wall clock).
        let now = clock.now_unix_millis();
        if now >= self.binding.expiry_unix_millis {
            return Err(GrantError::Expired {
                now_unix_millis: now,
                expiry_unix_millis: self.binding.expiry_unix_millis,
            });
        }

        // 4. Single-use — consume the nonce last, so a rejected verify never
        //    burns the nonce. `consume` returns false if already used (replay).
        if !nonces.consume(&self.binding.nonce) {
            return Err(GrantError::ReplayedNonce);
        }

        Ok(())
    }
}

/// A single-use-nonce store. The verifier consumes a nonce exactly once;
/// a repeat consume must fail (replay protection).
///
/// Production backs this with the tamper-evident audit / a durable store; the
/// in-memory [`InMemoryNonceStore`] is for tests and single-process use.
pub trait NonceStore {
    /// Atomically mark `nonce` used. Returns `true` if it was previously unused
    /// (consumption succeeded), `false` if it was already consumed (replay).
    fn consume(&mut self, nonce: &str) -> bool;
}

/// An in-memory [`NonceStore`] (tests / single-process).
#[derive(Debug, Default)]
pub struct InMemoryNonceStore {
    used: std::collections::HashSet<String>,
}

impl InMemoryNonceStore {
    /// A new, empty nonce store.
    pub fn new() -> Self {
        Self::default()
    }
}

impl NonceStore for InMemoryNonceStore {
    fn consume(&mut self, nonce: &str) -> bool {
        // `insert` returns true if the value was newly inserted.
        self.used.insert(nonce.to_string())
    }
}

/// Why a grant verification failed.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum GrantError {
    /// The signature bytes were not 64 valid hex bytes.
    #[error("malformed signature encoding")]
    MalformedSignature,
    /// The signature did not verify against the binding hash + public key.
    #[error("signature does not verify")]
    BadSignature,
    /// The live request's binding did not match the signed binding (SQL swap,
    /// param swap, cross-session replay, exact-PK checksum/cap swap, or a stale
    /// pre-v3 token).
    #[error("grant binding mismatch: the live request differs from what was approved")]
    BindingMismatch,
    /// The nonce was already consumed (single-use violated — replay).
    #[error("grant nonce already used (single-use violated)")]
    ReplayedNonce,
    /// The grant's TTL elapsed.
    #[error("grant expired (now={now_unix_millis}ms >= expiry={expiry_unix_millis}ms)")]
    Expired {
        /// The clock reading at verification time.
        now_unix_millis: u64,
        /// The grant's expiry instant.
        expiry_unix_millis: u64,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use pgb_core::MockClock;
    use rand_core::OsRng;

    /// A deterministic-ish signing key for tests (random per run is fine — the
    /// public key is derived from it within the test).
    fn test_keypair() -> (SigningKey, VerifyingKey) {
        let sk = SigningKey::generate(&mut OsRng);
        let vk = sk.verifying_key();
        (sk, vk)
    }

    /// A representative valid binding, expiring at 10_000ms.
    fn sample_binding() -> GrantBinding {
        GrantBinding {
            statement_text: "UPDATE public.orders SET status='fixed' WHERE id=42".to_string(),
            normalized_params: vec!["42".to_string()],
            role: "app_writer".to_string(),
            session_id: "sess-abc".to_string(),
            proposal_id: "p-001".to_string(),
            dry_run_lsn: "3A/7F00C8".to_string(),
            target_pk_set_checksum: "sha256:exact-set".to_string(),
            target_catalog_identity: None,
            cap: WriteCap::new(8, 4096),
            nonce: "nonce-001".to_string(),
            expiry_unix_millis: 10_000,
        }
    }

    /// The happy path: an untampered grant verifies before expiry.
    #[test]
    fn valid_grant_verifies_at_apply() {
        let (sk, vk) = test_keypair();
        let binding = sample_binding();
        let token = GrantToken::sign(binding.clone(), &sk);

        let mut nonces = InMemoryNonceStore::new();
        let clock = MockClock::starting_at(5_000); // before expiry (10_000)

        let live = binding.clone(); // live request matches exactly
        assert!(
            token
                .verify_for_apply(&live, &vk, &mut nonces, &clock)
                .is_ok()
        );
    }

    /// T-grant-sql-swap — mutate `statement_text` after signing → REJECT.
    #[test]
    fn t_grant_sql_swap_rejected() {
        let (sk, vk) = test_keypair();
        let token = GrantToken::sign(sample_binding(), &sk);

        // The attacker presents a DIFFERENT statement at apply time.
        let mut live = sample_binding();
        live.statement_text = "DELETE FROM public.orders".to_string();

        let mut nonces = InMemoryNonceStore::new();
        let clock = MockClock::starting_at(5_000);
        let err = token
            .verify_for_apply(&live, &vk, &mut nonces, &clock)
            .unwrap_err();
        assert_eq!(err, GrantError::BindingMismatch);
        // The nonce must NOT have been consumed by a rejected verify.
        assert!(nonces.consume("nonce-001"));
    }

    /// T-grant-param-swap — change `normalized_params` after signing → REJECT.
    #[test]
    fn t_grant_param_swap_rejected() {
        let (sk, vk) = test_keypair();
        let token = GrantToken::sign(sample_binding(), &sk);

        let mut live = sample_binding();
        live.normalized_params = vec!["99".to_string()]; // swapped prepared param

        let mut nonces = InMemoryNonceStore::new();
        let clock = MockClock::starting_at(5_000);
        let err = token
            .verify_for_apply(&live, &vk, &mut nonces, &clock)
            .unwrap_err();
        assert_eq!(err, GrantError::BindingMismatch);
    }

    /// T-grant-cross-session-replay — different session/principal id → REJECT.
    #[test]
    fn t_grant_cross_session_replay_rejected() {
        let (sk, vk) = test_keypair();
        let token = GrantToken::sign(sample_binding(), &sk);

        // Same approved statement + same nonce, but replayed from ANOTHER
        // session. Because session_id is in the binding hash, it mismatches —
        // this is exactly the round-3 reason statement+blast-radius alone is
        // insufficient.
        let mut live = sample_binding();
        live.session_id = "sess-attacker".to_string();

        let mut nonces = InMemoryNonceStore::new();
        let clock = MockClock::starting_at(5_000);
        let err = token
            .verify_for_apply(&live, &vk, &mut nonces, &clock)
            .unwrap_err();
        assert_eq!(err, GrantError::BindingMismatch);
    }

    /// T-grant-replay — reuse the same token twice (nonce reused) → second
    /// REJECT (single-use violated).
    #[test]
    fn t_grant_replay_rejected() {
        let (sk, vk) = test_keypair();
        let binding = sample_binding();
        let token = GrantToken::sign(binding.clone(), &sk);

        let mut nonces = InMemoryNonceStore::new();
        let clock = MockClock::starting_at(5_000);

        // First apply: legitimate, succeeds and consumes the nonce.
        assert!(
            token
                .verify_for_apply(&binding, &vk, &mut nonces, &clock)
                .is_ok()
        );

        // Second apply with the SAME valid token: replay → REJECT.
        let err = token
            .verify_for_apply(&binding, &vk, &mut nonces, &clock)
            .unwrap_err();
        assert_eq!(err, GrantError::ReplayedNonce);
    }

    /// T-grant-expiry — advance MockClock past the TTL → REJECT.
    #[test]
    fn t_grant_expiry_rejected() {
        let (sk, vk) = test_keypair();
        let binding = sample_binding(); // expiry at 10_000ms
        let token = GrantToken::sign(binding.clone(), &sk);

        let mut nonces = InMemoryNonceStore::new();
        let clock = MockClock::starting_at(5_000);
        // Advance the injected clock past the TTL.
        clock.advance(5_000); // now = 10_000 == expiry → expired (>=)

        let err = token
            .verify_for_apply(&binding, &vk, &mut nonces, &clock)
            .unwrap_err();
        match err {
            GrantError::Expired {
                now_unix_millis,
                expiry_unix_millis,
            } => {
                assert_eq!(now_unix_millis, 10_000);
                assert_eq!(expiry_unix_millis, 10_000);
            }
            other => panic!("expected Expired, got {other:?}"),
        }
        // Expiry must be checked BEFORE the nonce is burned.
        assert!(nonces.consume("nonce-001"));
    }

    /// T-grant-cap-swap (EPIC #91 PR-B) — present a DIFFERENT (raised) cap at apply
    /// than was signed → REJECT. The cap is a bound field, so raising the approved
    /// magnitude after signing is a binding mismatch (an attacker cannot widen the
    /// magnitude the human approved).
    #[test]
    fn t_grant_cap_swap_rejected() {
        let (sk, vk) = test_keypair();
        let token = GrantToken::sign(sample_binding(), &sk);

        // The attacker presents a wider cap at apply time.
        let mut live = sample_binding();
        live.cap = WriteCap::new(1_000_000, 1_000_000_000);

        let mut nonces = InMemoryNonceStore::new();
        let clock = MockClock::starting_at(5_000);
        let err = token
            .verify_for_apply(&live, &vk, &mut nonces, &clock)
            .unwrap_err();
        assert_eq!(err, GrantError::BindingMismatch);
        // The nonce must NOT be burned by a rejected verify.
        assert!(nonces.consume("nonce-001"));
    }

    /// A v2 token signed before exact PK-set binding must fail closed under v3.
    #[test]
    fn t_grant_v2_token_fails_closed_under_v3() {
        let (sk, vk) = test_keypair();
        let binding = sample_binding();

        // Reconstruct v2: it carried the cap but no target PK-set checksum.
        let v2_hash: [u8; 32] = {
            let mut h = Sha256::new();
            h.update(b"pg_brakes.grant.binding.v2");
            absorb_str(&mut h, &binding.statement_text);
            h.update((binding.normalized_params.len() as u64).to_be_bytes());
            for p in &binding.normalized_params {
                absorb_str(&mut h, p);
            }
            absorb_str(&mut h, &binding.role);
            absorb_str(&mut h, &binding.session_id);
            absorb_str(&mut h, &binding.proposal_id);
            absorb_str(&mut h, &binding.dry_run_lsn);
            h.update(binding.cap.max_rows.to_be_bytes());
            h.update(binding.cap.max_wal_bytes.to_be_bytes());
            absorb_str(&mut h, &binding.nonce);
            h.update(binding.expiry_unix_millis.to_be_bytes());
            h.finalize().into()
        };
        let v2_sig: Signature = sk.sign(&v2_hash);
        let token = GrantToken {
            binding: binding.clone(),
            signature_hex: hex::encode(v2_sig.to_bytes()),
        };

        // Under v3, the signature is checked against the v3 binding hash.
        assert_eq!(
            token.verify_signature(&vk).unwrap_err(),
            GrantError::BadSignature,
            "a v2-signed token must fail closed under v3 binding verification"
        );
        // And the full apply-time verify likewise rejects (no mutation, fail-closed).
        let mut nonces = InMemoryNonceStore::new();
        let clock = MockClock::starting_at(5_000);
        let err = token
            .verify_for_apply(&binding, &vk, &mut nonces, &clock)
            .unwrap_err();
        assert_eq!(err, GrantError::BadSignature);
    }

    /// A named mutation of one binding field, for the coverage test below.
    type FieldMutation = (&'static str, fn(&mut GrantBinding));

    /// The binding hash must change if **any** bound field changes — a
    /// collision-resistance / completeness check across every field.
    #[test]
    fn binding_hash_covers_every_field() {
        let base = sample_binding();
        let base_h = base.binding_hash();

        let mutators: Vec<FieldMutation> = vec![
            ("statement_text", |b| b.statement_text.push('!')),
            ("normalized_params", |b| {
                b.normalized_params.push("x".into())
            }),
            ("role", |b| b.role.push('!')),
            ("session_id", |b| b.session_id.push('!')),
            ("proposal_id", |b| b.proposal_id.push('!')),
            ("dry_run_lsn", |b| b.dry_run_lsn.push('!')),
            ("target_pk_set_checksum", |b| {
                b.target_pk_set_checksum.push('!')
            }),
            ("cap.max_rows", |b| b.cap.max_rows += 1),
            ("cap.max_wal_bytes", |b| b.cap.max_wal_bytes += 1),
            ("nonce", |b| b.nonce.push('!')),
            ("expiry", |b| b.expiry_unix_millis += 1),
        ];
        for (field, mutate) in mutators {
            let mut m = base.clone();
            mutate(&mut m);
            assert_ne!(
                m.binding_hash(),
                base_h,
                "binding hash did not change when `{field}` changed"
            );
        }
    }

    /// Length-prefixing must prevent field-boundary collisions: moving a
    /// character across a field boundary changes the hash.
    #[test]
    fn binding_hash_is_unambiguous_across_field_boundaries() {
        let mut a = sample_binding();
        a.role = "ab".to_string();
        a.session_id = "c".to_string();

        let mut b = sample_binding();
        b.role = "a".to_string();
        b.session_id = "bc".to_string();

        assert_ne!(
            a.binding_hash(),
            b.binding_hash(),
            "ambiguous field encoding: (ab,c) collided with (a,bc)"
        );
    }

    /// A signature from the WRONG key must not verify (basic crypto sanity).
    #[test]
    fn wrong_key_does_not_verify() {
        let (sk, _vk) = test_keypair();
        let (_sk2, vk2) = test_keypair();
        let token = GrantToken::sign(sample_binding(), &sk);
        assert_eq!(
            token.verify_signature(&vk2).unwrap_err(),
            GrantError::BadSignature
        );
    }

    /// The token + binding round-trip through serde (it is transported as
    /// JSON).
    #[test]
    fn grant_token_round_trips_through_serde() {
        let (sk, _vk) = test_keypair();
        let token = GrantToken::sign(sample_binding(), &sk);
        let json = serde_json::to_string(&token).unwrap();
        let back: GrantToken = serde_json::from_str(&json).unwrap();
        assert_eq!(token, back);
    }
}
