//! In-process circuit-breaker state model.
//!
//! ## What this is
//! A three-state breaker — **Closed → Open → HalfOpen → (Closed | Open)** —
//! whose every timing decision reads the injected [`Clock`](pgb_core::Clock),
//! so trips and recovery are driven by **event order**, never a wall clock
//! (deterministic, replayable tests; SPEC §10.4).
//!
//! A transition requires a [`WardenCredential`] marker, and a separate modeled
//! path rejects non-warden [`Principal`] labels. The marker is publicly mintable
//! by trusted in-process Rust callers; this is API discipline for tests and the
//! running warden, not authentication, non-forgeability, mTLS, or an authorization
//! boundary. The running warden trips and audits this local state, but no proxy
//! consumes it and no live traffic is shed.

use pgb_core::Clock;

/// A label used by the modeled unauthenticated transition path. It is not an
/// authenticated runtime identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Principal {
    /// The warden itself (the only principal allowed to mutate breaker state).
    Warden,
    /// The agent principal (the hardened DB role / proxy client). Forbidden.
    Agent,
    /// A modeled human/automation operator label.
    Operator,
}

/// Marker required by the normal in-process transition methods.
///
/// [`mint`](WardenCredential::mint) is public, so any Rust caller with access to
/// this crate can create one. It is deliberately not serializable, but that alone
/// does not implement an authenticated process or network boundary.
#[derive(Debug)]
pub struct WardenCredential {
    /// Private witness; callers construct the marker through [`Self::mint`].
    _seal: (),
}

impl WardenCredential {
    /// Mint an in-process warden marker. This does not authenticate the caller.
    pub fn mint() -> WardenCredential {
        WardenCredential { _seal: () }
    }

    /// The modeled principal represented by this marker (always the warden).
    pub fn principal(&self) -> Principal {
        Principal::Warden
    }
}

/// The breaker's state (SPEC §10.9). `Open` carries the monotonic instant it
/// opened so the cooldown is computed against the injected clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakerState {
    /// Healthy in the local model. This does not control proxy traffic.
    Closed,
    /// Tripped in the local model. The proxy does not consume this state.
    /// `opened_at_millis` is the
    /// monotonic reading when it opened; the cooldown is measured from it.
    Open {
        /// Monotonic ms when the breaker opened (for the cooldown window).
        opened_at_millis: u64,
    },
    /// Cooldown elapsed: probing recovery. A success closes it; a failure
    /// re-opens it.
    HalfOpen,
}

/// Why the breaker tripped (carried into the alarm / recovery runbook).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TripReason {
    /// Replication lag exceeded `breaker_lag_trip_bytes`.
    ReplicationLag {
        /// Observed lag bytes.
        observed_bytes: u64,
        /// The configured trip ceiling.
        trip_bytes: u64,
    },
    /// Too many concurrent agent-tagged runaways (`breaker_runaway_trip_count`).
    RunawayVolume {
        /// Observed concurrent runaway count.
        observed: u32,
        /// The configured trip count.
        trip: u32,
    },
    /// A replication slot retained more WAL than the alarm ceiling.
    SlotWalCeiling {
        /// The offending slot.
        slot_name: String,
        /// Observed retained WAL bytes.
        observed_bytes: u64,
        /// The configured alarm ceiling.
        ceiling_bytes: u64,
    },
}

/// A modeled attempt to mutate state without the warden marker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("breaker state is not writable by the {0:?} principal (SPEC §10.9)")]
pub struct ForgeryRejected(pub Principal);

/// The in-process circuit-breaker state machine.
#[derive(Debug)]
pub struct CircuitBreaker {
    state: BreakerState,
    cooldown_millis: u64,
    last_trip_reason: Option<TripReason>,
}

impl CircuitBreaker {
    /// A fresh, closed breaker with the given cooldown window.
    pub fn new(cooldown_millis: u64) -> CircuitBreaker {
        CircuitBreaker {
            state: BreakerState::Closed,
            cooldown_millis,
            last_trip_reason: None,
        }
    }

    /// Current state (after applying any clock-driven cooldown transition, call
    /// [`tick`](Self::tick) first if you want the cooldown evaluated).
    pub fn state(&self) -> BreakerState {
        self.state
    }

    /// Whether the local model is in a traffic-allowing state. No running proxy
    /// consults this value.
    pub fn allows_traffic(&self) -> bool {
        !matches!(self.state, BreakerState::Open { .. })
    }

    /// The reason of the most recent trip (for the alarm / recovery runbook).
    pub fn last_trip_reason(&self) -> Option<&TripReason> {
        self.last_trip_reason.as_ref()
    }

    /// Trip through the marker-gated in-process path.
    ///
    /// Idempotent while already open: re-tripping refreshes the reason but does
    /// not reset the cooldown clock.
    pub fn trip(
        &mut self,
        who: &WardenCredential,
        reason: TripReason,
        clock: &dyn Clock,
    ) -> Result<(), ForgeryRejected> {
        // The marker identifies the modeled warden path; it is not authentication.
        if who.principal() != Principal::Warden {
            return Err(ForgeryRejected(who.principal()));
        }
        self.last_trip_reason = Some(reason);
        if !matches!(self.state, BreakerState::Open { .. }) {
            self.state = BreakerState::Open {
                opened_at_millis: clock.monotonic_millis(),
            };
        }
        Ok(())
    }

    /// Reject a modeled mutation attempted without the marker. Always fails.
    /// No wire path or authenticated channel is implemented by this method.
    ///
    /// Returns the [`ForgeryRejected`] error and leaves state untouched.
    pub fn trip_unauthenticated(&mut self, who: Principal) -> Result<(), ForgeryRejected> {
        // No credential is accepted here regardless of `who`; even passing
        // `Principal::Warden` fails because the modeled normal path uses `trip`.
        Err(ForgeryRejected(who))
    }

    /// Advance the breaker against the clock: if it has been open for at least
    /// the cooldown window, move Open → HalfOpen so recovery can be probed.
    /// Pure function of the injected clock — no wall-clock read.
    pub fn tick(&mut self, clock: &dyn Clock) {
        if let BreakerState::Open { opened_at_millis } = self.state {
            let now = clock.monotonic_millis();
            if now.saturating_sub(opened_at_millis) >= self.cooldown_millis {
                self.state = BreakerState::HalfOpen;
            }
        }
    }

    /// Record a successful recovery probe while HalfOpen → close the breaker.
    /// Requires the in-process warden marker.
    pub fn record_probe_success(&mut self, who: &WardenCredential) -> Result<(), ForgeryRejected> {
        if who.principal() != Principal::Warden {
            return Err(ForgeryRejected(who.principal()));
        }
        if self.state == BreakerState::HalfOpen {
            self.state = BreakerState::Closed;
            self.last_trip_reason = None;
        }
        Ok(())
    }

    /// Record a failed recovery probe while HalfOpen → re-open with a fresh
    /// cooldown window. Requires the warden credential.
    pub fn record_probe_failure(
        &mut self,
        who: &WardenCredential,
        clock: &dyn Clock,
    ) -> Result<(), ForgeryRejected> {
        if who.principal() != Principal::Warden {
            return Err(ForgeryRejected(who.principal()));
        }
        if self.state == BreakerState::HalfOpen {
            self.state = BreakerState::Open {
                opened_at_millis: clock.monotonic_millis(),
            };
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pgb_core::MockClock;

    #[test]
    fn fresh_breaker_is_closed_and_model_reports_allow() {
        let b = CircuitBreaker::new(30_000);
        assert_eq!(b.state(), BreakerState::Closed);
        assert!(b.allows_traffic());
    }

    #[test]
    fn warden_marker_opens_the_local_model() {
        let clock = MockClock::starting_at(1_000);
        let cred = WardenCredential::mint();
        let mut b = CircuitBreaker::new(30_000);
        b.trip(
            &cred,
            TripReason::RunawayVolume {
                observed: 5,
                trip: 3,
            },
            &clock,
        )
        .unwrap();
        assert_eq!(
            b.state(),
            BreakerState::Open {
                opened_at_millis: 1_000
            }
        );
        assert!(!b.allows_traffic());
        assert!(matches!(
            b.last_trip_reason(),
            Some(TripReason::RunawayVolume { .. })
        ));
    }

    #[test]
    fn modeled_agent_label_without_marker_cannot_trip() {
        // This checks the explicit marker-less API branch, not an external
        // authentication boundary.
        let mut b = CircuitBreaker::new(30_000);
        let err = b.trip_unauthenticated(Principal::Agent).unwrap_err();
        assert_eq!(err, ForgeryRejected(Principal::Agent));
        assert_eq!(b.state(), BreakerState::Closed, "state must be untouched");
    }

    #[test]
    fn modeled_operator_label_without_marker_cannot_trip() {
        let mut b = CircuitBreaker::new(30_000);
        let err = b.trip_unauthenticated(Principal::Operator).unwrap_err();
        assert_eq!(err, ForgeryRejected(Principal::Operator));
        assert_eq!(b.state(), BreakerState::Closed);
    }

    #[test]
    fn modeled_warden_label_without_marker_is_rejected() {
        let mut b = CircuitBreaker::new(30_000);
        assert!(b.trip_unauthenticated(Principal::Warden).is_err());
        assert_eq!(b.state(), BreakerState::Closed);
    }

    #[test]
    fn cooldown_is_clock_driven_open_to_halfopen() {
        // Trip at t=1000, cooldown 5000. Before 5000ms passes it stays open;
        // exactly at the boundary it goes half-open. No wall-clock read.
        let clock = MockClock::starting_at(1_000);
        let cred = WardenCredential::mint();
        let mut b = CircuitBreaker::new(5_000);
        b.trip(
            &cred,
            TripReason::ReplicationLag {
                observed_bytes: 1,
                trip_bytes: 0,
            },
            &clock,
        )
        .unwrap();

        clock.advance(4_999);
        b.tick(&clock);
        assert!(
            matches!(b.state(), BreakerState::Open { .. }),
            "still open just before cooldown elapses"
        );

        clock.advance(1); // now exactly 5000ms since open
        b.tick(&clock);
        assert_eq!(b.state(), BreakerState::HalfOpen);
    }

    #[test]
    fn recovery_path_close_on_probe_success() {
        let clock = MockClock::starting_at(0);
        let cred = WardenCredential::mint();
        let mut b = CircuitBreaker::new(1_000);
        b.trip(
            &cred,
            TripReason::RunawayVolume {
                observed: 9,
                trip: 3,
            },
            &clock,
        )
        .unwrap();
        clock.advance(1_000);
        b.tick(&clock);
        assert_eq!(b.state(), BreakerState::HalfOpen);

        b.record_probe_success(&cred).unwrap();
        assert_eq!(b.state(), BreakerState::Closed);
        assert!(b.allows_traffic());
        assert!(b.last_trip_reason().is_none(), "reason cleared on recovery");
    }

    #[test]
    fn failed_probe_reopens_with_fresh_cooldown() {
        let clock = MockClock::starting_at(0);
        let cred = WardenCredential::mint();
        let mut b = CircuitBreaker::new(1_000);
        b.trip(
            &cred,
            TripReason::RunawayVolume {
                observed: 9,
                trip: 3,
            },
            &clock,
        )
        .unwrap();
        clock.advance(1_000);
        b.tick(&clock);
        assert_eq!(b.state(), BreakerState::HalfOpen);

        clock.advance(500);
        b.record_probe_failure(&cred, &clock).unwrap();
        assert_eq!(
            b.state(),
            BreakerState::Open {
                opened_at_millis: 1_500
            },
            "re-open stamps the new monotonic instant"
        );
        // Fresh window: needs another full cooldown.
        clock.advance(999);
        b.tick(&clock);
        assert!(matches!(b.state(), BreakerState::Open { .. }));
        clock.advance(1);
        b.tick(&clock);
        assert_eq!(b.state(), BreakerState::HalfOpen);
    }

    #[test]
    fn marker_drives_the_local_recovery_transition() {
        let clock = MockClock::new();
        let cred = WardenCredential::mint();
        let mut b = CircuitBreaker::new(1_000);
        b.trip(
            &cred,
            TripReason::ReplicationLag {
                observed_bytes: 1,
                trip_bytes: 0,
            },
            &clock,
        )
        .unwrap();
        clock.advance(1_000);
        b.tick(&clock);
        // The modeled transition API requires a marker, which is publicly
        // mintable by trusted Rust callers and is not external authentication.
        assert!(b.record_probe_success(&cred).is_ok());
    }
}
