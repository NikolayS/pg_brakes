//! pg_brakes **warden** — the out-of-band watchdog (SPEC §3 layer 2, §4, §10.9).
//!
//! The warden runs out of band from the inline proxy and observes PostgreSQL
//! activity, retained replication-slot WAL, and tagged agent sessions. It:
//!
//! 1. **polls** `pg_stat_activity` / `pg_replication_slots` on a cadence read from the injected
//!    [`Clock`](pgb_core::Clock) (**mockable** — no wall-clock in tests);
//! 2. calls `pg_terminate_backend` only for sessions selected by the configured
//!    dedicated agent-role/application predicate. Correct role isolation and
//!    target selection are deployment prerequisites; and
//! 3. evaluates an **in-process circuit-breaker state model** that trips on
//!    configured thresholds and has a clock-driven recovery path. No external
//!    authenticated breaker channel is implemented, and no running proxy consumes
//!    this state, so live traffic shedding is deferred.
//!
//! ## Module map
//! - [`model`] — DB-free observation types ([`Backend`], [`ReplicationSlot`],
//!   [`Observation`]) + the targeting predicate / tag-strip invariant.
//! - [`thresholds`] — the `warden:` section of `policy.yaml`
//!   ([`WardenThresholds`]): kill criteria, slot/WAL ceilings, breaker trips.
//! - [`breaker`] — the local [`CircuitBreaker`] state-transition model.
//! - [`poller`] — the pure [`assess`](poller::assess) decision + the
//!   clock-driven [`WardenLoop`] over the [`ActivitySource`](poller::ActivitySource)
//!   / [`Killer`](poller::Killer) seams.
//!
//! As of S5 (#65) the binary **runs**: [`run::run_loop`] drives this loop over a
//! live [`PgActivitySource`](run::PgActivitySource) / [`PgKiller`](run::PgKiller)
//! on a [`SystemClock`](pgb_core::SystemClock) cadence and audits its emitted
//! actions (`WARDEN_TERMINATE` / `BREAKER_TRIP` / `SLOT_ALARM`) to the `_meta`
//! chain (see [`run`] and `docs/spec/SPEC.amendments.md` §S5).
//!
//! ## Breaker limitation
//! After `breaker_cooldown_millis`, the local model moves an open breaker to
//! `HalfOpen`; a modeled healthy probe closes it and a failed probe reopens it.
//! This state is useful for deterministic decisions and audit evidence only.
//! The proxy does not read it, and [`WardenCredential`](breaker::WardenCredential)
//! is a publicly mintable in-process marker—not an authenticated OS/network
//! principal. Operators must provide traffic shedding separately if required.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod breaker;
pub mod model;
pub mod poller;
pub mod run;
pub mod thresholds;

pub use breaker::{
    BreakerState, CircuitBreaker, ForgeryRejected, Principal, TripReason, WardenCredential,
};
pub use model::{
    AGENT_ROLE, Backend, Observation, PROXY_APP_NAME, ReplicationSlot, tag_is_strippable_for,
};
pub use poller::{
    ActivitySource, Assessment, Killer, TickFailure, TickOutcome, WardenLoop, assess,
};
#[cfg(feature = "pg")]
pub use run::{PgActivitySource, PgKiller};
pub use run::{
    REASON_BREAKER_TRIP, REASON_SLOT_ALARM, REASON_WARDEN_FAILURE, REASON_WARDEN_TERMINATE,
    WARDEN_AUDIT_ROLE, WardenSettings, action_count, audit_entries_for, format_tick_log, kv_dsn,
    load_thresholds_fail_closed, publish_ready_file, run_loop, run_loop_with_ready, tick_and_audit,
};
pub use thresholds::{ThresholdError, WardenThresholds};
