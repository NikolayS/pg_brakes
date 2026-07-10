//! Live PostgreSQL adapters for the warden.
//!
//! This module contains only the raw database connection, observation, and
//! termination seams. The deterministic assessment, audit construction, and
//! configuration logic remain in DB-free modules and are covered separately.

use postgres::Client;

use super::{WARDEN_ADMIN_APP_NAME, with_warden_admin_app_name};
use crate::model::{Backend, Observation, ReplicationSlot};
use crate::poller::{ActivitySource, Killer};

/// Reads `pg_stat_activity` + `pg_replication_slots` from a live cluster
/// (the production [`ActivitySource`]). Connects as an admin role with a
/// distinct `application_name` so the warden never observes/kills itself.
pub struct PgActivitySource {
    admin: Client,
}

impl PgActivitySource {
    /// Open the admin connection used to poll the cluster. The DSN should
    /// carry `application_name=pgb_warden_admin` (the source filters it out);
    /// [`connect`](Self::connect) appends it if absent.
    pub fn connect(dsn: &str) -> Result<Self, String> {
        let dsn = with_warden_admin_app_name(dsn);
        Ok(PgActivitySource {
            admin: pgb_pg_client::connect(&dsn).map_err(|e| e.to_string())?,
        })
    }
}

impl ActivitySource for PgActivitySource {
    fn observe(&mut self) -> Result<Observation, String> {
        let capability_row = self
            .admin
            .query_one(
                "SELECT current_setting('is_superuser')::boolean
                          OR pg_has_role(current_user, 'pg_read_all_stats', 'MEMBER')
                            AS can_observe,
                        current_setting('is_superuser')::boolean
                          OR pg_has_role(current_user, 'pg_signal_backend', 'MEMBER')
                            AS can_terminate",
                &[],
            )
            .map_err(|e| format!("warden capability query failed: {e}"))?;
        let can_observe: bool = capability_row
            .try_get("can_observe")
            .map_err(|e| format!("warden capability result was malformed: {e}"))?;
        let can_terminate: bool = capability_row
            .try_get("can_terminate")
            .map_err(|e| format!("warden capability result was malformed: {e}"))?;
        if !can_observe || !can_terminate {
            return Err(format!(
                "warden admin role lacks required PostgreSQL permission(s):{}{}",
                if can_observe {
                    ""
                } else {
                    " pg_read_all_stats"
                },
                if can_terminate {
                    ""
                } else {
                    " pg_signal_backend"
                }
            ));
        }

        // Exclude our own admin connections (by app_name) and the warden's
        // backend pid so the warden never targets itself.
        let backend_rows = self
            .admin
            .query(
                "SELECT pid,
                        coalesce(usename, '') AS usename,
                        coalesce(application_name, '') AS application_name,
                        coalesce(state, '') AS state,
                        coalesce(
                          (extract(epoch FROM (now() - query_start)) * 1000)::bigint, 0
                        ) AS runtime_ms,
                        coalesce(query, '') AS query
                   FROM pg_stat_activity
                  WHERE pid <> pg_backend_pid()
                    AND backend_type = 'client backend'
                    AND application_name <> $1",
                &[&WARDEN_ADMIN_APP_NAME],
            )
            .map_err(|e| format!("pg_stat_activity observation query failed: {e}"))?;
        let backends = backend_rows
            .iter()
            .map(|r| {
                let runtime_ms: i64 = r
                    .try_get("runtime_ms")
                    .map_err(|e| format!("pg_stat_activity runtime result malformed: {e}"))?;
                Ok(Backend {
                    pid: r
                        .try_get("pid")
                        .map_err(|e| format!("pg_stat_activity pid result malformed: {e}"))?,
                    usename: r
                        .try_get("usename")
                        .map_err(|e| format!("pg_stat_activity role result malformed: {e}"))?,
                    application_name: r.try_get("application_name").map_err(|e| {
                        format!("pg_stat_activity application result malformed: {e}")
                    })?,
                    state: r
                        .try_get("state")
                        .map_err(|e| format!("pg_stat_activity state result malformed: {e}"))?,
                    query_runtime_millis: runtime_ms.max(0) as u64,
                    query: r
                        .try_get("query")
                        .map_err(|e| format!("pg_stat_activity query result malformed: {e}"))?,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;

        let slot_rows = self
            .admin
            .query(
                "SELECT slot_name,
                        slot_type,
                        coalesce(active, false) AS active,
                        coalesce(
                          pg_wal_lsn_diff(
                            CASE WHEN pg_is_in_recovery()
                              THEN coalesce(
                                pg_last_wal_receive_lsn(), pg_last_wal_replay_lsn()
                              )
                              ELSE pg_current_wal_lsn()
                            END,
                            restart_lsn
                          ), 0
                        )::bigint AS retained
                   FROM pg_replication_slots",
                &[],
            )
            .map_err(|e| format!("pg_replication_slots observation query failed: {e}"))?;
        let slots = slot_rows
            .iter()
            .map(|r| {
                let retained: i64 = r
                    .try_get("retained")
                    .map_err(|e| format!("pg_replication_slots retained result malformed: {e}"))?;
                Ok(ReplicationSlot {
                    slot_name: r
                        .try_get("slot_name")
                        .map_err(|e| format!("pg_replication_slots name result malformed: {e}"))?,
                    slot_type: r
                        .try_get("slot_type")
                        .map_err(|e| format!("pg_replication_slots type result malformed: {e}"))?,
                    active: r.try_get("active").map_err(|e| {
                        format!("pg_replication_slots active result malformed: {e}")
                    })?,
                    retained_wal_bytes: retained.max(0) as u64,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;

        // On a standby this is the real receive-to-replay WAL backlog. It
        // deliberately refuses an unknown replay LSN instead of turning it
        // into zero. A primary has no replay pipeline and therefore reports
        // zero. Source-to-receive transport lag requires primary telemetry
        // and is not claimed by this single-endpoint observation.
        let lag_row = self
            .admin
            .query_one(
                "SELECT CASE
                          WHEN NOT pg_is_in_recovery() THEN 0::bigint
                          WHEN pg_last_wal_replay_lsn() IS NULL THEN NULL::bigint
                          ELSE greatest(
                            coalesce(
                              pg_wal_lsn_diff(
                                coalesce(
                                  pg_last_wal_receive_lsn(), pg_last_wal_replay_lsn()
                                ),
                                pg_last_wal_replay_lsn()
                              ), 0
                            ), 0
                          )::bigint
                        END AS replay_lag_bytes",
                &[],
            )
            .map_err(|e| format!("replica replay-lag query failed: {e}"))?;
        let replay_lag: Option<i64> = lag_row
            .try_get("replay_lag_bytes")
            .map_err(|e| format!("replica replay-lag result was malformed: {e}"))?;
        let replay_lag = replay_lag.ok_or_else(|| {
            "replica replay lag is unknown because pg_last_wal_replay_lsn() is NULL".to_string()
        })?;

        Ok(Observation {
            backends,
            slots,
            replication_lag_bytes: replay_lag.max(0) as u64,
        })
    }
}

/// Terminates a backend via `pg_terminate_backend` on a live cluster (the
/// production [`Killer`]). The caller has already proven the pid is
/// agent-tagged (the targeting invariant lives in the pure `assess`).
pub struct PgKiller {
    admin: Client,
}

impl PgKiller {
    /// Open the admin connection used to terminate backends.
    pub fn connect(dsn: &str) -> Result<Self, String> {
        let dsn = with_warden_admin_app_name(dsn);
        Ok(PgKiller {
            admin: pgb_pg_client::connect(&dsn).map_err(|e| e.to_string())?,
        })
    }
}

impl Killer for PgKiller {
    fn terminate(&mut self, pid: i32) -> Result<(), String> {
        let row = self
            .admin
            .query_one("SELECT pg_terminate_backend($1) AS terminated", &[&pid])
            .map_err(|e| format!("pg_terminate_backend({pid}) query failed: {e}"))?;
        let terminated: bool = row
            .try_get("terminated")
            .map_err(|e| format!("pg_terminate_backend({pid}) result was malformed: {e}"))?;
        if !terminated {
            return Err(format!(
                "PostgreSQL returned false for pg_terminate_backend({pid})"
            ));
        }
        Ok(())
    }
}
