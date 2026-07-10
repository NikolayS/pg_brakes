//! Runtime proof that Experimental Write rehearsal is not connected to the
//! production postmaster through a different-looking DSN.
//!
//! Host names, socket paths, ports, and database names are connection routing
//! details, not PostgreSQL instance identity.  A TCP connection and a Unix
//! socket connection to one postmaster must therefore compare equal.  A
//! physical DBLab clone intentionally retains the source cluster's
//! `system_identifier`, but starts under a different postmaster, so the stable
//! identity is the pair `(system_identifier, postmaster_start_time)`.

use postgres::Client;

/// Stable identity of one running PostgreSQL postmaster.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ServerInstanceIdentity {
    system_identifier: String,
    postmaster_started_unix_micros: i64,
}

/// Failure to prove that the rehearsal Adapter reaches a distinct running
/// PostgreSQL postmaster. This is narrower than proving operational isolation.
#[derive(Debug, thiserror::Error)]
pub enum RehearsalIsolationError {
    /// PostgreSQL could not provide a load-bearing identity fact. Experimental
    /// Write Posture treats unknown placement as a refusal.
    #[error("could not establish PostgreSQL server instance identity: {0}")]
    Backend(#[from] postgres::Error),

    /// Both connections terminate at the same running postmaster, even if their
    /// DSNs use different hosts, ports, socket paths, or database names.
    #[error(
        "rehearsal target resolves to the same running PostgreSQL postmaster as the primary; refusing"
    )]
    SameServerInstance,
}

/// Prove that `rehearsal` and `primary` terminate at different running
/// PostgreSQL postmasters.
///
/// The proof deliberately ignores DSN spelling and `current_database()`. A
/// physical clone is admitted because it has its own postmaster start identity,
/// while Unix/TCP aliases and separate databases on one server are refused.
/// Passing this check does not establish DBLab provenance, freshness, lifecycle,
/// governance, or isolation from external side effects. Failure to read either
/// identity is fail-closed.
pub fn prove_isolated_rehearsal(
    primary: &mut Client,
    rehearsal: &mut Client,
) -> Result<(), RehearsalIsolationError> {
    let primary = read_server_instance_identity(primary)?;
    let rehearsal = read_server_instance_identity(rehearsal)?;
    ensure_distinct(&primary, &rehearsal)
}

fn read_server_instance_identity(
    client: &mut Client,
) -> Result<ServerInstanceIdentity, postgres::Error> {
    // Convert the timestamptz to an integer on the server so connection-local
    // TimeZone/DateStyle settings cannot make aliases compare differently.
    let row = client.query_one(
        "SELECT system_identifier::text, \
                (extract(epoch FROM pg_postmaster_start_time()) * 1000000)::bigint \
         FROM pg_control_system()",
        &[],
    )?;
    Ok(ServerInstanceIdentity {
        system_identifier: row.get(0),
        postmaster_started_unix_micros: row.get(1),
    })
}

fn ensure_distinct(
    primary: &ServerInstanceIdentity,
    rehearsal: &ServerInstanceIdentity,
) -> Result<(), RehearsalIsolationError> {
    if primary == rehearsal {
        Err(RehearsalIsolationError::SameServerInstance)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity(system_identifier: &str, start: i64) -> ServerInstanceIdentity {
        ServerInstanceIdentity {
            system_identifier: system_identifier.to_string(),
            postmaster_started_unix_micros: start,
        }
    }

    #[test]
    fn aliases_of_one_running_postmaster_are_refused() {
        let primary = identity("7378697629483820646", 1_700_000_000_123_456);
        let unix_alias = primary.clone();
        assert!(matches!(
            ensure_distinct(&primary, &unix_alias),
            Err(RehearsalIsolationError::SameServerInstance)
        ));
    }

    #[test]
    fn physical_clone_with_same_system_id_and_new_postmaster_is_admitted() {
        let primary = identity("7378697629483820646", 1_700_000_000_123_456);
        let clone = identity("7378697629483820646", 1_700_000_001_123_456);
        ensure_distinct(&primary, &clone).expect("physical clone runs its own postmaster");
    }

    #[test]
    fn separately_initialized_clone_is_admitted() {
        let primary = identity("7378697629483820646", 1_700_000_000_123_456);
        let clone = identity("7378697629483820999", 1_700_000_000_123_456);
        ensure_distinct(&primary, &clone).expect("different system identity is isolated");
    }
}
