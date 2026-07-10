//! pg_brakes proxy binary — the inline, agent-only enforcement endpoint
//! (SPEC §3 layer 2, §7 S1).
//!
//! Reads its wiring from the environment (so it stays 12-factor and secret-store
//! friendly), loads per-role budgets from `policy.yaml`, optionally terminates
//! TLS on the agent endpoint, and serves each connection through the enforced
//! FE/BE loop in [`pgb_proxy::serve_connection`].
//!
//! Environment:
//! - `PGB_PROXY_LISTEN`      — agent listen addr (default `127.0.0.1:6432`).
//! - `PGB_PROXY_TLS_CERT` / `PGB_PROXY_TLS_KEY` — PEM paths; both ⇒ TLS on.
//! - `PGB_PROXY_REQUIRE_TLS` — explicit override of the TLS-required posture.
//!   Default: TLS is **required** whenever cert+key are configured (no silent
//!   cleartext downgrade). Set `false` for the explicit dev-only no-TLS mode;
//!   setting `true` with no TLS material is a hard error (fail-closed).
//! - `policy.yaml` `posture` owns read routing. The safe default
//!   `production-read` requires the typed `replica.target` and never falls back to
//!   the primary. `experimental-write` prefers that replica but may fall back to
//!   primary; `development` uses primary.
//! - `PGB_BACKEND_HOST` / `PGB_BACKEND_PORT` / `PGB_BACKEND_DB` — primary-target
//!   overrides used only when the selected posture routes reads to primary. They
//!   cannot redirect a `production-read` proxy away from `replica.target`.
//! - `PGB_PROXY_BACKEND_ROLE` — the WALL role the proxy connects as (falls back to the
//!   `policy.yaml` primary target's role, then `pgb_agent`).
//! - `PGB_BACKEND_PASSWORD` — the WALL role's password. **Required**: there is
//!   no default secret literal in the binary (source it from the secret store /
//!   env, e.g. `deploy/proxy.env.example`).
//! - `PGB_REPLICA_PASSWORD` — optional replica-specific WALL-role password. When
//!   omitted, replica routing uses `PGB_BACKEND_PASSWORD`.
//! - `PGB_BACKEND_TLS_CA` / `PGB_BACKEND_TLS_SERVER_NAME` — CA PEM path and the
//!   DNS name to verify on the proxy-to-PostgreSQL hop. Both are mandatory in
//!   production-read and experimental-write posture; TLS refusal or certificate
//!   failure never falls back to plaintext.
//! - `PGB_AGENT_USER` — the SCRAM username the proxy verifies (default
//!   `pgb_agent`).
//! - `PGB_AGENT_PASSWORD` — the SCRAM secret the proxy verifies. **Required**:
//!   no default secret literal in the binary.
//! - `PGB_POLICY_PATH` — path to `policy.yaml`.
//! - `PGB_POLICY_ROLE` — which role's budgets apply (default `analytics`). It
//!   does not activate that role's parsed `select_whitelist` or `autonomy` fields.
//! - `PGB_STATEMENT_TIMEOUT_MS` — injected `statement_timeout` (default 30000).
//! - `PGB_CLIENT_FRAME_TIMEOUT_MS` — receive deadline for each agent frame
//!   (default 300000); zero is refused.
//! - `PGB_MAX_CONNECTIONS` — process-local concurrent-agent cap (default 128);
//!   excess accepted sockets are closed before session allocation.
//! - `PGB_SEARCH_PATH` — the authoritative per-session `search_path` pinned on
//!   every brokered backend session. The default is exactly `pg_catalog`, and
//!   non-Development postures reject any other value. Development may override
//!   it for tests only. SPEC §3 layer-1 WALL ("search_path pinned").
//!
//! Audit (`_meta` chain — SPEC §3/§4/§10.9, issue #64):
//! - `PGB_META_DSN` — the `_meta` writer DSN (keyword/value, **`pgb_audit_writer`**
//!   role; **never** the audited agent). **Required**: there is no default — the
//!   proxy refuses to start without somewhere to persist + anchor the canonical
//!   audit chain (fail-closed; the audit log is the tamper-evidence root).
//! - `PGB_AUDIT_SIGNING_KEY` — the audit chain-head **signing key** material (the
//!   local Development Adapter; it is raw symmetric material in this process,
//!   not production KMS custody). **Required** (no literal default).
//! - `PGB_ANCHOR_INTERVAL_MS` — the Development file-anchor cadence in millis
//!   (default 60000). The very first tick anchors a baseline on startup.
//! - `PGB_ANCHOR_PATH` — the persistent Development file-anchor path. It can
//!   detect a rewrite across an honest restart, but an operator can delete and
//!   rebaseline it; it is not Object Lock or a transparency log. **Required**
//!   (no literal default).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use pgb_audit::{AUDIT_SIGNING_KEY_ID, AnchorRole, AuditBoot, LocalSecretStore, SecretStore, Sink};
use pgb_core::{Clock, SystemClock};
use pgb_policy::{PolicyConfig, Posture, ResolvedTarget, TargetResolutionError, TargetResolver};
use pgb_proxy::config::{BackendTarget, BackendTlsConfig, TlsConfig};
use pgb_proxy::{ProxyConfig, Recorder, ThreadedSink, serve_connection};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

/// Which configured target the read proxy selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadRoute {
    Primary,
    Replica,
}

impl ReadRoute {
    fn as_str(self) -> &'static str {
        match self {
            ReadRoute::Primary => "primary",
            ReadRoute::Replica => "replica",
        }
    }
}

/// Resolve the proxy's read backend according to the policy posture.
///
/// - `production-read` requires and uses the typed `replica.target`. Primary env
///   overrides are deliberately ignored, so `PGB_BACKEND_HOST` cannot silently
///   redirect production reads onto the primary.
/// - `experimental-write` prefers the replica when configured, otherwise uses
///   the primary as an explicit experimental fallback.
/// - `development` uses the primary with the existing env-override precedence.
///
/// There is no throwaway-cluster fallback. `getenv` is injected so every routing
/// direction is DB-free and unit-testable.
fn resolve_read_backend_target(
    policy: &PolicyConfig,
    getenv: impl Fn(&str) -> Option<String>,
) -> Result<(ResolvedTarget, ReadRoute), TargetResolutionError> {
    let primary = || {
        TargetResolver {
            policy_target: policy.primary.as_ref(),
            host_override: getenv("PGB_BACKEND_HOST"),
            port_override: getenv("PGB_BACKEND_PORT"),
            db_override: getenv("PGB_BACKEND_DB"),
            role_override: getenv("PGB_PROXY_BACKEND_ROLE"),
            default_database: "postgres",
            default_role: "pgb_agent",
            host_env_key: "PGB_BACKEND_HOST",
            port_env_key: "PGB_BACKEND_PORT",
            policy_hint: "policy.yaml `primary:` (the BYO primary target, SPEC §0.5)",
        }
        .resolve()
        .map(|target| (target, ReadRoute::Primary))
    };
    let replica = || {
        let target = policy
            .replica
            .target
            .as_ref()
            .ok_or(TargetResolutionError::Missing {
                field: "replica.target",
                env_key: "policy.yaml replica.target",
                policy_hint: "`production-read` requires a typed policy.yaml `replica.target:`; \
                              primary fallback is forbidden",
            })?;
        TargetResolver {
            policy_target: Some(target),
            // Production replica routing is policy-pinned. In particular, the
            // primary's PGB_BACKEND_* overrides may not redirect this connection.
            host_override: None,
            port_override: None,
            db_override: None,
            role_override: None,
            default_database: "postgres",
            default_role: "pgb_agent",
            host_env_key: "policy.yaml replica.target.host",
            port_env_key: "policy.yaml replica.target.port",
            policy_hint: "policy.yaml `replica.target:` (production read target)",
        }
        .resolve()
        .map(|target| (target, ReadRoute::Replica))
    };

    match policy.posture {
        Posture::ProductionRead => replica(),
        Posture::ExperimentalWrite if policy.replica.target.is_some() => replica(),
        Posture::ExperimentalWrite | Posture::Development => primary(),
    }
}

/// Resolve the password for the selected read target. A replica-specific secret
/// may be supplied without breaking existing deployments where the WALL role uses
/// the same password on primary and replica.
fn read_backend_password(route: ReadRoute) -> Result<String, Box<dyn std::error::Error>> {
    if route == ReadRoute::Replica
        && let Ok(password) = std::env::var("PGB_REPLICA_PASSWORD")
        && !password.is_empty()
    {
        return Ok(password);
    }
    env_secret("PGB_BACKEND_PASSWORD")
}

/// Read a required secret from the environment. Fail-closed: there are **no**
/// secret literals in the binary — a missing credential is a hard startup error,
/// never a silent dev default that could ship to production.
fn env_secret(key: &str) -> Result<String, Box<dyn std::error::Error>> {
    let v = std::env::var(key).map_err(|_| {
        format!(
            "{key} is required and has no default; source it from the secret store / env \
             (see deploy/proxy.env.example) — the binary ships no credential literals"
        )
    })?;
    if v.is_empty() {
        return Err(format!("{key} is set but empty; refusing to start (fail-closed)").into());
    }
    Ok(v)
}

/// Parse a tri-state boolean env override (`true`/`1`/`yes`/`on` ⇒ `Some(true)`,
/// `false`/`0`/`no`/`off` ⇒ `Some(false)`, unset ⇒ `None`).
fn env_bool(key: &str) -> Result<Option<bool>, Box<dyn std::error::Error>> {
    match std::env::var(key) {
        Err(_) => Ok(None),
        Ok(v) => match v.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "on" => Ok(Some(true)),
            "false" | "0" | "no" | "off" => Ok(Some(false)),
            other => Err(format!("{key}: expected a boolean, got `{other}`").into()),
        },
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Install the ring crypto provider for rustls (process-wide, once).
    let _ = rustls::crypto::ring::default_provider().install_default();

    let listen = env_or("PGB_PROXY_LISTEN", "127.0.0.1:6432").parse()?;

    let tls = match (
        std::env::var("PGB_PROXY_TLS_CERT"),
        std::env::var("PGB_PROXY_TLS_KEY"),
    ) {
        (Ok(cert), Ok(key)) => Some(TlsConfig {
            cert_pem: cert.into(),
            key_pem: key.into(),
        }),
        _ => None,
    };
    // TLS is REQUIRED whenever TLS material is configured (no silent cleartext
    // downgrade); an explicit `PGB_PROXY_REQUIRE_TLS` override wins (e.g. the
    // dev-only no-TLS mode).
    let require_tls =
        ProxyConfig::resolve_require_tls(tls.is_some(), env_bool("PGB_PROXY_REQUIRE_TLS")?);

    let policy_path = std::env::var("PGB_POLICY_PATH").map_err(|_| {
        "PGB_POLICY_PATH is required; daemons never fall back to the Development example policy"
    })?;
    let policy_role = env_or("PGB_POLICY_ROLE", "analytics");
    let policy = PolicyConfig::load_from_yaml(&std::fs::read_to_string(&policy_path)?)?;
    let budget = ProxyConfig::budget_for(&policy, &policy_role)?;

    // Posture-owned read routing. The safe default (`production-read`) cannot
    // silently fall back to the primary: a typed replica target is mandatory.
    let (backend_target, read_route) =
        resolve_read_backend_target(&policy, |k| std::env::var(k).ok())?;
    let backend_password = read_backend_password(read_route)?;
    let backend_tls = match (
        std::env::var("PGB_BACKEND_TLS_CA"),
        std::env::var("PGB_BACKEND_TLS_SERVER_NAME"),
    ) {
        (Ok(ca), Ok(server_name)) if !ca.is_empty() && !server_name.is_empty() => {
            Some(BackendTlsConfig {
                ca_pem: ca.into(),
                server_name,
            })
        }
        (Err(_), Err(_)) => None,
        _ => {
            return Err(
                "PGB_BACKEND_TLS_CA and PGB_BACKEND_TLS_SERVER_NAME must be configured together"
                    .into(),
            );
        }
    };

    let cfg = Arc::new(ProxyConfig {
        listen,
        tls,
        require_tls,
        backend: BackendTarget {
            host: backend_target.host,
            port: backend_target.port,
            database: backend_target.database,
            role: backend_target.role,
            // Secrets: no literal defaults in the binary (fail-closed). A
            // replica-specific password overrides the shared backend password.
            password: backend_password,
        },
        backend_tls,
        require_backend_recovery: policy.posture.requires_replica_reads(),
        agent_user: env_or("PGB_AGENT_USER", "pgb_agent"),
        agent_password: env_secret("PGB_AGENT_PASSWORD")?,
        policy_role: policy_role.clone(),
        budget,
        statement_timeout_ms: env_or("PGB_STATEMENT_TIMEOUT_MS", "30000").parse()?,
        client_frame_timeout_ms: env_or(
            "PGB_CLIENT_FRAME_TIMEOUT_MS",
            &ProxyConfig::DEFAULT_CLIENT_FRAME_TIMEOUT_MS.to_string(),
        )
        .parse()?,
        // The authoritative per-session search_path pin. Outside Development it
        // is validated as exactly pg_catalog; application relations are explicit.
        search_path: env_or("PGB_SEARCH_PATH", ProxyConfig::DEFAULT_SEARCH_PATH),
    });

    // Fail-closed on an incoherent TLS posture (require_tls without material).
    cfg.validate_tls()?;
    cfg.validate_frontend_tls(policy.posture.requires_verified_preflight())?;
    cfg.validate_backend_tls(policy.posture.requires_verified_preflight())?;
    cfg.validate_search_path(policy.posture != Posture::Development)?;
    cfg.validate_client_frame_timeout()?;
    let max_connections: usize = env_or("PGB_MAX_CONNECTIONS", "128").parse()?;
    if max_connections == 0 {
        return Err("PGB_MAX_CONNECTIONS must be greater than zero".into());
    }

    // Audit: one shared, persistent `_meta` chain plus the shipped local
    // Development Anchor. The proxy recorder and enforcement-process lifecycle
    // flows append covered events to the canonical chain. The ordinary file/HMAC
    // Adapter compares signed heads across restart only while its file and secret
    // remain trustworthy; it is not production WORM or independent retention.
    let meta_dsn = env_secret("PGB_META_DSN")?;
    if policy.posture.requires_verified_preflight() {
        pgb_pg_client::require_verified_or_local(&meta_dsn)
            .map_err(|e| format!("audit transport is not production-safe: {e}"))?;
    }
    let signing_key = env_secret("PGB_AUDIT_SIGNING_KEY")?;
    let anchor_interval_ms: u64 = env_or("PGB_ANCHOR_INTERVAL_MS", "60000").parse()?;
    // Local Development Anchor path. If the file survives unchanged, boot can
    // compare the persisted chain with the previously retained head before
    // re-anchoring. Deleting/replacing it permits a new baseline.
    let anchor_path = env_secret("PGB_ANCHOR_PATH")?;

    // The local HMAC secret is supplied to this process through the secret-store
    // seam. This does not provide production KMS custody or key separation.
    let mut store = LocalSecretStore::new();
    store.put(AUDIT_SIGNING_KEY_ID, signing_key.as_bytes())?;

    // Connect as the audit writer (never the audited agent) and build the boot
    // handle over the persistent local-file Development Anchor.
    // S5 #76 item 3: the proxy is the DEFAULT anchor OWNER over the ONE shared
    // chain — it owns the local anchor file + HMAC secret and is the sole
    // anchorer. applyd (and any other consumer) boots VERIFY-ONLY against this
    // owner's anchored head. Exactly one anchorer over the shared chain means no
    // two-anchorer race; `PGB_ANCHOR_ROLE` can override (e.g. to make a different
    // binary the owner).
    let anchor_role = AnchorRole::parse(
        std::env::var("PGB_ANCHOR_ROLE").ok().as_deref(),
        AnchorRole::Owner,
    )
    .map_err(|e| format!("{e} (fail-closed)"))?;

    let clock: Arc<dyn Clock> = Arc::new(SystemClock::new());

    // The audit boot uses the SYNCHRONOUS `postgres` crate (a blocking client
    // that drives its OWN internal tokio runtime via `block_on`). Calling it
    // directly from this `#[tokio::main]` async context panics
    // ("Cannot start a runtime from within a runtime"). Run the connect + the
    // FAIL-CLOSED verify-before-anchor boot on a dedicated blocking thread
    // (`spawn_blocking`) so the sync client never collides with this runtime.
    //
    // FAIL-CLOSED boot sequence — for the OWNER, VERIFY BEFORE ANCHOR (SPEC
    // §3/§10.9): verify the persisted `_meta` chain against the prior retained
    // anchored head FIRST, and only on a clean verify anchor the current head
    // forward. Re-anchoring first would re-pin whatever head is now in `_meta`
    // (incl. an offline-forged head) and make the verify trivially pass — the hole
    // this ordering closes. A full-chain rewrite across a restart changes the head
    // ⇒ mismatch ⇒ refuse to start while that local file remains trustworthy.
    // Genesis, or a deleted/replaced file, has no prior head and establishes a
    // baseline. A VERIFY-only role
    // checks but never anchors. Any error here is a hard exit.
    let boot = {
        let meta_dsn = meta_dsn.clone();
        let anchor_path = anchor_path.clone();
        let boot_clock = clock.clone();
        tokio::task::spawn_blocking(move || -> Result<AuditBoot, String> {
            let mut boot =
                AuditBoot::connect_with_anchor(&meta_dsn, &store, anchor_interval_ms, &anchor_path)
                    .map_err(|e| format!("audit _meta boot failed (fail-closed): {e}"))?;
            boot.boot(anchor_role, boot_clock.monotonic_millis())
                .map_err(|e| {
                    format!("audit startup verification failed — refusing to start: {e}")
                })?;
            Ok(boot)
        })
        .await
        .map_err(|e| format!("audit boot task join failed: {e}"))??
    };
    eprintln!(
        "pgb-proxy: audit `_meta` chain verified against its local Development Anchor head on startup \
         (anchor role: {anchor_role:?}, anchor {anchor_path}, interval {anchor_interval_ms}ms)"
    );

    // The proxy `Recorder` appends each verdict produced by its session loop from
    // inside an async connection task. The `_meta` `PgSink` is the sync
    // `postgres` client (its own `block_on`), which panics if driven from inside
    // this runtime. So the recorder writes through a `ThreadedSink`: its OWN writer
    // client on a dedicated OS thread (off the runtime). Cross-process chain
    // integrity is preserved — `PgSink::append` serializes head-read + insert under
    // a `pg_advisory_xact_lock`, so this client appends safely alongside the boot's
    // anchor client and applyd/warden onto the ONE shared `_meta.audit_log`.
    let recorder_sink = ThreadedSink::connect(&meta_dsn)
        .map_err(|e| format!("audit recorder sink connect failed (fail-closed): {e}"))?;
    let sink: Arc<Mutex<dyn Sink + Send>> = Arc::new(Mutex::new(recorder_sink));
    let recorder = Recorder::new(sink, clock.clone(), cfg.backend.role.clone());

    // Run the interval anchorer in the background ONLY when this binary OWNS the
    // anchor (item 3) — a verify-only role must never anchor. The anchorer ticks
    // on the same injected clock cadence; `AuditBoot` (sync Postgres client) runs
    // its blocking `maybe_anchor` on a `spawn_blocking` thread per tick so the sync
    // client never blocks (or collides with) this tokio runtime.
    let boot = Arc::new(Mutex::new(boot));
    if anchor_role.is_owner() {
        let boot = boot.clone();
        let clock = clock.clone();
        let tick = Duration::from_millis(anchor_interval_ms.max(1));
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(tick);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                let now = clock.monotonic_millis();
                let boot = boot.clone();
                let res = tokio::task::spawn_blocking(move || {
                    let mut b = boot
                        .lock()
                        .map_err(|_| "anchor mutex poisoned".to_string())?;
                    b.maybe_anchor(now).map_err(|e| e.to_string()).map(|_| ())
                })
                .await;
                match res {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => eprintln!("pgb-proxy: audit anchor tick failed: {e}"),
                    Err(e) => eprintln!("pgb-proxy: audit anchor task join failed: {e}"),
                }
            }
        });
    }

    let tls_acceptor = match &cfg.tls {
        Some(t) => Some(Arc::new(tokio_rustls::TlsAcceptor::from(
            pgb_proxy::tls::server_config(t)?,
        ))),
        None => None,
    };

    let listener = TcpListener::bind(cfg.listen).await?;
    let connection_slots = Arc::new(Semaphore::new(max_connections));
    // One cumulative meter per configured policy role, shared by every TCP
    // connection in this proxy process. Reconnects and parallel sessions cannot
    // reset or multiply the role's window allowance.
    let role_window = Arc::new(std::sync::Mutex::new(
        pgb_proxy::window::WindowMeter::for_window(&cfg.budget.per_window),
    ));
    eprintln!(
        "pgb-proxy: listening on {} → {} backend {}:{} as {} (posture {:?}, policy role `{}`, \
         statement_timeout={}ms, client_frame_timeout={}ms, max_connections={}, tls={}, require_tls={})",
        cfg.listen,
        read_route.as_str(),
        cfg.backend.host,
        cfg.backend.port,
        cfg.backend.role,
        policy.posture,
        cfg.policy_role,
        cfg.statement_timeout_ms,
        cfg.client_frame_timeout_ms,
        max_connections,
        cfg.tls.is_some(),
        cfg.require_tls,
    );

    let mut conn_id: u64 = 0;
    loop {
        let (tcp, peer) = listener.accept().await?;
        let permit = match connection_slots.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                eprintln!(
                    "pgb-proxy: refusing {peer}: process-local connection cap {max_connections} reached"
                );
                drop(tcp);
                continue;
            }
        };
        conn_id += 1;
        let session_id = format!("conn-{conn_id}");
        let cfg = cfg.clone();
        let tls_acceptor = tls_acceptor.clone();
        let recorder = recorder.clone();
        let role_window = role_window.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(e) = serve_connection(
                tcp,
                cfg,
                tls_acceptor,
                recorder,
                session_id.clone(),
                role_window,
            )
            .await
            {
                eprintln!("pgb-proxy: session {session_id} ({peer}) ended: {e}");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal policy carrying both primary and replica targets.
    fn byo_policy(posture: &str) -> PolicyConfig {
        let yaml = format!(
            r#"
version: 1
posture: {posture}
roles:
  analytics:
    autonomy: L2
    budget:
      max_bytes: 1000
      max_rows: 100
      per_window: {{ window_secs: 60, max_bytes: 10000, max_rows: 1000 }}
primary:
  host: byo.db.internal
  port: 6543
  database: appdb
  role: pgb_agent
replica:
  target:
    host: replica.db.internal
    port: 7543
    database: appdb
    role: pgb_agent
"#
        );
        PolicyConfig::load_from_yaml(&yaml).unwrap()
    }

    fn fake_env<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |k: &str| {
            pairs
                .iter()
                .find(|(key, _)| *key == k)
                .map(|(_, v)| v.to_string())
        }
    }

    #[test]
    fn production_read_routes_to_replica_and_ignores_primary_overrides() {
        let policy = byo_policy("production-read");
        let (target, route) = resolve_read_backend_target(
            &policy,
            fake_env(&[
                ("PGB_BACKEND_HOST", "primary-override.internal"),
                ("PGB_BACKEND_PORT", "9999"),
            ]),
        )
        .unwrap();
        assert_eq!(route, ReadRoute::Replica);
        assert_eq!(target.host, "replica.db.internal");
        assert_eq!(target.port, 7543);
        assert_eq!(target.database, "appdb");
        assert_eq!(target.role, "pgb_agent");
    }

    #[test]
    fn production_read_refuses_startup_without_replica_even_if_primary_exists() {
        let yaml = r#"
version: 1
roles:
  analytics:
    autonomy: L0
    budget:
      max_bytes: 1000
      max_rows: 100
      per_window: { window_secs: 60, max_bytes: 10000, max_rows: 1000 }
primary:
  host: byo.db.internal
  port: 6543
  database: appdb
  role: pgb_agent
"#;
        let policy = PolicyConfig::load_from_yaml(yaml).unwrap();
        assert_eq!(policy.posture, Posture::ProductionRead);
        let err = resolve_read_backend_target(
            &policy,
            fake_env(&[
                ("PGB_BACKEND_HOST", "127.0.0.1"),
                ("PGB_BACKEND_PORT", "54399"),
            ]),
        )
        .unwrap_err();
        assert_eq!(err.field(), "replica.target");
        assert!(err.to_string().contains("primary fallback is forbidden"));
    }

    #[test]
    fn development_routes_to_primary_and_honors_primary_overrides() {
        let policy = byo_policy("development");
        let (target, route) = resolve_read_backend_target(
            &policy,
            fake_env(&[
                ("PGB_BACKEND_HOST", "127.0.0.1"),
                ("PGB_BACKEND_PORT", "54399"),
            ]),
        )
        .unwrap();
        assert_eq!(route, ReadRoute::Primary);
        assert_eq!(target.host, "127.0.0.1");
        assert_eq!(target.port, 54399);
    }

    #[test]
    fn experimental_write_prefers_replica_but_can_fall_back_to_primary() {
        let policy = byo_policy("experimental-write");
        let (target, route) = resolve_read_backend_target(&policy, fake_env(&[])).unwrap();
        assert_eq!(route, ReadRoute::Replica);
        assert_eq!(target.host, "replica.db.internal");

        let yaml = r#"
version: 1
posture: experimental-write
roles:
  analytics:
    autonomy: L0
    budget:
      max_bytes: 1000
      max_rows: 100
      per_window: { window_secs: 60, max_bytes: 10000, max_rows: 1000 }
primary:
  host: byo.db.internal
  port: 6543
  database: appdb
  role: pgb_agent
"#;
        let policy = PolicyConfig::load_from_yaml(yaml).unwrap();
        let (target, route) = resolve_read_backend_target(&policy, fake_env(&[])).unwrap();
        assert_eq!(route, ReadRoute::Primary);
        assert_eq!(target.host, "byo.db.internal");
        assert_eq!(target.port, 6543);
    }

    /// FAIL-CLOSED: with NO policy primary target AND no env override, resolution
    /// errors — the proxy refuses to start rather than silently default to 54321.
    #[test]
    fn fails_closed_with_no_policy_target_and_no_env() {
        let yaml = r#"
version: 1
posture: development
roles:
  analytics:
    autonomy: L2
    budget:
      max_bytes: 1000
      max_rows: 100
      per_window: { window_secs: 60, max_bytes: 10000, max_rows: 1000 }
"#;
        let policy = PolicyConfig::load_from_yaml(yaml).unwrap();
        let err = resolve_read_backend_target(&policy, fake_env(&[])).unwrap_err();
        assert_eq!(err.field(), "host");
        assert!(!err.to_string().contains("54321"));
    }
}
