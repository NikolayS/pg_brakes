//! `pgb-mcp` — the deployable stdio MCP server entrypoint (EPIC #83).
//!
//! The single binary that makes the posture-filtered §4 catalog a REAL, connectable
//! Model Context Protocol server. It serves the [`PgBrakesMcp`] handler over
//! stdin/stdout via the official `rmcp` SDK, so:
//!
//! ```sh
//! claude mcp add pg-brakes -- pgb-mcp
//! ```
//!
//! connects a real Claude Code to it. The handshake (`initialize`) +
//! `tools/list` + `tools/call` work end-to-end. The **read path**
//! `query` / `explain_plan` / `discover_schema` execute THROUGH the live
//! `pgb-proxy` (the real boundary, NOT raw PG), and `get_audit` reads the `_meta`
//! audit tail. The **write path** uses `propose_write` / `dry_run` /
//! `request_elevation` / `apply_write` execute THROUGH the `pgb-applyd` Unix-socket
//! daemon (the grant-gated §4 floor). applyd stays a SEPARATE daemon — the write
//! credential never enters this agent-facing process.
//!
//! Honesty (SPEC §3): this server is COOPERATIVE, not a security boundary. The
//! deterministic floor (proxy + WALL + applyd + warden) is the real boundary.
//!
//! Lazy-connect: the binary starts even if the proxy/applyd are down — the first
//! read dials the proxy, the first write dials the applyd socket, and a down
//! proxy/applyd is a recoverable `PROXY_UNAVAILABLE` / `APPLYD_UNAVAILABLE` block,
//! rather than a process panic on the handled transport paths. A dropped /
//! warden-killed proxy connection or reset applyd socket is discarded and
//! re-dialed on the next call.
//!
//! Environment (mirrors the deploy stack's `connect.env` / `PgProxyTransport`):
//!   - `PGB_ROLE`            — configured role label (T0); MCP does not authenticate
//!     it. Default `pgb_agent`.
//!   - `PGB_SESSION_ID`      — the session/principal id. Default `mcp-<pid>`.
//!   - `PGB_PROXY_HOST`      — the proxy's agent host (default `127.0.0.1`).
//!   - `PGB_PROXY_PORT`      — the proxy's agent port (default `6432`; NEVER 5432).
//!   - `PGB_PROXY_DB`        — the database (default `postgres`).
//!   - `PGB_PROXY_USER`      — the SCRAM user (default `pgb_agent`).
//!   - `PGB_PROXY_PASSWORD`  — the SCRAM password (no read tool works without it).
//!   - `PGB_PROXY_APP_NAME`  — the wire `application_name` (default `pgb_mcp`).
//!   - `PGB_PROXY_REQUIRE_TLS` — `true` ⇒ TLS-on (verify the proxy cert against
//!     `PGB_PROXY_TLS_CA`); `false` ⇒ explicit dev-only no-TLS (plaintext).
//!     Default: TLS-on iff a CA is configured.
//!   - `PGB_PROXY_TLS_CA`    — PEM path of trust anchors to verify the proxy cert.
//!   - `PGB_STATEMENT_TIMEOUT_MS` — client-side statement_timeout (default 30000).
//!   - `PGB_APPLYD_SOCKET`   — the `pgb-applyd` Unix-socket path the write tools
//!     dial (optional; without it the write tools return a recoverable
//!     `APPLYD_UNAVAILABLE` block). NEVER a TCP port.
//!   - `PGB_APPLYD_ROLE`     — the daemon's fixed database execution role sent
//!     on write proposals (default `pgb_applier`), distinct from agent identity.
//!   - `PGB_APPLYD_TIMEOUT_MS` — per-call applyd round-trip timeout (default 30000).
//!   - `PGB_POLICY_PATH`     — path to `policy.yaml` (optional), used for posture
//!     and tool-catalog selection. Its writer-oriented `audit.target` is NEVER a
//!     credential fallback for this hostile agent-facing process.
//!   - `PGB_MCP_META_READER_DSN` — the exact SELECT-only `_meta` credential for
//!     `get_audit` (optional). Without it, `get_audit` returns a recoverable
//!     `AUDIT_UNAVAILABLE` block. `PGB_META_DSN` is reserved for daemon/CLI audit
//!     writers and is rejected if it leaks into the MCP runtime environment.

use std::process::ExitCode;

use pgb_mcp::{
    ApplydClient, ApplydConfig, AuditConfig, AuditReader, PgBrakesMcp, ProxyConfig, ProxyTransport,
    TlsMode,
};
use pgb_policy::{PolicyConfig, Posture};
use rmcp::{ServiceExt, transport::stdio};

/// Read an env var, falling back to `default` when unset or empty.
fn env_or(key: &str, default: impl Into<String>) -> String {
    match std::env::var(key) {
        Ok(v) if !v.is_empty() => v,
        _ => default.into(),
    }
}

/// Parse a tri-state boolean env override (`true`/`1`/`yes`/`on` ⇒ Some(true),
/// `false`/`0`/`no`/`off` ⇒ Some(false), unset/garbage ⇒ None).
fn env_bool(key: &str) -> Option<bool> {
    match std::env::var(key) {
        Ok(v) => match v.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "on" => Some(true),
            "false" | "0" | "no" | "off" => Some(false),
            _ => None,
        },
        Err(_) => None,
    }
}

/// Resolve the optional exact `_meta` reader credential for `get_audit`.
/// `policy.audit.target` is writer-oriented deployment metadata and is never a
/// fallback: silently deriving MCP credentials from it could place an audit
/// writer in the hostile MCP process while doctor inspected a different key.
///
/// `getenv` is injected so the hard separation is pure and unit-testable.
fn resolve_meta_reader_dsn(
    getenv: impl Fn(&str) -> Option<String>,
) -> Result<Option<String>, String> {
    if getenv("PGB_META_DSN").is_some_and(|value| !value.trim().is_empty()) {
        return Err(
            "PGB_META_DSN is forbidden in the MCP process; it is the daemon/CLI audit-writer key. \
             Set only PGB_MCP_META_READER_DSN to the exact SELECT-only credential inspected by doctor"
                .into(),
        );
    }
    Ok(getenv("PGB_MCP_META_READER_DSN").filter(|value| !value.trim().is_empty()))
}

/// Load the optional `policy.yaml` named by `PGB_POLICY_PATH`. Absent ⇒ `Ok(None)`
/// and therefore the safe default production-read posture. The MCP sources only
/// its tool posture from this policy; audit credentials are never resolved here.
/// A present-but-unreadable / invalid policy is a hard error (fail-closed on a
/// config the operator explicitly pointed at).
fn load_policy() -> Result<Option<PolicyConfig>, String> {
    match std::env::var("PGB_POLICY_PATH") {
        Err(_) => Ok(None),
        Ok(path) if path.is_empty() => Ok(None),
        Ok(path) => {
            let yaml = std::fs::read_to_string(&path)
                .map_err(|e| format!("cannot read PGB_POLICY_PATH `{path}` (fail-closed): {e}"))?;
            let cfg = PolicyConfig::load_from_yaml(&yaml)
                .map_err(|e| format!("invalid policy.yaml `{path}` (fail-closed): {e}"))?;
            Ok(Some(cfg))
        }
    }
}

/// Resolve the MCP tool posture from the optional policy. Absence is deliberately
/// production-read; a missing configuration can never expose write tools.
fn resolve_posture(policy: Option<&PolicyConfig>) -> Posture {
    policy.map(|config| config.posture).unwrap_or_default()
}

fn validate_posture_transport(
    posture: Posture,
    require_tls: Option<bool>,
    has_ca: bool,
) -> Result<(), String> {
    if !posture.requires_verified_preflight() {
        return Ok(());
    }
    if require_tls == Some(false) {
        return Err(
            "production-read/experimental-write MCP refuses plaintext proxy transport".into(),
        );
    }
    if !has_ca {
        return Err("production-read/experimental-write MCP requires PGB_PROXY_TLS_CA".into());
    }
    Ok(())
}

/// Build the proxy [`TlsMode`] from the env. TLS-on verifies the proxy cert
/// against the PEM trust anchors at `PGB_PROXY_TLS_CA`; dev no-TLS is plaintext
/// (stated explicitly via `PGB_PROXY_REQUIRE_TLS=false`). Fail-closed: requesting
/// TLS with no CA material is an error (we refuse to silently downgrade).
fn build_tls() -> Result<TlsMode, String> {
    let ca_path = std::env::var("PGB_PROXY_TLS_CA")
        .ok()
        .filter(|s| !s.is_empty());
    // Default: TLS-on iff a CA is configured. An explicit override wins.
    let require_tls = env_bool("PGB_PROXY_REQUIRE_TLS").unwrap_or(ca_path.is_some());
    if !require_tls {
        // Explicit dev-only no-TLS mode (plaintext). Stated, never silent.
        return Ok(TlsMode::Disabled);
    }
    let ca_path = ca_path.ok_or_else(|| {
        "PGB_PROXY_REQUIRE_TLS is on but PGB_PROXY_TLS_CA is unset; set the proxy's CA \
         PEM path, or use the explicit dev-only no-TLS mode (PGB_PROXY_REQUIRE_TLS=false)"
            .to_string()
    })?;
    use rustls_pki_types::pem::PemObject;
    let pem = std::fs::read(&ca_path)
        .map_err(|e| format!("could not read PGB_PROXY_TLS_CA at {ca_path}: {e}"))?;
    // Parse every CERTIFICATE block out of the PEM into DER trust anchors.
    let roots_der = rustls_pki_types::CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("could not parse PGB_PROXY_TLS_CA PEM: {e}"))?
        .into_iter()
        .map(|c| c.as_ref().to_vec())
        .collect::<Vec<_>>();
    if roots_der.is_empty() {
        return Err(format!(
            "PGB_PROXY_TLS_CA at {ca_path} contained no certificates"
        ));
    }
    Ok(TlsMode::Rustls { roots_der })
}

/// Build the `PgBrakesMcp` server from the environment: the session identity, the
/// live proxy transport (lazy), and the optional `_meta` audit reader.
fn build_server() -> Result<PgBrakesMcp, String> {
    let role = env_or("PGB_ROLE", "pgb_agent");
    let session_id = env_or("PGB_SESSION_ID", format!("mcp-{}", std::process::id()));

    // Optional BYO `policy.yaml` (SPEC §0.5): the MCP sources only deployment
    // posture from it. Absent ⇒ production-read; a present-but-invalid policy
    // is fail-closed. The exact reader credential is resolved separately below.
    let policy = load_policy()?;
    let posture = resolve_posture(policy.as_ref());
    validate_posture_transport(
        posture,
        env_bool("PGB_PROXY_REQUIRE_TLS"),
        std::env::var("PGB_PROXY_TLS_CA")
            .ok()
            .is_some_and(|value| !value.is_empty()),
    )?;

    let proxy_cfg = ProxyConfig {
        host: env_or("PGB_PROXY_HOST", "127.0.0.1"),
        port: env_or("PGB_PROXY_PORT", "6432")
            .parse()
            .map_err(|e| format!("PGB_PROXY_PORT is not a valid port: {e}"))?,
        database: env_or("PGB_PROXY_DB", "postgres"),
        user: env_or("PGB_PROXY_USER", "pgb_agent"),
        password: env_or("PGB_PROXY_PASSWORD", ""),
        application_name: env_or("PGB_PROXY_APP_NAME", pgb_mcp::DEFAULT_APP_NAME),
        tls: build_tls()?,
        statement_timeout_ms: env_or("PGB_STATEMENT_TIMEOUT_MS", "30000")
            .parse()
            .map_err(|e| format!("PGB_STATEMENT_TIMEOUT_MS is not a number: {e}"))?,
    };
    let mut server = PgBrakesMcp::new(role, session_id)
        .with_posture(posture)
        .with_proxy(ProxyTransport::new(proxy_cfg));

    // In an explicit write-capable posture, write tools dial the `pgb-applyd` Unix
    // socket. If unset, they return a recoverable APPLYD_UNAVAILABLE block. The role/session
    // are pinned into applyd's stored proposal record at propose (the apply
    // re-derives from them — the agent can never swap them at apply time). The
    // write credential lives in the SEPARATE applyd daemon, never here.
    if posture.permits_write_tools()
        && let Ok(socket_path) = std::env::var("PGB_APPLYD_SOCKET")
        && !socket_path.is_empty()
    {
        let role_for_writes = env_or("PGB_APPLYD_ROLE", "pgb_applier");
        let session_for_writes = env_or("PGB_SESSION_ID", format!("mcp-{}", std::process::id()));
        let timeout_ms = env_or(
            "PGB_APPLYD_TIMEOUT_MS",
            pgb_mcp::DEFAULT_TIMEOUT_MS.to_string(),
        )
        .parse()
        .map_err(|e| format!("PGB_APPLYD_TIMEOUT_MS is not a number: {e}"))?;
        server = server.with_applyd(ApplydClient::new(ApplydConfig {
            socket_path,
            role: role_for_writes,
            session_id: session_for_writes,
            timeout_ms,
        }));
    }

    // The hostile MCP process accepts exactly one explicitly named reader DSN.
    // Never fall back to policy.audit.target or the daemon writer key.
    if let Some(dsn) = resolve_meta_reader_dsn(|key| std::env::var(key).ok())? {
        if posture.requires_verified_preflight() {
            pgb_pg_client::require_verified_or_local(&dsn)
                .map_err(|e| format!("audit reader transport is not production-safe: {e}"))?;
        }
        server = server.with_audit(AuditReader::new(AuditConfig { dsn }));
    }
    Ok(server)
}

#[tokio::main]
async fn main() -> ExitCode {
    // Install the ring crypto provider for rustls (process-wide, once) so TLS-on
    // proxy connections work. Idempotent; harmless in dev no-TLS mode.
    let _ = rustls::crypto::ring::default_provider().install_default();

    let server = match build_server() {
        Ok(s) => s,
        Err(err) => {
            eprintln!("pgb-mcp: configuration error: {err}");
            return ExitCode::FAILURE;
        }
    };

    // Serve the MCP protocol over stdio. `serve` performs the `initialize`
    // handshake; `waiting` blocks until the client disconnects (EOF on stdin).
    // The proxy is dialed LAZILY on the first read — the server starts even if the
    // proxy is down.
    let running = match server.serve(stdio()).await {
        Ok(running) => running,
        Err(err) => {
            eprintln!("pgb-mcp: failed to start MCP server: {err}");
            return ExitCode::FAILURE;
        }
    };

    if let Err(err) = running.waiting().await {
        eprintln!("pgb-mcp: server terminated abnormally: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_env<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |k: &str| {
            pairs
                .iter()
                .find(|(key, _)| *key == k)
                .map(|(_, v)| v.to_string())
        }
    }

    #[test]
    fn exact_mcp_meta_reader_key_is_used() {
        let dsn = resolve_meta_reader_dsn(fake_env(&[(
            "PGB_MCP_META_READER_DSN",
            "host=meta.internal user=pgb_audit_reader password=reader-only",
        )]))
        .unwrap()
        .expect("exact reader key");
        assert!(dsn.contains("user=pgb_audit_reader"));
    }

    #[test]
    fn daemon_meta_dsn_is_rejected_not_treated_as_mcp_reader() {
        let error = resolve_meta_reader_dsn(fake_env(&[(
            "PGB_META_DSN",
            "host=meta.internal user=pgb_audit_writer password=writer-secret",
        )]))
        .unwrap_err();
        assert!(error.contains("forbidden in the MCP process"));
    }

    #[test]
    fn missing_exact_reader_has_no_policy_or_legacy_fallback() {
        assert!(resolve_meta_reader_dsn(fake_env(&[])).unwrap().is_none());
    }

    #[test]
    fn absent_policy_defaults_mcp_to_production_read() {
        assert_eq!(resolve_posture(None), Posture::ProductionRead);
    }

    #[test]
    fn policy_explicitly_opts_mcp_into_experimental_write() {
        let yaml = r#"
version: 1
posture: experimental-write
roles:
  app:
    autonomy: L1
    budget:
      max_bytes: 1000
      max_rows: 100
      per_window: { window_secs: 60, max_bytes: 10000, max_rows: 1000 }
"#;
        let policy = PolicyConfig::load_from_yaml(yaml).unwrap();
        assert_eq!(resolve_posture(Some(&policy)), Posture::ExperimentalWrite);
    }

    #[test]
    fn production_postures_require_verified_proxy_transport() {
        for posture in [Posture::ProductionRead, Posture::ExperimentalWrite] {
            assert!(validate_posture_transport(posture, Some(false), true).is_err());
            assert!(validate_posture_transport(posture, None, false).is_err());
            validate_posture_transport(posture, None, true).unwrap();
        }
        validate_posture_transport(Posture::Development, Some(false), false).unwrap();
    }
}
