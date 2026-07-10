//! Proxy runtime configuration (SPEC §3 layer 2, §7 S1).
//!
//! Two sources, kept separate on purpose:
//! - the **per-role budgets** come from `policy.yaml` ([`pgb_policy::PolicyConfig`]),
//!   the single source of truth for byte/row caps;
//! - the **deployment wiring** (listen address, TLS material, the backend DSN,
//!   the agent credential the proxy authenticates, the injected
//!   `statement_timeout`) comes from this struct, which a binary builds from
//!   env/flags.
//!
//! The proxy is the *only* network path to the DB (SPEC §3 layer 0), so the
//! backend DSN here points at PG18 as the hardened WALL role `pgb_agent`.

use std::net::SocketAddr;
use std::path::PathBuf;

use pgb_policy::RoleBudget;

/// The backend connection target: where the proxy originates the PG18 session as
/// the hardened WALL role.
#[derive(Debug, Clone)]
pub struct BackendTarget {
    /// Backend host — the BYO primary (SPEC §0.5). Resolved env override >
    /// `policy.yaml` `primary:` target > fail-closed; no throwaway-cluster default.
    pub host: String,
    /// Backend port — the BYO primary port. **Never** 5432 unless that is the
    /// user's own database; there is no hardcoded `54321` default.
    pub port: u16,
    /// Database name to connect to.
    pub database: String,
    /// The WALL role the proxy connects as (`pgb_agent`).
    pub role: String,
    /// The WALL role's password (dev: `pgb_agent_dev_pw`; prod: secret store).
    pub password: String,
}

/// Verified TLS material for the proxy-to-PostgreSQL connection.
///
/// PostgreSQL TLS is negotiated before the startup packet. When this value is
/// present the proxy requires the backend to answer the SSL request with `S`,
/// validates its certificate against `ca_pem`, and verifies `server_name`.
/// There is no plaintext fallback.
#[derive(Debug, Clone)]
pub struct BackendTlsConfig {
    /// PEM bundle containing the CA certificate(s) trusted for PostgreSQL.
    pub ca_pem: PathBuf,
    /// DNS name expected in the PostgreSQL server certificate.
    pub server_name: String,
}

/// TLS material for the agent-facing listener (PEM-encoded files).
#[derive(Debug, Clone)]
pub struct TlsConfig {
    /// Path to the server certificate chain (PEM).
    pub cert_pem: PathBuf,
    /// Path to the server private key (PEM, PKCS#8 or PKCS#1).
    pub key_pem: PathBuf,
}

/// The full proxy configuration.
#[derive(Debug, Clone)]
pub struct ProxyConfig {
    /// The agent-facing listen address.
    pub listen: SocketAddr,
    /// Optional TLS on the listener. `None` ⇒ plaintext (dev/test only, and only
    /// when [`ProxyConfig::require_tls`] is `false`).
    pub tls: Option<TlsConfig>,
    /// Whether the agent endpoint **requires** TLS. Defaults to `true` whenever
    /// TLS material is configured (see [`ProxyConfig::resolve_require_tls`]).
    ///
    /// When `true` the proxy never serves an agent in cleartext: a client
    /// `SSLRequest` is answered `'S'` and upgraded; a client that opens with a
    /// direct `StartupMessage` (no `SSLRequest`) is **rejected**; and the session
    /// refuses to proceed to auth/queries unless the stream is actually
    /// encrypted. There is **no silent cleartext downgrade**.
    ///
    /// When `false` *and* [`ProxyConfig::tls`] is `None`, the proxy runs in an
    /// explicit, documented **dev-only no-TLS mode** (plaintext). Requiring TLS
    /// with no TLS material configured is a hard error (fail-closed) — see
    /// [`ProxyConfig::validate_tls`].
    pub require_tls: bool,
    /// The backend PG18 target (the WALL role connection).
    pub backend: BackendTarget,
    /// Optional verified TLS for the proxy-to-PostgreSQL hop. `None` is allowed
    /// only by development/test posture; production-read validates this as
    /// required before accepting agent traffic.
    pub backend_tls: Option<BackendTlsConfig>,
    /// Require the selected backend to prove it is a physical recovery replica
    /// with transaction_read_only enabled before the agent sees startup success.
    pub require_backend_recovery: bool,
    /// The username an agent must present to the proxy (terminate side). The
    /// proxy authenticates this via SCRAM-SHA-256.
    pub agent_user: String,
    /// The password the proxy expects for `agent_user` (used to verify the
    /// agent's SCRAM proof and as the SCRAM verifier secret). Dev material;
    /// production resolves this from the secret store.
    pub agent_password: String,
    /// The role this connection's budgets are looked up under in `policy.yaml`.
    pub policy_role: String,
    /// The single-shot byte/row budget for `policy_role` (resolved from
    /// `policy.yaml`).
    pub budget: RoleBudget,
    /// The `statement_timeout` (milliseconds) injected on every backend session.
    /// `0` disables the injection (not recommended).
    pub statement_timeout_ms: u64,
    /// Maximum time to receive each agent startup/auth/query frame. This bounds
    /// slowloris-style partial or idle connections; `0` is invalid.
    pub client_frame_timeout_ms: u64,
    /// The `search_path` pinned on **every** brokered backend session (SPEC §3
    /// layer-1 WALL: "search_path pinned"). The proxy is the *authoritative*
    /// per-session pin: because each agent connection originates a **fresh**
    /// backend session and the proxy `SET search_path = <this>` before any agent
    /// statement runs, an agent that ran `SET search_path = 'evil'` (or
    /// `ALTER ROLE self …` / `RESET ALL`) can never carry a chosen path into a new
    /// brokered session — the proxy re-pins it every time.
    ///
    /// Defense-in-depth only: the WALL's read guarantee is grant-based and
    /// `search_path`-invariant (proven by `deploy/test/wall_matrix.sh` §I), so this
    /// pin can never *widen* access; it makes the proxy match the SPEC/WALL docs and
    /// gives a deterministic, minimal path. Non-development postures require
    /// exactly [`ProxyConfig::STRICT_SEARCH_PATH`]; only Development may override
    /// or disable it.
    pub search_path: String,
}

impl ProxyConfig {
    /// Default per-agent-frame receive deadline (five minutes).
    pub const DEFAULT_CLIENT_FRAME_TIMEOUT_MS: u64 = 300_000;
    /// The only non-development search path. Application relations must be
    /// schema-qualified; no user namespace participates in function/operator
    /// resolution.
    pub const STRICT_SEARCH_PATH: &'static str = "pg_catalog";
    /// Development defaults to the same strict path. Tests/demos may explicitly
    /// override it when exercising the pin itself.
    pub const DEFAULT_SEARCH_PATH: &'static str = Self::STRICT_SEARCH_PATH;

    /// Resolve only a `policy_role`'s budget from a loaded policy.
    ///
    /// The proxy does not consume `RolePolicy.select_whitelist` or `autonomy`;
    /// PostgreSQL grants and the signed write workflow are separate controls.
    pub fn budget_for(
        policy: &pgb_policy::PolicyConfig,
        role: &str,
    ) -> Result<RoleBudget, ConfigError> {
        policy
            .roles
            .get(role)
            .map(|r| r.budget.clone())
            .ok_or_else(|| ConfigError::UnknownRole(role.to_string()))
    }

    /// The default `require_tls` for a deployment: **TLS is required whenever TLS
    /// material is configured** (no silent cleartext downgrade), unless an
    /// explicit opt-out is given.
    ///
    /// `tls_present` is whether cert+key were configured; `explicit_override` is
    /// an operator-supplied value (e.g. from `PGB_PROXY_REQUIRE_TLS`). The
    /// override wins when present; otherwise the secure default is `tls_present`.
    pub fn resolve_require_tls(tls_present: bool, explicit_override: Option<bool>) -> bool {
        explicit_override.unwrap_or(tls_present)
    }

    /// Fail-closed validation of the TLS posture: requiring TLS with no TLS
    /// material configured is a hard configuration error (the proxy must never
    /// be told to require encryption it cannot provide).
    pub fn validate_tls(&self) -> Result<(), ConfigError> {
        if self.require_tls && self.tls.is_none() {
            return Err(ConfigError::TlsRequiredButUnconfigured);
        }
        Ok(())
    }

    /// Production-like postures require the agent-facing listener itself to be
    /// encrypted; an env opt-out cannot weaken that posture.
    pub fn validate_frontend_tls(&self, required: bool) -> Result<(), ConfigError> {
        if required && (!self.require_tls || self.tls.is_none()) {
            return Err(ConfigError::FrontendTlsRequiredByPosture);
        }
        Ok(())
    }

    /// Validate the proxy-to-PostgreSQL encryption posture.
    ///
    /// `required` is selected by the deployment posture. Production-read passes
    /// `true`; development may pass `false` for a local plaintext cluster.
    pub fn validate_backend_tls(&self, required: bool) -> Result<(), ConfigError> {
        if required && self.backend_tls.is_none() {
            return Err(ConfigError::BackendTlsRequiredButUnconfigured);
        }
        if let Some(tls) = &self.backend_tls
            && tls.server_name.trim().is_empty()
        {
            return Err(ConfigError::BackendTlsServerNameEmpty);
        }
        Ok(())
    }

    /// Refuse a user-schema search path outside explicit Development posture.
    pub fn validate_search_path(&self, strict: bool) -> Result<(), ConfigError> {
        if strict && self.search_path.trim() != Self::STRICT_SEARCH_PATH {
            return Err(ConfigError::UnsafeSearchPath(self.search_path.clone()));
        }
        Ok(())
    }

    /// Refuse a disabled client-frame deadline.
    pub fn validate_client_frame_timeout(&self) -> Result<(), ConfigError> {
        if self.client_frame_timeout_ms == 0 {
            return Err(ConfigError::ClientFrameTimeoutDisabled);
        }
        Ok(())
    }
}

/// Configuration errors.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// A production-like posture attempted to disable or omit frontend TLS.
    #[error("agent-facing TLS is mandatory in this posture and cannot be disabled")]
    FrontendTlsRequiredByPosture,
    /// The requested policy role is not present in `policy.yaml`.
    #[error("role `{0}` is not defined in policy.yaml")]
    UnknownRole(String),
    /// `require_tls` is set but no TLS material is configured — fail-closed: the
    /// proxy refuses to start rather than serve plaintext while claiming TLS.
    #[error(
        "require_tls is enabled but no TLS cert/key is configured; \
         set PGB_PROXY_TLS_CERT + PGB_PROXY_TLS_KEY, or explicitly opt out of TLS \
         (dev only) with PGB_PROXY_REQUIRE_TLS=false"
    )]
    TlsRequiredButUnconfigured,
    /// Production posture requires verified TLS on the backend hop.
    #[error(
        "production-read requires verified proxy-to-PostgreSQL TLS; set \
         PGB_BACKEND_TLS_CA and PGB_BACKEND_TLS_SERVER_NAME"
    )]
    BackendTlsRequiredButUnconfigured,
    /// Certificate hostname verification cannot operate on an empty name.
    #[error("backend TLS server_name is empty; refusing an unverifiable connection")]
    BackendTlsServerNameEmpty,
    /// A non-development runtime attempted to admit a user schema into name
    /// resolution.
    #[error(
        "non-development read enforcement requires search_path=pg_catalog; got `{0}` (schema-qualify application relations instead)"
    )]
    UnsafeSearchPath(String),
    /// A zero deadline would permit indefinitely stalled client frames.
    #[error("PGB_CLIENT_FRAME_TIMEOUT_MS must be greater than zero")]
    ClientFrameTimeoutDisabled,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_lookup_resolves_and_fails_closed() {
        let policy = pgb_policy::PolicyConfig::load_from_yaml(include_str!(
            "../../policy/policy.example.yaml"
        ))
        .unwrap();
        let b = ProxyConfig::budget_for(&policy, "analytics").unwrap();
        assert!(b.max_bytes > 0 && b.max_rows > 0);
        // An undefined role is a hard error (fail-closed), never a default.
        assert!(matches!(
            ProxyConfig::budget_for(&policy, "does_not_exist"),
            Err(ConfigError::UnknownRole(_))
        ));
    }

    #[test]
    fn require_tls_defaults_on_when_tls_configured() {
        // The secure default: with TLS material present and no explicit override,
        // TLS is REQUIRED (no silent cleartext downgrade).
        assert!(ProxyConfig::resolve_require_tls(true, None));
        // With no TLS material and no override, TLS is not required (dev no-TLS).
        assert!(!ProxyConfig::resolve_require_tls(false, None));
        // An explicit override always wins (e.g. dev opt-out / prod opt-in).
        assert!(!ProxyConfig::resolve_require_tls(true, Some(false)));
        assert!(ProxyConfig::resolve_require_tls(false, Some(true)));
    }

    #[test]
    fn production_search_path_is_pg_catalog_only() {
        let mut cfg = cfg_with(None, false);
        assert!(cfg.validate_search_path(true).is_ok());
        cfg.search_path = "pg_catalog, public".into();
        assert!(matches!(
            cfg.validate_search_path(true),
            Err(ConfigError::UnsafeSearchPath(_))
        ));
        assert!(cfg.validate_search_path(false).is_ok());
    }

    #[test]
    fn client_frame_deadline_cannot_be_disabled() {
        let mut cfg = cfg_with(None, false);
        assert!(cfg.validate_client_frame_timeout().is_ok());
        cfg.client_frame_timeout_ms = 0;
        assert!(matches!(
            cfg.validate_client_frame_timeout(),
            Err(ConfigError::ClientFrameTimeoutDisabled)
        ));
    }

    fn cfg_with(tls: Option<TlsConfig>, require_tls: bool) -> ProxyConfig {
        use pgb_policy::WindowBudget;
        ProxyConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            tls,
            require_tls,
            backend: BackendTarget {
                host: "127.0.0.1".into(),
                port: 54321,
                database: "postgres".into(),
                role: "pgb_agent".into(),
                password: "x".into(),
            },
            backend_tls: None,
            require_backend_recovery: false,
            agent_user: "pgb_agent".into(),
            agent_password: "x".into(),
            policy_role: "analytics".into(),
            budget: RoleBudget {
                max_bytes: 1000,
                max_rows: 10,
                max_plan_cost: RoleBudget::DEFAULT_MAX_PLAN_COST,
                max_plan_rows: RoleBudget::DEFAULT_MAX_PLAN_ROWS,
                per_window: WindowBudget {
                    window_secs: 60,
                    max_bytes: 100000,
                    max_rows: 1000,
                },
            },
            statement_timeout_ms: 30000,
            client_frame_timeout_ms: ProxyConfig::DEFAULT_CLIENT_FRAME_TIMEOUT_MS,
            search_path: ProxyConfig::DEFAULT_SEARCH_PATH.to_string(),
        }
    }

    #[test]
    fn validate_tls_rejects_require_without_material() {
        // Fail-closed: require TLS but no cert/key ⇒ hard error, never plaintext.
        let cfg = cfg_with(None, true);
        assert!(matches!(
            cfg.validate_tls(),
            Err(ConfigError::TlsRequiredButUnconfigured)
        ));
        // Not requiring TLS with no material is the explicit dev no-TLS mode: ok.
        let cfg = cfg_with(None, false);
        assert!(cfg.validate_tls().is_ok());
    }

    #[test]
    fn production_backend_tls_is_fail_closed() {
        let cfg = cfg_with(None, false);
        assert!(matches!(
            cfg.validate_backend_tls(true),
            Err(ConfigError::BackendTlsRequiredButUnconfigured)
        ));
        assert!(cfg.validate_backend_tls(false).is_ok());
    }
}
