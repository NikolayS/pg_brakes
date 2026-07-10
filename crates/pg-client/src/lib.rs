//! Shared synchronous PostgreSQL transport for the control plane.
//!
//! TCP connections are upgraded to certificate-validated TLS and never fall
//! back to plaintext. A TCP DSN containing the explicit `sslmode=disable`
//! escape hatch is accepted by [`connect`] so local Development clusters remain
//! usable, but production-posture binaries must reject it with
//! [`require_verified_or_local`] before starting. Unix sockets are local OS
//! transports and do not use PostgreSQL TLS.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::path::{Path, PathBuf};
use std::str::FromStr;

use native_tls::{Certificate, Protocol, TlsConnector};
use postgres::config::{Host, SslMode};
use postgres::{Client, Config, NoTls};
use postgres_native_tls::MakeTlsConnector;

/// The effective transport selected by a PostgreSQL DSN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportKind {
    /// A local Unix-domain socket.
    Unix,
    /// TCP with certificate and hostname validation.
    VerifiedTls,
    /// Explicit plaintext TCP (`sslmode=disable`); Development only.
    PlaintextTcp,
}

/// A synchronous PostgreSQL connection failure.
#[derive(Debug, thiserror::Error)]
pub enum ConnectError {
    /// The DSN could not be parsed.
    #[error("invalid PostgreSQL DSN: {0}")]
    InvalidDsn(String),
    /// Production policy rejected explicit plaintext TCP.
    #[error("plaintext PostgreSQL TCP is Development-only; use verified TLS or a Unix socket")]
    PlaintextForbidden,
    /// A configured root-certificate bundle could not be read.
    #[error("cannot read PostgreSQL root certificate bundle {path}: {source}")]
    ReadRoot {
        /// Configured path.
        path: String,
        /// Underlying I/O error.
        source: std::io::Error,
    },
    /// A configured root-certificate bundle was malformed.
    #[error("invalid PostgreSQL root certificate bundle: {0}")]
    RootCertificate(String),
    /// The native TLS connector could not be built.
    #[error("cannot build PostgreSQL TLS connector: {0}")]
    Tls(String),
    /// The PostgreSQL connection or TLS handshake failed.
    #[error("PostgreSQL connect failed: {0}")]
    Connect(String),
}

fn parse(dsn: &str) -> Result<Config, ConnectError> {
    Config::from_str(dsn).map_err(|e| ConnectError::InvalidDsn(e.to_string()))
}

fn postgres_error(error: postgres::Error) -> ConnectError {
    let detail = error
        .as_db_error()
        .map(|db| format!("{} (SQLSTATE {})", db.message(), db.code().code()))
        .unwrap_or_else(|| error.to_string());
    ConnectError::Connect(detail)
}

fn has_tcp(config: &Config) -> bool {
    // An empty host list means the library's default TCP host.
    config.get_hosts().is_empty()
        || config
            .get_hosts()
            .iter()
            .any(|host| matches!(host, Host::Tcp(_)))
}

/// Determine the transport a DSN will use through [`connect`].
pub fn transport_kind(dsn: &str) -> Result<TransportKind, ConnectError> {
    let config = parse(dsn)?;
    if !has_tcp(&config) {
        return Ok(TransportKind::Unix);
    }
    if config.get_ssl_mode() == SslMode::Disable {
        Ok(TransportKind::PlaintextTcp)
    } else {
        Ok(TransportKind::VerifiedTls)
    }
}

/// Refuse explicit plaintext TCP. Production Read and Experimental Write call
/// this during startup for every PostgreSQL DSN they consume.
pub fn require_verified_or_local(dsn: &str) -> Result<(), ConnectError> {
    if transport_kind(dsn)? == TransportKind::PlaintextTcp {
        Err(ConnectError::PlaintextForbidden)
    } else {
        Ok(())
    }
}

fn default_root_path() -> Option<PathBuf> {
    std::env::var_os("PGB_PG_ROOT_CERT")
        .or_else(|| std::env::var_os("PGSSLROOTCERT"))
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

/// Connect using the default root bundle from `PGB_PG_ROOT_CERT` or
/// `PGSSLROOTCERT`, in that order.
pub fn connect(dsn: &str) -> Result<Client, ConnectError> {
    connect_with_root(dsn, default_root_path().as_deref())
}

/// Connect with an optional PEM root-certificate bundle.
///
/// For TCP, `sslmode=prefer` and an omitted sslmode are deliberately promoted
/// to `require`; there is no TLS downgrade. Native platform roots remain
/// enabled, and every certificate in `root_path` is added as an extra trust
/// anchor. Certificate and hostname validation are never disabled.
pub fn connect_with_root(dsn: &str, root_path: Option<&Path>) -> Result<Client, ConnectError> {
    let mut config = parse(dsn)?;
    if !has_tcp(&config) || config.get_ssl_mode() == SslMode::Disable {
        return config.connect(NoTls).map_err(postgres_error);
    }

    config.ssl_mode(SslMode::Require);
    let mut builder = TlsConnector::builder();
    builder.min_protocol_version(Some(Protocol::Tlsv12));
    if let Some(path) = root_path {
        let pem = std::fs::read(path).map_err(|source| ConnectError::ReadRoot {
            path: path.display().to_string(),
            source,
        })?;
        let certs = Certificate::stack_from_pem(&pem)
            .map_err(|e| ConnectError::RootCertificate(e.to_string()))?;
        if certs.is_empty() {
            return Err(ConnectError::RootCertificate(
                "bundle contains no PEM certificates".into(),
            ));
        }
        for cert in certs {
            builder.add_root_certificate(cert);
        }
    }
    let tls = builder
        .build()
        .map_err(|e| ConnectError::Tls(e.to_string()))?;
    config
        .connect(MakeTlsConnector::new(tls))
        .map_err(postgres_error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_is_verified_by_default() {
        assert_eq!(
            transport_kind("host=db.example user=agent").unwrap(),
            TransportKind::VerifiedTls
        );
        assert_eq!(
            transport_kind("postgres://agent@127.0.0.1/app").unwrap(),
            TransportKind::VerifiedTls
        );
    }

    #[test]
    fn plaintext_tcp_is_explicit_and_rejected_by_production_guard() {
        let dsn = "host=127.0.0.1 user=agent sslmode=disable";
        assert_eq!(transport_kind(dsn).unwrap(), TransportKind::PlaintextTcp);
        assert!(matches!(
            require_verified_or_local(dsn),
            Err(ConnectError::PlaintextForbidden)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_is_an_accepted_local_transport() {
        let dsn = "host=/var/run/postgresql user=agent sslmode=disable";
        assert_eq!(transport_kind(dsn).unwrap(), TransportKind::Unix);
        require_verified_or_local(dsn).unwrap();
    }
}
