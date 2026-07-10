//! The per-connection FE/BE loop — where the enforcement hooks meet the wire
//! (SPEC §3 layer 2, §4, §7 S1).
//!
//! One [`serve_connection`] call drives a single agent connection end to end:
//!
//! 1. **startup + TLS negotiation** — answer the PostgreSQL `SSLRequest`, then
//!    read the `StartupMessage`;
//! 2. **client-side SCRAM-SHA-256 auth** — prove the agent before any backend
//!    work ([`crate::auth`]);
//! 3. **originate the backend** — open a fresh PG session as the WALL role and
//!    inject `statement_timeout` (terminate-and-originate), capturing the
//!    backend's real `server_version` to pass through to the agent (C1 #102 —
//!    transparent version proxy across the supported PG 14-18 range);
//! 4. **the query loop** — read each frontend frame, run the [`Enforcement`]
//!    gate, forward allowed frames, and relay backend responses while the
//!    [`Budget`] meters **every** bulk path — `DataRow` *and* backend-COPY
//!    `CopyData` — and cuts it off at the cap (fail-closed).
//!
//! Everything fails closed: a malformed frame, a failed audit append, a budget
//! overrun, or a rejected statement all stop the offending statement (or the
//! connection) rather than letting bytes through ungated.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use pgb_pgwire::backend::{BackendMessage, TransactionStatus};
use pgb_pgwire::frontend::{PROTOCOL_VERSION_3, TargetKind};
use pgb_pgwire::scram::{
    AuthenticationSasl, AuthenticationSaslContinue, AuthenticationSaslFinal, SaslInitialResponse,
    SaslResponse,
};
use pgb_pgwire::{
    FrontendMessage, RawFrame, SslRequest, StartupMessage, read_startup_body, read_tagged_frame,
    write_frame,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::rustls::pki_types::ServerName;

use crate::auth::{ScramClient, ScramServer, ScramVerifier};
use crate::budget::{Budget, BudgetOutcome};
use crate::config::{BackendTarget, BackendTlsConfig, ProxyConfig};
use crate::enforce::{Enforcement, GateDecision};
use crate::explain::{
    EXPLAIN_FAIL_CLOSED_CODE, EstimateDecision, ExplainCeiling, ExplainGate, explain_wrap,
};
use crate::recorder::Recorder;
use crate::window::{WindowMeter, WindowOutcome};
use pgb_core::Clock;

/// Errors the session loop can end with. Most are terminal for the connection.
#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    /// A wire/IO error on the agent or backend socket.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// A protocol decode/encode error from [`pgb_pgwire`].
    #[error("protocol error: {0}")]
    Protocol(#[from] pgb_pgwire::ProtocolError),
    /// SCRAM authentication of the agent failed (fail-closed).
    #[error("auth error: {0}")]
    Auth(#[from] crate::auth::ScramError),
    /// The agent sent something out of sequence during startup/auth.
    #[error("handshake error: {0}")]
    Handshake(&'static str),
    /// Appending to the audit chain failed — audit is evidence, so this is fatal.
    #[error("audit error: {0}")]
    Audit(String),
    /// The backend refused our connection / behaved unexpectedly.
    #[error("backend error: {0}")]
    Backend(String),
}

/// The agent-facing stream after optional TLS upgrade: either plaintext TCP or a
/// rustls-wrapped TCP stream. Boxed as a trait object so the query loop is
/// monomorphic over one type.
pub type AgentStream = Box<dyn AsyncReadWrite + Unpin + Send>;

/// Marker trait combining the async read+write bounds the loop needs.
pub trait AsyncReadWrite: AsyncRead + AsyncWrite {}
impl<T: AsyncRead + AsyncWrite> AsyncReadWrite for T {}

/// Serve one agent connection to completion.
///
/// `tls` is an optional rustls acceptor; when present the proxy answers the
/// `SSLRequest` with `S` and upgrades. `recorder` records every gate verdict on
/// the shared audit chain. The function returns when the agent disconnects or a
/// terminal error occurs; per-statement blocks/rejects do **not** end it.
pub async fn serve_connection(
    tcp: TcpStream,
    cfg: Arc<ProxyConfig>,
    tls: Option<Arc<tokio_rustls::TlsAcceptor>>,
    recorder: Recorder,
    session_id: String,
    role_window: Arc<Mutex<WindowMeter>>,
) -> Result<(), SessionError> {
    tcp.set_nodelay(true).ok();
    let (mut stream, encrypted) = tokio::time::timeout(
        Duration::from_millis(cfg.client_frame_timeout_ms),
        startup_and_tls(tcp, &tls, cfg.require_tls),
    )
    .await
    .map_err(|_| agent_frame_timeout("TLS/startup negotiation"))??;

    // (1b) Post-handshake encryption check (fail-closed): when the deployment
    // requires TLS, the session must NOT proceed to auth/queries unless the
    // stream is actually encrypted. This is the belt to the negotiation
    // suspenders — there is no path to cleartext auth when `require_tls` is on.
    if cfg.require_tls && !encrypted {
        send_fatal(
            &mut stream,
            "08P01",
            "TLS is required on the agent endpoint; \
             this connection is not encrypted — refusing (no cleartext downgrade)",
        )
        .await?;
        return Err(SessionError::Handshake(
            "require_tls: refused unencrypted session",
        ));
    }

    // Read the real StartupMessage (post-TLS).
    let body = read_agent_startup(&mut stream, cfg.client_frame_timeout_ms).await?;
    let startup = StartupMessage::decode_body(body)?;
    if startup.protocol_version != PROTOCOL_VERSION_3 {
        send_fatal(&mut stream, "0A000", "unsupported protocol version").await?;
        return Err(SessionError::Handshake("unsupported protocol version"));
    }

    // (2) Authenticate the agent over SCRAM-SHA-256.
    authenticate_agent(&mut stream, &cfg).await?;

    // (3) Originate the backend session as the WALL role FIRST — before the
    // agent's post-auth startup tail — so we can capture the backend's REAL
    // `server_version` from its ParameterStatus and pass it through transparently
    // (C1 #102, spec v0.8.1 §0.5: the wire proxy is version-agnostic across PG
    // 14-18; it must NOT advertise a hardcoded 18.0 to a 14-17 backend). If the
    // backend is unreachable the session fails closed here, before the agent sees
    // an AuthenticationOk it can't follow up on.
    let mut backend = connect_backend(
        &cfg.backend,
        cfg.backend_tls.as_ref(),
        cfg.require_backend_recovery,
        cfg.statement_timeout_ms,
        &cfg.search_path,
    )
    .await?;

    // Per-Execute recovery checks must not be injected into the agent's backend
    // stream: an agent may withhold Sync, leaving Parse/Bind/Execute responses
    // pending there. A dedicated connection to the exact same postmaster keeps
    // those checks independent of agent protocol state. Fail closed unless both
    // connections prove the same running PostgreSQL instance before startup is
    // acknowledged to the agent.
    if cfg.require_backend_recovery {
        let mut attestor = connect_backend(
            &cfg.backend,
            cfg.backend_tls.as_ref(),
            true,
            cfg.statement_timeout_ms,
            &cfg.search_path,
        )
        .await?;
        let execution_identity = backend_instance_identity(&mut backend.stream).await?;
        let attestor_identity = backend_instance_identity(&mut attestor.stream).await?;
        ensure_same_backend_instance(&execution_identity, &attestor_identity)?;
        backend.recovery_attestor = Some(attestor.stream);
    }

    // Auth ok + backend up → send the post-auth startup sequence to the agent,
    // forwarding the backend's real `server_version`.
    finish_agent_startup(&mut stream, &backend.server_version).await?;

    // (4) The enforced query loop.
    query_loop(
        &mut stream,
        &mut backend,
        &cfg,
        &recorder,
        &session_id,
        &role_window,
    )
    .await
}

/// Handle the `SSLRequest` negotiation and (when configured) upgrade to TLS.
///
/// Returns the (possibly TLS-wrapped) agent stream and a flag indicating whether
/// the stream is actually **encrypted**. The negotiation enforces the
/// `require_tls` posture (SPEC §7 S1 — agent-endpoint TLS, no silent downgrade):
///
/// - `SSLRequest` + TLS acceptor present ⇒ answer `'S'`, upgrade ⇒ `encrypted`.
/// - `SSLRequest` + no acceptor:
///   - `require_tls` ⇒ **refuse** (`'N'` then close; the caller never sees a
///     plaintext stream because TLS was promised but cannot be provided).
///   - else (dev no-TLS) ⇒ answer `'N'`, continue in plaintext (not encrypted).
/// - **direct `StartupMessage`** (no `SSLRequest`):
///   - `require_tls` ⇒ **reject** (FATAL ErrorResponse + close) — a plaintext
///     client must not be served when TLS is required.
///   - else ⇒ continue in plaintext (not encrypted).
async fn startup_and_tls(
    tcp: TcpStream,
    tls: &Option<Arc<tokio_rustls::TlsAcceptor>>,
    require_tls: bool,
) -> Result<(AgentStream, bool), SessionError> {
    let mut tcp = tcp;
    // Peek the first 8 bytes: an SSLRequest is exactly `00 00 00 08 <magic>`.
    let mut head = [0u8; 8];
    peek_exact(&mut tcp, &mut head).await?;
    let is_ssl_request = SslRequest::decode_body(Bytes::copy_from_slice(&head[4..8])).is_ok()
        && i32::from_be_bytes([head[0], head[1], head[2], head[3]]) == 8;

    if is_ssl_request {
        // Consume the 8-byte SSLRequest we peeked.
        tcp.read_exact(&mut head).await?;
        match tls {
            Some(acceptor) => {
                tcp.write_all(b"S").await?;
                tcp.flush().await?;
                let tls_stream = acceptor.accept(tcp).await?;
                Ok((Box::new(tls_stream), true))
            }
            None if require_tls => {
                // TLS is required but no acceptor is configured: refuse rather
                // than fall back to cleartext (fail-closed — should be caught at
                // startup by validate_tls, but never downgrade here either).
                tcp.write_all(b"N").await?;
                tcp.flush().await?;
                Err(SessionError::Handshake(
                    "require_tls: no TLS acceptor configured; refusing plaintext",
                ))
            }
            None => {
                // Explicit dev no-TLS mode → tell the client plaintext, continue.
                tcp.write_all(b"N").await?;
                tcp.flush().await?;
                Ok((Box::new(tcp), false))
            }
        }
    } else if require_tls {
        // Direct StartupMessage (no SSLRequest) while TLS is required: a
        // plaintext client must NOT be served. Emit a FATAL ErrorResponse and
        // close (no cleartext auth, no query loop).
        send_fatal(
            &mut tcp,
            "08P01",
            "TLS is required on the agent endpoint; \
             connect with sslmode=require (a direct cleartext StartupMessage is refused)",
        )
        .await?;
        tcp.flush().await?;
        Err(SessionError::Handshake(
            "require_tls: rejected direct plaintext StartupMessage",
        ))
    } else {
        // Explicit dev no-TLS mode: direct StartupMessage, plaintext.
        Ok((Box::new(tcp), false))
    }
}

/// Peek `buf.len()` bytes without consuming them.
async fn peek_exact(tcp: &mut TcpStream, buf: &mut [u8]) -> Result<(), SessionError> {
    loop {
        let n = tcp.peek(buf).await?;
        if n >= buf.len() {
            return Ok(());
        }
        if n == 0 {
            return Err(SessionError::Handshake("connection closed during startup"));
        }
        // Brief yield so the kernel buffers more. `serve_connection` wraps this
        // negotiation in the configured client-frame deadline.
        tokio::task::yield_now().await;
    }
}

fn agent_frame_timeout(phase: &str) -> SessionError {
    SessionError::Io(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        format!("agent {phase} exceeded the configured frame receive deadline"),
    ))
}

async fn read_agent_startup<S>(stream: &mut S, timeout_ms: u64) -> Result<Bytes, SessionError>
where
    S: AsyncRead + Unpin,
{
    tokio::time::timeout(Duration::from_millis(timeout_ms), read_startup_body(stream))
        .await
        .map_err(|_| agent_frame_timeout("startup frame"))?
        .map_err(SessionError::Protocol)
}

async fn read_agent_tagged_frame<S>(
    stream: &mut S,
    timeout_ms: u64,
) -> Result<Option<RawFrame>, SessionError>
where
    S: AsyncRead + Unpin,
{
    tokio::time::timeout(Duration::from_millis(timeout_ms), read_tagged_frame(stream))
        .await
        .map_err(|_| agent_frame_timeout("tagged frame"))?
        .map_err(SessionError::Protocol)
}

/// Run the SCRAM-SHA-256 server handshake against the agent (SPEC §7 S1).
async fn authenticate_agent<S>(stream: &mut S, cfg: &ProxyConfig) -> Result<(), SessionError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Offer SCRAM-SHA-256.
    let offer = BackendMessage::AuthenticationSasl(AuthenticationSasl {
        mechanisms: vec!["SCRAM-SHA-256".to_string()],
    });
    write_frame(stream, &offer.encode()).await?;

    // client-first: a 'p' SASLInitialResponse.
    let frame = read_agent_tagged_frame(stream, cfg.client_frame_timeout_ms)
        .await?
        .ok_or(SessionError::Handshake("eof before SASLInitialResponse"))?;
    if frame.tag != b'p' {
        return Err(SessionError::Handshake("expected SASLInitialResponse 'p'"));
    }
    let mut body = frame.body;
    let initial = SaslInitialResponse::decode_body_from(&mut body)?;
    if initial.mechanism != "SCRAM-SHA-256" {
        send_fatal(stream, "28000", "unsupported SASL mechanism").await?;
        return Err(SessionError::Auth(
            crate::auth::ScramError::UnsupportedMechanism,
        ));
    }
    let client_first = initial
        .initial_response
        .ok_or(SessionError::Handshake("empty SASL initial response"))?;
    let client_first = std::str::from_utf8(&client_first)
        .map_err(|_| SessionError::Handshake("non-utf8 client-first"))?;

    // Derive a verifier from the configured agent password and challenge.
    let verifier = ScramVerifier::from_password(&cfg.agent_password);
    let mut server = ScramServer::new(verifier);
    let server_first = server.handle_client_first(client_first)?;
    let cont = BackendMessage::AuthenticationSaslContinue(AuthenticationSaslContinue {
        data: Bytes::from(server_first.message.into_bytes()),
    });
    write_frame(stream, &cont.encode()).await?;

    // client-final: a 'p' SASLResponse.
    let frame = read_agent_tagged_frame(stream, cfg.client_frame_timeout_ms)
        .await?
        .ok_or(SessionError::Handshake("eof before SASLResponse"))?;
    if frame.tag != b'p' {
        return Err(SessionError::Handshake("expected SASLResponse 'p'"));
    }
    let mut body = frame.body;
    let response = SaslResponse::decode_body_from(&mut body)?;
    let client_final = std::str::from_utf8(&response.data)
        .map_err(|_| SessionError::Handshake("non-utf8 client-final"))?;

    // Verify the proof — fail-closed on a bad password.
    let server_final = match server.handle_client_final(client_final) {
        Ok(f) => f,
        Err(e) => {
            send_fatal(stream, "28P01", "password authentication failed").await?;
            return Err(SessionError::Auth(e));
        }
    };
    let final_msg = BackendMessage::AuthenticationSaslFinal(AuthenticationSaslFinal {
        data: Bytes::from(server_final.message.into_bytes()),
    });
    write_frame(stream, &final_msg.encode()).await?;
    Ok(())
}

/// Send the post-auth startup tail to the agent: `AuthenticationOk`, a couple of
/// `ParameterStatus` messages, a `BackendKeyData`, and `ReadyForQuery`.
///
/// `backend_server_version` is the REAL `server_version` captured from the
/// backend's startup (C1 #102, spec v0.8.1 §0.5). The proxy is a transparent
/// version pass-through across the supported PG 14-18 range — it forwards the
/// backend's actual version (tagged so a reader can see it traversed pg_brakes)
/// rather than a hardcoded `18.0`, which would mislead an agent connected through
/// to a 14-17 backend. If the backend somehow reported no version (it always
/// does), we fail safe to a neutral `"unknown"` tag rather than inventing 18.0.
async fn finish_agent_startup<S>(
    stream: &mut S,
    backend_server_version: &str,
) -> Result<(), SessionError>
where
    S: AsyncWrite + Unpin,
{
    write_frame(stream, &BackendMessage::AuthenticationOk.encode()).await?;
    let raw = if backend_server_version.is_empty() {
        "unknown"
    } else {
        backend_server_version
    };
    let server_version = format!("{raw} (pg_brakes proxy)");
    for (name, value) in [
        ("server_version", server_version.as_str()),
        ("client_encoding", "UTF8"),
        ("DateStyle", "ISO, MDY"),
        ("standard_conforming_strings", "on"),
    ] {
        let ps = BackendMessage::ParameterStatus {
            name: name.to_string(),
            value: value.to_string(),
        };
        write_frame(stream, &ps.encode()).await?;
    }
    write_frame(
        stream,
        &BackendMessage::BackendKeyData {
            process_id: 0,
            secret_key: 0,
        }
        .encode(),
    )
    .await?;
    write_frame(
        stream,
        &BackendMessage::ReadyForQuery {
            status: TransactionStatus::Idle,
        }
        .encode(),
    )
    .await?;
    Ok(())
}

/// A backend (proxy→PG) connection as the WALL role.
struct Backend {
    stream: AgentStream,
    /// Independent same-postmaster connection used for recovery re-attestation
    /// before every execution-causing agent frame. It never carries agent frames,
    /// so withheld Sync and pending backend responses cannot desynchronize it.
    recovery_attestor: Option<AgentStream>,
    /// The backend's real `server_version`, captured from its startup
    /// `ParameterStatus` (C1 #102) and forwarded verbatim to the agent so the
    /// proxy is a transparent version pass-through across the supported PG 14-18
    /// range (never a hardcoded 18.0). Empty only if the backend never sent one
    /// (it always does — handled with a fail-safe fallback at the call site).
    server_version: String,
}

/// Open the backend session as the WALL role and inject the per-session GUCs the
/// deterministic floor pins: `statement_timeout` **and** `search_path` (SPEC §3
/// layer-1 WALL "search_path pinned" + §3 layer-2 timeout injection).
///
/// The proxy sends a fresh `StartupMessage` and supports backend `trust`,
/// cleartext-password (for local development), or SCRAM-SHA-256. It refuses MD5.
/// This is terminate-and-originate: the agent's SCRAM proof gates reaching this
/// point, and a separate backend SCRAM client authenticates the WALL role.
///
/// Because **every** brokered agent connection runs through here on a **fresh**
/// backend session, the `search_path` pin is re-applied unconditionally before
/// any agent statement — so an agent's own `SET search_path = …` (or a persisted
/// `ALTER ROLE self … / RESET ALL`) can never carry a chosen path into a new
/// brokered session. The proxy is the authoritative pin (defense-in-depth: the
/// WALL guarantee is already `search_path`-invariant — grant-based — so this can
/// never widen access; it makes the code match the SPEC/WALL docs).
async fn connect_backend(
    target: &BackendTarget,
    tls: Option<&BackendTlsConfig>,
    require_recovery: bool,
    statement_timeout_ms: u64,
    search_path: &str,
) -> Result<Backend, SessionError> {
    let mut stream = TcpStream::connect((target.host.as_str(), target.port)).await?;
    stream.set_nodelay(true).ok();

    // PostgreSQL negotiates TLS before StartupMessage. A configured backend TLS
    // posture is strict: require `S`, validate the certificate chain against the
    // configured CA, and verify the configured DNS name. Never retry plaintext.
    let mut stream: AgentStream = if let Some(tls) = tls {
        stream.write_all(&SslRequest.encode()).await?;
        stream.flush().await?;
        let response = stream.read_u8().await?;
        if response != b'S' {
            return Err(SessionError::Backend(format!(
                "PostgreSQL backend refused TLS (SSLRequest response 0x{response:02x}); \
                 refusing plaintext downgrade"
            )));
        }
        let server_name = ServerName::try_from(tls.server_name.clone()).map_err(|e| {
            SessionError::Backend(format!(
                "invalid backend TLS server name `{}`: {e}",
                tls.server_name
            ))
        })?;
        let client_config = crate::tls::backend_client_config(tls).map_err(|e| {
            SessionError::Backend(format!("invalid backend TLS CA configuration: {e}"))
        })?;
        let connector = tokio_rustls::TlsConnector::from(client_config);
        let encrypted = connector
            .connect(server_name, stream)
            .await
            .map_err(|e| SessionError::Backend(format!("backend TLS verification failed: {e}")))?;
        Box::new(encrypted)
    } else {
        Box::new(stream)
    };

    let startup = StartupMessage {
        protocol_version: PROTOCOL_VERSION_3,
        parameters: vec![
            ("user".to_string(), target.role.clone()),
            ("database".to_string(), target.database.clone()),
            ("application_name".to_string(), "pgb_proxy".to_string()),
        ],
    };
    write_frame(&mut stream, &startup.encode()).await?;

    // Drive auth to AuthenticationOk, then to the first ReadyForQuery, capturing
    // the backend's real `server_version` from its startup ParameterStatus stream
    // (C1 #102 — forwarded to the agent so the proxy is a transparent version
    // pass-through, never a hardcoded 18.0).
    let server_version = wait_for_ready(&mut stream, target).await?;

    // (4a) search_path pin — set the authoritative per-session search_path on the
    // fresh backend session BEFORE any agent statement (the agent never sees a
    // session where its own SET/ALTER survived). Run the same way/time as the
    // timeout injection, on every brokered connection.
    if !search_path.is_empty() {
        inject_search_path(&mut stream, search_path).await?;
    }

    // (4b) Timeout injection — set statement_timeout on the backend session.
    if statement_timeout_ms > 0 {
        inject_statement_timeout(&mut stream, statement_timeout_ms).await?;
    }
    if require_recovery {
        attest_physical_read_replica(&mut stream).await?;
    }
    Ok(Backend {
        stream,
        recovery_attestor: None,
        server_version,
    })
}

/// Consume backend startup messages until the first `ReadyForQuery`. Handles the
/// trust/cleartext/SCRAM auth replies. SCRAM is terminated and originated: the
/// proxy proves the backend-role password and verifies the backend's final
/// signature; agent credentials are never forwarded.
///
/// Returns the backend's real `server_version`, captured from the startup
/// `ParameterStatus('S')` stream (C1 #102) so the proxy can forward it verbatim
/// to the agent (a transparent version pass-through across PG 14-18, never a
/// hardcoded 18.0). The empty string if the backend never reports one (it always
/// does in practice; the call site applies a fail-safe fallback).
///
/// Generic over the stream type so the capture path can be exercised DB-free
/// against a synthesized backend startup byte-stream (production drives it on a
/// `TcpStream`). Requires `AsyncWrite` because a cleartext-password backend prompt
/// must be answered mid-startup.
async fn wait_for_ready<S>(stream: &mut S, target: &BackendTarget) -> Result<String, SessionError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut server_version = String::new();
    let mut scram: Option<ScramClient> = None;
    loop {
        let frame = read_tagged_frame(stream)
            .await?
            .ok_or_else(|| SessionError::Backend("backend closed during startup".into()))?;
        let msg = BackendMessage::decode(frame.tag, frame.body)?;
        match msg {
            BackendMessage::AuthenticationOk => {}
            BackendMessage::AuthenticationCleartextPassword => {
                let pw = FrontendMessage::PasswordMessage {
                    password: target.password.clone(),
                };
                write_frame(stream, &pw.encode()).await?;
            }
            BackendMessage::AuthenticationSasl(offered) => {
                if !offered.mechanisms.iter().any(|m| m == "SCRAM-SHA-256") {
                    return Err(SessionError::Backend(
                        "backend SASL offer does not include SCRAM-SHA-256".into(),
                    ));
                }
                let client = ScramClient::new(&target.role, &target.password);
                let initial = FrontendMessage::SaslInitialResponse(SaslInitialResponse {
                    mechanism: "SCRAM-SHA-256".to_string(),
                    initial_response: Some(Bytes::copy_from_slice(
                        client.client_first().as_bytes(),
                    )),
                });
                write_frame(stream, &initial.encode()).await?;
                scram = Some(client);
            }
            BackendMessage::AuthenticationSaslContinue(challenge) => {
                let client = scram.as_mut().ok_or_else(|| {
                    SessionError::Backend("backend sent SASLContinue before SASL offer".into())
                })?;
                let server_first = std::str::from_utf8(&challenge.data).map_err(|_| {
                    SessionError::Backend("backend SCRAM challenge is not UTF-8".into())
                })?;
                let final_message = client.handle_server_first(server_first)?;
                let response = FrontendMessage::SaslResponse(SaslResponse {
                    data: Bytes::from(final_message),
                });
                write_frame(stream, &response.encode()).await?;
            }
            BackendMessage::AuthenticationSaslFinal(final_message) => {
                let client = scram.as_ref().ok_or_else(|| {
                    SessionError::Backend("backend sent SASLFinal before SASL offer".into())
                })?;
                let server_final = std::str::from_utf8(&final_message.data).map_err(|_| {
                    SessionError::Backend("backend SCRAM final message is not UTF-8".into())
                })?;
                client.verify_server_final(server_final)?;
            }
            BackendMessage::AuthenticationMd5Password { .. } => {
                return Err(SessionError::Backend(
                    "backend requires MD5 authentication, which is deliberately unsupported; \
                     configure SCRAM-SHA-256"
                        .into(),
                ));
            }
            BackendMessage::ErrorResponse { fields } => {
                return Err(SessionError::Backend(format!(
                    "backend rejected startup: {}",
                    diag(&fields)
                )));
            }
            // Capture the backend's real server_version to pass through to the
            // agent (C1 #102 — transparent version proxy).
            BackendMessage::ParameterStatus { name, value } if name == "server_version" => {
                server_version = value;
            }
            BackendMessage::ReadyForQuery { .. } => return Ok(server_version),
            // Other ParameterStatus / BackendKeyData / NoticeResponse: ignore.
            _ => {}
        }
    }
}

/// Inject `statement_timeout` via an extended-protocol round-trip on the backend
/// (Parse/Bind/Execute/Sync), draining to `ReadyForQuery`.
async fn inject_statement_timeout<S>(stream: &mut S, timeout_ms: u64) -> Result<(), SessionError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // A parameterless SET via the extended protocol (we force extended for
    // ourselves too — no simple query path anywhere).
    let sql = format!("SET statement_timeout = {timeout_ms}");
    send_extended_unit(stream, &sql).await?;
    drain_to_ready(stream).await
}

/// Inject the pinned `search_path` via an extended-protocol round-trip on the
/// backend (Parse/Bind/Execute/Sync), draining to `ReadyForQuery`.
///
/// The value comes from operator config ([`ProxyConfig::search_path`]), not agent
/// input, and is emitted verbatim into `SET search_path = <value>` — exactly the
/// form `deploy/sql/10_hardened_role.sql` uses (`pg_catalog, "public"`). This is
/// the same self-issued extended-protocol path the proxy uses for its own
/// `statement_timeout` (no simple-query path anywhere), and like that injection it
/// fails the session closed if the backend reports an error.
async fn inject_search_path<S>(stream: &mut S, search_path: &str) -> Result<(), SessionError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let sql = format!("SET search_path = {search_path}");
    send_extended_unit(stream, &sql).await?;
    drain_to_ready(stream).await
}

/// Send a single statement through the backend via Parse/Bind/Describe-less/
/// Execute/Sync (unnamed statement + portal).
async fn send_extended_unit<S>(stream: &mut S, sql: &str) -> Result<(), SessionError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let parse = FrontendMessage::Parse {
        statement: String::new(),
        sql: sql.to_string(),
        param_types: vec![],
    };
    // Bind body: 0 param-format-codes, 0 params, 0 result-format-codes.
    let bind = FrontendMessage::Bind {
        portal: String::new(),
        statement: String::new(),
        rest: Bytes::from_static(&[0, 0, 0, 0, 0, 0]),
    };
    let execute = FrontendMessage::Execute {
        portal: String::new(),
        max_rows: 0,
    };
    write_frame(stream, &parse.encode()).await?;
    write_frame(stream, &bind.encode()).await?;
    write_frame(stream, &execute.encode()).await?;
    write_frame(stream, &FrontendMessage::Sync.encode()).await?;
    Ok(())
}

/// Send one proxy-internal extended-protocol unit under private statement and
/// portal names, closing both before `Sync`.
///
/// Unlike startup GUC injection and EXPLAIN, recovery re-attestation also runs
/// between agent pipelines on a long-lived backend. It must therefore never
/// replace the agent's unnamed prepared statement or portal.
async fn send_named_extended_unit<S>(stream: &mut S, sql: &str) -> Result<(), SessionError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    static NEXT_ATTESTATION: AtomicU64 = AtomicU64::new(1);
    let suffix = NEXT_ATTESTATION.fetch_add(1, Ordering::Relaxed);
    let statement = format!("__pgb_recovery_attestation_s_{suffix}");
    let portal = format!("__pgb_recovery_attestation_p_{suffix}");
    let parse = FrontendMessage::Parse {
        statement: statement.clone(),
        sql: sql.to_string(),
        param_types: vec![],
    };
    let bind = FrontendMessage::Bind {
        portal: portal.clone(),
        statement: statement.clone(),
        rest: Bytes::from_static(&[0, 0, 0, 0, 0, 0]),
    };
    let execute = FrontendMessage::Execute {
        portal: portal.clone(),
        max_rows: 0,
    };
    let close_portal = FrontendMessage::Close {
        kind: TargetKind::Portal,
        name: portal,
    };
    let close_statement = FrontendMessage::Close {
        kind: TargetKind::Statement,
        name: statement,
    };
    for frame in [
        parse.encode(),
        bind.encode(),
        execute.encode(),
        close_portal.encode(),
        close_statement.encode(),
        FrontendMessage::Sync.encode(),
    ] {
        write_frame(stream, &frame).await?;
    }
    Ok(())
}

/// Drain backend frames until `ReadyForQuery`, returning an error if the backend
/// reported one.
async fn drain_to_ready<S>(stream: &mut S) -> Result<(), SessionError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        let frame = read_tagged_frame(stream)
            .await?
            .ok_or_else(|| SessionError::Backend("backend closed mid-command".into()))?;
        let msg = BackendMessage::decode(frame.tag, frame.body)?;
        if let BackendMessage::ErrorResponse { fields } = &msg {
            return Err(SessionError::Backend(format!(
                "backend error: {}",
                diag(fields)
            )));
        }
        if matches!(msg, BackendMessage::ReadyForQuery { .. }) {
            return Ok(());
        }
    }
}

/// Stable identity of one running PostgreSQL postmaster. Physical replicas share
/// a system identifier, so the postmaster start identity is also required.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BackendInstanceIdentity {
    system_identifier: String,
    postmaster_started_unix_micros: String,
}

/// Read a stable running-instance identity over an otherwise-idle backend.
async fn backend_instance_identity<S>(
    stream: &mut S,
) -> Result<BackendInstanceIdentity, SessionError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    send_named_extended_unit(
        stream,
        "SELECT system_identifier::text, \
                (extract(epoch FROM pg_postmaster_start_time()) * 1000000)::numeric::text \
         FROM pg_control_system()",
    )
    .await?;
    let mut observed: Option<BackendInstanceIdentity> = None;
    let mut backend_error: Option<String> = None;
    loop {
        let frame = read_tagged_frame(stream).await?.ok_or_else(|| {
            SessionError::Backend("backend closed during instance identity proof".into())
        })?;
        match frame.tag {
            b'D' => {
                let BackendMessage::DataRow { columns } =
                    BackendMessage::decode(frame.tag, frame.body)?
                else {
                    return Err(SessionError::Backend(
                        "invalid DataRow during instance identity proof".into(),
                    ));
                };
                if columns.len() != 2 || observed.is_some() {
                    return Err(SessionError::Backend(
                        "instance identity proof returned an unexpected row shape".into(),
                    ));
                }
                let text = |value: &Option<Bytes>, label: &str| {
                    let bytes = value.as_ref().ok_or_else(|| {
                        SessionError::Backend(format!(
                            "instance identity proof returned NULL for {label}"
                        ))
                    })?;
                    std::str::from_utf8(bytes).map(str::to_owned).map_err(|_| {
                        SessionError::Backend(format!(
                            "instance identity proof returned non-UTF8 {label}"
                        ))
                    })
                };
                observed = Some(BackendInstanceIdentity {
                    system_identifier: text(&columns[0], "system_identifier")?,
                    postmaster_started_unix_micros: text(&columns[1], "postmaster_start_time")?,
                });
            }
            b'E' => {
                if let BackendMessage::ErrorResponse { fields } =
                    BackendMessage::decode(frame.tag, frame.body)?
                {
                    backend_error = Some(diag(&fields));
                }
            }
            b'Z' => break,
            _ => {}
        }
    }
    if let Some(error) = backend_error {
        return Err(SessionError::Backend(format!(
            "instance identity proof failed: {error}"
        )));
    }
    observed.ok_or_else(|| SessionError::Backend("instance identity proof returned no row".into()))
}

fn ensure_same_backend_instance(
    execution: &BackendInstanceIdentity,
    attestor: &BackendInstanceIdentity,
) -> Result<(), SessionError> {
    if execution == attestor {
        Ok(())
    } else {
        Err(SessionError::Backend(format!(
            "recovery attestor is not connected to the execution postmaster \
             (execution={execution:?}, attestor={attestor:?})"
        )))
    }
}

/// Prove the selected production-read backend is a physical standby, not merely
/// a primary endpoint labelled "replica" in configuration.
async fn attest_physical_read_replica<S>(stream: &mut S) -> Result<(), SessionError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    send_named_extended_unit(
        stream,
        "SELECT pg_is_in_recovery(), \
                current_setting('transaction_read_only') = 'on', \
                current_setting('default_transaction_read_only') = 'on'",
    )
    .await?;
    let mut observed: Option<(bool, bool, bool)> = None;
    let mut backend_error: Option<String> = None;
    loop {
        let frame = read_tagged_frame(stream).await?.ok_or_else(|| {
            SessionError::Backend("backend closed during replica attestation".into())
        })?;
        match frame.tag {
            b'D' => {
                let BackendMessage::DataRow { columns } =
                    BackendMessage::decode(frame.tag, frame.body)?
                else {
                    return Err(SessionError::Backend(
                        "invalid DataRow during replica attestation".into(),
                    ));
                };
                if columns.len() != 3 {
                    return Err(SessionError::Backend(
                        "replica attestation returned the wrong column count".into(),
                    ));
                }
                let truth = |value: &Option<Bytes>| {
                    value.as_ref().is_some_and(|bytes| bytes.as_ref() == b"t")
                };
                observed = Some((truth(&columns[0]), truth(&columns[1]), truth(&columns[2])));
            }
            b'E' => {
                if let BackendMessage::ErrorResponse { fields } =
                    BackendMessage::decode(frame.tag, frame.body)?
                {
                    backend_error = Some(diag(&fields));
                }
            }
            b'Z' => break,
            _ => {}
        }
    }
    if let Some(error) = backend_error {
        return Err(SessionError::Backend(format!(
            "replica attestation query failed: {error}"
        )));
    }
    match observed {
        Some((true, true, true)) => Ok(()),
        Some((in_recovery, read_only, default_read_only)) => Err(SessionError::Backend(format!(
            "production-read backend is not a physical read-only replica \
             (pg_is_in_recovery={in_recovery}, transaction_read_only={read_only}, \
              default_transaction_read_only={default_read_only})"
        ))),
        None => Err(SessionError::Backend(
            "replica attestation returned no row".into(),
        )),
    }
}

/// Run an advisory `EXPLAIN` (no `ANALYZE`) of `sql` on the **backend** session
/// and return the top plan line's text — the pre-flight EXPLAIN-cost gate's input
/// (SPEC §3 EXPLAIN-cost gate). This is a self-contained extended-protocol unit
/// (Parse/Bind/Execute/Sync on the unnamed statement+portal) that the proxy runs
/// on the otherwise-idle backend connection *before* it forwards the agent's real
/// statement, draining the response to `ReadyForQuery`.
///
/// Returns:
/// - `Ok(Some(line))` — the first plan-line `DataRow`'s single text column;
/// - `Ok(None)` — EXPLAIN ran but produced no plan row (treated as fail-closed by
///   the caller, since we cannot prove the read is under the ceiling);
/// - `Err(reason)` — EXPLAIN itself errored (the SQL doesn't plan, a permission
///   error, …). The caller fails **closed** on this.
///
/// `EXPLAIN` does not execute the statement, so this is safe to run as a
/// pre-flight probe; `statement_timeout` (already injected on the backend) also
/// bounds a pathological planning time.
async fn run_explain_on_backend<S>(
    backend: &mut S,
    sql: &str,
) -> Result<Result<Option<String>, String>, SessionError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    send_extended_unit(backend, &explain_wrap(sql)).await?;

    let mut first_line: Option<String> = None;
    let mut explain_error: Option<String> = None;
    loop {
        let frame = read_tagged_frame(backend)
            .await?
            .ok_or_else(|| SessionError::Backend("backend closed during EXPLAIN".into()))?;
        match frame.tag {
            // DataRow: the first column of the first row is the top plan line.
            b'D' if first_line.is_none() && explain_error.is_none() => {
                if let Ok(BackendMessage::DataRow { columns }) =
                    BackendMessage::decode(b'D', frame.body.clone())
                    && let Some(Some(bytes)) = columns.into_iter().next()
                {
                    first_line = Some(String::from_utf8_lossy(&bytes).into_owned());
                }
            }
            // An ErrorResponse means EXPLAIN failed → fail-closed for the caller.
            b'E' => {
                if let Ok(BackendMessage::ErrorResponse { fields }) =
                    BackendMessage::decode(b'E', frame.body.clone())
                {
                    explain_error = Some(diag(&fields));
                }
            }
            // ReadyForQuery terminates the EXPLAIN unit.
            b'Z' => break,
            // Everything else (ParseComplete/BindComplete/RowDescription/
            // CommandComplete/remaining plan rows/NoticeResponse) is drained.
            _ => {}
        }
    }

    if let Some(err) = explain_error {
        return Ok(Err(err));
    }
    Ok(Ok(first_line))
}

/// The advisory EXPLAIN-cost pre-flight for one read (SPEC §3 EXPLAIN-cost gate).
///
/// Runs `EXPLAIN <sql>` on the backend, applies the role's [`ExplainGate`], and:
/// - **within ceiling** → `Ok(None)`: the read may proceed (the caller forwards
///   the real Parse and continues);
/// - **over ceiling / fail-closed** → `Ok(Some(PendingError))`: the read is
///   blocked *before* execution; the caller defers the error to the next `Sync`
///   (so the agent's already-pipelined Bind/Execute frames are discarded, exactly
///   like a read-only block) and the block is audited.
///
/// Fail-closed: an EXPLAIN error, an empty plan, or an unparseable estimate all
/// block. The gate is advisory (planner misestimation can defeat it) — the
/// downstream runtime controls are `statement_timeout` + the byte/row cutoff + the
/// per-window budget + the warden.
async fn explain_preflight<S>(
    gate: &ExplainGate,
    backend: &mut S,
    recorder: &Recorder,
    session_id: &str,
    sql: &str,
) -> Result<Option<PendingError>, SessionError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // An agent statement that is ITSELF a (non-ANALYZE) `EXPLAIN` of a read
    // (`explain_plan`) PLANS only — it never executes the inner query — so there
    // is no execution cost/volume to pre-flight. Wrapping it in another `EXPLAIN`
    // would also be invalid ("Explain must be root of the plan"). Skip the cost
    // pre-flight; the runtime floors (byte/row cutoff on the plan output, the
    // per-window budget, statement_timeout, the warden) still apply to the
    // statement itself.
    if pgb_pgwire::is_explain(sql) {
        return Ok(None);
    }
    let decision = match run_explain_on_backend(backend, sql).await? {
        // EXPLAIN errored on the backend → fail closed.
        Err(reason) => EstimateDecision::FailClosed(format!(
            "EXPLAIN failed on the backend (fail-closed): {reason}"
        )),
        // EXPLAIN produced no plan row → fail closed (cannot prove under ceiling).
        Ok(None) => {
            EstimateDecision::FailClosed("EXPLAIN returned no plan row (fail-closed)".to_string())
        }
        Ok(Some(line)) => gate.decide_plan_line(&line),
    };

    match decision {
        EstimateDecision::Within(_) => Ok(None),
        EstimateDecision::Exceeded { dim, estimate } => {
            let message = format!(
                "read blocked before execution by the EXPLAIN-cost gate: estimated \
                 {} (cost={:.2}, rows={}) exceeds the role ceiling (cost={:.2}, \
                 rows={}) — advisory pre-flight gate",
                match dim {
                    crate::explain::EstimateDim::Cost => "plan cost",
                    crate::explain::EstimateDim::Rows => "row count",
                },
                estimate.total_cost,
                estimate.rows,
                gate.ceiling().max_cost,
                gate.ceiling().max_rows,
            );
            recorder
                .block(session_id, sql, dim.code(), Some(message.clone()))
                .map_err(SessionError::Audit)?;
            Ok(Some(PendingError {
                code: "53400",
                message,
            }))
        }
        EstimateDecision::FailClosed(reason) => {
            recorder
                .block(
                    session_id,
                    sql,
                    EXPLAIN_FAIL_CLOSED_CODE,
                    Some(reason.clone()),
                )
                .map_err(SessionError::Audit)?;
            Ok(Some(PendingError {
                code: "42501",
                message: reason,
            }))
        }
    }
}

/// A deferred error for extended-protocol error recovery: when the proxy blocks
/// or rejects a frame mid-pipeline, it must (like PostgreSQL) **discard every
/// following frontend message until the next `Sync`**, then report the error and
/// a single `ReadyForQuery`. This carries the error to emit at that `Sync`.
struct PendingError {
    code: &'static str,
    message: String,
}

/// Frontend frames that can invoke PostgreSQL parsing/type-input/execution work.
/// Each one receives a fresh recovery check on the independent attestor stream;
/// in particular, every `Execute` is checked even when the client withholds Sync.
fn requires_recovery_attestation(msg: &FrontendMessage) -> bool {
    matches!(
        msg,
        FrontendMessage::Parse { .. }
            | FrontendMessage::Bind { .. }
            | FrontendMessage::Execute { .. }
    )
}

async fn reattest_before_agent_frame<S>(
    agent: &mut S,
    backend: &mut Backend,
    recorder: &Recorder,
    session_id: &str,
) -> Result<(), SessionError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let result = match backend.recovery_attestor.as_mut() {
        Some(attestor) => attest_physical_read_replica(attestor).await,
        None => Err(SessionError::Backend(
            "production-read session has no same-instance recovery attestor".into(),
        )),
    };
    if let Err(error) = result {
        let reason = format!(
            "production-read backend recovery re-attestation failed; \
             terminating before query execution: {error}"
        );
        recorder
            .block(
                session_id,
                "<backend recovery re-attestation>",
                "BACKEND_RECOVERY_LOST",
                Some(reason.clone()),
            )
            .map_err(SessionError::Audit)?;
        send_fatal(agent, "57P01", &reason).await?;
        return Err(error);
    }
    Ok(())
}

/// The enforced FE/BE query loop.
///
/// Implements PostgreSQL's extended-protocol error semantics: a blocked/rejected
/// `Parse` (or a malformed/`Copy*`/`Query` frame) puts the loop into a
/// **skip-until-Sync** state so the client's already-pipelined `Bind`/`Describe`/
/// `Execute` frames for that statement are discarded — never forwarded to the
/// backend out of context — and exactly one `ErrorResponse` + `ReadyForQuery`
/// is returned at the `Sync`. This keeps the FE/BE streams in lock-step so the
/// session survives every recoverable block.
async fn query_loop<S>(
    agent: &mut S,
    backend: &mut Backend,
    cfg: &ProxyConfig,
    recorder: &Recorder,
    session_id: &str,
    role_window: &Arc<Mutex<WindowMeter>>,
) -> Result<(), SessionError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let gate = Enforcement::new();
    // The advisory EXPLAIN-cost gate for this connection's role ceiling, and the
    // cumulative per-window volume meter (anti slow-drip), both driven by the
    // injected clock so the window boundary is deterministic.
    let explain_gate = ExplainGate::new(ExplainCeiling::for_role(&cfg.budget));
    let clock = recorder.clock();
    // When `Some`, we are skipping frames until the next Sync, then will emit it.
    let mut pending: Option<PendingError> = None;
    loop {
        let frame = match read_agent_tagged_frame(agent, cfg.client_frame_timeout_ms).await? {
            Some(f) => f,
            None => return Ok(()), // clean disconnect between messages
        };

        // Decode for the gate. A malformed frame fails closed: skip-until-Sync.
        let msg = match FrontendMessage::decode(frame.tag, frame.body.clone()) {
            Ok(m) => m,
            Err(e) => {
                if pending.is_none() {
                    recorder
                        .reject(
                            session_id,
                            "<undecodable frame>",
                            "malformed_frame",
                            Some(e.to_string()),
                        )
                        .map_err(SessionError::Audit)?;
                    pending = Some(PendingError {
                        code: "08P01",
                        message: "malformed protocol frame".to_string(),
                    });
                }
                continue;
            }
        };

        if matches!(msg, FrontendMessage::Terminate) {
            return Ok(());
        }

        // In skip mode, swallow everything until a Sync flushes the deferred error.
        if let Some(err) = &pending {
            if matches!(msg, FrontendMessage::Sync) {
                send_error_then_ready(agent, err.code, &err.message).await?;
                pending = None;
            }
            // (Flush during skip is ignored; nothing is produced until Sync.)
            continue;
        }

        match gate.gate(&msg) {
            GateDecision::Allow { sql } => {
                if let Some(sql) = sql {
                    // The proxy's advisory EXPLAIN is itself an internal Execute.
                    // Guard it before touching the execution connection, then
                    // attest again below so the agent Parse also has an adjacent
                    // proof after EXPLAIN completes.
                    if cfg.require_backend_recovery {
                        reattest_before_agent_frame(agent, backend, recorder, session_id).await?;
                    }
                    // (3) EXPLAIN-cost gate (advisory, fail-closed): a read frame
                    // carries SQL — run EXPLAIN on the backend BEFORE forwarding
                    // the real Parse, and block pre-flight if the estimate breaks
                    // the role ceiling (or if EXPLAIN itself fails → fail-closed).
                    if let Some(pe) = explain_preflight(
                        &explain_gate,
                        &mut backend.stream,
                        recorder,
                        session_id,
                        &sql,
                    )
                    .await?
                    {
                        pending = Some(pe);
                        continue;
                    }
                    recorder
                        .allow(session_id, &sql)
                        .map_err(SessionError::Audit)?;
                }
                // Keep the recovery proof adjacent to the guarded agent frame.
                // In particular, Parse's advisory EXPLAIN must not sit between
                // the proof and forwarding the original Parse.
                if cfg.require_backend_recovery && requires_recovery_attestation(&msg) {
                    reattest_before_agent_frame(agent, backend, recorder, session_id).await?;
                }
                // Forward the original frame bytes verbatim to the backend.
                forward_frame(&mut backend.stream, &frame).await?;
                // A Sync flushes the pipeline: relay the backend response(s) to
                // the agent under the single-shot byte/row budget AND the
                // cumulative per-window volume budget (anti slow-drip).
                if matches!(msg, FrontendMessage::Sync) {
                    relay_until_ready(
                        agent,
                        &mut backend.stream,
                        cfg,
                        recorder,
                        session_id,
                        role_window,
                        clock.as_ref(),
                    )
                    .await?;
                }
            }
            GateDecision::Block { sql, code, message } => {
                recorder
                    .block(session_id, &sql, code, Some(message.clone()))
                    .map_err(SessionError::Audit)?;
                // Defer the error to the next Sync (extended-protocol recovery).
                pending = Some(PendingError {
                    code: "42501",
                    message,
                });
            }
            GateDecision::Reject { code, message, .. } => {
                let stmt = match &msg {
                    FrontendMessage::Query { sql } => sql.clone(),
                    _ => format!("<{} frame>", frame.tag as char),
                };
                recorder
                    .reject(session_id, &stmt, code, Some(message.clone()))
                    .map_err(SessionError::Audit)?;
                match &msg {
                    // A simple `Query` ('Q') is a complete message: respond with
                    // the error + ReadyForQuery immediately (no Sync follows it).
                    FrontendMessage::Query { .. } => {
                        send_error_then_ready(agent, "0A000", &message).await?;
                    }
                    // A `Copy*` frame inside the extended flow: skip-until-Sync.
                    _ => {
                        pending = Some(PendingError {
                            code: "0A000",
                            message,
                        });
                    }
                }
            }
        }
    }
}

/// Build the human-readable cutoff message + machine code for an exceeded
/// budget, given the breaching stream's pre-row totals.
fn cutoff_message(cap: crate::budget::Cap, bytes: u64, rows: u64) -> String {
    format!(
        "result cut off at the {} budget after {} rows / {} bytes \
         (single-shot cap exceeded)",
        match cap {
            crate::budget::Cap::Bytes => "byte",
            crate::budget::Cap::Rows => "row",
        },
        rows,
        bytes
    )
}

/// Build the cutoff message for an exceeded **cumulative per-window** budget
/// (anti slow-drip), given the pre-charge cumulative totals.
fn window_cutoff_message(cap: crate::window::WindowCap, bytes: u64, rows: u64) -> String {
    format!(
        "result stream cut off at the cumulative per-window {} budget after \
         {} rows / {} bytes streamed in the window (slow-drip volume limit)",
        match cap {
            crate::window::WindowCap::Bytes => "byte",
            crate::window::WindowCap::Rows => "row",
        },
        rows,
        bytes
    )
}

/// Relay backend frames to the agent until `ReadyForQuery`, applying the
/// per-statement byte/row cutoff. **Both** `DataRow` ('D') and backend-COPY
/// `CopyData` ('d') payloads are metered against the same per-role budget — the
/// byte-cutoff is the §4 returned-data metering invariant and must hold on every bulk
/// path, not just the `DataRow` path (a classifier-mis-allowed `COPY … TO
/// STDOUT`, or a misbehaving backend, must not be able to stream bytes outside
/// the budget). On a cutoff we stop forwarding, emit an `ErrorResponse` to the
/// agent, record the block, and fail-closed (tearing down a backend COPY rather
/// than proxying it unmetered).
#[allow(clippy::too_many_arguments)]
async fn relay_until_ready<A, B>(
    agent: &mut A,
    backend: &mut B,
    cfg: &ProxyConfig,
    recorder: &Recorder,
    session_id: &str,
    role_window: &Arc<Mutex<WindowMeter>>,
    clock: &dyn Clock,
) -> Result<(), SessionError>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let mut budget = Budget::for_role(&cfg.budget);
    let mut cut_off = false;
    // Whether the backend has begun a COPY-out stream ('H'/'G'/'W'). In copy
    // mode the 'd' CopyData payloads are metered exactly like DataRows, and a
    // cutoff fails the whole session closed (a COPY-out cannot be cleanly
    // cancelled mid-stream from the FE without a side-channel CancelRequest).
    let mut in_copy = false;

    loop {
        let frame = read_tagged_frame(backend)
            .await?
            .ok_or_else(|| SessionError::Backend("backend closed mid-result".into()))?;

        // Detect a backend-initiated COPY-out start ('H'/'G'/'W'). The proxy
        // never legitimately drives COPY for an agent, but the byte-cutoff must
        // still hold on this path, so we enter metered copy mode rather than
        // forwarding the bulk stream verbatim.
        if pgb_pgwire::backend_starts_copy(&frame) {
            in_copy = true;
            // Forward the CopyOutResponse header so the agent's protocol state
            // tracks; the 'd' payloads that follow are what we meter.
            if !cut_off {
                forward_frame(agent, &frame).await?;
            }
            continue;
        }

        match frame.tag {
            // ReadyForQuery — the terminator. After a cutoff we already sent an
            // ErrorResponse, so forward Z to re-sync the agent and finish.
            b'Z' => {
                forward_frame(agent, &frame).await?;
                return Ok(());
            }
            // CopyDone ('c') from the backend ends the copy stream.
            b'c' if in_copy => {
                in_copy = false;
                if !cut_off {
                    forward_frame(agent, &frame).await?;
                }
            }
            // DataRow ('D') and backend CopyData ('d') are BOTH metered against
            // the same budgets. Before a cutoff, charge the payload bytes as one
            // "row" against (a) the single-shot per-statement budget and (b) the
            // cumulative per-window volume budget (anti slow-drip). Once cut off,
            // the remaining payloads are suppressed.
            b'D' | b'd' if !cut_off => {
                let row_bytes = frame.body.len() as u64;
                // (a) Single-shot per-statement cutoff.
                match budget.charge_row(row_bytes) {
                    BudgetOutcome::Within { .. } => {}
                    BudgetOutcome::Exceeded { cap, bytes, rows } => {
                        cut_off = true;
                        let message = cutoff_message(cap, bytes, rows);
                        recorder
                            .block(
                                session_id,
                                "<result stream>",
                                cap.code(),
                                Some(message.clone()),
                            )
                            .map_err(SessionError::Audit)?;
                        // Tell the agent the stream was cut.
                        write_frame(agent, &error_response("53400", &message).encode()).await?;
                        // On a metered COPY-out the only safe cutoff is to fail
                        // the session closed: tear the backend down so the bulk
                        // stream cannot continue draining the DB unmetered.
                        if in_copy {
                            backend.shutdown().await.ok();
                            return Err(SessionError::Backend(format!(
                                "backend COPY-out cut off at the budget: {message}"
                            )));
                        }
                        continue;
                    }
                }
                // (b) Cumulative per-window volume budget (slow-drip kill). The
                // row is within the single-shot budget; now charge it against the
                // rolling window. A breach KILLS the session (fail-closed): the
                // bounded-disclosure guarantee is "≤ B leaked, then stopped".
                let window_outcome = role_window
                    .lock()
                    .map_err(|_| SessionError::Backend("role window meter poisoned".into()))?
                    .charge(row_bytes, 1, clock);
                match window_outcome {
                    WindowOutcome::Within { .. } => forward_frame(agent, &frame).await?,
                    WindowOutcome::Exceeded { cap, bytes, rows } => {
                        let message = window_cutoff_message(cap, bytes, rows);
                        recorder
                            .block(
                                session_id,
                                "<result stream>",
                                cap.code(),
                                Some(message.clone()),
                            )
                            .map_err(SessionError::Audit)?;
                        // The breaching row is NOT forwarded; tell the agent and
                        // fail the session closed (the cumulative budget kill).
                        write_frame(agent, &error_response("53400", &message).encode()).await?;
                        backend.shutdown().await.ok();
                        return Err(SessionError::Backend(format!(
                            "cumulative per-window volume budget exceeded — session \
                             killed (anti slow-drip): {message}"
                        )));
                    }
                }
            }
            // Suppressed after a cutoff: remaining DataRows/CopyData + the
            // now-redundant CommandComplete (we already emitted our error).
            b'D' | b'd' | b'C' if cut_off => {}
            // Everything else (RowDescription, ParseComplete, BindComplete,
            // CommandComplete pre-cutoff, NoticeResponse, ErrorResponse, …)
            // passes through verbatim.
            _ => forward_frame(agent, &frame).await?,
        }
    }
}

/// Forward a raw frame verbatim by re-encoding tag + length + body.
async fn forward_frame<W>(out: &mut W, frame: &RawFrame) -> Result<(), SessionError>
where
    W: AsyncWrite + Unpin,
{
    let mut buf = bytes::BytesMut::with_capacity(5 + frame.body.len());
    use bytes::BufMut;
    buf.put_u8(frame.tag);
    buf.put_i32((4 + frame.body.len()) as i32);
    buf.put_slice(&frame.body);
    write_frame(out, &buf).await?;
    Ok(())
}

/// Build an `ErrorResponse` with severity/code/message fields.
fn error_response(code: &str, message: &str) -> BackendMessage {
    BackendMessage::ErrorResponse {
        fields: vec![
            (b'S', "ERROR".to_string()),
            (b'V', "ERROR".to_string()),
            (b'C', code.to_string()),
            (b'M', message.to_string()),
        ],
    }
}

/// Send an `ErrorResponse` followed by a `ReadyForQuery(Idle)` so the agent can
/// continue issuing statements after a recoverable block/reject.
async fn send_error_then_ready<S>(
    stream: &mut S,
    code: &str,
    message: &str,
) -> Result<(), SessionError>
where
    S: AsyncWrite + Unpin,
{
    write_frame(stream, &error_response(code, message).encode()).await?;
    write_frame(
        stream,
        &BackendMessage::ReadyForQuery {
            status: TransactionStatus::Idle,
        }
        .encode(),
    )
    .await?;
    Ok(())
}

/// Send a fatal `ErrorResponse` (no `ReadyForQuery`) — used during startup/auth.
async fn send_fatal<S>(stream: &mut S, code: &str, message: &str) -> Result<(), SessionError>
where
    S: AsyncWrite + Unpin,
{
    let err = BackendMessage::ErrorResponse {
        fields: vec![
            (b'S', "FATAL".to_string()),
            (b'V', "FATAL".to_string()),
            (b'C', code.to_string()),
            (b'M', message.to_string()),
        ],
    };
    write_frame(stream, &err.encode()).await?;
    Ok(())
}

/// Render diagnostic fields into a `message (code)` string for logs/errors.
fn diag(fields: &[(u8, String)]) -> String {
    let msg = fields
        .iter()
        .find(|(c, _)| *c == b'M')
        .map(|(_, v)| v.as_str())
        .unwrap_or("?");
    let code = fields
        .iter()
        .find(|(c, _)| *c == b'C')
        .map(|(_, v)| v.as_str())
        .unwrap_or("?");
    format!("{msg} ({code})")
}

#[cfg(test)]
mod tests {
    use super::*;
    use pgb_audit::{Decision, InMemorySink, Sink};
    use pgb_core::{Clock, MockClock};
    use pgb_policy::{RoleBudget, WindowBudget};
    use std::sync::Mutex;
    use tokio::net::TcpListener;

    fn tiny_budget_cfg(max_bytes: u64, max_rows: u64) -> ProxyConfig {
        ProxyConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            tls: None,
            require_tls: false,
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
                max_bytes,
                max_rows,
                max_plan_cost: RoleBudget::DEFAULT_MAX_PLAN_COST,
                max_plan_rows: RoleBudget::DEFAULT_MAX_PLAN_ROWS,
                per_window: WindowBudget {
                    window_secs: 60,
                    max_bytes: max_bytes * 100,
                    max_rows: max_rows * 100,
                },
            },
            statement_timeout_ms: 30_000,
            client_frame_timeout_ms: ProxyConfig::DEFAULT_CLIENT_FRAME_TIMEOUT_MS,
            search_path: ProxyConfig::DEFAULT_SEARCH_PATH.to_string(),
        }
    }

    #[tokio::test]
    async fn stalled_agent_frame_hits_receive_deadline() {
        let (_writer, mut reader) = tokio::io::duplex(16);
        let error = read_agent_tagged_frame(&mut reader, 10)
            .await
            .expect_err("an idle/partial agent frame must not hold a session forever");
        assert!(
            matches!(&error, SessionError::Io(io) if io.kind() == std::io::ErrorKind::TimedOut),
            "{error}"
        );
    }

    #[tokio::test]
    async fn configured_backend_tls_never_downgrades_to_plaintext() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 8];
            tcp.read_exact(&mut request).await.unwrap();
            assert_eq!(request.as_slice(), SslRequest.encode().as_ref());
            tcp.write_all(b"N").await.unwrap();
        });
        let target = BackendTarget {
            host: addr.ip().to_string(),
            port: addr.port(),
            database: "postgres".into(),
            role: "pgb_agent".into(),
            password: "secret".into(),
        };
        let tls = BackendTlsConfig {
            // The backend refuses TLS before the CA is loaded; the path must
            // therefore remain untouched on this fail-closed branch.
            ca_pem: "/does/not/exist.pem".into(),
            server_name: "db.example.test".into(),
        };
        let err = match connect_backend(&target, Some(&tls), false, 0, "").await {
            Ok(_) => panic!("backend TLS refusal must never fall back to plaintext"),
            Err(err) => err,
        };
        assert!(
            err.to_string().contains("refused TLS")
                && err.to_string().contains("plaintext downgrade"),
            "{err}"
        );
        server.await.unwrap();
    }

    async fn replica_attestation_fixture(
        in_recovery: bool,
        read_only: bool,
        default_read_only: bool,
    ) -> Result<(), SessionError> {
        let (mut proxy, mut backend) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            let mut messages = Vec::new();
            for _ in 0..6 {
                let frame = read_tagged_frame(&mut backend).await.unwrap().unwrap();
                messages.push(FrontendMessage::decode(frame.tag, frame.body).unwrap());
            }
            assert!(matches!(
                &messages[0],
                FrontendMessage::Parse { statement, .. } if !statement.is_empty()
            ));
            assert!(matches!(
                &messages[1],
                FrontendMessage::Bind { portal, statement, .. }
                    if !portal.is_empty() && !statement.is_empty()
            ));
            assert!(matches!(
                &messages[3],
                FrontendMessage::Close { kind: TargetKind::Portal, name } if !name.is_empty()
            ));
            assert!(matches!(
                &messages[4],
                FrontendMessage::Close { kind: TargetKind::Statement, name } if !name.is_empty()
            ));
            assert!(matches!(&messages[5], FrontendMessage::Sync));
            write_frame(
                &mut backend,
                &BackendMessage::DataRow {
                    columns: vec![
                        Some(Bytes::from_static(if in_recovery { b"t" } else { b"f" })),
                        Some(Bytes::from_static(if read_only { b"t" } else { b"f" })),
                        Some(Bytes::from_static(if default_read_only {
                            b"t"
                        } else {
                            b"f"
                        })),
                    ],
                }
                .encode(),
            )
            .await
            .unwrap();
            write_frame(
                &mut backend,
                &BackendMessage::ReadyForQuery {
                    status: TransactionStatus::Idle,
                }
                .encode(),
            )
            .await
            .unwrap();
        });
        let result = attest_physical_read_replica(&mut proxy).await;
        server.await.unwrap();
        result
    }

    #[tokio::test]
    async fn production_backend_must_prove_physical_recovery() {
        replica_attestation_fixture(true, true, true)
            .await
            .expect("physical standby is admitted");
        let error = replica_attestation_fixture(false, true, true)
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("not a physical read-only replica")
        );
        let error = replica_attestation_fixture(true, true, false)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("default_transaction_read_only"));
    }

    #[tokio::test]
    async fn long_lived_session_re_attestation_refuses_after_promotion() {
        let (mut proxy, mut backend) = tokio::io::duplex(8192);
        let server = tokio::spawn(async move {
            for (in_recovery, read_only, default_read_only) in
                [(true, true, true), (false, false, true)]
            {
                for _ in 0..6 {
                    read_tagged_frame(&mut backend).await.unwrap().unwrap();
                }
                write_frame(
                    &mut backend,
                    &BackendMessage::DataRow {
                        columns: vec![
                            Some(Bytes::from_static(if in_recovery { b"t" } else { b"f" })),
                            Some(Bytes::from_static(if read_only { b"t" } else { b"f" })),
                            Some(Bytes::from_static(if default_read_only {
                                b"t"
                            } else {
                                b"f"
                            })),
                        ],
                    }
                    .encode(),
                )
                .await
                .unwrap();
                write_frame(
                    &mut backend,
                    &BackendMessage::ReadyForQuery {
                        status: TransactionStatus::Idle,
                    }
                    .encode(),
                )
                .await
                .unwrap();
            }
        });

        attest_physical_read_replica(&mut proxy)
            .await
            .expect("session starts on a physical standby");
        let error = attest_physical_read_replica(&mut proxy)
            .await
            .expect_err("the same long-lived backend session was promoted");
        assert!(error.to_string().contains("pg_is_in_recovery=false"));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn promoted_backend_is_terminated_before_agent_parse_is_forwarded() {
        let mut cfg = tiny_budget_cfg(10_000, 100);
        cfg.require_backend_recovery = true;
        let (rec, sink) = recorder();
        let window = Arc::new(Mutex::new(WindowMeter::for_window(&cfg.budget.per_window)));

        let (mut agent_proxy, mut agent_client) = tokio::io::duplex(8192);
        let (backend_proxy, mut backend_server) = tokio::io::duplex(8192);
        let (attestor_proxy, mut attestor_server) = tokio::io::duplex(8192);
        let mut backend = Backend {
            stream: Box::new(backend_proxy),
            recovery_attestor: Some(Box::new(attestor_proxy)),
            server_version: "18.0".into(),
        };

        let backend_task = async {
            // The agent's Parse must never cross the execution connection after
            // the side-channel reports promotion.
            assert!(
                tokio::time::timeout(
                    std::time::Duration::from_millis(50),
                    read_tagged_frame(&mut backend_server),
                )
                .await
                .is_err(),
                "agent SQL reached the promoted backend"
            );
        };

        let attestor_task = async {
            for _ in 0..6 {
                read_tagged_frame(&mut attestor_server)
                    .await
                    .unwrap()
                    .unwrap();
            }
            write_frame(
                &mut attestor_server,
                &BackendMessage::DataRow {
                    columns: vec![
                        Some(Bytes::from_static(b"f")),
                        Some(Bytes::from_static(b"f")),
                        Some(Bytes::from_static(b"t")),
                    ],
                }
                .encode(),
            )
            .await
            .unwrap();
            write_frame(
                &mut attestor_server,
                &BackendMessage::ReadyForQuery {
                    status: TransactionStatus::Idle,
                }
                .encode(),
            )
            .await
            .unwrap();
        };

        let agent_task = async {
            let parse = FrontendMessage::Parse {
                statement: "long_lived".into(),
                sql: "SELECT 1".into(),
                param_types: vec![],
            };
            write_frame(&mut agent_client, &parse.encode())
                .await
                .unwrap();
            let frame = read_tagged_frame(&mut agent_client)
                .await
                .unwrap()
                .expect("promotion refusal reaches the agent");
            assert!(matches!(
                BackendMessage::decode(frame.tag, frame.body).unwrap(),
                BackendMessage::ErrorResponse { .. }
            ));
        };

        let query_task = query_loop(
            &mut agent_proxy,
            &mut backend,
            &cfg,
            &rec,
            "promoted-session",
            &window,
        );
        let (query_result, (), (), ()) =
            tokio::join!(query_task, agent_task, backend_task, attestor_task);
        let error = query_result.expect_err("promotion terminates the long-lived session");
        assert!(error.to_string().contains("pg_is_in_recovery=false"));

        let chain = sink.lock().unwrap().chain().records().to_vec();
        assert_eq!(chain.len(), 1);
        assert_eq!(chain[0].payload.decision, Decision::Block);
        assert_eq!(chain[0].payload.reason_code, "BACKEND_RECOVERY_LOST");
    }

    #[tokio::test]
    async fn custom_parse_parameter_type_is_blocked_before_backend_or_bind() {
        let cfg = tiny_budget_cfg(10_000, 100);
        let (rec, sink) = recorder();
        let window = Arc::new(Mutex::new(WindowMeter::for_window(&cfg.budget.per_window)));

        let (mut agent_proxy, mut agent_client) = tokio::io::duplex(8192);
        let (backend_proxy, mut backend_server) = tokio::io::duplex(8192);
        let mut backend = Backend {
            stream: Box::new(backend_proxy),
            recovery_attestor: None,
            server_version: "18.0".into(),
        };

        let agent_task = async {
            let parse = FrontendMessage::Parse {
                statement: "custom_domain".into(),
                sql: "EXPLAIN SELECT $1".into(),
                param_types: vec![16_384],
            };
            write_frame(&mut agent_client, &parse.encode())
                .await
                .unwrap();
            write_frame(&mut agent_client, &FrontendMessage::Sync.encode())
                .await
                .unwrap();

            let error = read_tagged_frame(&mut agent_client)
                .await
                .unwrap()
                .expect("custom parameter refusal reaches agent");
            assert!(matches!(
                BackendMessage::decode(error.tag, error.body).unwrap(),
                BackendMessage::ErrorResponse { fields }
                    if fields.iter().any(|(tag, value)| *tag == b'M'
                        && value.contains("parameter type OID"))
            ));
            let ready = read_tagged_frame(&mut agent_client)
                .await
                .unwrap()
                .expect("extended protocol recovers at Sync");
            assert!(matches!(
                BackendMessage::decode(ready.tag, ready.body).unwrap(),
                BackendMessage::ReadyForQuery { .. }
            ));
            write_frame(&mut agent_client, &FrontendMessage::Terminate.encode())
                .await
                .unwrap();
        };

        let backend_task = async {
            assert!(
                tokio::time::timeout(
                    std::time::Duration::from_millis(50),
                    read_tagged_frame(&mut backend_server),
                )
                .await
                .is_err(),
                "custom parameter Parse reached PostgreSQL"
            );
        };

        let query_task = query_loop(
            &mut agent_proxy,
            &mut backend,
            &cfg,
            &rec,
            "custom-param-session",
            &window,
        );
        let (query_result, (), ()) = tokio::join!(query_task, agent_task, backend_task);
        query_result.expect("custom parameter refusal is recoverable");

        let chain = sink.lock().unwrap().chain().records().to_vec();
        assert_eq!(chain.len(), 1);
        assert_eq!(chain[0].payload.decision, Decision::Block);
        assert_eq!(chain[0].payload.reason_code, "custom_parameter_type");
    }

    #[tokio::test]
    async fn promotion_between_executes_without_sync_never_forwards_second_execute() {
        let mut cfg = tiny_budget_cfg(10_000, 100);
        cfg.require_backend_recovery = true;
        let (rec, sink) = recorder();
        let window = Arc::new(Mutex::new(WindowMeter::for_window(&cfg.budget.per_window)));

        let (mut agent_proxy, mut agent_client) = tokio::io::duplex(8192);
        let (backend_proxy, mut backend_server) = tokio::io::duplex(8192);
        let (attestor_proxy, mut attestor_server) = tokio::io::duplex(8192);
        let mut backend = Backend {
            stream: Box::new(backend_proxy),
            recovery_attestor: Some(Box::new(attestor_proxy)),
            server_version: "18.0".into(),
        };

        let attestor_task = async {
            for (in_recovery, read_only, default_read_only) in
                [(true, true, true), (false, false, true)]
            {
                for _ in 0..6 {
                    read_tagged_frame(&mut attestor_server)
                        .await
                        .unwrap()
                        .unwrap();
                }
                write_frame(
                    &mut attestor_server,
                    &BackendMessage::DataRow {
                        columns: vec![
                            Some(Bytes::from_static(if in_recovery { b"t" } else { b"f" })),
                            Some(Bytes::from_static(if read_only { b"t" } else { b"f" })),
                            Some(Bytes::from_static(if default_read_only {
                                b"t"
                            } else {
                                b"f"
                            })),
                        ],
                    }
                    .encode(),
                )
                .await
                .unwrap();
                write_frame(
                    &mut attestor_server,
                    &BackendMessage::ReadyForQuery {
                        status: TransactionStatus::Idle,
                    }
                    .encode(),
                )
                .await
                .unwrap();
            }
        };

        let backend_task = async {
            let first = read_tagged_frame(&mut backend_server)
                .await
                .unwrap()
                .expect("first Execute reaches the standby");
            assert!(matches!(
                FrontendMessage::decode(first.tag, first.body).unwrap(),
                FrontendMessage::Execute { portal, .. } if portal == "held-open"
            ));
            assert!(
                tokio::time::timeout(
                    std::time::Duration::from_millis(75),
                    read_tagged_frame(&mut backend_server),
                )
                .await
                .is_err(),
                "second Execute crossed the proxy after promotion"
            );
        };

        let agent_task = async {
            let execute = FrontendMessage::Execute {
                portal: "held-open".into(),
                max_rows: 1,
            };
            // Deliberately withhold Sync and issue two Executes in one pipeline.
            write_frame(&mut agent_client, &execute.encode())
                .await
                .unwrap();
            write_frame(&mut agent_client, &execute.encode())
                .await
                .unwrap();
            let frame = read_tagged_frame(&mut agent_client)
                .await
                .unwrap()
                .expect("promotion refusal reaches the agent");
            assert!(matches!(
                BackendMessage::decode(frame.tag, frame.body).unwrap(),
                BackendMessage::ErrorResponse { .. }
            ));
        };

        let query_task = query_loop(
            &mut agent_proxy,
            &mut backend,
            &cfg,
            &rec,
            "withheld-sync-promotion",
            &window,
        );
        let (query_result, (), (), ()) =
            tokio::join!(query_task, agent_task, backend_task, attestor_task);
        let error = query_result.expect_err("second Execute is refused after promotion");
        assert!(error.to_string().contains("pg_is_in_recovery=false"));

        let chain = sink.lock().unwrap().chain().records().to_vec();
        assert_eq!(chain.len(), 1);
        assert_eq!(chain[0].payload.decision, Decision::Block);
        assert_eq!(chain[0].payload.reason_code, "BACKEND_RECOVERY_LOST");
    }

    #[test]
    fn every_execution_causing_frame_requires_recovery_attestation() {
        assert!(requires_recovery_attestation(&FrontendMessage::Parse {
            statement: "s".into(),
            sql: "SELECT 1".into(),
            param_types: vec![],
        }));
        assert!(requires_recovery_attestation(&FrontendMessage::Bind {
            portal: "p".into(),
            statement: "s".into(),
            rest: Bytes::new(),
        }));
        assert!(requires_recovery_attestation(&FrontendMessage::Execute {
            portal: "p".into(),
            max_rows: 0,
        }));
        assert!(!requires_recovery_attestation(&FrontendMessage::Close {
            kind: TargetKind::Portal,
            name: "p".into(),
        }));
        assert!(!requires_recovery_attestation(&FrontendMessage::Sync));
    }

    #[test]
    fn recovery_attestor_must_share_the_execution_postmaster() {
        let execution = BackendInstanceIdentity {
            system_identifier: "7378697629483820646".into(),
            postmaster_started_unix_micros: "1783671000123456.000000".into(),
        };
        ensure_same_backend_instance(&execution, &execution).unwrap();
        let other_postmaster = BackendInstanceIdentity {
            postmaster_started_unix_micros: "1783671001123456.000000".into(),
            ..execution.clone()
        };
        assert!(ensure_same_backend_instance(&execution, &other_postmaster).is_err());
    }

    #[tokio::test]
    async fn real_replica_accepts_a_same_postmaster_recovery_attestor() {
        if std::env::var("PG_BRAKES_IT").as_deref() != Ok("1") {
            eprintln!(
                "[skip] set PG_BRAKES_IT=1 (+ deploy/local-stack.sh up) for the real replica-attestor test"
            );
            return;
        }
        let port = std::env::var("PG_BRAKES_REPLICA_PORT")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(54322);
        let target = BackendTarget {
            host: "127.0.0.1".into(),
            port,
            database: "postgres".into(),
            role: "pgb_agent".into(),
            password: "pgb_agent_dev_pw".into(),
        };
        let mut execution = connect_backend(&target, None, true, 1_000, "pg_catalog")
            .await
            .expect("execution connection must prove physical recovery");
        let mut attestor = connect_backend(&target, None, true, 1_000, "pg_catalog")
            .await
            .expect("attestor connection must prove physical recovery");
        let execution_identity = backend_instance_identity(&mut execution.stream)
            .await
            .expect("execution postmaster identity");
        let attestor_identity = backend_instance_identity(&mut attestor.stream)
            .await
            .expect("attestor postmaster identity");
        ensure_same_backend_instance(&execution_identity, &attestor_identity)
            .expect("both live connections terminate at the same standby postmaster");
    }

    fn recorder() -> (Recorder, Arc<Mutex<InMemorySink>>) {
        let inner = Arc::new(Mutex::new(InMemorySink::new()));
        let as_trait: Arc<Mutex<dyn Sink + Send>> = inner.clone();
        let clock: Arc<dyn Clock> = Arc::new(MockClock::starting_at(1_700_000_000_000));
        (Recorder::new(as_trait, clock, "pgb_agent"), inner)
    }

    /// Walk a buffer of framed backend messages and return the value of the
    /// `server_version` ParameterStatus the agent would see (None if absent).
    /// DB-free decode helper for the version-pass-through test below.
    async fn server_version_param(buf: &[u8]) -> Option<String> {
        let mut cur = std::io::Cursor::new(buf);
        while let Some(frame) = read_tagged_frame(&mut cur).await.unwrap() {
            if let BackendMessage::ParameterStatus { name, value } =
                BackendMessage::decode(frame.tag, frame.body).unwrap()
                && name == "server_version"
            {
                return Some(value);
            }
        }
        None
    }

    /// C1 #102 (spec v0.8.1 §0.5 — the wire proxy is version-agnostic across PG
    /// 14-18): the proxy must PASS THROUGH the backend's real `server_version` to
    /// the agent, NOT advertise a hardcoded `18.0`. RED before the fix:
    /// `finish_agent_startup` emitted a constant `"18.0 (pg_brakes proxy)"`, so a
    /// 14-17 backend was misreported as 18. GREEN: the value the proxy captured
    /// from the backend's ParameterStatus is forwarded verbatim (tagged so a
    /// reader can see it traversed pg_brakes). DB-free — runs in the fast gate.
    #[tokio::test]
    async fn server_version_is_passed_through_not_hardcoded_18() {
        // A non-18 backend (PG14) must be advertised as 14.x, never 18.
        let mut buf = Vec::new();
        finish_agent_startup(&mut buf, "14.23 (Homebrew)")
            .await
            .unwrap();
        let sv = server_version_param(&buf)
            .await
            .expect("agent must receive a server_version ParameterStatus");
        assert!(
            sv.starts_with("14.23"),
            "the proxy must forward the backend's real server_version (got {sv:?})"
        );
        assert!(
            !sv.contains("18"),
            "the proxy must NOT advertise a hardcoded 18.0 to a non-18 backend (got {sv:?})"
        );
        assert!(
            sv.contains("pg_brakes proxy"),
            "the forwarded version stays tagged as having traversed the proxy (got {sv:?})"
        );

        // A PG17 backend passes through as 17.x.
        let mut buf17 = Vec::new();
        finish_agent_startup(&mut buf17, "17.4").await.unwrap();
        let sv17 = server_version_param(&buf17).await.unwrap();
        assert!(
            sv17.starts_with("17.4") && !sv17.contains("18"),
            "a 17.x backend must be advertised as 17.x (got {sv17:?})"
        );

        // Fail-safe: an empty backend version (never happens in practice) must
        // NOT silently become 18.0 — it degrades to a neutral "unknown" tag.
        let mut buf_empty = Vec::new();
        finish_agent_startup(&mut buf_empty, "").await.unwrap();
        let sv_empty = server_version_param(&buf_empty).await.unwrap();
        assert!(
            sv_empty.starts_with("unknown") && !sv_empty.contains("18"),
            "a missing backend version must fail safe to 'unknown', never invent 18.0 (got {sv_empty:?})"
        );
    }

    /// A throwaway [`BackendTarget`] for the capture-path tests below (never used
    /// to open a real connection — `wait_for_ready` is driven over an in-memory
    /// duplex, so host/port are inert).
    fn dummy_backend_target() -> BackendTarget {
        BackendTarget {
            host: "127.0.0.1".into(),
            port: 1, // inert: the capture test never dials this
            database: "postgres".into(),
            role: "pgb_agent".into(),
            password: "x".into(),
        }
    }

    /// Synthesize a backend startup byte-stream — the exact frame sequence
    /// `wait_for_ready` consumes up to `ReadyForQuery` — then drive `wait_for_ready`
    /// over an in-memory duplex (no live PG) and return the captured
    /// `server_version`. When `server_version` is `None`, the `ParameterStatus`
    /// for it is omitted entirely (the absent-version case).
    async fn capture_server_version(server_version: Option<&str>) -> String {
        let mut frames = Vec::new();
        // The minimal post-startup tail a real backend emits before ReadyForQuery:
        // AuthenticationOk, a few ParameterStatus, BackendKeyData, ReadyForQuery.
        frames.extend_from_slice(&BackendMessage::AuthenticationOk.encode());
        frames.extend_from_slice(
            &BackendMessage::ParameterStatus {
                name: "application_name".into(),
                value: "pgb_proxy".into(),
            }
            .encode(),
        );
        if let Some(v) = server_version {
            frames.extend_from_slice(
                &BackendMessage::ParameterStatus {
                    name: "server_version".into(),
                    value: v.into(),
                }
                .encode(),
            );
        }
        frames.extend_from_slice(
            &BackendMessage::ParameterStatus {
                name: "client_encoding".into(),
                value: "UTF8".into(),
            }
            .encode(),
        );
        frames.extend_from_slice(
            &BackendMessage::BackendKeyData {
                process_id: 42,
                secret_key: 7,
            }
            .encode(),
        );
        frames.extend_from_slice(
            &BackendMessage::ReadyForQuery {
                status: TransactionStatus::Idle,
            }
            .encode(),
        );

        // In-memory backend: write the synthesized frames into one half, drive
        // wait_for_ready over the other. Any reply wait_for_ready writes (none on
        // this trust-style stream) just lands in `pgb_end`'s read buffer, ignored.
        let (mut pgb_end, mut backend_end) = tokio::io::duplex(64 * 1024);
        backend_end.write_all(&frames).await.unwrap();
        backend_end.flush().await.unwrap();
        drop(backend_end); // EOF after ReadyForQuery so any over-read terminates cleanly

        let target = dummy_backend_target();
        wait_for_ready(&mut pgb_end, &target)
            .await
            .expect("wait_for_ready must reach ReadyForQuery over the synthesized stream")
    }

    /// C1 #102 — the CAPTURE half of the version pass-through, with NO live PG.
    /// `wait_for_ready` parsing the backend's `ParameterStatus(server_version=…)`
    /// is the SOLE source of the agent-visible version, yet had no test (the
    /// forwarding test above feeds a literal). Here we synthesize the backend's
    /// startup byte-stream and assert the captured value equals the synthesized
    /// one. RED-if-broken: if the `server_version` capture arm were dropped (or
    /// hardcoded), `wait_for_ready` would return `""`, the call site would fail
    /// safe to "unknown", and every `assert_eq!` below would fail — so this test
    /// has teeth against a regression of the capture path.
    #[tokio::test]
    async fn wait_for_ready_captures_backend_server_version() {
        // A realistic PG15 ParameterStatus value is captured verbatim.
        let captured = capture_server_version(Some("15.6 (Debian 15.6-1.pgdg120+1)")).await;
        assert_eq!(
            captured, "15.6 (Debian 15.6-1.pgdg120+1)",
            "the captured server_version must equal the backend's synthesized value verbatim"
        );

        // A bare PG14 version string round-trips exactly too.
        let captured14 = capture_server_version(Some("14.23")).await;
        assert_eq!(captured14, "14.23");

        // ABSENT server_version → empty capture, which the call site turns into the
        // fail-safe "unknown" (NEVER an invented "18.0"). Prove both: the raw empty
        // capture AND that finish_agent_startup degrades it to "unknown".
        let captured_none = capture_server_version(None).await;
        assert_eq!(
            captured_none, "",
            "an absent server_version must capture as empty, not a fabricated default"
        );
        let mut tail = Vec::new();
        finish_agent_startup(&mut tail, &captured_none)
            .await
            .unwrap();
        let advertised = server_version_param(&tail).await.unwrap();
        assert!(
            advertised.starts_with("unknown") && !advertised.contains("18"),
            "an absent backend version must fail safe to 'unknown', never 18.0 (got {advertised:?})"
        );
    }

    /// Drive `relay_until_ready` against a simulated backend that produces a
    /// COPY-out stream (CopyOutResponse + oversized CopyData) — no live PG
    /// needed. Proves returned-byte cutoff behavior on the COPY message path:
    /// the `CopyData` payload bytes ARE metered, the stream is cut at ≤ B, an
    /// ErrorResponse reaches the agent, the cutoff is audited, and the session
    /// fails closed (the backend COPY is torn down, not proxied unmetered).
    #[tokio::test]
    async fn copy_out_copydata_is_metered_and_cut_at_budget() {
        // Budget: 50 bytes / 1000 rows. The single CopyData payload (100 bytes)
        // exceeds the BYTE cap → must be cut before forwarding.
        let cfg = tiny_budget_cfg(50, 1000);
        let (rec, sink) = recorder();

        // A loopback "backend": it accepts one connection and writes the
        // COPY-out frames the proxy must meter.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            // CopyOutResponse ('H') — starts the copy.
            let h = BackendMessage::CopyOutResponse {
                format: 0,
                column_formats: vec![],
            };
            write_frame(&mut s, &h.encode()).await.unwrap();
            // CopyData ('d') with a 100-byte payload — over the 50-byte budget.
            let d = BackendMessage::CopyData {
                data: Bytes::from(vec![b'Z'; 100]),
            };
            write_frame(&mut s, &d.encode()).await.unwrap();
            // The backend would keep streaming; we let the proxy tear us down.
            // Read until the proxy shuts the connection (cutoff fail-closed).
            let mut buf = [0u8; 64];
            let _ = s.read(&mut buf).await;
        });

        let mut backend = TcpStream::connect(backend_addr).await.unwrap();
        backend.set_nodelay(true).ok();

        // The agent side: an in-memory duplex stream we can read back.
        let (agent_proxy_side, mut agent_client_side) = tokio::io::duplex(64 * 1024);

        let mut agent = agent_proxy_side;
        let window = Arc::new(Mutex::new(WindowMeter::for_window(&cfg.budget.per_window)));
        let clock = MockClock::starting_at(0);
        let result = relay_until_ready(
            &mut agent,
            &mut backend,
            &cfg,
            &rec,
            "copy-test",
            &window,
            &clock,
        )
        .await;

        // The session fails closed on the metered-COPY cutoff.
        let err = result.expect_err("metered COPY-out cutoff must fail the session closed");
        assert!(
            matches!(err, SessionError::Backend(ref m) if m.contains("COPY-out cut off")),
            "expected a fail-closed Backend cutoff error, got {err:?}"
        );

        // The agent received the CopyOutResponse header then a cutoff
        // ErrorResponse (53400) — NOT the 100-byte payload.
        drop(agent);
        let mut received = Vec::new();
        agent_client_side.read_to_end(&mut received).await.unwrap();
        // The 'H' header is forwarded; the oversized 'd' payload is not.
        assert!(received.contains(&b'H'), "CopyOutResponse header forwarded");
        assert!(
            !received.windows(4).any(|w| w == b"ZZZZ"),
            "the over-budget CopyData payload must NOT have been forwarded"
        );
        // The cutoff ErrorResponse code 53400 is present.
        assert!(
            String::from_utf8_lossy(&received).contains("53400"),
            "cutoff ErrorResponse (53400) must reach the agent"
        );
        assert!(
            String::from_utf8_lossy(&received).contains("cut off"),
            "cutoff message must reach the agent"
        );

        // The cutoff was audited as a BLOCK against the byte budget.
        let chain = sink.lock().unwrap().chain().records().to_vec();
        assert_eq!(chain.len(), 1, "exactly one block record for the cutoff");
        assert_eq!(chain[0].payload.decision, Decision::Block);
        assert_eq!(chain[0].payload.reason_code, "byte_budget_exceeded");

        server.await.unwrap();
    }

    /// Companion to the integration cutoff: a `CopyData` payload that FITS the
    /// budget is metered (charged) and forwarded, proving the metering is on the
    /// 'd' path, not a blanket refusal.
    #[tokio::test]
    async fn copy_out_copydata_within_budget_is_forwarded() {
        let cfg = tiny_budget_cfg(1_000, 1_000);
        let (rec, _sink) = recorder();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let h = BackendMessage::CopyOutResponse {
                format: 0,
                column_formats: vec![],
            };
            write_frame(&mut s, &h.encode()).await.unwrap();
            let d = BackendMessage::CopyData {
                data: Bytes::from(vec![b'A'; 10]),
            };
            write_frame(&mut s, &d.encode()).await.unwrap();
            write_frame(&mut s, &BackendMessage::CopyDone.encode())
                .await
                .unwrap();
            // CommandComplete + ReadyForQuery to terminate cleanly.
            let cc = BackendMessage::CommandComplete {
                tag: "COPY 1".to_string(),
            };
            write_frame(&mut s, &cc.encode()).await.unwrap();
            write_frame(
                &mut s,
                &BackendMessage::ReadyForQuery {
                    status: TransactionStatus::Idle,
                }
                .encode(),
            )
            .await
            .unwrap();
        });

        let mut backend = TcpStream::connect(backend_addr).await.unwrap();
        let (agent_proxy_side, mut agent_client_side) = tokio::io::duplex(64 * 1024);
        let mut agent = agent_proxy_side;
        let window = Arc::new(Mutex::new(WindowMeter::for_window(&cfg.budget.per_window)));
        let clock = MockClock::starting_at(0);

        relay_until_ready(
            &mut agent,
            &mut backend,
            &cfg,
            &rec,
            "copy-ok",
            &window,
            &clock,
        )
        .await
        .expect("within-budget COPY-out relays cleanly");

        drop(agent);
        let mut received = Vec::new();
        agent_client_side.read_to_end(&mut received).await.unwrap();
        // The within-budget payload IS forwarded.
        assert!(
            received.windows(4).any(|w| w == b"AAAA"),
            "within-budget CopyData payload must be forwarded"
        );
        server.await.unwrap();
    }
}
