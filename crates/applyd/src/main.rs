//! `pgb-applyd` binary — the write-path daemon (issue #67, S5).
//!
//! Binds a **Unix-domain socket** (`PGB_APPLYD_SOCKET`; dir `0700`, socket
//! `0600` — NOT a TCP port, NOT agent-reachable) and serves **line-delimited
//! JSON-RPC 2.0** (one request object per line, one response object per line). It
//! owns the propose→dry_run→request_elevation→approve→apply lifecycle over the §4
//! grant-gated apply floor, with a resident PG18 `Client` for applies and the
//! shared, hash-chained `_meta` audit log. Its file/HMAC head anchor is a
//! deletable Development Anchor, not a production WORM or independent-custody
//! anchor. Final apply/revert audit records are appended after the primary
//! transaction in a separate `_meta` transaction; durable pre-commit
//! recovery/attempt state is the reconciliation source if the final append is
//! absent or ambiguous.
//!
//! Environment (mirrors `crates/proxy/src/main.rs`'s audit/env wiring):
//! - `PGB_APPLYD_SOCKET` — the Unix-socket path (default
//!   `/tmp/pgb-applyd/applyd.sock`). The parent dir is created `0700` and the
//!   socket chmod'd `0600` (owner-only; the agent has no reach to it).
//! - `PGB_POLICY_PATH` — the policy posture, clone.provider, and pitr settings
//!   bridged onto the apply. Applyd does not consume `PGB_POLICY_ROLE` or any
//!   role's `select_whitelist`/`autonomy` declaration.
//! - `PGB_APPROVER_PUBKEY` — the approver's Ed25519 verifying key, hex (32 bytes).
//!   The apply-time trust root the §4 floor verifies grants against. **Required.**
//! - `PGB_BACKEND_HOST` / `PGB_BACKEND_PORT` / `PGB_BACKEND_DB` /
//!   `PGB_BACKEND_PASSWORD` — the BYO PRIMARY (SPEC §0.5) the
//!   resident apply `Client` connects to. host/port/db are **overrides** over
//!   the `policy.yaml` `primary:` target; precedence is **env override >
//!   policy.yaml `primary:` target > FAIL-CLOSED** (no throwaway-cluster default —
//!   no silent `54321`; **never 5432** unless that is the user's own database).
//! - `PGB_APPLYD_ROLE` — required exact constrained, DML-only execution role;
//!   it never falls back to the policy target's read role. It is defense-in-depth at the DB
//!   level under the application-layer §4 apply floor; running applyd as superuser
//!   is discouraged. The password is the only required secret (no literal default).
//! - `PGB_META_DSN` / `PGB_AUDIT_SIGNING_KEY` / `PGB_ANCHOR_PATH` /
//!   `PGB_ANCHOR_INTERVAL_MS` — the shared `_meta` audit chain and local
//!   Development Anchor (same as the proxy).
//! - `PGB_REHEARSAL_DSN` — an operator-provisioned rehearsal connection.
//!   Mandatory in `experimental-write`; the daemon proves it reaches a different
//!   running PostgreSQL postmaster using `pg_control_system()` plus postmaster
//!   start time. That check does not attest DBLab provenance, snapshot freshness,
//!   lifecycle governance, or isolation from external systems. Development alone
//!   may rehearse on its primary.
//!
//! Security note: the socket is the boundary, not the MCP server. The `apply` RPC
//! takes only `{proposal_id, confirm_rows, confirm_token}` — the service
//! re-derives the live request from its STORED proposal record (issue #67).

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::{Arc, Mutex};

use ed25519_dalek::VerifyingKey;
use postgres::Client;

use pgb_applyd::protocol::{
    ApplyParams, ApproveParams, AuditRecordWire, DryRunParams, ErrorCode, GetAuditParams,
    GetAuditResult, INVALID_PARAMS_CODE, INVALID_REQUEST_CODE, InspectApprovalParams,
    JSONRPC_VERSION, METHOD_NOT_FOUND_CODE, Method, ProposeParams, Request, RequestElevationParams,
    Response, RevertParams, RpcError,
};
use pgb_applyd::recovery::{PgRecoveryStore, RecoveryStore};
use pgb_applyd::{ApplyAdapters, Service, prove_isolated_rehearsal};
use pgb_audit::{
    AUDIT_SIGNING_KEY_ID, AnchorRole, AuditBoot, LocalSecretStore, SecretStore, SharedSink,
};
use pgb_cli::{ApprovalFlow, InMemoryNonceStore, RecordingWebhookSender};
use pgb_clone_orchestrator::{PgApplyConn, PgRehearsal, PgRevertConn};
use pgb_core::{Clock, NoopBarrier, SystemClock};
use pgb_policy::{CloneProvider, PolicyConfig, Posture};

type Svc = Service<RecordingWebhookSender, InMemoryNonceStore, InMemoryNonceStore>;

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

/// Resolve applyd's BYO **primary** target (SPEC §0.5) from the loaded `policy.yaml`
/// plus an environment reader. Host/port/database use env override then the typed
/// primary target; the execution role is separately and explicitly named by
/// `PGB_APPLYD_ROLE`, so a read-role label can never leak into the writer. There is NO
/// throwaway-cluster default — applyd with no resolvable host/port refuses to start
/// (no silent `54321`).
///
/// `getenv` is a closure (not a direct `std::env` read) so this is **pure and
/// unit-testable** — the component-wiring test drives it with a BYO policy + a fake
/// env and asserts it never falls back to `54321`.
fn resolve_backend_target(
    policy: &PolicyConfig,
    getenv: impl Fn(&str) -> Option<String>,
) -> Result<pgb_policy::ResolvedTarget, pgb_policy::TargetResolutionError> {
    let execution_role = getenv("PGB_APPLYD_ROLE")
        .filter(|role| !role.trim().is_empty())
        .ok_or(pgb_policy::TargetResolutionError::Missing {
            field: "applyd execution role",
            env_key: "PGB_APPLYD_ROLE",
            policy_hint: "name the exact constrained DML-only role used by applyd",
        })?;
    pgb_policy::TargetResolver {
        policy_target: policy.primary.as_ref(),
        host_override: getenv("PGB_BACKEND_HOST"),
        port_override: getenv("PGB_BACKEND_PORT"),
        db_override: getenv("PGB_BACKEND_DB"),
        role_override: Some(execution_role),
        default_database: "postgres",
        default_role: "pgb_applier",
        host_env_key: "PGB_BACKEND_HOST",
        port_env_key: "PGB_BACKEND_PORT",
        policy_hint: "policy.yaml `primary:` (the BYO primary target, SPEC §0.5)",
    }
    .resolve()
}

/// Resolve the rehearsal target from posture. Experimental writes require an
/// explicit operator-provisioned DSN and never fall back to the primary. Runtime
/// instance-separation proof happens after both connections are open; this
/// resolver does not attest DBLab provenance.
fn resolve_rehearsal_dsn(
    policy: &PolicyConfig,
    primary_dsn: &str,
    getenv: impl Fn(&str) -> Option<String>,
) -> Result<String, String> {
    match policy.posture {
        Posture::ExperimentalWrite => {
            if policy.clone.provider != CloneProvider::Dblab {
                return Err(
                    "experimental-write requires clone.provider: dblab; primary transaction rehearsal is forbidden"
                        .into(),
                );
            }
            let dsn = getenv("PGB_REHEARSAL_DSN")
                .filter(|value| !value.is_empty())
                .ok_or_else(|| {
                    "PGB_REHEARSAL_DSN is required for experimental-write (fail-closed)".to_string()
                })?;
            if dsn == primary_dsn {
                return Err(
                    "PGB_REHEARSAL_DSN is identical to the primary DSN; a separate rehearsal target is required"
                        .into(),
                );
            }
            Ok(dsn)
        }
        Posture::Development => Ok(primary_dsn.to_string()),
        Posture::ProductionRead => {
            Err("production-read does not permit a write rehearsal daemon".into())
        }
    }
}

fn validate_pg_transport(
    dsn: &str,
    posture: Posture,
    allow_dev_plaintext: bool,
) -> Result<(), String> {
    match pgb_pg_client::transport_kind(dsn).map_err(|e| e.to_string())? {
        pgb_pg_client::TransportKind::PlaintextTcp
            if posture != Posture::Development || !allow_dev_plaintext =>
        {
            Err("plaintext PostgreSQL TCP requires Development posture and PGB_DEV_ALLOW_PLAINTEXT_PG=true".into())
        }
        _ => Ok(()),
    }
}

/// A required secret/config with no default literal (fail-closed).
fn env_secret(key: &str) -> Result<String, Box<dyn std::error::Error>> {
    let v = std::env::var(key)
        .map_err(|_| format!("{key} is required and has no default (fail-closed)"))?;
    if v.is_empty() {
        return Err(format!("{key} is set but empty; refusing to start").into());
    }
    Ok(v)
}

/// Parse a hex-encoded 32-byte Ed25519 verifying key.
fn parse_pubkey(hex_str: &str) -> Result<VerifyingKey, Box<dyn std::error::Error>> {
    let bytes = hex::decode(hex_str.trim())
        .map_err(|e| format!("PGB_APPROVER_PUBKEY is not valid hex: {e}"))?;
    let arr: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| "PGB_APPROVER_PUBKEY must be 32 bytes (64 hex chars)")?;
    VerifyingKey::from_bytes(&arr).map_err(|e| format!("invalid Ed25519 public key: {e}").into())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let socket_path = env_or("PGB_APPLYD_SOCKET", "/tmp/pgb-applyd/applyd.sock");

    // Policy (clone.provider + pitr bridged onto the apply).
    let policy_path = std::env::var("PGB_POLICY_PATH").map_err(|_| {
        "PGB_POLICY_PATH is required; applyd never falls back to the Development example policy"
    })?;
    let policy = PolicyConfig::load_from_yaml(&std::fs::read_to_string(&policy_path)?)?;
    if !policy.posture.permits_write_tools() {
        return Err(
            "pgb-applyd is disabled by production-read posture; run only the read proxy/MCP".into(),
        );
    }
    let allow_dev_plaintext = policy.posture == Posture::Development
        && std::env::var("PGB_DEV_ALLOW_PLAINTEXT_PG")
            .ok()
            .is_some_and(|value| value.eq_ignore_ascii_case("true"));

    // The apply-time trust root (the approver's verifying key).
    let verifying_key = parse_pubkey(&env_secret("PGB_APPROVER_PUBKEY")?)?;

    // The shared `_meta` audit chain and local Development Anchor (mirror the
    // proxy boot sequence). The file/HMAC anchor is deletable and can be
    // re-baselined; it is not a Production Anchor Adapter.
    let meta_dsn = env_secret("PGB_META_DSN")?;
    validate_pg_transport(&meta_dsn, policy.posture, allow_dev_plaintext)?;
    let signing_key = env_secret("PGB_AUDIT_SIGNING_KEY")?;
    let anchor_interval_ms: u64 = env_or("PGB_ANCHOR_INTERVAL_MS", "60000").parse()?;
    let anchor_path = env_secret("PGB_ANCHOR_PATH")?;

    // S5 #76 item 3: applyd defaults to the VERIFY-ONLY anchor role over the ONE
    // shared chain — the proxy OWNS the anchor file + signing key and is the sole
    // anchorer. applyd verifies the persisted chain against the owner's durable
    // anchored head on boot (fail-closed on a mismatch) but never anchors, so there
    // is exactly one anchorer over the shared chain (no two-anchorer race).
    let anchor_role = AnchorRole::parse(
        std::env::var("PGB_ANCHOR_ROLE").ok().as_deref(),
        AnchorRole::Verify,
    )
    .map_err(|e| format!("{e} (fail-closed)"))?;

    let mut store = LocalSecretStore::new();
    store.put(AUDIT_SIGNING_KEY_ID, signing_key.as_bytes())?;
    let mut boot =
        AuditBoot::connect_with_anchor(&meta_dsn, &store, anchor_interval_ms, &anchor_path)
            .map_err(|e| format!("audit _meta boot failed (fail-closed): {e}"))?;
    let clock = SystemClock::new();
    boot.boot(anchor_role, clock.monotonic_millis())
        .map_err(|e| format!("audit startup verification failed — refusing to start: {e}"))?;
    eprintln!(
        "pgb-applyd: audit `_meta` chain verified on startup (anchor role: {anchor_role:?}, \
         local Development Anchor {anchor_path})"
    );
    let sink = SharedSink::from_arc(boot.sink_arc());

    // The resident PG18 apply Client connects to the primary as the CONSTRAINED,
    // DML-ONLY applier role `pgb_applier` (S5 #77; never 5432). This is NOT the WALL
    // role: the WALL role (`pgb_agent`) is read-only and CANNOT write, so it can never
    // carry the apply path. The deterministic floor on the write is the application-layer
    // §4 guard set (`guarded_apply_with_grant`: WALL classify, cap/predicate gate,
    // pre-image capture, reconciliation). `pgb_applier` is DEFENSE-IN-DEPTH at the DB
    // level: it has DML only (SELECT/INSERT/UPDATE/DELETE on the application tables) and
    // CANNOT DDL (NOSUPERUSER, no CREATE on the schema, owns no objects), so a bug in the
    // apply path cannot do arbitrary DDL. (Running applyd as the Postgres SUPERUSER — the
    // pre-#77 workaround for `pgb_agent` being read-only — is what this default avoids.)
    // BYO primary target (SPEC §0.5): env override > policy.yaml `primary:` target >
    // FAIL-CLOSED. The applier role default is `pgb_applier` (S5 #77). No
    // throwaway-cluster default — no silent `54321`.
    let backend_target = resolve_backend_target(&policy, |k| std::env::var(k).ok())?;
    let mut backend_dsn = format!(
        "{} password={}",
        backend_target.to_credential_less_dsn(),
        env_secret("PGB_BACKEND_PASSWORD")?,
    );
    if allow_dev_plaintext {
        backend_dsn.push_str(" sslmode=disable");
    }
    validate_pg_transport(&backend_dsn, policy.posture, allow_dev_plaintext)?;
    let mut apply_client = pgb_pg_client::connect(&backend_dsn)
        .map_err(|e| format!("apply backend connect failed: {e}"))?;
    let rehearsal_dsn = resolve_rehearsal_dsn(&policy, &backend_dsn, |key| std::env::var(key).ok())
        .map_err(|e| format!("rehearsal configuration refused: {e}"))?;
    validate_pg_transport(&rehearsal_dsn, policy.posture, allow_dev_plaintext)?;
    let mut read_client = pgb_pg_client::connect(&rehearsal_dsn)
        .map_err(|e| format!("rehearsal backend connect failed: {e}"))?;
    if policy.posture == Posture::ExperimentalWrite {
        prove_isolated_rehearsal(&mut apply_client, &mut read_client)?;
    }
    let recovery_client = pgb_pg_client::connect(&meta_dsn)
        .map_err(|e| format!("recovery repository connect failed: {e}"))?;

    // Experimental Write service state machine.
    let flow = ApprovalFlow::new(
        sink.clone(),
        RecordingWebhookSender::new(),
        verifying_key,
        InMemoryNonceStore::new(),
    );
    let service = Service::new(
        flow,
        sink,
        InMemoryNonceStore::new(),
        verifying_key,
        policy,
        backend_target.role.clone(),
    );

    // Bind the Unix socket (dir 0700, socket 0600 — owner-only, NOT agent-reachable).
    let listener = bind_socket(&socket_path)?;
    eprintln!(
        "pgb-applyd: listening on unix:{socket_path} (write-path daemon; reads go through the proxy)"
    );

    // The shared state behind ONE mutex: the service (proposals/grants/nonces/
    // audit) + the two resident PG18 connections. A thread per connection serves
    // requests, taking the lock only for the duration of a single dispatch. This
    // keeps the WRITE path serialized (one apply txn at a time, under the lock)
    // while still letting a SEPARATE operator-approve connection be served
    // concurrently with an idle agent connection — without that, an idle agent
    // socket would block the accept loop and the operator could never approve.
    let shared = Arc::new(Mutex::new(SharedState {
        service,
        backends: Backends {
            apply_client,
            read_client,
            recovery_client,
        },
    }));

    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                let shared = shared.clone();
                std::thread::spawn(move || {
                    if let Err(e) = serve_connection(s, &shared) {
                        eprintln!("pgb-applyd: connection ended: {e}");
                    }
                });
            }
            Err(e) => eprintln!("pgb-applyd: accept failed: {e}"),
        }
    }
    Ok(())
}

/// The two resident PG18 connections (apply + rehearsal). Kept separate so the
/// rehearsal's rolled-back txn never shares the apply's committing txn.
struct Backends {
    apply_client: Client,
    read_client: Client,
    recovery_client: Client,
}

/// All applyd state behind one mutex: the service + the resident DB connections.
struct SharedState {
    service: Svc,
    backends: Backends,
}

/// Create a missing socket parent at `0700`, or require an existing parent to
/// already be private. Existing directory permissions are never changed: a
/// caller-supplied path must not let applyd chmod `/tmp`, a home directory, or
/// any other unrelated location. Then remove a stale socket, bind, and chmod the
/// new socket `0600`.
fn bind_socket(path: &str) -> Result<UnixListener, Box<dyn std::error::Error>> {
    let p = Path::new(path);
    if !p.is_absolute() {
        return Err("PGB_APPLYD_SOCKET must be an absolute path".into());
    }
    let dir = p
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or("PGB_APPLYD_SOCKET must have a private parent directory")?;
    if !dir.exists() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    let dir_meta = fs::symlink_metadata(dir)?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err(format!(
            "applyd socket parent {} must be a real directory, not a symlink",
            dir.display()
        )
        .into());
    }
    let mode = dir_meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(format!(
            "applyd socket parent {} has mode {mode:04o}; require no group/other access (0700 or stricter)",
            dir.display()
        )
        .into());
    }
    // Remove a stale socket from a prior run (fail-closed: refuse a non-socket).
    if p.exists() {
        let meta = fs::symlink_metadata(p)?;
        if meta.file_type().is_socket() {
            fs::remove_file(p)?;
        } else {
            return Err(format!("{path} exists and is not a socket; refusing to bind").into());
        }
    }
    let listener = UnixListener::bind(p)?;
    fs::set_permissions(p, fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Serve one connection: read line-delimited JSON-RPC requests, dispatch each
/// (taking the shared lock per request, so a concurrent connection can interleave),
/// write one response line per request.
fn serve_connection(
    stream: UnixStream,
    shared: &Arc<Mutex<SharedState>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let write_half = stream.try_clone()?;
    let reader = BufReader::new(stream);
    let mut writer = write_half;
    for line in reader.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let response = {
            let mut guard = shared.lock().unwrap_or_else(|poison| poison.into_inner());
            let st = &mut *guard;
            dispatch_line(&line, &mut st.service, &mut st.backends)
        };
        let mut out = serde_json::to_string(&response)?;
        out.push('\n');
        writer.write_all(out.as_bytes())?;
        writer.flush()?;
    }
    Ok(())
}

/// Parse one JSON-RPC line, dispatch it onto the service, return the response.
fn dispatch_line(line: &str, service: &mut Svc, backends: &mut Backends) -> Response {
    let clock = SystemClock::new();
    let svc = service;
    let req: Request = match serde_json::from_str(line) {
        Ok(r) => r,
        Err(e) => {
            let error = RpcError {
                code: INVALID_REQUEST_CODE,
                message: format!("malformed JSON-RPC line: {e}"),
                data: pgb_applyd::protocol::BlockData {
                    code: "INVALID_REQUEST".into(),
                    remedy: "send one JSON-RPC 2.0 object per line".into(),
                    retryable: false,
                },
            };
            return Response::err(
                serde_json::Value::Null,
                audit_or_replace(
                    svc,
                    "INVALID JSON-RPC",
                    "malformed-line",
                    None,
                    error,
                    &clock,
                ),
            );
        }
    };
    let id = req.id.clone();
    if req.jsonrpc != JSONRPC_VERSION {
        let error = RpcError {
            code: INVALID_REQUEST_CODE,
            message: format!("expected jsonrpc \"2.0\", got {:?}", req.jsonrpc),
            data: pgb_applyd::protocol::BlockData {
                code: "INVALID_REQUEST".into(),
                remedy: "set jsonrpc to \"2.0\"".into(),
                retryable: false,
            },
        };
        return Response::err(
            id,
            audit_or_replace(svc, "INVALID JSON-RPC", &req.method, None, error, &clock),
        );
    }
    let Some(method) = Method::parse(&req.method) else {
        let error = RpcError {
            code: METHOD_NOT_FOUND_CODE,
            message: format!("no such method: {}", req.method),
            data: pgb_applyd::protocol::BlockData {
                code: "METHOD_NOT_FOUND".into(),
                remedy: "call propose/dry_run/request_elevation/inspect_approval/approve/apply/revert/get_audit".into(),
                retryable: false,
            },
        };
        return Response::err(
            id,
            audit_or_replace(svc, "UNKNOWN METHOD", &req.method, None, error, &clock),
        );
    };

    macro_rules! params {
        ($t:ty) => {
            match serde_json::from_value::<$t>(req.params.clone()) {
                Ok(p) => p,
                Err(e) => {
                    let response = invalid_params(id.clone(), e);
                    let error = response
                        .error
                        .expect("invalid params always carries an error");
                    return Response::err(
                        id,
                        audit_or_replace(svc, "INVALID PARAMS", &req.method, None, error, &clock),
                    );
                }
            }
        };
    }

    match method {
        Method::Propose => {
            let p = params!(ProposeParams);
            to_response(
                id,
                svc.propose(&p.sql, p.expected_rows, &p.role, &p.session_id, &clock),
            )
        }
        Method::DryRun => {
            let p = params!(DryRunParams);
            // Every write-capable served path enforces the certified predicate
            // envelope before the candidate can execute on the operator-supplied
            // rehearsal target.
            let mut rehearsal =
                PgRehearsal::new(&mut backends.read_client, &clock).with_self_determined_gate(true);
            let result = svc
                .dry_run(&p.proposal_id, &mut rehearsal, &clock)
                .map_err(|error| {
                    audit_or_replace(svc, "DRY RUN PROPOSAL", &p.proposal_id, None, error, &clock)
                });
            to_response(id, result)
        }
        Method::RequestElevation => {
            let p = params!(RequestElevationParams);
            let result = svc
                .request_elevation(&p.proposal_id, &p.reason, &clock)
                .map_err(|error| {
                    audit_or_replace(
                        svc,
                        "REQUEST ELEVATION",
                        &p.proposal_id,
                        None,
                        error,
                        &clock,
                    )
                });
            to_response(id, result)
        }
        Method::InspectApproval => {
            let p = params!(InspectApprovalParams);
            let result = svc
                .inspect_approval(
                    &p.request_id,
                    &p.approver_id,
                    &p.nonce,
                    p.grant_ttl_millis,
                    &clock,
                )
                .map_err(|error| {
                    audit_or_replace(
                        svc,
                        "INSPECT APPROVAL",
                        &p.request_id,
                        Some(&p.approver_id),
                        error,
                        &clock,
                    )
                });
            to_response(id, result)
        }
        Method::Approve => {
            let p = params!(ApproveParams);
            let result = svc
                .approve_signed(
                    &p.request_id,
                    &p.approver_id,
                    p.binding,
                    &p.signature_hex,
                    &p.confirmation_evidence,
                    &clock,
                )
                .map_err(|error| {
                    audit_or_replace(
                        svc,
                        "APPROVE REQUEST",
                        &p.request_id,
                        Some(&p.approver_id),
                        error,
                        &clock,
                    )
                });
            to_response(id, result)
        }
        Method::Apply => {
            let p = params!(ApplyParams);
            // Re-derive the forward SQL + predicate from the STORED proposal so the
            // conn applies exactly what was proposed (issue #67). The service owns
            // the statement; the conn needs the forward SQL + WHERE for the
            // recompute/pre-image. We fetch them from the service's record.
            let Some((forward_sql, where_sql)) = svc.apply_sql_for(&p.proposal_id, &clock) else {
                let error = ErrorCode::ProposalNotFound
                    .error("no live proposal with that id (unknown or TTL-expired)");
                return to_response::<pgb_applyd::protocol::ApplyResult>(
                    id,
                    Err(audit_or_replace(
                        svc,
                        "APPLY PROPOSAL",
                        &p.proposal_id,
                        None,
                        error,
                        &clock,
                    )),
                );
            };
            let mut recovery = PgRecoveryStore::new(&mut backends.recovery_client);
            if let Err(e) = recovery.ensure_no_ambiguous() {
                let error = ErrorCode::RecoveryFailed.error(e.to_string());
                return to_response::<pgb_applyd::protocol::ApplyResult>(
                    id,
                    Err(audit_or_replace(
                        svc,
                        "APPLY PROPOSAL",
                        &p.proposal_id,
                        None,
                        error,
                        &clock,
                    )),
                );
            }
            let mut conn = PgApplyConn::new(&mut backends.apply_client, &forward_sql, &where_sql);
            to_response(
                id,
                svc.apply(
                    &p.proposal_id,
                    p.confirm_rows,
                    p.confirm_token.as_deref(),
                    ApplyAdapters::new(&mut conn, &mut recovery, &NoopBarrier::new(), &clock),
                ),
            )
        }
        Method::Revert => {
            let p = params!(RevertParams);
            let approval = match svc.authorize_revert(
                &p.recovery_id,
                &p.approver_id,
                &p.nonce,
                p.expiry_unix_millis,
                &p.signature_hex,
                &clock,
            ) {
                Ok(approval) => approval,
                Err(error) => {
                    return Response::err(
                        id,
                        audit_or_replace(
                            svc,
                            "REVERT RECOVERY",
                            &p.recovery_id,
                            Some(&p.approver_id),
                            error,
                            &clock,
                        ),
                    );
                }
            };
            let mut recovery = PgRecoveryStore::new(&mut backends.recovery_client);
            let mut conn = PgRevertConn::new(&mut backends.apply_client);
            to_response(
                id,
                svc.execute_revert(&approval, &mut recovery, &mut conn, &clock),
            )
        }
        Method::GetAudit => {
            let p = params!(GetAuditParams);
            let limit = p.limit.unwrap_or(50).min(1000) as usize;
            let records = match svc.audit_records(limit) {
                Ok(records) => records,
                Err(error) => {
                    return Response::err(
                        id,
                        ErrorCode::AuditFailed.error(format!(
                            "authoritative audit chain could not be read: {error}"
                        )),
                    );
                }
            }
            .into_iter()
            .map(|r| AuditRecordWire {
                seq: r.payload.seq,
                decision: format!("{:?}", r.payload.decision).to_uppercase(),
                reason_code: r.payload.reason_code,
            })
            .collect();
            Response::ok(
                id,
                serde_json::to_value(GetAuditResult { records }).unwrap_or(serde_json::Value::Null),
            )
        }
    }
}

/// Build the success/error response from a service result.
fn audit_or_replace(
    service: &mut Svc,
    action: &str,
    reference: &str,
    principal_id: Option<&str>,
    error: RpcError,
    clock: &dyn Clock,
) -> RpcError {
    match service.audit_boundary_refusal(action, reference, principal_id, &error, clock) {
        Ok(()) => error,
        Err(audit_error) => audit_error,
    }
}

fn to_response<T: serde::Serialize>(
    id: serde_json::Value,
    result: Result<T, RpcError>,
) -> Response {
    match result {
        Ok(v) => Response::ok(
            id,
            serde_json::to_value(v).unwrap_or(serde_json::Value::Null),
        ),
        Err(e) => Response::err(id, e),
    }
}

fn invalid_params(id: serde_json::Value, e: serde_json::Error) -> Response {
    Response::err(
        id,
        RpcError {
            code: INVALID_PARAMS_CODE,
            message: format!("invalid params: {e}"),
            data: pgb_applyd::protocol::BlockData {
                code: "INVALID_PARAMS".into(),
                remedy: "send the method's required params object".into(),
                retryable: false,
            },
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn socket_scratch(tag: &str) -> std::path::PathBuf {
        use std::time::{SystemTime, UNIX_EPOCH};

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        // Unix-domain socket paths are short (104 bytes on macOS), so keep the
        // scratch parent under /tmp with a compact unique basename.
        std::path::PathBuf::from("/tmp").join(format!(
            "pga-{tag}-{}-{:x}",
            std::process::id(),
            nonce as u64
        ))
    }

    #[test]
    fn socket_parent_must_already_be_private_and_is_never_chmodded() {
        let dir = socket_scratch("permissive");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        let socket = dir.join("applyd.sock");

        let error = bind_socket(socket.to_str().unwrap()).unwrap_err();
        assert!(error.to_string().contains("no group/other access"));
        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o755,
            "applyd must not chmod a caller-selected existing directory"
        );
        fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn socket_parent_and_socket_are_owner_only() {
        let dir = socket_scratch("private");
        let socket = dir.join("applyd.sock");
        let listener = bind_socket(socket.to_str().unwrap()).unwrap();

        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&socket).unwrap().permissions().mode() & 0o777,
            0o600
        );
        drop(listener);
        fs::remove_file(&socket).unwrap();
        fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn socket_path_refuses_relative_or_symlinked_parent() {
        assert!(bind_socket("relative/applyd.sock").is_err());

        let real = socket_scratch("real");
        let link = socket_scratch("link");
        fs::create_dir(&real).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let error = bind_socket(link.join("applyd.sock").to_str().unwrap()).unwrap_err();
        assert!(error.to_string().contains("not a symlink"));
        fs::remove_file(&link).unwrap();
        fs::remove_dir(&real).unwrap();
    }

    /// A minimal valid `policy.yaml` carrying a BYO `primary:` target.
    fn byo_policy() -> PolicyConfig {
        let yaml = r#"
version: 1
roles:
  app:
    autonomy: L1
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
        PolicyConfig::load_from_yaml(yaml).unwrap()
    }

    fn fake_env<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |k: &str| {
            pairs
                .iter()
                .find(|(key, _)| *key == k)
                .map(|(_, v)| v.to_string())
        }
    }

    /// HEADLINE (RED #2, applyd): with only an explicit execution role, applyd resolves its
    /// backend target from the BYO `policy.yaml` `primary:` target — NOT the
    /// removed `54321` default while never reusing the policy's read role.
    #[test]
    fn resolves_backend_from_byo_policy_target_not_54321() {
        let policy = byo_policy();
        let target =
            resolve_backend_target(&policy, fake_env(&[("PGB_APPLYD_ROLE", "pgb_applier")]))
                .unwrap();
        assert_eq!(target.host, "byo.db.internal");
        assert_eq!(target.port, 6543);
        assert_eq!(target.database, "appdb");
        assert_eq!(target.role, "pgb_applier");
        assert_ne!(
            target.port, 54321,
            "must NOT fall back to the throwaway 54321"
        );
        // The credential-less DSN carries no literal password.
        let dsn = target.to_credential_less_dsn();
        assert!(!dsn.contains("password"), "{dsn}");
    }

    /// A write daemon must explicitly identify its execution role; a read-role
    /// label in the primary target is never silently accepted.
    #[test]
    fn applier_role_is_explicit_and_separate() {
        let yaml = r#"
version: 1
roles:
  app:
    autonomy: L1
    budget:
      max_bytes: 1000
      max_rows: 100
      per_window: { window_secs: 60, max_bytes: 10000, max_rows: 1000 }
"#;
        let policy = PolicyConfig::load_from_yaml(yaml).unwrap();
        let error = resolve_backend_target(
            &policy,
            fake_env(&[("PGB_BACKEND_HOST", "h"), ("PGB_BACKEND_PORT", "6000")]),
        )
        .unwrap_err();
        assert_eq!(error.field(), "applyd execution role");
    }

    /// The env override wins over the policy target (the existing ITs / up.sh path).
    #[test]
    fn env_override_wins_over_policy_target() {
        let policy = byo_policy();
        let target = resolve_backend_target(
            &policy,
            fake_env(&[
                ("PGB_BACKEND_HOST", "127.0.0.1"),
                ("PGB_BACKEND_PORT", "54399"),
                ("PGB_APPLYD_ROLE", "pgb_applier"),
            ]),
        )
        .unwrap();
        assert_eq!(target.host, "127.0.0.1");
        assert_eq!(target.port, 54399);
        assert_eq!(target.role, "pgb_applier");
    }

    /// FAIL-CLOSED: with NO policy primary target AND no env override, resolution
    /// errors — applyd refuses to start rather than silently default to 54321.
    #[test]
    fn fails_closed_with_no_policy_target_and_no_env() {
        let yaml = r#"
version: 1
roles:
  app:
    autonomy: L1
    budget:
      max_bytes: 1000
      max_rows: 100
      per_window: { window_secs: 60, max_bytes: 10000, max_rows: 1000 }
"#;
        let policy = PolicyConfig::load_from_yaml(yaml).unwrap();
        let err = resolve_backend_target(&policy, fake_env(&[("PGB_APPLYD_ROLE", "pgb_applier")]))
            .unwrap_err();
        assert_eq!(err.field(), "host");
        assert!(!err.to_string().contains("54321"));
    }

    #[test]
    fn experimental_write_requires_a_distinct_dblab_rehearsal_target() {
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
clone: { provider: dblab }
"#;
        let policy = PolicyConfig::load_from_yaml(yaml).unwrap();
        assert!(resolve_rehearsal_dsn(&policy, "primary", fake_env(&[])).is_err());
        assert!(
            resolve_rehearsal_dsn(
                &policy,
                "primary",
                fake_env(&[("PGB_REHEARSAL_DSN", "primary")]),
            )
            .is_err()
        );
        assert_eq!(
            resolve_rehearsal_dsn(
                &policy,
                "primary",
                fake_env(&[("PGB_REHEARSAL_DSN", "isolated-clone")]),
            )
            .unwrap(),
            "isolated-clone"
        );

        let no_provider = PolicyConfig::load_from_yaml(&yaml.replace("dblab", "none")).unwrap();
        assert!(
            resolve_rehearsal_dsn(
                &no_provider,
                "primary",
                fake_env(&[("PGB_REHEARSAL_DSN", "isolated-clone")]),
            )
            .unwrap_err()
            .contains("requires clone.provider: dblab")
        );
    }

    #[test]
    fn development_rehearsal_is_the_only_primary_fallback() {
        let yaml = r#"
version: 1
posture: development
roles:
  app:
    autonomy: L1
    budget:
      max_bytes: 1000
      max_rows: 100
      per_window: { window_secs: 60, max_bytes: 10000, max_rows: 1000 }
"#;
        let policy = PolicyConfig::load_from_yaml(yaml).unwrap();
        assert_eq!(
            resolve_rehearsal_dsn(&policy, "primary", fake_env(&[])).unwrap(),
            "primary"
        );
    }
}
