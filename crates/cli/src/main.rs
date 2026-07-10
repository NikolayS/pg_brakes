//! pg_brakes CLI binary (`pgb-cli`) — the MVP approval surface (SPEC §14).
//!
//! Subcommands:
//! - `pgb-cli approve <request-id> <approver-id>` — a human retrieves and
//!   inspects the daemon's complete canonical proposal, explicitly confirms it,
//!   signs the §14.3 binding locally, and submits only signed grant evidence.
//!   The private seed never crosses the applyd socket. Automation must supply an
//!   explicit `--non-interactive-evidence <change-id>` instead of bypassing the
//!   confirmation implicitly.
//! - `pgb-cli demo` — runs the full request → approve → verify-at-apply flow
//!   in-process against an in-memory store + audit chain, printing each step.
//!   This is a runnable smoke of the §14 mechanism (no DB, no network).
//! - `pgb-cli keygen` — generate a throwaway Ed25519 approver keypair and print
//!   two hex lines to stdout: line 1 = the 32-byte signing-key **seed**, line 2 =
//!   the 32-byte **verifying key** (pubkey). This is the Rust-native replacement
//!   for the keypair generation `deploy/up.sh` previously shelled out to: the seed
//!   feeds `SigningKey::from_bytes` and the pubkey feeds applyd's
//!   `PGB_APPROVER_PUBKEY` (`VerifyingKey::from_bytes`) — byte-identical to the
//!   old `last-32-bytes-of-the-PKCS8-DER` derivation, so existing keys still work.
//!
//! The cryptography is entirely `pgb_policy`'s grant token (reused, not
//! reimplemented); this binary is glue + UX.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::process::ExitCode;

use ed25519_dalek::{Signer, SigningKey};
use rand_core::{OsRng, RngCore};

use pgb_audit::{AUDIT_SIGNING_KEY_ID, AuditBoot, LocalSecretStore, SecretStore, Sink};
use pgb_cli::doctor::{
    CheckResult, CheckStatus, DoctorReport, EffectiveRelationPrivileges, HbaRule,
    McpReaderCapabilities, RoleAttrs, check_agent_hardening, check_applier_dml, check_hba_boundary,
    check_mcp_meta_reader, check_read_semantics, check_runtime_role,
};
use pgb_cli::{
    ApprovalFlow, InMemoryNonceStore, Principal, Proposal, RecordingWebhookSender, RequestId,
    verify_meta_chain,
};
use pgb_core::{Clock, SystemClock, inverse::Operation};
use pgb_policy::{
    GrantBinding, GrantToken, PolicyConfig, Posture, ResolvedTarget, TargetResolver,
    revert_approval_message,
};
use postgres::Client;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("approve") => match (args.get(2), args.get(3)) {
            (Some(request_id), Some(approver_id)) => {
                let evidence = match parse_approve_evidence(&args[4..]) {
                    Ok(evidence) => evidence,
                    Err(error) => {
                        eprintln!("{error}");
                        return ExitCode::from(2);
                    }
                };
                match run_operator_approve(request_id, approver_id, evidence) {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(error) => {
                        eprintln!("pgb-cli approve failed: {error}");
                        ExitCode::from(1)
                    }
                }
            }
            _ => {
                eprintln!(
                    "usage: pgb-cli approve <request-id> <approver-id> \
                     [--non-interactive-evidence <change-id>]"
                );
                ExitCode::from(2)
            }
        },
        Some("revert") => match (args.get(2), args.get(3)) {
            (Some(recovery_id), Some(approver_id)) => {
                match run_operator_revert(recovery_id, approver_id) {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(error) => {
                        eprintln!("pgb-cli revert failed: {error}");
                        ExitCode::from(1)
                    }
                }
            }
            _ => {
                eprintln!("usage: pgb-cli revert <recovery-id> <approver-id>");
                ExitCode::from(2)
            }
        },
        Some("demo") => match run_demo() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("pgb-cli demo failed: {e}");
                ExitCode::from(1)
            }
        },
        Some("verify") => match run_verify() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("pgb-cli verify FAILED (fail-closed): {e}");
                ExitCode::from(1)
            }
        },
        Some("keygen") => {
            run_keygen();
            ExitCode::SUCCESS
        }
        Some("doctor") => match run_doctor() {
            // Fail-closed: zero ONLY when every load-bearing check passed.
            Ok(true) => ExitCode::SUCCESS,
            Ok(false) => ExitCode::from(1),
            Err(e) => {
                eprintln!("pgb-cli doctor: preflight could not run (fail-closed): {e}");
                ExitCode::from(1)
            }
        },
        _ => {
            println!(
                "pgb-cli — pg_brakes approval CLI (SPEC §14 MVP).\n\
                 usage:\n  \
                 pgb-cli approve <request-id> <approver-id> [--non-interactive-evidence <change-id>]\n  \
                                                inspect, confirm, and locally sign a proposal-bound grant\n  \
                 pgb-cli revert <recovery-id> <approver-id>\n  \
                                                sign + execute a durable operator revert\n  \
                 pgb-cli demo                   run request -> approve -> verify-at-apply\n  \
                 pgb-cli verify                 load + verify the shared `_meta` chain + anchored head\n  \
                 pgb-cli doctor                 BYO preflight: reachability + WALL hardening + applier DML-only\n  \
                 \x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20+ pg_hba boundary + _meta chain (fail-closed; non-zero on any failure)\n  \
                 pgb-cli keygen                 print a fresh Ed25519 approver keypair (seed hex, then pubkey hex)\n\
                 \n\
                 Set PGB_META_DSN (audit-writer DSN) + PGB_AUDIT_SIGNING_KEY to run the demo\n\
                 against the SHARED, persistent, anchored `_meta` chain (the one the proxy\n\
                 also writes); otherwise the demo runs in-process on an in-memory chain.\n\
                 `verify` needs PGB_META_DSN + PGB_AUDIT_SIGNING_KEY + PGB_ANCHOR_PATH.\n\
                 `revert` needs PGB_APPLYD_SOCKET + PGB_APPROVER_SEED_HEX; only the\n\
                 signed, expiring, single-use approval is sent to applyd.\n\
                 `doctor` reads PGB_POLICY_PATH (the BYO DSN targets) + PGB_DOCTOR_PASSWORD\n\
                 (the primary connect secret); env PGB_BACKEND_* override the policy target.\n\
                 Outside Development it requires PGB_META_DSN, PGB_AUDIT_SIGNING_KEY,\n\
                 PGB_ANCHOR_PATH, and the exact SELECT-only PGB_MCP_META_READER_DSN\n\
                 credential that will be given to MCP."
            );
            ExitCode::SUCCESS
        }
    }
}

/// Sign and execute one operator-only durable recovery attempt.
fn run_operator_revert(recovery_id: &str, approver_id: &str) -> Result<(), String> {
    let seed_hex = std::env::var("PGB_APPROVER_SEED_HEX")
        .map_err(|_| "PGB_APPROVER_SEED_HEX is required".to_string())?;
    let seed = hex::decode(seed_hex.trim()).map_err(|e| format!("bad approver seed hex: {e}"))?;
    let seed: [u8; 32] = seed
        .as_slice()
        .try_into()
        .map_err(|_| "PGB_APPROVER_SEED_HEX must encode 32 bytes".to_string())?;
    let signing_key = SigningKey::from_bytes(&seed);
    let ttl: u64 = std::env::var("PGB_REVERT_APPROVAL_TTL_MS")
        .unwrap_or_else(|_| "300000".into())
        .parse()
        .map_err(|_| "PGB_REVERT_APPROVAL_TTL_MS must be an integer".to_string())?;
    if ttl == 0 || ttl > 30 * 60 * 1_000 {
        return Err("revert approval TTL must be between 1ms and 30 minutes".into());
    }
    let clock = SystemClock::new();
    let expiry = clock.now_unix_millis().saturating_add(ttl);
    let nonce = random_nonce();
    let message = revert_approval_message(recovery_id, approver_id, &nonce, expiry);
    let signature_hex = hex::encode(signing_key.sign(&message).to_bytes());
    let request = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "revert",
        "params": {
            "recovery_id": recovery_id,
            "approver_id": approver_id,
            "nonce": nonce,
            "expiry_unix_millis": expiry,
            "signature_hex": signature_hex
        }
    });

    print_rpc_result(applyd_rpc(&request)?)
}

/// Parse the one explicit automation bypass for the interactive confirmation.
/// Supplying any other trailing argument is a usage error, not an implicit yes.
fn parse_approve_evidence(args: &[String]) -> Result<Option<&str>, String> {
    match args {
        [] => Ok(None),
        [flag, evidence] if flag == "--non-interactive-evidence" => {
            if evidence.trim().is_empty() {
                Err("--non-interactive-evidence requires a non-empty change/evidence id".into())
            } else {
                Ok(Some(evidence.as_str()))
            }
        }
        _ => Err("usage: pgb-cli approve <request-id> <approver-id> \
             [--non-interactive-evidence <change-id>]"
            .into()),
    }
}

/// Inspect, explicitly confirm, locally sign, and submit one live proposal
/// approval through the owner-only applyd socket. The private seed is consumed
/// only in this process; the wire carries the signed grant evidence alone.
fn run_operator_approve(
    request_id: &str,
    approver_id: &str,
    non_interactive_evidence: Option<&str>,
) -> Result<(), String> {
    let seed_hex = std::env::var("PGB_APPROVER_SEED_HEX")
        .map_err(|_| "PGB_APPROVER_SEED_HEX is required".to_string())?;
    let seed = hex::decode(seed_hex.trim()).map_err(|e| format!("bad approver seed hex: {e}"))?;
    let seed: [u8; 32] = seed
        .as_slice()
        .try_into()
        .map_err(|_| "PGB_APPROVER_SEED_HEX must encode 32 bytes".to_string())?;
    let signing_key = SigningKey::from_bytes(&seed);
    let ttl: u64 = std::env::var("PGB_GRANT_TTL_MS")
        .unwrap_or_else(|_| "300000".into())
        .parse()
        .map_err(|_| "PGB_GRANT_TTL_MS must be an integer".to_string())?;
    if ttl == 0 || ttl > 30 * 60 * 1_000 {
        return Err("grant TTL must be between 1ms and 30 minutes".into());
    }
    let nonce = random_nonce();
    let inspect_request = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "inspect_approval",
        "params": {
            "request_id": request_id,
            "approver_id": approver_id,
            "nonce": nonce,
            "grant_ttl_millis": ttl
        }
    });
    let inspect_response = applyd_rpc(&inspect_request)?;
    let inspection = inspect_response
        .get("result")
        .ok_or_else(|| "applyd inspection response has no result".to_string())?;
    eprintln!(
        "Approval proposal (inspect every field before signing):\n{}",
        serde_json::to_string_pretty(inspection).map_err(|e| e.to_string())?
    );
    if inspection.get("request_id").and_then(|v| v.as_str()) != Some(request_id)
        || inspection.get("approver_id").and_then(|v| v.as_str()) != Some(approver_id)
    {
        return Err("applyd inspection identity does not match this approval command".into());
    }
    let binding: GrantBinding = serde_json::from_value(
        inspection
            .get("binding")
            .cloned()
            .ok_or_else(|| "applyd inspection response has no canonical binding".to_string())?,
    )
    .map_err(|e| format!("applyd returned an invalid canonical binding: {e}"))?;
    let reported_hash = inspection
        .get("binding_hash")
        .and_then(|value| value.as_str())
        .ok_or_else(|| "applyd inspection response has no binding hash".to_string())?;
    if reported_hash != binding.binding_hash_hex() {
        return Err("applyd inspection binding hash does not match its payload".into());
    }

    let confirmation_evidence = match non_interactive_evidence {
        Some(evidence) => format!("non-interactive:{evidence}"),
        None => {
            let expected = format!("approve {request_id}");
            eprint!("Type `{expected}` to sign this exact proposal: ");
            std::io::stderr()
                .flush()
                .map_err(|e| format!("cannot flush confirmation prompt: {e}"))?;
            let mut entered = String::new();
            std::io::stdin()
                .read_line(&mut entered)
                .map_err(|e| format!("cannot read operator confirmation: {e}"))?;
            if entered.trim_end() != expected {
                return Err(
                    "operator confirmation did not match; no signature was submitted".into(),
                );
            }
            format!("interactive:{expected}")
        }
    };

    let grant = GrantToken::sign(binding, &signing_key);
    let approve_request = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "approve",
        "params": {
            "request_id": request_id,
            "approver_id": approver_id,
            "binding": grant.binding,
            "signature_hex": grant.signature_hex,
            "confirmation_evidence": confirmation_evidence
        }
    });
    print_rpc_result(applyd_rpc(&approve_request)?)
}

fn random_nonce() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn applyd_rpc(request: &serde_json::Value) -> Result<serde_json::Value, String> {
    let socket = std::env::var("PGB_APPLYD_SOCKET")
        .map_err(|_| "PGB_APPLYD_SOCKET is required".to_string())?;
    let mut stream = UnixStream::connect(&socket)
        .map_err(|e| format!("cannot connect to applyd socket `{socket}`: {e}"))?;
    writeln!(stream, "{request}").map_err(|e| format!("cannot send applyd request: {e}"))?;
    stream
        .flush()
        .map_err(|e| format!("cannot flush applyd request: {e}"))?;
    let mut response_line = String::new();
    BufReader::new(stream)
        .read_line(&mut response_line)
        .map_err(|e| format!("cannot read applyd response: {e}"))?;
    let response: serde_json::Value = serde_json::from_str(&response_line)
        .map_err(|e| format!("applyd returned invalid JSON: {e}"))?;
    if let Some(error) = response.get("error") {
        return Err(error.to_string());
    }
    Ok(response)
}

fn print_rpc_result(response: serde_json::Value) -> Result<(), String> {
    println!(
        "{}",
        serde_json::to_string_pretty(response.get("result").unwrap_or(&response))
            .map_err(|e| e.to_string())?
    );
    Ok(())
}

/// Read an env var, falling back to `default` when unset or empty.
fn env_or(key: &str, default: &str) -> String {
    match std::env::var(key) {
        Ok(v) if !v.is_empty() => v,
        _ => default.to_string(),
    }
}

/// `pgb-cli doctor` — the **fail-closed BYO preflight** (SPEC §0.5). Resolves the
/// `policy.yaml` DSN targets (env override > policy target > fail-closed), opens
/// real connections, and runs the [`pgb_cli::doctor`] checks: primary (plus the
/// required Production Read replica and `_meta`) reachable; `pgb_agent`
/// WALL-hardened; `pgb_applier` within the DML-only envelope; readable pg_hba
/// evidence; the exact MCP audit-reader credential; and the `_meta` audit chain
/// (reusing the same `crates/audit` verification the daemons boot against).
/// Missing, invalid, or visibly open HBA evidence is blocking outside Development;
/// external firewall, egress-identity, and process-isolation evidence remains an
/// operator responsibility.
///
/// Returns `Ok(true)` iff every load-bearing check passed; `Ok(false)` on a failed
/// check (the report is printed either way); `Err` if the preflight itself could
/// not run (an unresolvable target / unreachable primary — also fail-closed).
///
/// Environment:
///   * `PGB_POLICY_PATH`     — the `policy.yaml` carrying the BYO DSN targets.
///   * `PGB_BACKEND_HOST/PORT/DB/ROLE` — overrides over the policy `primary:`
///     target (precedence env > policy > fail-closed; the `ROLE` is the connect
///     role, default `pgb_agent`'s hardening is checked regardless).
///   * `PGB_DOCTOR_PASSWORD` — the password the doctor connects to the primary with
///     (a privileged role that can read the catalogs; the policy file never carries
///     a literal password — SPEC §0.5).
///   * `PGB_AGENT_ROLE` / `PGB_APPLIER_ROLE` — the role names whose hardening is
///     checked (default `pgb_agent` / `pgb_applier`).
///   * `PGB_APP_SCHEMA`      — the application schema the applier's CREATE privilege
///     is checked on (default `public`).
///   * `PGB_META_DSN` (or policy `audit.target`) /
///     `PGB_AUDIT_SIGNING_KEY` / `PGB_ANCHOR_PATH` — audit verification evidence.
///     Missing evidence is blocking outside explicit `development` posture.
///   * `PGB_MCP_META_READER_DSN` — the exact SELECT-only `_meta` credential given
///     to MCP. Doctor proves that credential can read only the audit tail and
///     cannot append, rewrite, own, create, escalate, or execute user code.
fn doctor_connection_dsn(
    host: &str,
    port: u16,
    database: &str,
    role: &str,
    password: &str,
    posture: Posture,
) -> Result<String, String> {
    let allow_dev_plaintext = posture == Posture::Development
        && std::env::var("PGB_DEV_ALLOW_PLAINTEXT_PG")
            .ok()
            .is_some_and(|value| value.eq_ignore_ascii_case("true"));
    let mut dsn =
        format!("host={host} port={port} dbname={database} user={role} password={password}");
    if allow_dev_plaintext {
        dsn.push_str(" sslmode=disable");
    }
    if posture.requires_verified_preflight() {
        pgb_pg_client::require_verified_or_local(&dsn).map_err(|e| e.to_string())?;
    }
    Ok(dsn)
}

fn doctor_connect(dsn: &str) -> Result<Client, String> {
    pgb_pg_client::connect(dsn).map_err(|e| e.to_string())
}

fn run_doctor() -> Result<bool, String> {
    let mut report = DoctorReport::new();

    // 1. Resolve the BYO primary target (SPEC §0.5): env override > policy.yaml
    //    `primary:` target > FAIL-CLOSED. No throwaway-cluster default.
    let policy = load_doctor_policy()?;
    let posture = policy.as_ref().map(|p| p.posture).unwrap_or_default();
    let target = resolve_doctor_target(policy.as_ref(), |k| std::env::var(k).ok())?;
    let replica_target = policy.as_ref().and_then(|p| p.replica.target.as_ref());
    let uses_replica = replica_target.is_some()
        && matches!(
            posture,
            Posture::ProductionRead | Posture::ExperimentalWrite
        );
    let runtime_read_role = if uses_replica {
        let replica = replica_target.expect("uses_replica requires a typed target");
        replica.role.clone()
    } else {
        std::env::var("PGB_PROXY_BACKEND_ROLE")
            .ok()
            .filter(|role| !role.is_empty())
            .unwrap_or_else(|| target.role.clone())
    };
    let declared_agent_role = std::env::var("PGB_AGENT_ROLE")
        .ok()
        .filter(|role| !role.is_empty());
    report.push(check_runtime_role(
        "proxy",
        declared_agent_role.as_deref(),
        &runtime_read_role,
    ));
    let agent_role = runtime_read_role;
    let declared_applier_role = std::env::var("PGB_APPLIER_ROLE")
        .ok()
        .filter(|role| !role.is_empty());
    let applier_role = std::env::var("PGB_APPLYD_ROLE")
        .ok()
        .filter(|role| !role.is_empty())
        .unwrap_or_default();
    if posture.permits_write_tools() {
        report.push(check_runtime_role(
            "applyd",
            declared_applier_role.as_deref(),
            &applier_role,
        ));
    }
    let app_schema = env_or("PGB_APP_SCHEMA", "public");

    let password = std::env::var("PGB_DOCTOR_PASSWORD").map_err(|_| {
        "PGB_DOCTOR_PASSWORD is required (the password the doctor connects to the primary with; \
         a role that can read the catalogs) — the policy file never carries a literal password"
            .to_string()
    })?;
    let doctor_role = env_or("PGB_DOCTOR_ROLE", &target.role);
    let dsn = doctor_connection_dsn(
        &target.host,
        target.port,
        &target.database,
        &doctor_role,
        &password,
        posture,
    )?;

    // 2. Reachability (fail-closed: if the primary is unreachable the preflight
    //    cannot run — a hard error, not a soft "skip").
    let mut client = doctor_connect(&dsn).map_err(|e| {
        format!(
            "primary unreachable at {}:{} as `{}` (fail-closed): {e}",
            target.host, target.port, doctor_role
        )
    })?;
    report.push(CheckResult::pass(
        "primary_reachable",
        format!(
            "connected to the primary at {}:{}/{} as `{}`",
            target.host, target.port, target.database, doctor_role
        ),
    ));

    // 3. Read-WALL hardening on the endpoint that the proxy actually selects.
    // A replica-selected role is checked below using the replica connection; do
    // not infer its state from a same-named (or absent) primary role.
    if !uses_replica {
        for c in doctor_role_checks(&mut client, &agent_role, &app_schema, true)? {
            report.push(c);
        }
    }
    // 4. `pgb_applier` is intentionally absent from the read-only production
    // posture. Only write-capable postures require and inspect it.
    if posture.permits_write_tools() && !applier_role.is_empty() {
        for c in doctor_role_checks(&mut client, &applier_role, &app_schema, false)? {
            report.push(c);
        }
    }

    // Check the HBA boundary on the endpoint that actually serves reads. With no
    // selected replica this is the primary; otherwise the replica connection
    // below supplies the evidence.
    if !uses_replica {
        report.push(doctor_hba_check(&mut client, &agent_role, posture));
        report.push(doctor_read_semantic_check(&mut client, &agent_role)?);
    }

    // 6. Optional read-replica reachability (when a typed target is configured).
    if let Some(replica) = policy.as_ref().and_then(|p| p.replica.target.as_ref()) {
        let replica_password = resolve_replica_password(|key| std::env::var(key).ok())
            .unwrap_or_else(|| password.clone());
        let rdsn = doctor_connection_dsn(
            &replica.host,
            replica.port,
            &replica.database,
            &replica.role,
            &replica_password,
            posture,
        )?;
        match doctor_connect(&rdsn) {
            Ok(mut replica_client) => {
                // The proxy authenticates and queries as `replica.role`, so the
                // WALL attributes/memberships/write grants must be attested on
                // this exact endpoint—not inferred from a same-named primary
                // role that may be stale or differently configured.
                for mut check in
                    doctor_role_checks(&mut replica_client, &replica.role, &app_schema, true)?
                {
                    check.name = format!("replica_{}", check.name);
                    check.detail = format!(
                        "read endpoint {}:{}: {}",
                        replica.host, replica.port, check.detail
                    );
                    report.push(check);
                }
                if uses_replica {
                    let replica_doctor_password = std::env::var("PGB_REPLICA_DOCTOR_PASSWORD")
                        .unwrap_or_else(|_| password.clone());
                    let hba_dsn = doctor_connection_dsn(
                        &replica.host,
                        replica.port,
                        &replica.database,
                        &doctor_role,
                        &replica_doctor_password,
                        posture,
                    )?;
                    match doctor_connect(&hba_dsn) {
                        Ok(mut hba_client) => {
                            report.push(doctor_hba_check(
                                &mut hba_client,
                                &replica.role,
                                posture,
                            ));
                        }
                        Err(error) => report.push(CheckResult::fail(
                            "replica_hba_evidence",
                            format!(
                                "could not connect to the read target as doctor role `{doctor_role}` \
                                 to establish HBA evidence: {error}"
                            ),
                        )),
                    }
                }
                match replica_client.query_one(
                    "SELECT pg_is_in_recovery(), \
                            current_setting('transaction_read_only') = 'on', \
                            current_setting('default_transaction_read_only') = 'on'",
                    &[],
                ) {
                    Ok(row)
                        if row.get::<_, bool>(0)
                            && row.get::<_, bool>(1)
                            && row.get::<_, bool>(2) =>
                    {
                        report.push(CheckResult::pass(
                            "replica_physical_read_only",
                            format!(
                                "{}:{} is in recovery with transaction_read_only=on and \
                             default_transaction_read_only=on",
                                replica.host, replica.port
                            ),
                        ));
                    }
                    Ok(row) => report.push(CheckResult::fail(
                        "replica_physical_read_only",
                        format!(
                            "configured replica is not physically read-only \
                         (pg_is_in_recovery={}, transaction_read_only={}, \
                          default_transaction_read_only={}); refusing primary-like endpoint",
                            row.get::<_, bool>(0),
                            row.get::<_, bool>(1),
                            row.get::<_, bool>(2),
                        ),
                    )),
                    Err(e) => report.push(CheckResult::fail(
                        "replica_physical_read_only",
                        format!("could not prove replica recovery/read-only state: {e}"),
                    )),
                }
                if uses_replica {
                    report.push(doctor_read_semantic_check(
                        &mut replica_client,
                        &replica.role,
                    )?);
                }
            }
            Err(e) => report.push(CheckResult::fail(
                "replica_reachable",
                format!(
                    "replica configured but unreachable at {}:{} (fail-closed): {e}",
                    replica.host, replica.port
                ),
            )),
        }
    } else if posture.requires_replica_reads() {
        report.push(CheckResult::fail(
            "replica_configured",
            "production-read posture requires a typed policy.yaml `replica.target`; primary read \
             fallback is forbidden",
        ));
    }

    // 7. The `_meta` audit chain — installed + verifying (reuse crates/audit verify).
    report.push(doctor_meta_check(policy.as_ref(), posture));
    report.push(doctor_meta_reader_check(posture));

    // Print the structured report; exit non-zero on any load-bearing failure.
    let passed = report.passed();
    println!(
        "pgb-cli doctor — BYO preflight (posture: {posture:?}, SPEC §0.5):\n{}",
        report.render()
    );
    Ok(passed)
}

/// Load the `policy.yaml` named by `PGB_POLICY_PATH` (fail-closed on a present-but-
/// unreadable/invalid file). Absent ⇒ `Ok(None)` (the target then resolves purely
/// from the `PGB_BACKEND_*` env overrides, or fails closed if those are unset too).
fn load_doctor_policy() -> Result<Option<PolicyConfig>, String> {
    match std::env::var("PGB_POLICY_PATH") {
        Err(_) => Ok(None),
        Ok(path) if path.is_empty() => Ok(None),
        Ok(path) => {
            let yaml = std::fs::read_to_string(&path)
                .map_err(|e| format!("cannot read PGB_POLICY_PATH `{path}` (fail-closed): {e}"))?;
            Ok(Some(PolicyConfig::load_from_yaml(&yaml).map_err(|e| {
                format!("invalid policy.yaml `{path}` (fail-closed): {e}")
            })?))
        }
    }
}

/// Resolve the doctor's primary target from the BYO policy + env overrides, with the
/// §0.5 precedence **env override > policy.yaml `primary:` target > FAIL-CLOSED**.
/// Pure (env reader injected) so the precedence is unit-testable without a DB.
fn resolve_doctor_target(
    policy: Option<&PolicyConfig>,
    getenv: impl Fn(&str) -> Option<String>,
) -> Result<ResolvedTarget, String> {
    TargetResolver {
        policy_target: policy.and_then(|p| p.primary.as_ref()),
        host_override: getenv("PGB_BACKEND_HOST"),
        port_override: getenv("PGB_BACKEND_PORT"),
        db_override: getenv("PGB_BACKEND_DB"),
        role_override: getenv("PGB_BACKEND_ROLE"),
        default_database: "postgres",
        default_role: "pgb_agent",
        host_env_key: "PGB_BACKEND_HOST",
        port_env_key: "PGB_BACKEND_PORT",
        policy_hint: "policy.yaml `primary:` (the BYO primary target, SPEC §0.5)",
    }
    .resolve()
    .map_err(|e| e.to_string())
}

/// Run the catalog queries for one role and feed the rows into the pure check
/// functions. `is_agent` selects the read-WALL checks (no write grant) vs. the
/// applier DML-only checks (no CREATE on the app schema).
fn doctor_role_checks(
    client: &mut Client,
    role: &str,
    _app_schema: &str,
    is_agent: bool,
) -> Result<Vec<CheckResult>, String> {
    // Role attributes (or absent ⇒ the pure fn reports the missing-role failure).
    let attr_rows = client
        .query(
            "SELECT rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls \
             FROM pg_roles WHERE rolname = $1",
            &[&role],
        )
        .map_err(|e| format!("querying pg_roles for `{role}`: {e}"))?;
    let attrs = attr_rows.first().map(|r| RoleAttrs {
        is_superuser: r.get(0),
        can_create_db: r.get(1),
        can_create_role: r.get(2),
        can_replicate: r.get(3),
        can_bypass_rls: r.get(4),
    });

    // Member-of-nothing: count predefined/other role memberships.
    let membership_count: i64 = client
        .query_one(
            "SELECT count(*)::bigint FROM pg_auth_members m \
             JOIN pg_roles a ON a.oid = m.member WHERE a.rolname = $1",
            &[&role],
        )
        .map_err(|e| format!("counting role memberships for `{role}`: {e}"))?
        .get(0);

    if is_agent {
        // Effective write privileges on USER relations (the read WALL must hold
        // none). PostgreSQL table ACLs and column ACLs are independent: a role
        // with `GRANT INSERT(col)`/`UPDATE(col)` has a real write path while
        // `has_table_privilege` remains false. Both helpers include privileges
        // inherited through PUBLIC/role membership.
        let write_grant_count: i64 = if attrs.is_some() {
            client
                .query(
                    "SELECT \
                       coalesce(has_table_privilege($1, c.oid, 'SELECT'), false), \
                       coalesce(has_table_privilege($1, c.oid, 'INSERT'), false), \
                       coalesce(has_table_privilege($1, c.oid, 'UPDATE'), false), \
                       coalesce(has_table_privilege($1, c.oid, 'DELETE'), false), \
                       coalesce(has_table_privilege($1, c.oid, 'TRUNCATE'), false), \
                       coalesce(has_table_privilege($1, c.oid, 'TRIGGER'), false), \
                       coalesce(has_any_column_privilege($1, c.oid, 'SELECT'), false), \
                       coalesce(has_any_column_privilege($1, c.oid, 'INSERT'), false), \
                       coalesce(has_any_column_privilege($1, c.oid, 'UPDATE'), false) \
                     FROM pg_class c \
                     JOIN pg_namespace n ON n.oid = c.relnamespace \
                     WHERE c.relkind IN ('r','p','f','v') \
                       AND n.nspname NOT IN ('pg_catalog','information_schema') \
                       AND n.nspname !~ '^pg_toast'",
                    &[&role],
                )
                .map_err(|e| format!("counting effective write privileges for `{role}`: {e}"))?
                .iter()
                .map(|row| EffectiveRelationPrivileges {
                    table_select: row.get(0),
                    table_insert: row.get(1),
                    table_update: row.get(2),
                    table_delete: row.get(3),
                    table_truncate: row.get(4),
                    table_trigger: row.get(5),
                    any_column_select: row.get(6),
                    any_column_insert: row.get(7),
                    any_column_update: row.get(8),
                })
                .filter(|privileges| privileges.can_write())
                .fold(0_i64, |count, _| count.saturating_add(1))
        } else {
            0
        };
        Ok(check_agent_hardening(
            role,
            attrs,
            membership_count,
            write_grant_count,
        ))
    } else {
        // Persistent DDL capability anywhere in the connected database. This
        // includes effective PUBLIC grants, ownership, database/schema CREATE,
        // and TRUNCATE—not merely one named application schema.
        let has_create: bool = client
            .query_one(
                r#"
                SELECT
                  coalesce(has_database_privilege($1, current_database(), 'CREATE'), false)
                  OR EXISTS (
                    SELECT 1 FROM pg_database d JOIN pg_roles r ON r.oid = d.datdba
                    WHERE d.datname = current_database() AND r.rolname = $1)
                  OR EXISTS (
                    SELECT 1 FROM pg_namespace n
                    WHERE (n.nspowner = (SELECT oid FROM pg_roles WHERE rolname = $1)
                        OR has_schema_privilege($1, n.oid, 'CREATE')))
                  OR EXISTS (
                    SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                    WHERE (c.relowner = (SELECT oid FROM pg_roles WHERE rolname = $1)
                        OR has_table_privilege($1, c.oid, 'TRUNCATE')
                        OR has_table_privilege($1, c.oid, 'TRIGGER')))
                  OR EXISTS (
                    SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
                    WHERE p.proowner = (SELECT oid FROM pg_roles WHERE rolname = $1))
                  OR EXISTS (
                    SELECT 1 FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace
                    WHERE t.typowner = (SELECT oid FROM pg_roles WHERE rolname = $1))
                  OR EXISTS (SELECT 1 FROM pg_collation o
                             WHERE o.collowner = (SELECT oid FROM pg_roles WHERE rolname = $1))
                  OR EXISTS (SELECT 1 FROM pg_conversion o
                             WHERE o.conowner = (SELECT oid FROM pg_roles WHERE rolname = $1))
                  OR EXISTS (SELECT 1 FROM pg_operator o
                             WHERE o.oprowner = (SELECT oid FROM pg_roles WHERE rolname = $1))
                  OR EXISTS (SELECT 1 FROM pg_opclass o
                             WHERE o.opcowner = (SELECT oid FROM pg_roles WHERE rolname = $1))
                  OR EXISTS (SELECT 1 FROM pg_opfamily o
                             WHERE o.opfowner = (SELECT oid FROM pg_roles WHERE rolname = $1))
                  OR EXISTS (SELECT 1 FROM pg_ts_config o
                             WHERE o.cfgowner = (SELECT oid FROM pg_roles WHERE rolname = $1))
                  OR EXISTS (SELECT 1 FROM pg_ts_dict o
                             WHERE o.dictowner = (SELECT oid FROM pg_roles WHERE rolname = $1))
                  OR EXISTS (SELECT 1 FROM pg_foreign_data_wrapper o
                             WHERE o.fdwowner = (SELECT oid FROM pg_roles WHERE rolname = $1))
                  OR EXISTS (SELECT 1 FROM pg_foreign_server o
                             WHERE o.srvowner = (SELECT oid FROM pg_roles WHERE rolname = $1))
                  OR EXISTS (SELECT 1 FROM pg_event_trigger o
                             WHERE o.evtowner = (SELECT oid FROM pg_roles WHERE rolname = $1))
                  OR EXISTS (SELECT 1 FROM pg_extension o
                             WHERE o.extowner = (SELECT oid FROM pg_roles WHERE rolname = $1))
                  OR EXISTS (SELECT 1 FROM pg_publication o
                             WHERE o.pubowner = (SELECT oid FROM pg_roles WHERE rolname = $1))
                  OR EXISTS (SELECT 1 FROM pg_subscription o
                             WHERE o.subowner = (SELECT oid FROM pg_roles WHERE rolname = $1))
                  OR EXISTS (SELECT 1 FROM pg_statistic_ext o
                             WHERE o.stxowner = (SELECT oid FROM pg_roles WHERE rolname = $1))
                  OR EXISTS (SELECT 1 FROM pg_language o
                             WHERE o.lanowner = (SELECT oid FROM pg_roles WHERE rolname = $1))
                  OR EXISTS (SELECT 1 FROM pg_largeobject_metadata o
                             WHERE o.lomowner = (SELECT oid FROM pg_roles WHERE rolname = $1))
                  OR EXISTS (SELECT 1 FROM pg_default_acl o
                             WHERE o.defaclrole = (SELECT oid FROM pg_roles WHERE rolname = $1))
                  OR EXISTS (SELECT 1 FROM pg_user_mapping o
                             WHERE o.umuser = (SELECT oid FROM pg_roles WHERE rolname = $1))
                  OR EXISTS (SELECT 1 FROM pg_prepared_xacts o
                             WHERE o.owner = $1)
                  OR EXISTS (SELECT 1 FROM pg_tablespace o
                             WHERE o.spcowner = (SELECT oid FROM pg_roles WHERE rolname = $1))
                  OR EXISTS (
                    SELECT 1 FROM pg_database o
                    WHERE o.datdba = (SELECT oid FROM pg_roles WHERE rolname = $1))
                "#,
                &[&role],
            )
            .map_err(|e| format!("checking persistent DDL/ownership for `{role}`: {e:?}"))?
            .get(0);
        Ok(check_applier_dml(role, attrs, membership_count, has_create))
    }
}

/// Ask PostgreSQL's own catalogs whether the runtime read role can reach any
/// user relation whose read semantics may execute user-controlled code. This is
/// the native-resolution half of the tiny syntactic read language.
fn doctor_read_semantic_check(client: &mut Client, role: &str) -> Result<CheckResult, String> {
    let rows = client
        .query(
            r#"
            SELECT format('%I.%I', n.nspname, c.relname),
                   concat_ws(',',
                     CASE WHEN c.relkind <> 'r' THEN 'not-ordinary-table' END,
                     CASE WHEN c.relpersistence <> 'p' THEN 'not-permanent' END,
                     CASE WHEN am.amname IS DISTINCT FROM 'heap' OR am.oid >= 16384
                          THEN 'custom-table-am' END,
                     CASE WHEN c.relispartition OR EXISTS (
                         SELECT 1 FROM pg_inherits i
                         WHERE i.inhrelid = c.oid OR i.inhparent = c.oid
                     ) THEN 'partition-or-inheritance' END,
                     CASE WHEN c.relrowsecurity OR c.relforcerowsecurity OR EXISTS (
                         SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid
                     ) THEN 'rls-policy' END,
                     CASE WHEN EXISTS (
                         SELECT 1 FROM pg_rewrite r
                         WHERE r.ev_class = c.oid AND r.rulename <> '_RETURN'
                     ) THEN 'rewrite-rule' END,
                     CASE WHEN EXISTS (
                         SELECT 1
                         FROM pg_attribute a
                         JOIN pg_type t ON t.oid = a.atttypid
                         JOIN pg_namespace tn ON tn.oid = t.typnamespace
                         WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
                           AND (t.oid >= 16384 OR tn.nspname <> 'pg_catalog' OR t.typtype <> 'b')
                     ) THEN 'custom-column-type' END,
                     CASE WHEN EXISTS (
                         SELECT 1 FROM pg_attribute a
                         WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
                           AND a.attgenerated <> ''
                     ) THEN 'generated-column' END,
                     CASE WHEN EXISTS (
                         SELECT 1
                         FROM pg_index i
                         JOIN pg_class ic ON ic.oid = i.indexrelid
                         JOIN pg_am iam ON iam.oid = ic.relam
                         WHERE i.indrelid = c.oid
                           AND (i.indexprs IS NOT NULL OR i.indpred IS NOT NULL
                             OR iam.oid >= 16384
                             OR EXISTS (
                               SELECT 1 FROM unnest(i.indclass) AS opclass(oid)
                               WHERE opclass.oid >= 16384
                             ))
                     ) THEN 'custom-index-semantics' END
                   ) AS reasons
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            LEFT JOIN pg_am am ON am.oid = c.relam
            WHERE c.oid >= 16384
              AND n.nspname NOT IN ('pg_catalog', 'information_schema')
              AND n.nspname !~ '^pg_toast'
              AND (has_table_privilege($1, c.oid, 'SELECT')
                OR has_any_column_privilege($1, c.oid, 'SELECT'))
              AND (c.relkind <> 'r' OR c.relpersistence <> 'p'
                OR am.amname IS DISTINCT FROM 'heap' OR am.oid >= 16384
                OR c.relispartition OR c.relrowsecurity OR c.relforcerowsecurity
                OR EXISTS (SELECT 1 FROM pg_inherits i
                           WHERE i.inhrelid = c.oid OR i.inhparent = c.oid)
                OR EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid)
                OR EXISTS (SELECT 1 FROM pg_rewrite r
                           WHERE r.ev_class = c.oid AND r.rulename <> '_RETURN')
                OR EXISTS (
                    SELECT 1 FROM pg_attribute a
                    JOIN pg_type t ON t.oid = a.atttypid
                    JOIN pg_namespace tn ON tn.oid = t.typnamespace
                    WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
                      AND (t.oid >= 16384 OR tn.nspname <> 'pg_catalog' OR t.typtype <> 'b'))
                OR EXISTS (
                    SELECT 1 FROM pg_attribute a
                    WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
                      AND a.attgenerated <> '')
                OR EXISTS (
                    SELECT 1 FROM pg_index i
                    JOIN pg_class ic ON ic.oid = i.indexrelid
                    JOIN pg_am iam ON iam.oid = ic.relam
                    WHERE i.indrelid = c.oid
                      AND (i.indexprs IS NOT NULL OR i.indpred IS NOT NULL
                        OR iam.oid >= 16384
                        OR EXISTS (SELECT 1 FROM unnest(i.indclass) AS opclass(oid)
                                   WHERE opclass.oid >= 16384))))
            ORDER BY 1
            LIMIT 50
            "#,
            &[&role],
        )
        .map_err(|e| format!("checking PostgreSQL-native read semantics for `{role}`: {e}"))?;
    let mut unsafe_objects: Vec<String> = rows
        .iter()
        .map(|row| format!("{}:{}", row.get::<_, String>(0), row.get::<_, String>(1)))
        .collect();

    let catalog_taint = client
        .query(
            r#"
            SELECT kind || ':' || identity FROM (
              SELECT 'pg_catalog-function' AS kind, p.oid::text || ':' || p.proname AS identity
              FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
              WHERE n.nspname = 'pg_catalog' AND p.oid >= 16384
              UNION ALL
              SELECT 'pg_catalog-operator', o.oid::text || ':' || o.oprname
              FROM pg_operator o JOIN pg_namespace n ON n.oid = o.oprnamespace
              WHERE n.nspname = 'pg_catalog' AND o.oid >= 16384
              UNION ALL
              SELECT 'user-created-cast', c.oid::text
              FROM pg_cast c
              WHERE c.oid >= 16384
            ) taint
            ORDER BY kind, identity
            LIMIT 50
            "#,
            &[],
        )
        .map_err(|e| format!("checking pg_catalog resolution taint: {e}"))?;
    unsafe_objects.extend(catalog_taint.iter().map(|row| row.get::<_, String>(0)));
    Ok(check_read_semantics(role, &unsafe_objects))
}

/// Prove the exact credential passed into the hostile MCP process can read the
/// audit tail but cannot append/rewrite authoritative or recovery evidence.
fn doctor_meta_reader_check(posture: Posture) -> CheckResult {
    let Some(dsn) = std::env::var("PGB_MCP_META_READER_DSN")
        .ok()
        .filter(|value| !value.trim().is_empty())
    else {
        return if posture.requires_verified_preflight() {
            CheckResult::fail(
                "mcp_meta_reader_least_privilege",
                "PGB_MCP_META_READER_DSN is required so doctor can inspect the exact credential given to MCP",
            )
        } else {
            CheckResult::advisory(
                "mcp_meta_reader_least_privilege",
                CheckStatus::Warn,
                "MCP audit-reader credential not configured",
            )
        };
    };
    if posture.requires_verified_preflight()
        && let Err(error) = pgb_pg_client::require_verified_or_local(&dsn)
    {
        return CheckResult::fail(
            "mcp_meta_reader_least_privilege",
            format!("MCP audit-reader transport is not verified: {error}"),
        );
    }
    let mut reader = match doctor_connect(&dsn) {
        Ok(client) => client,
        Err(error) => {
            return CheckResult::fail(
                "mcp_meta_reader_least_privilege",
                format!("cannot connect with the exact MCP audit-reader credential: {error}"),
            );
        }
    };
    let row = match reader.query_one(
        r#"
        SELECT current_user,
               r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication OR r.rolbypassrls,
               (SELECT count(*) FROM pg_auth_members m WHERE m.member = r.oid),
               coalesce(has_table_privilege(current_user, 'pgb_audit.audit_log', 'SELECT'), false)
                 OR coalesce(has_any_column_privilege(current_user, 'pgb_audit.audit_log', 'SELECT'), false),
               coalesce(has_table_privilege(current_user, 'pgb_audit.audit_log', 'INSERT'), false)
                 OR coalesce(has_table_privilege(current_user, 'pgb_audit.audit_log', 'UPDATE'), false)
                 OR coalesce(has_any_column_privilege(current_user, 'pgb_audit.audit_log', 'INSERT'), false)
                 OR coalesce(has_any_column_privilege(current_user, 'pgb_audit.audit_log', 'UPDATE'), false)
                 OR coalesce(has_table_privilege(current_user, 'pgb_audit.audit_log', 'DELETE'), false)
                 OR coalesce(has_table_privilege(current_user, 'pgb_audit.audit_log', 'TRUNCATE'), false)
                 OR coalesce(has_table_privilege(current_user, 'pgb_audit.audit_log', 'TRIGGER'), false)
                 OR coalesce(has_table_privilege(current_user, 'pgb_audit.audit_log', 'REFERENCES'), false)
                 OR coalesce(has_any_column_privilege(current_user, 'pgb_audit.audit_log', 'REFERENCES'), false),
               coalesce(has_table_privilege(current_user, 'pgb_audit.write_recovery', 'INSERT'), false)
                 OR coalesce(has_table_privilege(current_user, 'pgb_audit.write_recovery', 'UPDATE'), false)
                 OR coalesce(has_any_column_privilege(current_user, 'pgb_audit.write_recovery', 'INSERT'), false)
                 OR coalesce(has_any_column_privilege(current_user, 'pgb_audit.write_recovery', 'UPDATE'), false)
                 OR coalesce(has_table_privilege(current_user, 'pgb_audit.write_recovery', 'DELETE'), false)
                 OR coalesce(has_table_privilege(current_user, 'pgb_audit.write_recovery', 'TRUNCATE'), false)
                 OR coalesce(has_table_privilege(current_user, 'pgb_audit.write_recovery', 'TRIGGER'), false)
                 OR coalesce(has_table_privilege(current_user, 'pgb_audit.write_recovery', 'REFERENCES'), false)
                 OR coalesce(has_any_column_privilege(current_user, 'pgb_audit.write_recovery', 'REFERENCES'), false),
               coalesce(has_table_privilege(current_user, 'pgb_audit.write_revert_approval', 'INSERT'), false)
                 OR coalesce(has_table_privilege(current_user, 'pgb_audit.write_revert_approval', 'UPDATE'), false)
                 OR coalesce(has_any_column_privilege(current_user, 'pgb_audit.write_revert_approval', 'INSERT'), false)
                 OR coalesce(has_any_column_privilege(current_user, 'pgb_audit.write_revert_approval', 'UPDATE'), false)
                 OR coalesce(has_table_privilege(current_user, 'pgb_audit.write_revert_approval', 'DELETE'), false)
                 OR coalesce(has_table_privilege(current_user, 'pgb_audit.write_revert_approval', 'TRUNCATE'), false)
                 OR coalesce(has_table_privilege(current_user, 'pgb_audit.write_revert_approval', 'TRIGGER'), false)
                 OR coalesce(has_table_privilege(current_user, 'pgb_audit.write_revert_approval', 'REFERENCES'), false)
                 OR coalesce(has_any_column_privilege(current_user, 'pgb_audit.write_revert_approval', 'REFERENCES'), false),
               EXISTS (SELECT 1 FROM pg_namespace n WHERE n.nspname = 'pgb_audit' AND n.nspowner = r.oid),
               EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                       WHERE n.nspname = 'pgb_audit' AND c.relowner = r.oid),
               EXISTS (
                 SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                 WHERE c.relkind IN ('r','p','f','v','m')
                   AND n.nspname NOT IN ('pg_catalog','information_schema')
                   AND n.nspname !~ '^pg_(toast|temp)'
                   AND c.oid <> 'pgb_audit.audit_log'::regclass
                   AND (has_table_privilege(current_user, c.oid, 'SELECT')
                     OR has_any_column_privilege(current_user, c.oid, 'SELECT'))),
               coalesce(has_database_privilege(current_user, current_database(), 'CREATE'), false)
                 OR coalesce(has_database_privilege(current_user, current_database(), 'TEMPORARY'), false)
                 OR EXISTS (
                   SELECT 1 FROM pg_namespace n
                   WHERE has_schema_privilege(current_user, n.oid, 'CREATE')),
               EXISTS (
                 SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
                 WHERE p.oid >= 16384
                   AND has_schema_privilege(current_user, n.oid, 'USAGE')
                   AND has_function_privilege(current_user, p.oid, 'EXECUTE'))
        FROM pg_roles r WHERE r.rolname = current_user
        "#,
        &[],
    ) {
        Ok(row) => row,
        Err(error) => {
            return CheckResult::fail(
                "mcp_meta_reader_least_privilege",
                format!("cannot inspect MCP audit-reader privileges: {error}"),
            );
        }
    };
    let role: String = row.get(0);
    let escalated: bool = row.get(1);
    let memberships: i64 = row.get(2);
    let can_read: bool = row.get(3);
    let can_write_audit: bool = row.get(4);
    let can_write_recovery: bool = row.get(5);
    let can_write_approvals: bool = row.get(6);
    let owns_schema: bool = row.get(7);
    let owns_table: bool = row.get(8);
    let can_read_other: bool = row.get(9);
    let can_create: bool = row.get(10);
    let can_execute_user_code: bool = row.get(11);
    check_mcp_meta_reader(
        &role,
        McpReaderCapabilities {
            escalated,
            memberships,
            can_read_audit: can_read,
            can_write_audit,
            can_write_recovery,
            can_write_approvals,
            owns_schema,
            owns_table,
            can_read_other,
            can_create_or_temp: can_create,
            can_execute_user_code,
        },
    )
}

/// Read `pg_hba_file_rules` when accessible. The posture-aware verdict logic
/// decides whether absence/open rules are blocking or advisory.
fn doctor_hba_check(client: &mut Client, agent_role: &str, posture: Posture) -> CheckResult {
    // The view exists 10+; reading it requires elevated privileges. Treat any error
    // (permission / absent) as "unreadable"; production postures block it.
    let rules: Option<Vec<HbaRule>> = client
        .query(
            "SELECT type, coalesce(user_name, ARRAY[]::text[]), coalesce(address, ''), \
                    coalesce(netmask, ''), coalesce(auth_method, ''), coalesce(error, '') \
             FROM pg_hba_file_rules",
            &[],
        )
        .ok()
        .map(|rows| {
            rows.into_iter()
                .map(|r| {
                    let users: Vec<String> = r.get(1);
                    HbaRule {
                        conn_type: r.get::<_, String>(0),
                        user_name: users.into_iter().map(|u| u.to_ascii_lowercase()).collect(),
                        address: r.get::<_, String>(2),
                        netmask: r.get::<_, String>(3),
                        auth_method: r.get::<_, String>(4),
                        error: {
                            let error = r.get::<_, String>(5);
                            (!error.is_empty()).then_some(error)
                        },
                    }
                })
                .collect()
        });
    // `+role` HBA entries match direct and indirect members. Walk the same
    // membership graph PostgreSQL uses so a group entry cannot disappear
    // from the origin proof. The separate WALL check still requires the runtime
    // role to be a member of nothing; this query makes HBA evidence independently
    // accurate and recognizes the role's self-membership.
    let hba_member_roles: Option<Vec<String>> = client
        .query(
            "WITH RECURSIVE memberships(roleid) AS ( \
               SELECT oid FROM pg_roles WHERE rolname = $1 \
               UNION \
               SELECT m.roleid FROM pg_auth_members m \
               JOIN memberships inherited ON inherited.roleid = m.member) \
             SELECT r.rolname FROM memberships \
             JOIN pg_roles r ON r.oid = memberships.roleid",
            &[&agent_role],
        )
        .ok()
        .map(|rows| rows.into_iter().map(|row| row.get(0)).collect());
    let expected_proxy_cidr = std::env::var("PGB_PROXY_SOURCE_CIDR")
        .ok()
        .filter(|value| !value.trim().is_empty());
    check_hba_boundary(
        agent_role,
        hba_member_roles.as_deref().unwrap_or_default(),
        rules.filter(|_| hba_member_roles.is_some()).as_deref(),
        posture,
        expected_proxy_cidr.as_deref(),
    )
}

fn resolve_replica_password(env: impl Fn(&str) -> Option<String>) -> Option<String> {
    env("PGB_REPLICA_PASSWORD")
        .filter(|value| !value.is_empty())
        .or_else(|| env("PGB_BACKEND_PASSWORD").filter(|value| !value.is_empty()))
}

/// Load and verify the `_meta` hash chain and, outside Development Posture,
/// compare it with the existing head in the shipped local Development Anchor.
/// Missing evidence is blocking except in Development, but a green check does not
/// turn the deletable file/HMAC Adapter into production retention.
fn doctor_meta_check(policy: Option<&PolicyConfig>, posture: Posture) -> CheckResult {
    let dsn = resolve_doctor_meta_dsn(policy, |key| std::env::var(key).ok());
    let (dsn, key, anchor) = match (
        dsn,
        std::env::var("PGB_AUDIT_SIGNING_KEY")
            .ok()
            .filter(|s| !s.is_empty()),
        std::env::var("PGB_ANCHOR_PATH")
            .ok()
            .filter(|s| !s.is_empty()),
    ) {
        (Some(d), Some(k), Some(a)) => (d, k, a),
        _ => {
            return audit_unconfigured(posture);
        }
    };
    if posture.requires_verified_preflight()
        && let Err(error) = pgb_pg_client::require_verified_or_local(&dsn)
    {
        return CheckResult::fail(
            "meta_transport_verified",
            format!("audit database transport is not production-safe: {error}"),
        );
    }
    let interval_ms: u64 = std::env::var("PGB_ANCHOR_INTERVAL_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(60_000);
    let mut store = LocalSecretStore::new();
    if let Err(e) = store.put(AUDIT_SIGNING_KEY_ID, key.as_bytes()) {
        return CheckResult::fail("meta_chain_verifies", format!("audit key load failed: {e}"));
    }
    let mut boot = match AuditBoot::connect_with_anchor(&dsn, &store, interval_ms, &anchor) {
        Ok(b) => b,
        Err(e) => {
            return CheckResult::fail(
                "meta_chain_reachable",
                format!(
                    "the `_meta` audit DB is unreachable / chain not installed (fail-closed): {e}"
                ),
            );
        }
    };
    let within_chain = match boot.load_chain() {
        Ok(records) => match verify_meta_chain(&records) {
            Ok(summary) => CheckResult::pass(
                "meta_chain_verifies",
                format!(
                    "the `_meta` audit chain is installed and VERIFIES ({} records, head {})",
                    summary.len, summary.head
                ),
            ),
            Err(brk) => CheckResult::fail(
                "meta_chain_verifies",
                format!("the `_meta` chain FAILED within-chain verification at {brk:?}"),
            ),
        },
        Err(e) => CheckResult::fail(
            "meta_chain_verifies",
            format!("could not load the `_meta` chain (fail-closed): {e}"),
        ),
    };
    if within_chain.status != CheckStatus::Pass {
        return within_chain;
    }
    if posture.requires_verified_preflight() {
        if let Err(e) = boot.startup_verify() {
            return CheckResult::fail(
                "meta_anchor_verifies",
                format!(
                    "the `_meta` chain does not verify against its existing anchored head \
                     (blocking in {posture:?} posture): {e}"
                ),
            );
        }
        return CheckResult::pass(
            "meta_chain_verifies",
            format!(
                "{}; the existing local Development Anchor head also VERIFIES",
                within_chain.detail
            ),
        );
    }
    within_chain
}

/// Resolve the doctor's `_meta` DSN using the same BYO precedence as the MCP
/// reader: explicit DSN override, then the typed policy target plus its out-of-band
/// password. The signing key and anchor path remain separate required evidence.
fn resolve_doctor_meta_dsn(
    policy: Option<&PolicyConfig>,
    getenv: impl Fn(&str) -> Option<String>,
) -> Option<String> {
    if let Some(dsn) = getenv("PGB_META_DSN").filter(|s| !s.is_empty()) {
        return Some(dsn);
    }
    let target = policy?.audit.target.as_ref()?;
    let base = target.to_credential_less_dsn();
    match getenv("PGB_META_PASSWORD").filter(|s| !s.is_empty()) {
        Some(password) => Some(format!("{base} password={password}")),
        None => Some(base),
    }
}

/// Missing audit evidence is fatal outside the explicitly non-production
/// development posture.
fn audit_unconfigured(posture: Posture) -> CheckResult {
    let detail = "audit verification is not fully configured: provide `PGB_META_DSN` (or \
                  policy.yaml `audit.target`), `PGB_AUDIT_SIGNING_KEY`, and `PGB_ANCHOR_PATH`";
    if posture.requires_verified_preflight() {
        CheckResult::fail(
            "meta_chain_verifies",
            format!("{detail} (blocking in {posture:?} posture)"),
        )
    } else {
        CheckResult::advisory(
            "meta_chain_verifies",
            CheckStatus::Warn,
            format!("{detail}; skipped in development posture"),
        )
    }
}

/// `pgb-cli keygen` — generate a fresh throwaway Ed25519 approver keypair and
/// print it as two hex lines to stdout: line 1 = the 32-byte signing-key **seed**
/// (`SigningKey::to_bytes`), line 2 = the 32-byte **verifying key**
/// (`VerifyingKey::to_bytes`, the apply-time trust root).
///
/// This is the Rust-native replacement for the keypair generation `deploy/up.sh`
/// previously shelled out to (issue #101). The shapes are **byte-identical** to the
/// values `crates/applyd` parses: the seed round-trips through
/// `SigningKey::from_bytes`, and the pubkey is exactly what
/// `PGB_APPROVER_PUBKEY` feeds into `VerifyingKey::from_bytes`. The old non-Rust
/// generator took the last 32 bytes of the PKCS8 DER as the seed, which is the same
/// 32 bytes `to_bytes()` returns — so keys minted either way are interchangeable.
fn run_keygen() {
    let signing_key = SigningKey::generate(&mut OsRng);
    // Line 1: the 32-byte seed — the private signing material the approve path parses
    // via `SigningKey::from_bytes` to SIGN the grant; applyd verifies at apply time
    // with the line-2 public key.
    println!("{}", hex::encode(signing_key.to_bytes()));
    // Line 2: the 32-byte public verifying key (applyd's PGB_APPROVER_PUBKEY).
    println!("{}", hex::encode(signing_key.verifying_key().to_bytes()));
}

/// `pgb-cli verify` — load the shared `_meta` chain, verify its internal links,
/// and compare it with the configured local Development Anchor:
///
/// 1. load the records present in the shared sink; this does not assert complete
///    action coverage;
/// 2. [`verify_meta_chain`] — check the within-chain links and single genesis;
/// 3. `verify_then_anchor` over the caller-supplied `PGB_ANCHOR_PATH` — the same
///    fail-closed boot sequence #64 ships: verify-within-chain, then pin the
///    current head to the persistent Development file anchor; we then assert the
///    anchored head equals the chain head while that ordinary file is retained.
///
/// The verify step uses its OWN anchor file (distinct from the running applyd's),
/// so re-anchoring here writes a separate local baseline without disturbing the
/// daemon's anchor. Deleting/replacing either file permits re-baselining. Any
/// detected break exits non-zero. The command prints the head and a reason-code
/// histogram; it does not assert that every expected event exists.
fn run_verify() -> Result<(), String> {
    let clock = SystemClock::new();
    let dsn = std::env::var("PGB_META_DSN").map_err(|_| {
        "PGB_META_DSN is required (the `_meta` audit DSN to verify the shared chain)".to_string()
    })?;
    if dsn.is_empty() {
        return Err("PGB_META_DSN is set but empty; refusing (fail-closed)".to_string());
    }
    let key = std::env::var("PGB_AUDIT_SIGNING_KEY").map_err(|_| {
        "PGB_AUDIT_SIGNING_KEY is required (the anchor signing key) and has no default".to_string()
    })?;
    let anchor_path = std::env::var("PGB_ANCHOR_PATH").map_err(|_| {
        "PGB_ANCHOR_PATH is required (the persistent Development file-anchor path for the verify step; use a \
         FRESH path distinct from the running daemon's) and has no default"
            .to_string()
    })?;
    if anchor_path.is_empty() {
        return Err("PGB_ANCHOR_PATH is set but empty; refusing (fail-closed)".to_string());
    }
    let interval_ms: u64 = std::env::var("PGB_ANCHOR_INTERVAL_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(60_000);

    let mut store = LocalSecretStore::new();
    store
        .put(AUDIT_SIGNING_KEY_ID, key.as_bytes())
        .map_err(|e| e.to_string())?;
    let mut boot = AuditBoot::connect_with_anchor(&dsn, &store, interval_ms, &anchor_path)
        .map_err(|e| format!("audit `_meta` boot failed (fail-closed): {e}"))?;

    // (1)+(2) Load + within-chain verification, with the head/per-code summary.
    let records = boot
        .load_chain()
        .map_err(|e| format!("load `_meta` chain: {e}"))?;
    let summary = verify_meta_chain(&records)
        .map_err(|brk| format!("within-chain verification failed at {brk:?}"))?;

    // (3) Compare the unified head with the retained local Development Anchor
    //     through the verify-before-anchor boot sequence.
    boot.verify_then_anchor(clock.monotonic_millis())
        .map_err(|e| format!("verify_then_anchor over the unified chain failed: {e}"))?;
    let anchored = boot
        .worm()
        .latest()
        .ok_or_else(|| "no anchor was published (fail-closed)".to_string())?;
    if anchored.head_hash != summary.head {
        return Err(format!(
            "anchored head {} != chain head {} (full-chain rewrite?)",
            anchored.head_hash, summary.head
        ));
    }

    println!(
        "pgb-cli verify: the shared `_meta` chain VERIFIES ({} records) and the local Development \
         Anchor head MATCHES the chain head.\n  head = {}\n  anchored_seq = {}\n  decisions by reason_code:",
        summary.len, summary.head, anchored.seq
    );
    for (code, n) in &summary.reason_code_counts {
        println!("    {code:32} x{n}");
    }
    Ok(())
}

/// Run the full §14 flow + print each step. When `PGB_META_DSN` +
/// `PGB_AUDIT_SIGNING_KEY` are set, the flow hash-chains into the **shared,
/// persistent `_meta` chain** (issue #64 — the same chain the proxy writes), and
/// the run compares it with a local Development Anchor on exit. Otherwise it
/// runs in-process on an in-memory chain (the DB-free smoke).
fn run_demo() -> Result<(), String> {
    let clock = SystemClock::new();

    // Demo-only approver signing key. A production workflow would require an
    // independently controlled identity/key Adapter; none is implemented here.
    let signing_key = SigningKey::generate(&mut OsRng);
    let verifying_key = signing_key.verifying_key();

    match (
        std::env::var("PGB_META_DSN").ok(),
        std::env::var("PGB_AUDIT_SIGNING_KEY").ok(),
    ) {
        (Some(dsn), Some(key)) if !dsn.is_empty() && !key.is_empty() => {
            // Shared `_meta` path: build the boot handle over the persistent local
            // Development Anchor, compare any prior retained head with the chain,
            // run the flow against a clone of its shared sink, then append the new
            // head to the local file.
            let interval_ms: u64 = std::env::var("PGB_ANCHOR_INTERVAL_MS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(60_000);
            // The local anchor path persists across restarts while retained so boot can
            // verify against the prior head before re-anchoring (fail-closed).
            let anchor_path = std::env::var("PGB_ANCHOR_PATH").map_err(|_| {
                "PGB_ANCHOR_PATH is required (the persistent Development file-anchor path) and has no \
                 default — local cross-restart comparison needs it"
                    .to_string()
            })?;
            if anchor_path.is_empty() {
                return Err("PGB_ANCHOR_PATH is set but empty; refusing (fail-closed)".to_string());
            }
            let mut store = LocalSecretStore::new();
            store
                .put(AUDIT_SIGNING_KEY_ID, key.as_bytes())
                .map_err(|e| e.to_string())?;
            let mut boot = AuditBoot::connect_with_anchor(&dsn, &store, interval_ms, &anchor_path)
                .map_err(|e| format!("audit _meta boot failed (fail-closed): {e}"))?;

            // VERIFY BEFORE ANCHOR on boot: the persisted chain must match the
            // prior retained anchored head (catches an offline full-chain rewrite
            // across a restart); only then anchor the current head forward. Genesis
            // first run (or a deleted/replaced file) establishes a baseline.
            boot.verify_then_anchor(clock.monotonic_millis())
                .map_err(|e| {
                    format!("audit `_meta` startup verification failed (fail-closed): {e}")
                })?;

            let audit = boot.shared_sink();
            run_flow(audit, &signing_key, verifying_key, &clock)?;

            // Append the head we just extended to the local anchor file.
            boot.maybe_anchor(clock.monotonic_millis())
                .map_err(|e| format!("audit anchor failed: {e}"))?;
            let n = boot.load_chain().map(|c| c.len()).unwrap_or(0);
            println!(
                "audit: {n} records on the SHARED `_meta` chain with a local Development Anchor; \
                 chain verified against its prior anchored head before extending"
            );
            Ok(())
        }
        _ => {
            // DB-free smoke on an in-memory chain, wrapped in a SharedSink so we
            // can read the same chain back after the flow consumes its handle.
            let audit = pgb_audit::SharedSink::new(pgb_audit::InMemorySink::new());
            let readback = audit.clone();
            run_flow(audit, &signing_key, verifying_key, &clock)?;
            let chain_ok = readback.verify().is_ok();
            println!(
                "audit: {} records (in-memory), chain intact={}",
                readback.load_chain().map(|c| c.len()).unwrap_or(0),
                chain_ok
            );
            Ok(())
        }
    }
}

/// Drive request → approve → verify-at-apply over an arbitrary audit [`Sink`],
/// printing each step. The audit sink is whatever the caller injected — an
/// in-memory chain or a clone of the shared, persistent `_meta` chain.
fn run_flow<S: Sink>(
    audit: S,
    signing_key: &SigningKey,
    verifying_key: ed25519_dalek::VerifyingKey,
    clock: &dyn Clock,
) -> Result<(), String> {
    let mut flow = ApprovalFlow::new(
        audit,
        RecordingWebhookSender::new(),
        verifying_key,
        InMemoryNonceStore::new(),
    );

    let proposal = Proposal {
        proposal_id: "p-demo-1".to_string(),
        statement_text: "UPDATE public.orders SET status='fixed' WHERE id = $1".to_string(),
        normalized_params: vec!["42".to_string()],
        role: "app_writer".to_string(),
        session_id: "sess-demo".to_string(),
        dry_run_lsn: "3A/7F00C8".to_string(),
        target_pk_set_checksum: "sha256:demo-exact-set".to_string(),
        target_catalog_identity: None,
        exact_pk_set: vec![pgb_core::PkTuple::single(pgb_core::PkValue::Int(42))],
        // EPIC #91 PR-B: the approver-authorized absolute cap (here a demo value the
        // CLI would pre-fill from the dry-run footprint + headroom).
        cap: pgb_core::WriteCap::new(1, 4096),
    };
    // A bounded, reversible UPDATE — eligible for elevation (not structural).
    let op = Operation::Update {
        has_preimage: true,
        has_pk: true,
    };
    let id = RequestId("req-demo-1".to_string());

    // 1. The blocked write opens an APPROVAL_REQUIRED ticket + fires the webhook.
    let outcome = flow
        .request_elevation(id.clone(), proposal, "agent-demo", &op, 60_000, clock)
        .map_err(|e| format!("request_elevation: {e}"))?;
    println!(
        "1) request_elevation -> {} (request {}, webhook delivered={})",
        outcome.contract.code,
        outcome.contract.request_id,
        outcome.webhook.is_ok()
    );

    // 2. A human approver (NOT the agent) signs the grant.
    let approver = Principal::approver("human-alice");
    let approval = flow
        .approve(&id, &approver, signing_key, "nonce-demo-1", 30_000, clock)
        .map_err(|e| format!("approve: {e}"))?;
    println!("2) approve -> grant signed by `{}`", approver.id);

    // 3. At apply, re-derive the live binding and re-verify the grant.
    let live = flow
        .store()
        .get(&id)
        .expect("request exists")
        .proposal
        .to_binding("nonce-demo-1", approval.grant.binding.expiry_unix_millis);
    match flow.verify_at_apply(&approval.grant, &live, clock) {
        Ok(()) => println!("3) verify_at_apply -> VERIFIED (grant binds to the approved proposal)"),
        Err(e) => println!("3) verify_at_apply -> REJECTED: {e}"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approve_automation_requires_the_explicit_evidence_flag() {
        assert_eq!(parse_approve_evidence(&[]).unwrap(), None);

        let args = vec![
            "--non-interactive-evidence".to_string(),
            "CHG-42".to_string(),
        ];
        assert_eq!(parse_approve_evidence(&args).unwrap(), Some("CHG-42"));

        assert!(parse_approve_evidence(&["--yes".to_string()]).is_err());
        assert!(
            parse_approve_evidence(&["--non-interactive-evidence".to_string(), "  ".to_string(),])
                .is_err()
        );
    }

    fn fake_env<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |k: &str| {
            pairs
                .iter()
                .find(|(key, _)| *key == k)
                .map(|(_, v)| v.to_string())
        }
    }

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

    /// `doctor` resolves its primary target from the BYO policy — NOT a 54321
    /// default — when no env override is set.
    #[test]
    fn doctor_resolves_target_from_byo_policy_not_54321() {
        let policy = byo_policy();
        let t = resolve_doctor_target(Some(&policy), fake_env(&[])).unwrap();
        assert_eq!(t.host, "byo.db.internal");
        assert_eq!(t.port, 6543);
        assert_eq!(t.database, "appdb");
        assert_ne!(t.port, 54321, "must NOT fall back to the throwaway 54321");
    }

    /// The env override wins over the policy target.
    #[test]
    fn doctor_env_override_wins_over_policy_target() {
        let policy = byo_policy();
        let t = resolve_doctor_target(
            Some(&policy),
            fake_env(&[
                ("PGB_BACKEND_HOST", "127.0.0.1"),
                ("PGB_BACKEND_PORT", "54399"),
            ]),
        )
        .unwrap();
        assert_eq!(t.host, "127.0.0.1");
        assert_eq!(t.port, 54399);
    }

    /// FAIL-CLOSED: with neither a policy primary target nor an env override, the
    /// doctor refuses to run rather than default to 54321.
    #[test]
    fn doctor_fails_closed_with_no_policy_target_and_no_env() {
        let err = resolve_doctor_target(None, fake_env(&[])).unwrap_err();
        assert!(err.contains("NO throwaway-cluster default"), "{err}");
        assert!(!err.contains("54321"), "no 54321 anywhere: {err}");
    }

    #[test]
    fn doctor_resolves_meta_target_from_policy_and_env_password() {
        let yaml = r#"
version: 1
roles:
  app:
    autonomy: L0
    budget:
      max_bytes: 100
      max_rows: 100
      per_window: { window_secs: 60, max_bytes: 1000, max_rows: 1000 }
audit:
  target:
    host: meta.internal
    port: 6544
    database: app_meta
    role: pgb_audit_writer
"#;
        let policy = PolicyConfig::load_from_yaml(yaml).unwrap();
        let dsn = resolve_doctor_meta_dsn(
            Some(&policy),
            fake_env(&[("PGB_META_PASSWORD", "meta-secret")]),
        )
        .unwrap();
        assert!(dsn.contains("host=meta.internal"), "{dsn}");
        assert!(dsn.contains("port=6544"), "{dsn}");
        assert!(dsn.contains("password=meta-secret"), "{dsn}");

        let override_dsn = "host=override.internal port=7777 dbname=meta user=reader";
        assert_eq!(
            resolve_doctor_meta_dsn(Some(&policy), fake_env(&[("PGB_META_DSN", override_dsn)]))
                .as_deref(),
            Some(override_dsn)
        );
    }

    #[test]
    fn missing_audit_evidence_blocks_production_and_warns_development() {
        let production = audit_unconfigured(Posture::ProductionRead);
        assert_eq!(production.status, CheckStatus::Fail);
        assert!(production.is_blocking());

        let experimental = audit_unconfigured(Posture::ExperimentalWrite);
        assert_eq!(experimental.status, CheckStatus::Fail);
        assert!(experimental.is_blocking());

        let development = audit_unconfigured(Posture::Development);
        assert_eq!(development.status, CheckStatus::Warn);
        assert!(!development.is_blocking());
    }
}
