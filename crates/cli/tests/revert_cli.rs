//! Operator CLI round-trip for signed, single-use durable revert approval.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::process::Command;
use std::thread;

use ed25519_dalek::{Signature, SigningKey};
use pgb_core::{PkTuple, PkValue, RowIdentity, WriteCap};
use pgb_policy::{GrantBinding, GrantToken, revert_approval_message};

#[test]
fn revert_cli_signs_locally_and_sends_only_approval_evidence() {
    let socket = std::path::PathBuf::from(format!("/tmp/pgb-r-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket).expect("bind fake applyd");
    let seed = [7u8; 32];
    let verifying_key = SigningKey::from_bytes(&seed).verifying_key();

    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept operator CLI");
        let mut writer = stream.try_clone().unwrap();
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).unwrap();
        assert!(
            !line.contains(&hex::encode(seed)),
            "private seed crossed socket"
        );
        let request: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(request["method"], "revert");
        let params = &request["params"];
        let recovery_id = params["recovery_id"].as_str().unwrap();
        let approver_id = params["approver_id"].as_str().unwrap();
        let nonce = params["nonce"].as_str().unwrap();
        let expiry = params["expiry_unix_millis"].as_u64().unwrap();
        assert_eq!(nonce.len(), 64, "32-byte CSPRNG nonce is hex encoded");
        let signature = hex::decode(params["signature_hex"].as_str().unwrap()).unwrap();
        let signature: [u8; 64] = signature.as_slice().try_into().unwrap();
        verifying_key
            .verify_strict(
                &revert_approval_message(recovery_id, approver_id, nonce, expiry),
                &Signature::from_bytes(&signature),
            )
            .expect("operator signature binds every approval field");
        writeln!(
            writer,
            "{}",
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "reverted": true,
                    "recovery_id": recovery_id,
                    "rows_restored": 2
                }
            })
        )
        .unwrap();
    });

    let output = Command::new(env!("CARGO_BIN_EXE_pgb-cli"))
        .args(["revert", "recovery-p-123", "operator-alice"])
        .env("PGB_APPLYD_SOCKET", &socket)
        .env("PGB_APPROVER_SEED_HEX", hex::encode(seed))
        .env("PGB_REVERT_APPROVAL_TTL_MS", "60000")
        .output()
        .expect("run operator CLI");
    server.join().unwrap();
    let _ = std::fs::remove_file(&socket);

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["recovery_id"], "recovery-p-123");
    assert_eq!(result["rows_restored"], 2);
}

#[test]
fn approve_cli_drives_the_live_operator_rpc() {
    let socket = std::path::PathBuf::from(format!("/tmp/pgb-a-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket).expect("bind fake applyd");
    let seed = [9u8; 32];
    let seed_hex = hex::encode(seed);
    let verifying_key = SigningKey::from_bytes(&seed).verifying_key();

    let server = thread::spawn(move || {
        // Phase 1: the CLI requests and displays the daemon's canonical binding.
        let (stream, _) = listener.accept().unwrap();
        let mut writer = stream.try_clone().unwrap();
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).unwrap();
        assert!(!line.contains(&seed_hex), "private seed crossed socket");
        let request: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(request["method"], "inspect_approval");
        assert_eq!(request["params"]["request_id"], "req-1");
        assert_eq!(request["params"]["approver_id"], "operator-alice");
        assert_eq!(request["params"]["nonce"].as_str().unwrap().len(), 64);
        assert!(request["params"].get("signing_key_hex").is_none());
        let binding = GrantBinding {
            statement_text: "UPDATE public.users SET active = false WHERE user_id IN (7, 9)".into(),
            normalized_params: vec![],
            role: "pgb_applier".into(),
            session_id: "agent-session-42".into(),
            proposal_id: "proposal-1".into(),
            dry_run_lsn: "0/16B6A20".into(),
            target_pk_set_checksum: "sha256:exact-typed-keys".into(),
            target_catalog_identity: Some(
                RowIdentity::new("public", "users", "user_id").with_catalog_identity(
                    16_384,
                    1,
                    23,
                    "sha256:catalog-fingerprint",
                ),
            ),
            cap: WriteCap::new(2, 65_536),
            nonce: request["params"]["nonce"].as_str().unwrap().into(),
            expiry_unix_millis: 1_900_000_000_000,
        };
        let binding_hash = binding.binding_hash_hex();
        writeln!(
            writer,
            "{}",
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "request_id": "req-1",
                    "approver_id": "operator-alice",
                    "reason": "change CHG-123 approved by on-call",
                    "request_expires_at_unix_millis": 1_900_000_060_000u64,
                    "max_grant_ttl_millis": 1_800_000u64,
                    "exact_pk_set": [
                        PkTuple::single(PkValue::Int(7)),
                        PkTuple::single(PkValue::Int(9))
                    ],
                    "binding": binding,
                    "binding_hash": binding_hash
                }
            })
        )
        .unwrap();

        // Phase 2: only signed evidence returns; the seed never leaves the CLI.
        let (stream, _) = listener.accept().unwrap();
        let mut writer = stream.try_clone().unwrap();
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).unwrap();
        assert!(!line.contains(&seed_hex), "private seed crossed socket");
        let request: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(request["method"], "approve");
        let params = &request["params"];
        assert!(params.get("signing_key_hex").is_none());
        assert!(params.get("grant_ttl_millis").is_none());
        assert_eq!(params["confirmation_evidence"], "non-interactive:CHG-123");
        let token: GrantToken = serde_json::from_value(serde_json::json!({
            "binding": params["binding"],
            "signature_hex": params["signature_hex"]
        }))
        .unwrap();
        assert_eq!(token.binding.binding_hash_hex(), binding_hash);
        token
            .verify_signature(&verifying_key)
            .expect("CLI locally signs the exact inspected binding");
        writeln!(
            writer,
            "{}",
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 2,
                "result": {
                    "request_id": "req-1",
                    "nonce": token.binding.nonce,
                    "binding_hash": binding_hash,
                    "expiry_unix_millis": token.binding.expiry_unix_millis
                }
            })
        )
        .unwrap();
    });

    let output = Command::new(env!("CARGO_BIN_EXE_pgb-cli"))
        .args([
            "approve",
            "req-1",
            "operator-alice",
            "--non-interactive-evidence",
            "CHG-123",
        ])
        .env("PGB_APPLYD_SOCKET", &socket)
        .env("PGB_APPROVER_SEED_HEX", hex::encode(seed))
        .env("PGB_GRANT_TTL_MS", "60000")
        .output()
        .unwrap();
    server.join().unwrap();
    let _ = std::fs::remove_file(&socket);
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}
