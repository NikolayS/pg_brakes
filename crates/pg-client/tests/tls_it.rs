//! Real-PostgreSQL proof for the shared synchronous transport: a trusted CA
//! succeeds, a hostname mismatch fails, and a TLS failure never falls back to
//! the same server's available plaintext endpoint.

#![cfg(test)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use rcgen::{DnType, ExtendedKeyUsagePurpose, KeyUsagePurpose};

const PORT: u16 = 54364;

fn enabled() -> bool {
    std::env::var("PG_BRAKES_IT").is_ok_and(|value| value == "1")
}

struct Cluster {
    bindir: PathBuf,
    datadir: PathBuf,
}

impl Cluster {
    fn start() -> (Self, PathBuf) {
        let bindir = pgb_test_support::resolve_pg_bin("PG_BRAKES_PGBIN");
        let datadir =
            std::env::temp_dir().join(format!("pgb-pg-client-tls-{}-{PORT}", std::process::id()));
        let _ = fs::remove_dir_all(&datadir);
        let status = Command::new(bindir.join("initdb"))
            .args([
                "-D",
                datadir.to_str().unwrap(),
                "--auth=trust",
                "--username=postgres",
                "--no-sync",
            ])
            .status()
            .expect("run initdb");
        assert!(status.success(), "initdb failed");

        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "pg_brakes test CA");
        ca_params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
        ];
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let server_key = rcgen::KeyPair::generate().unwrap();
        let mut server_params =
            rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        server_params
            .distinguished_name
            .push(DnType::CommonName, "localhost");
        server_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        server_params.use_authority_key_identifier_extension = true;
        let server = server_params.signed_by(&server_key, &ca, &ca_key).unwrap();

        let ca_path = datadir.join("ca.crt");
        let cert_path = datadir.join("server.crt");
        let key_path = datadir.join("server.key");
        fs::write(&ca_path, ca.pem()).unwrap();
        // PostgreSQL sends the leaf and CA so clients can build the chain.
        fs::write(&cert_path, format!("{}{}", server.pem(), ca.pem())).unwrap();
        fs::write(&key_path, server_key.serialize_pem()).unwrap();
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(
            datadir.join("pgb_tls.conf"),
            format!(
                "ssl=on\nssl_cert_file='{}'\nssl_key_file='{}'\nunix_socket_directories=''\n",
                cert_path.display(),
                key_path.display()
            ),
        )
        .unwrap();
        let log = datadir.join("postgres.log");
        let status = Command::new(bindir.join("pg_ctl"))
            .args([
                "-D",
                datadir.to_str().unwrap(),
                "-l",
                log.to_str().unwrap(),
                "-o",
                &format!(
                    "-p {PORT} -h 127.0.0.1 -c config_file={}",
                    datadir.join("pgb_tls.conf").display()
                ),
                "-w",
                "start",
            ])
            .stdout(Stdio::null())
            .status()
            .expect("start TLS PostgreSQL");
        if !status.success() {
            panic!(
                "PostgreSQL TLS startup failed:\n{}",
                fs::read_to_string(log).unwrap_or_default()
            );
        }
        (Self { bindir, datadir }, ca_path)
    }
}

impl Drop for Cluster {
    fn drop(&mut self) {
        let _ = Command::new(self.bindir.join("pg_ctl"))
            .args([
                "-D",
                self.datadir.to_str().unwrap(),
                "-m",
                "immediate",
                "stop",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = fs::remove_dir_all(&self.datadir);
    }
}

#[test]
fn verified_tls_succeeds_and_never_downgrades() {
    if !enabled() {
        eprintln!("[skip] set PG_BRAKES_IT=1 for the PostgreSQL TLS transport IT");
        return;
    }
    let (_cluster, ca) = Cluster::start();
    let trusted =
        format!("host=localhost hostaddr=127.0.0.1 port={PORT} user=postgres dbname=postgres");
    let mut client = pgb_pg_client::connect_with_root(&trusted, Some(&ca))
        .expect("trusted CA and matching hostname connect");
    let one: i32 = client.query_one("SELECT 1", &[]).unwrap().get(0);
    assert_eq!(one, 1);

    let wrong_name =
        format!("host=wrong.example hostaddr=127.0.0.1 port={PORT} user=postgres dbname=postgres");
    assert!(
        pgb_pg_client::connect_with_root(&wrong_name, Some(&ca)).is_err(),
        "hostname verification must be load-bearing"
    );
    assert!(
        pgb_pg_client::connect(&trusted).is_err(),
        "an untrusted TLS certificate must fail; the connector must not retry plaintext"
    );

    let explicit_dev =
        format!("host=127.0.0.1 port={PORT} user=postgres dbname=postgres sslmode=disable");
    let mut plaintext =
        pgb_pg_client::connect(&explicit_dev).expect("explicit Development plaintext escape");
    let one: i32 = plaintext.query_one("SELECT 1", &[]).unwrap().get(0);
    assert_eq!(one, 1);
    assert!(pgb_pg_client::require_verified_or_local(&explicit_dev).is_err());
}
