#![allow(dead_code)]

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, SanType,
};
use std::net::SocketAddr;
use std::path::PathBuf;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Self-signed PKI bundle (CA + server cert + mTLS client cert) stored in a temporary directory.
pub struct TestPki {
    pub _dir: TempDir,
    pub ca_cert_path: PathBuf,
    pub server_cert_path: PathBuf,
    pub server_key_path: PathBuf,
    pub client_cert_path: PathBuf,
    pub client_key_path: PathBuf,
}

impl TestPki {
    pub fn generate() -> Self {
        let dir = TempDir::new().expect("tempdir");

        // 1. Root CA
        let ca_key = KeyPair::generate().expect("ca key");
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let mut dn = DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, "http-connect-test-ca");
        ca_params.distinguished_name = dn;
        let ca_cert = ca_params.self_signed(&ca_key).expect("self-signed ca");

        // 2. Server cert signed by CA (SANs: localhost, 127.0.0.1)
        let srv_key = KeyPair::generate().expect("server key");
        let mut srv_params = CertificateParams::new(vec!["localhost".into()]).expect("srv params");
        srv_params
            .subject_alt_names
            .push(SanType::IpAddress("127.0.0.1".parse().unwrap()));
        srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let srv_cert = srv_params
            .signed_by(&srv_key, &ca_cert, &ca_key)
            .expect("sign server cert");

        // 3. Client cert for mTLS signed by same CA
        let cli_key = KeyPair::generate().expect("client key");
        let mut cli_params =
            CertificateParams::new(vec!["hc-client-test".into()]).expect("cli params");
        cli_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let cli_cert = cli_params
            .signed_by(&cli_key, &ca_cert, &ca_key)
            .expect("sign client cert");

        let ca_cert_path = dir.path().join("ca.pem");
        let server_cert_path = dir.path().join("server.pem");
        let server_key_path = dir.path().join("server.key");
        let client_cert_path = dir.path().join("client.pem");
        let client_key_path = dir.path().join("client.key");

        std::fs::write(&ca_cert_path, ca_cert.pem()).unwrap();
        std::fs::write(&server_cert_path, srv_cert.pem()).unwrap();
        std::fs::write(&server_key_path, srv_key.serialize_pem()).unwrap();
        std::fs::write(&client_cert_path, cli_cert.pem()).unwrap();
        std::fs::write(&client_key_path, cli_key.serialize_pem()).unwrap();

        Self {
            _dir: dir,
            ca_cert_path,
            server_cert_path,
            server_key_path,
            client_cert_path,
            client_key_path,
        }
    }
}

/// Spawns a local TCP echo server that reads until EOF, echoes bytes back, and shuts down cleanly.
pub async fn spawn_echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16 * 1024];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) => {
                            let _ = sock.shutdown().await;
                            break;
                        }
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            });
        }
    });
    addr
}

/// Minimal HTTP/1.1 client for querying the admin/dashboard/metrics endpoints in tests.
pub async fn http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(tok) = bearer {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);

    // Decode chunked transfer encoding if Axum used chunked response.
    let is_chunked = head.lines().any(|l| {
        l.to_ascii_lowercase()
            .contains("transfer-encoding: chunked")
    });
    let decoded_body = if is_chunked {
        decode_chunked(body)
    } else {
        body.to_string()
    };

    (status, decoded_body)
}

fn decode_chunked(input: &str) -> String {
    let mut out = String::new();
    let mut rest = input;
    while let Some((size_line, after_size)) = rest.split_once("\r\n") {
        let Ok(len) = usize::from_str_radix(size_line.trim(), 16) else {
            break;
        };
        if len == 0 {
            break;
        }
        if after_size.len() < len {
            out.push_str(after_size);
            break;
        }
        out.push_str(&after_size[..len]);
        rest = after_size[len..]
            .strip_prefix("\r\n")
            .unwrap_or(&after_size[len..]);
    }
    out
}
