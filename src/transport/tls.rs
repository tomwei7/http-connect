use crate::common_config::{ClientTlsConfig, ServerTlsConfig};
use crate::error::{Error, Result};
use crate::target::TargetAddr;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme};
use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;

/// Loads one or more PEM-encoded X.509 certificates from a file.
pub fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let file = File::open(path).map_err(|e| {
        Error::Tls(format!(
            "failed to open certificate file '{}': {e}",
            path.display()
        ))
    })?;
    let mut reader = BufReader::new(file);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| {
            Error::Tls(format!(
                "failed to parse PEM certificates in '{}': {e}",
                path.display()
            ))
        })?;
    if certs.is_empty() {
        return Err(Error::Tls(format!(
            "no PEM certificates found in '{}'",
            path.display()
        )));
    }
    Ok(certs)
}

/// Loads a PEM-encoded private key (PKCS#8, PKCS#1 RSA, or SEC1 EC) from a file.
pub fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    let file = File::open(path).map_err(|e| {
        Error::Tls(format!(
            "failed to open private key file '{}': {e}",
            path.display()
        ))
    })?;
    let mut reader = BufReader::new(file);
    let key = rustls_pemfile::private_key(&mut reader)
        .map_err(|e| {
            Error::Tls(format!(
                "failed to parse private key in '{}': {e}",
                path.display()
            ))
        })?
        .ok_or_else(|| Error::Tls(format!("no private key found in '{}'", path.display())))?;
    Ok(key)
}

/// Builds a `rustls::ClientConfig` supporting custom CA, mTLS client certs,
/// optional `insecure_skip_verify`, and explicit ALPN protocols.
pub fn build_client_tls_config(
    cfg: &ClientTlsConfig,
    alpn_protocols: &[&[u8]],
) -> Result<Arc<ClientConfig>> {
    crate::common_config::init_crypto_provider();

    let mut root_store = RootCertStore::empty();
    if let Some(ca_path) = &cfg.ca_cert {
        let ca_certs = load_certs(ca_path)?;
        let (added, _) = root_store.add_parsable_certificates(ca_certs);
        if added == 0 {
            return Err(Error::Tls(format!(
                "custom CA file '{}' contained no valid certificates",
                ca_path.display()
            )));
        }
    } else {
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let native = rustls_native_certs::load_native_certs();
        for cert in native.certs {
            let _ = root_store.add(cert);
        }
    }

    let builder = ClientConfig::builder().with_root_certificates(root_store);

    let mut client_cfg = match (&cfg.client_cert, &cfg.client_key) {
        (Some(cert_path), Some(key_path)) => {
            let certs = load_certs(cert_path)?;
            let key = load_private_key(key_path)?;
            builder
                .with_client_auth_cert(certs, key)
                .map_err(|e| Error::Tls(format!("invalid mTLS client certificate/key: {e}")))?
        }
        (None, None) => builder.with_no_client_auth(),
        _ => {
            return Err(Error::Tls(
                "both client_cert and client_key must be provided for mTLS".into(),
            ));
        }
    };

    if cfg.insecure_skip_verify {
        tracing::warn!(
            "TLS certificate verification is DISABLED (insecure_skip_verify = true); do not use in untrusted networks"
        );
        client_cfg
            .dangerous()
            .set_certificate_verifier(Arc::new(NoCertVerification));
    }

    client_cfg.alpn_protocols = alpn_protocols.iter().map(|p| p.to_vec()).collect();
    Ok(Arc::new(client_cfg))
}

/// Builds a `rustls::ServerConfig` for `hc-server` (supports HTTPS/1.1, HTTP/2, HTTP/3 and optional mTLS).
pub fn build_server_tls_config(
    cfg: &ServerTlsConfig,
    alpn_protocols: &[&[u8]],
) -> Result<Arc<ServerConfig>> {
    crate::common_config::init_crypto_provider();

    let certs = load_certs(&cfg.cert)?;
    let key = load_private_key(&cfg.key)?;

    let builder = if let Some(client_ca_path) = &cfg.client_ca_cert {
        let mut client_roots = RootCertStore::empty();
        let ca_certs = load_certs(client_ca_path)?;
        let (added, _) = client_roots.add_parsable_certificates(ca_certs);
        if added == 0 {
            return Err(Error::Tls(format!(
                "client CA file '{}' contained no valid certificates",
                client_ca_path.display()
            )));
        }
        let verifier = WebPkiClientVerifier::builder(Arc::new(client_roots))
            .build()
            .map_err(|e| Error::Tls(format!("failed to build mTLS client verifier: {e}")))?;
        ServerConfig::builder().with_client_cert_verifier(verifier)
    } else {
        ServerConfig::builder().with_no_client_auth()
    };

    let mut server_cfg = builder
        .with_single_cert(certs, key)
        .map_err(|e| Error::Tls(format!("invalid server TLS certificate/key: {e}")))?;

    server_cfg.alpn_protocols = alpn_protocols.iter().map(|p| p.to_vec()).collect();
    Ok(Arc::new(server_cfg))
}

/// Resolves the TLS `ServerName` for an upstream proxy from `sni` override or proxy address host.
pub fn upstream_server_name(
    upstream_address: &str,
    sni_override: Option<&str>,
) -> Result<ServerName<'static>> {
    let host = if let Some(sni) = sni_override {
        sni.trim().to_string()
    } else {
        TargetAddr::parse_authority(upstream_address)?.host_str()
    };
    tls_server_name(&host)
}

/// RFC 6066 uses a DNS name without a trailing dot as the TLS server identity.
pub(crate) fn tls_server_name(host: &str) -> Result<ServerName<'static>> {
    let host = host.strip_suffix('.').unwrap_or(host);
    ServerName::try_from(host.to_owned())
        .map_err(|_| Error::Tls(format!("invalid TLS SNI / server name '{host}'")))
}

/// Dangerous certificate verifier used exclusively when `insecure_skip_verify = true`.
#[derive(Debug)]
struct NoCertVerification;

impl ServerCertVerifier for NoCertVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::CryptoProvider::get_default()
            .map(|p| p.signature_verification_algorithms.supported_schemes())
            .unwrap_or_else(|| {
                vec![
                    SignatureScheme::RSA_PKCS1_SHA256,
                    SignatureScheme::RSA_PKCS1_SHA384,
                    SignatureScheme::RSA_PKCS1_SHA512,
                    SignatureScheme::ECDSA_NISTP256_SHA256,
                    SignatureScheme::ECDSA_NISTP384_SHA384,
                    SignatureScheme::ECDSA_NISTP521_SHA512,
                    SignatureScheme::RSA_PSS_SHA256,
                    SignatureScheme::RSA_PSS_SHA384,
                    SignatureScheme::RSA_PSS_SHA512,
                    SignatureScheme::ED25519,
                ]
            })
    }
}
