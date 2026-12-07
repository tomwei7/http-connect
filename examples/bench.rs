//! Multi-protocol throughput & concurrency benchmark (`1`, `4`, `8` streams)
//! comparing direct TCP baseline against `hc-client` <-> `hc-server` across
//! `http1`, `https1`, `h2c`, `http2` (TLS), and `http3` (QUIC).

use http_connect::client::config::{
    PoolConfig, RoutingConfig, UpstreamConfig, UpstreamProtocol, UpstreamsConfig,
};
use http_connect::client::upstream::UpstreamManager;
use http_connect::common_config::{
    AdminConfig, ClientTlsConfig, ServerTlsConfig, init_crypto_provider,
};
use http_connect::server::ServerRuntime;
use http_connect::server::config::{
    ServerAclConfig, ServerAuthConfig, ServerConfig, ServerListenerConfig, ServerProtocol,
};
use http_connect::target::TargetAddr;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, SanType,
};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const DURATION_SECS: u64 = 3;
const CHUNK_SIZE: usize = 64 * 1024;
const STREAM_COUNTS: &[usize] = &[1, 4, 8];

struct BenchPki {
    _dir: TempDir,
    ca_cert: PathBuf,
    srv_cert: PathBuf,
    srv_key: PathBuf,
}

impl BenchPki {
    fn generate() -> Self {
        let dir = TempDir::new().expect("tempdir");
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let mut dn = DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, "hc-bench-ca");
        ca_params.distinguished_name = dn;
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();

        let srv_key = KeyPair::generate().unwrap();
        let mut srv_params = CertificateParams::new(vec!["localhost".into()]).unwrap();
        srv_params
            .subject_alt_names
            .push(SanType::IpAddress("127.0.0.1".parse().unwrap()));
        srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();

        let ca_path = dir.path().join("ca.pem");
        let srv_cert_path = dir.path().join("server.pem");
        let srv_key_path = dir.path().join("server.key");
        std::fs::write(&ca_path, ca_cert.pem()).unwrap();
        std::fs::write(&srv_cert_path, srv_cert.pem()).unwrap();
        std::fs::write(&srv_key_path, srv_key.serialize_pem()).unwrap();

        Self {
            _dir: dir,
            ca_cert: ca_path,
            srv_cert: srv_cert_path,
            srv_key: srv_key_path,
        }
    }
}

/// High-speed TCP sink: drains all incoming bytes until EOF, then writes back the
/// exact 8-byte big-endian count received so the client can verify zero data loss.
async fn spawn_sink_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let _ = sock.set_nodelay(true);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 64 * 1024];
                let mut total = 0u64;
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(n) => total += n as u64,
                        Err(_) => return,
                    }
                }
                let _ = sock.write_all(&total.to_be_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    addr
}

struct BenchResult {
    protocol: String,
    streams: usize,
    total_mib: f64,
    agg_mib_s: f64,
    per_stream_mib_s: f64,
    avg_connect_ms: f64,
    pool_conns: usize,
}

#[allow(dead_code)]
async fn bench_direct(sink_addr: SocketAddr, streams: usize) -> BenchResult {
    let stop = Arc::new(AtomicBool::new(false));
    let total_bytes = Arc::new(AtomicU64::new(0));
    let total_connect_us = Arc::new(AtomicU64::new(0));
    let chunk = Arc::new(vec![0x5Au8; CHUNK_SIZE]);

    let start = Instant::now();
    let mut handles = Vec::with_capacity(streams);
    for _ in 0..streams {
        let stop = stop.clone();
        let total_bytes = total_bytes.clone();
        let total_connect_us = total_connect_us.clone();
        let chunk = chunk.clone();
        handles.push(tokio::spawn(async move {
            let c0 = Instant::now();
            let mut s = TcpStream::connect(sink_addr).await.unwrap();
            let _ = s.set_nodelay(true);
            total_connect_us.fetch_add(c0.elapsed().as_micros() as u64, Ordering::Relaxed);

            let mut sent = 0u64;
            while !stop.load(Ordering::Relaxed) {
                s.write_all(&chunk).await.unwrap();
                sent += chunk.len() as u64;
            }
            s.shutdown().await.unwrap();
            let mut ack = [0u8; 8];
            s.read_exact(&mut ack).await.unwrap();
            assert_eq!(u64::from_be_bytes(ack), sent);
            total_bytes.fetch_add(sent, Ordering::Relaxed);
        }));
    }

    tokio::time::sleep(Duration::from_secs(DURATION_SECS)).await;
    stop.store(true, Ordering::Relaxed);
    for h in handles {
        h.await.unwrap();
    }

    let elapsed_s = start.elapsed().as_secs_f64();
    let bytes = total_bytes.load(Ordering::Relaxed);
    let total_mib = bytes as f64 / (1024.0 * 1024.0);
    let agg_mib_s = total_mib / elapsed_s;
    let avg_connect_ms =
        (total_connect_us.load(Ordering::Relaxed) as f64 / streams as f64) / 1000.0;

    BenchResult {
        protocol: "direct-tcp".into(),
        streams,
        total_mib,
        agg_mib_s,
        per_stream_mib_s: agg_mib_s / streams as f64,
        avg_connect_ms,
        pool_conns: 0,
    }
}

async fn bench_protocol(
    label: &str,
    mgr: Arc<UpstreamManager>,
    sink_addr: SocketAddr,
    streams: usize,
) -> BenchResult {
    let target = TargetAddr::Ip(sink_addr);

    // Warm up pooled H2/H3 connections with 1 tiny probe so steady-state throughput is measured cleanly.
    if label.starts_with("h2c") || label.starts_with("http2") || label.starts_with("http3") {
        let mut warm = mgr.connect(&target).await.unwrap();
        warm.stream.write_all(b"warm").await.unwrap();
        warm.stream.shutdown().await.unwrap();
        let mut ack = [0u8; 8];
        warm.stream.read_exact(&mut ack).await.unwrap();
        assert_eq!(u64::from_be_bytes(ack), 4);
    }

    let stop = Arc::new(AtomicBool::new(false));
    let total_bytes = Arc::new(AtomicU64::new(0));
    let total_connect_us = Arc::new(AtomicU64::new(0));
    let chunk = Arc::new(vec![0xA5u8; CHUNK_SIZE]);

    let start = Instant::now();
    let mut handles = Vec::with_capacity(streams);
    for _ in 0..streams {
        let mgr = mgr.clone();
        let target = target.clone();
        let stop = stop.clone();
        let total_bytes = total_bytes.clone();
        let total_connect_us = total_connect_us.clone();
        let chunk = chunk.clone();

        handles.push(tokio::spawn(async move {
            let c0 = Instant::now();
            let mut conn = mgr.connect(&target).await.expect("connect tunnel");
            total_connect_us.fetch_add(c0.elapsed().as_micros() as u64, Ordering::Relaxed);

            let mut sent = 0u64;
            while !stop.load(Ordering::Relaxed) {
                conn.stream.write_all(&chunk).await.unwrap();
                sent += chunk.len() as u64;
            }
            conn.stream.shutdown().await.unwrap();
            let mut ack = [0u8; 8];
            conn.stream.read_exact(&mut ack).await.unwrap();
            assert_eq!(u64::from_be_bytes(ack), sent);
            total_bytes.fetch_add(sent, Ordering::Relaxed);
        }));
    }

    tokio::time::sleep(Duration::from_secs(DURATION_SECS)).await;
    stop.store(true, Ordering::Relaxed);
    for h in handles {
        h.await.unwrap();
    }

    let elapsed_s = start.elapsed().as_secs_f64();
    let bytes = total_bytes.load(Ordering::Relaxed);
    let total_mib = bytes as f64 / (1024.0 * 1024.0);
    let agg_mib_s = total_mib / elapsed_s;
    let avg_connect_ms =
        (total_connect_us.load(Ordering::Relaxed) as f64 / streams as f64) / 1000.0;
    let pool_conns = mgr
        .snapshots()
        .first()
        .map(|s| s.pool.active_connections)
        .unwrap_or(0);

    BenchResult {
        protocol: label.into(),
        streams,
        total_mib,
        agg_mib_s,
        per_stream_mib_s: agg_mib_s / streams as f64,
        avg_connect_ms,
        pool_conns,
    }
}

fn make_mgr(
    name: &str,
    addr: SocketAddr,
    protocol: UpstreamProtocol,
    ca_cert: Option<PathBuf>,
    min_connections: usize,
) -> Arc<UpstreamManager> {
    let tls = match ca_cert {
        Some(ca) => ClientTlsConfig {
            sni: Some("localhost".into()),
            ca_cert: Some(ca),
            ..ClientTlsConfig::default()
        },
        None => ClientTlsConfig::default(),
    };
    let cfg = UpstreamsConfig {
        routing: RoutingConfig::default(),
        upstreams: vec![UpstreamConfig {
            name: name.into(),
            address: addr.to_string(),
            protocol,
            weight: 1,
            connect_timeout: Duration::from_secs(10),
            fwmark: None,
            interface: None,
            auth: None,
            headers: BTreeMap::new(),
            tls,
            pool: PoolConfig {
                min_connections,
                max_connections: 4,
                max_streams_per_conn: 100,
                keepalive_interval: Duration::from_secs(20),
                idle_timeout: Duration::from_secs(120),
            },
            health_check: None,
        }],
    };
    Arc::new(UpstreamManager::from_config(&cfg).unwrap())
}

#[tokio::main]
async fn main() {
    init_crypto_provider();
    let pki = BenchPki::generate();
    let sink_addr = spawn_sink_server().await;

    let server_cfg = ServerConfig {
        admin: AdminConfig {
            enabled: false,
            ..AdminConfig::default()
        },
        auth: ServerAuthConfig::default(),
        acl: ServerAclConfig::default(),
        listeners: vec![
            ServerListenerConfig {
                name: "http1".into(),
                protocol: ServerProtocol::Http1,
                listen: "127.0.0.1:0".parse().unwrap(),
                tls: None,
            },
            ServerListenerConfig {
                name: "h2c".into(),
                protocol: ServerProtocol::H2c,
                listen: "127.0.0.1:0".parse().unwrap(),
                tls: None,
            },
            ServerListenerConfig {
                name: "https".into(),
                protocol: ServerProtocol::Https,
                listen: "127.0.0.1:0".parse().unwrap(),
                tls: Some(ServerTlsConfig {
                    cert: pki.srv_cert.clone(),
                    key: pki.srv_key.clone(),
                    client_ca_cert: None,
                }),
            },
            ServerListenerConfig {
                name: "http3".into(),
                protocol: ServerProtocol::Http3,
                listen: "127.0.0.1:0".parse().unwrap(),
                tls: Some(ServerTlsConfig {
                    cert: pki.srv_cert.clone(),
                    key: pki.srv_key.clone(),
                    client_ca_cert: None,
                }),
            },
        ],
        ..ServerConfig::default()
    };

    let srv = ServerRuntime::start(server_cfg).await.unwrap();
    let h1_addr = srv.bound_listeners[0].2;
    let h2c_addr = srv.bound_listeners[1].2;
    let https_addr = srv.bound_listeners[2].2;
    let h3_addr = srv.bound_listeners[3].2;

    println!(
        "=== http-connect Release Throughput Benchmark (Optimized, {DURATION_SECS}s sustained, 64 KiB chunks, loopback, 2 vCPU) ==="
    );
    println!(
        "{:<14} | {:>7} | {:>12} | {:>12} | {:>10} | {:>11} | {:>10}",
        "Protocol",
        "Streams",
        "Total (MiB)",
        "Agg (MiB/s)",
        "Per-Stream",
        "Connect(ms)",
        "Pool Conns"
    );
    println!("{}", "-".repeat(94));

    // Proxy protocols: single-conn (min_connections=1) + multi-conn striping (min_connections=2)
    let cases = [
        ("http1", h1_addr, UpstreamProtocol::Http1, None, 1),
        (
            "https1",
            https_addr,
            UpstreamProtocol::Https1,
            Some(pki.ca_cert.clone()),
            1,
        ),
        ("h2c (1c)", h2c_addr, UpstreamProtocol::H2c, None, 1),
        ("h2c (2c)", h2c_addr, UpstreamProtocol::H2c, None, 2),
        (
            "http2 (1c)",
            https_addr,
            UpstreamProtocol::Http2,
            Some(pki.ca_cert.clone()),
            1,
        ),
        (
            "http2 (2c)",
            https_addr,
            UpstreamProtocol::Http2,
            Some(pki.ca_cert.clone()),
            2,
        ),
        (
            "http3 (1c)",
            h3_addr,
            UpstreamProtocol::Http3,
            Some(pki.ca_cert.clone()),
            1,
        ),
        (
            "http3 (2c)",
            h3_addr,
            UpstreamProtocol::Http3,
            Some(pki.ca_cert.clone()),
            2,
        ),
    ];

    let filter = std::env::args().nth(1);
    for (label, addr, proto, ca, min_conns) in cases {
        if let Some(ref f) = filter
            && !label.contains(f.as_str())
        {
            continue;
        }
        let mgr = make_mgr(label, addr, proto, ca, min_conns);
        for &n in STREAM_COUNTS {
            let r = bench_protocol(label, mgr.clone(), sink_addr, n).await;
            print_row(&r);
        }
    }

    srv.shutdown().await;
}

fn print_row(r: &BenchResult) {
    println!(
        "{:<14} | {:>7} | {:>12.1} | {:>12.1} | {:>10.1} | {:>11.2} | {:>10}",
        r.protocol,
        r.streams,
        r.total_mib,
        r.agg_mib_s,
        r.per_stream_mib_s,
        r.avg_connect_ms,
        r.pool_conns
    );
}
