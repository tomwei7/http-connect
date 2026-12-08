use crate::common_config::{AuditConfig, DnsAuditConfig, HttpAuditConfig};
use crate::error::{Error, Result};
use crate::metrics::{EventLabels, Metrics};
use chrono::Utc;
use prometheus_client::metrics::counter::Counter;
use serde::Serialize;
use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

#[derive(Debug, Clone, Serialize)]
pub struct DnsQueryFields {
    pub transport: &'static str,
    pub resolver: String,
    pub resolver_transport: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub qname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub qtype: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rcode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub answer_count: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub truncated: Option<bool>,
    pub delivery: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub answer_ips: Option<Vec<IpAddr>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub answer_ips_omitted: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HttpRequestFields {
    pub method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_source: Option<&'static str>,
}

/// Structured JSONL audit event. Never contains credentials or `Proxy-Authorization` values.
#[derive(Debug, Clone, Serialize)]
pub struct AuditEvent {
    pub ts: String,
    pub role: &'static str,
    pub event: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conn_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    #[serde(flatten)]
    pub dns: Option<Box<DnsQueryFields>>,
    #[serde(flatten)]
    pub http: Option<Box<HttpRequestFields>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inbound: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_addr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub orig_dst: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sniff_protocol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sniffed_host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connect_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_tx: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_rx: Option<u64>,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl AuditEvent {
    pub fn new(role: &'static str, event: impl Into<String>, status: impl Into<String>) -> Self {
        Self {
            ts: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            role,
            event: event.into(),
            conn_id: None,
            request_id: None,
            reason: None,
            dns: None,
            http: None,
            inbound: None,
            mode: None,
            client_addr: None,
            orig_dst: None,
            sniff_protocol: None,
            sniffed_host: None,
            target: None,
            upstream: None,
            protocol: None,
            username: None,
            status_code: None,
            connect_ms: None,
            duration_ms: None,
            bytes_tx: None,
            bytes_rx: None,
            status: status.into(),
            error: None,
        }
    }
}

/// Emits exactly once, including when an admitted request is cancelled mid-flight.
pub(crate) struct PendingAudit {
    logger: Arc<AuditLogger>,
    start: Instant,
    event: Option<Box<AuditEvent>>,
}

impl PendingAudit {
    pub(crate) fn new(logger: &Arc<AuditLogger>, start: Instant, mut event: AuditEvent) -> Self {
        event.reason = Some("cancelled");
        Self {
            logger: logger.clone(),
            start,
            event: Some(Box::new(event)),
        }
    }

    pub(crate) fn event(&mut self) -> &mut AuditEvent {
        self.event
            .as_deref_mut()
            .expect("event is present until drop")
    }
}

impl Drop for PendingAudit {
    fn drop(&mut self) {
        if let Some(mut event) = self.event.take() {
            event.duration_ms = Some(self.start.elapsed().as_millis() as u64);
            self.logger.record(*event);
        }
    }
}

type EmitCallback = Arc<dyn Fn(&str) + Send + Sync>;
type DropCallback = Arc<dyn Fn() + Send + Sync>;

enum AuditCmd {
    Write(Box<AuditEvent>),
    Reopen,
    Flush(tokio::sync::oneshot::Sender<()>),
}

/// Non-blocking asynchronous JSONL audit logger with file size rotation, `SIGHUP` reopen,
/// and an in-memory ring buffer for the Web Dashboard.
pub struct AuditLogger {
    pub(crate) dns: DnsAuditConfig,
    pub(crate) http: HttpAuditConfig,
    request_seq: AtomicU64,
    write_errors: Counter,
    tx: Option<mpsc::Sender<AuditCmd>>,
    recent: Arc<Mutex<VecDeque<AuditEvent>>>,
    recent_capacity: usize,
    dropped: AtomicU64,
    on_emit: Option<EmitCallback>,
    on_drop: Option<DropCallback>,
}

impl AuditLogger {
    /// Creates an `AuditLogger`. Always keeps the in-memory ring buffer active for the
    /// Dashboard; writes JSONL to disk asynchronously when `cfg.enabled && cfg.path.is_some()`.
    pub fn new(
        cfg: &AuditConfig,
        on_emit: Option<EmitCallback>,
        on_drop: Option<DropCallback>,
    ) -> Result<Arc<Self>> {
        Self::with_counters(cfg, on_emit, on_drop, Counter::default())
    }

    pub(crate) fn for_runtime(cfg: &AuditConfig, metrics: &Metrics) -> Result<Arc<Self>> {
        let events = metrics.audit_events_total.clone();
        let drops = metrics.audit_dropped_total.clone();
        Self::with_counters(
            cfg,
            Some(Arc::new(move |event| {
                events
                    .get_or_create(&EventLabels {
                        event: event.to_owned(),
                    })
                    .inc();
            })),
            Some(Arc::new(move || {
                drops.inc();
            })),
            metrics.audit_write_errors.clone(),
        )
    }

    fn with_counters(
        cfg: &AuditConfig,
        on_emit: Option<EmitCallback>,
        on_drop: Option<DropCallback>,
        write_errors: Counter,
    ) -> Result<Arc<Self>> {
        let recent_capacity = cfg.recent_capacity.max(50);
        let recent = Arc::new(Mutex::new(VecDeque::with_capacity(recent_capacity)));

        let tx = if cfg.enabled {
            let errors = write_errors.clone();
            let path = cfg.path.clone().ok_or_else(|| {
                Error::Config("audit.enabled is true but audit.path is not set".into())
            })?;
            // Ensure parent directory exists and file can be opened immediately (fail fast!).
            let writer = open_audit_file(&path)?;
            let max_bytes = cfg.max_size_mb.max(1) * 1024 * 1024;
            let max_backups = cfg.max_backups;
            let (tx, mut rx) = mpsc::channel::<AuditCmd>(cfg.buffer_size.max(64));

            std::thread::Builder::new()
                .name("audit-writer".into())
                .spawn(move || {
                    let mut state = FileWriterState {
                        path,
                        max_bytes,
                        max_backups,
                        writer,
                        written_bytes: 0,
                    };
                    if let Ok(meta) = std::fs::metadata(&state.path) {
                        state.written_bytes = meta.len();
                    }

                    while let Some(cmd) = rx.blocking_recv() {
                        match cmd {
                            AuditCmd::Write(ev) => {
                                if let Ok(line) = serde_json::to_string(&ev)
                                    && let Err(error) = state.write_line(&line)
                                {
                                    let previous = errors.inc();
                                    if previous == 0 || previous.is_power_of_two() {
                                        tracing::error!(%error, "audit file write failed");
                                    }
                                }
                            }
                            AuditCmd::Flush(done) => {
                                let _ = done.send(());
                            }
                            AuditCmd::Reopen => {
                                state.reopen();
                            }
                        }
                    }
                    let _ = state.writer.flush();
                })?;
            Some(tx)
        } else {
            None
        };

        Ok(Arc::new(Self {
            dns: cfg.dns,
            http: cfg.http,
            request_seq: AtomicU64::new(1),
            write_errors,
            tx,
            recent,
            recent_capacity,
            dropped: AtomicU64::new(0),
            on_emit,
            on_drop,
        }))
    }

    /// Emits an audit event without blocking the data plane.
    pub fn record(&self, event: AuditEvent) {
        if let Some(cb) = &self.on_emit {
            cb(&event.event);
        }

        if let Ok(mut guard) = self.recent.lock() {
            if guard.len() >= self.recent_capacity {
                guard.pop_front();
            }
            guard.push_back(event.clone());
        }

        if let Some(tx) = &self.tx
            && tx.try_send(AuditCmd::Write(Box::new(event))).is_err()
        {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            if let Some(cb) = &self.on_drop {
                cb();
            }
        }
    }

    /// Requests the background writer to reopen the audit log file (for `logrotate` / `SIGHUP`).
    pub fn reopen(&self) {
        if let Some(tx) = &self.tx {
            let _ = tx.try_send(AuditCmd::Reopen);
        }
    }

    /// Returns up to `limit` most recent audit events (newest first).
    pub fn recent(&self, limit: usize) -> Vec<AuditEvent> {
        self.recent_filtered(limit, None)
    }

    pub fn recent_filtered(&self, limit: usize, event: Option<&str>) -> Vec<AuditEvent> {
        self.recent
            .lock()
            .map(|g| {
                g.iter()
                    .rev()
                    .filter(|e| event.is_none_or(|kind| kind == e.event))
                    .take(limit)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    pub(crate) fn next_request_id(&self) -> u64 {
        self.request_seq.fetch_add(1, Ordering::Relaxed)
    }

    pub fn write_errors(&self) -> u64 {
        self.write_errors.get()
    }

    /// Wait for previously queued writes (each line is flushed by the writer).
    pub(crate) async fn drain(&self, grace: Duration) {
        if let Some(tx) = &self.tx {
            let (done, ack) = tokio::sync::oneshot::channel();
            let _ = tokio::time::timeout(grace, async {
                if tx.send(AuditCmd::Flush(done)).await.is_ok() {
                    let _ = ack.await;
                }
            })
            .await;
        }
    }

    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

struct FileWriterState {
    path: PathBuf,
    max_bytes: u64,
    max_backups: usize,
    writer: BufWriter<File>,
    written_bytes: u64,
}

impl FileWriterState {
    fn write_line(&mut self, line: &str) -> std::io::Result<()> {
        let len = line.len() as u64 + 1;
        if self.written_bytes + len > self.max_bytes {
            self.rotate();
        }
        writeln!(self.writer, "{line}")?;
        self.writer.flush()?;
        self.written_bytes += len;
        Ok(())
    }

    fn reopen(&mut self) {
        let _ = self.writer.flush();
        match open_audit_file(&self.path) {
            Ok(w) => {
                self.writer = w;
                self.written_bytes = std::fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0);
            }
            Err(e) => {
                tracing::error!(path = %self.path.display(), error = %e, "failed to reopen audit log file");
            }
        }
    }

    fn rotate(&mut self) {
        let _ = self.writer.flush();
        if self.max_backups > 0 {
            for i in (1..self.max_backups).rev() {
                let src = backup_path(&self.path, i);
                let dst = backup_path(&self.path, i + 1);
                if src.exists() {
                    let _ = std::fs::rename(&src, &dst);
                }
            }
            let first = backup_path(&self.path, 1);
            let _ = std::fs::rename(&self.path, &first);
        } else {
            let _ = std::fs::remove_file(&self.path);
        }

        match open_audit_file(&self.path) {
            Ok(w) => {
                self.writer = w;
                self.written_bytes = 0;
            }
            Err(e) => {
                tracing::error!(path = %self.path.display(), error = %e, "failed to rotate audit log file");
            }
        }
    }
}

fn backup_path(base: &Path, idx: usize) -> PathBuf {
    let mut os = base.as_os_str().to_os_string();
    os.push(format!(".{idx}"));
    PathBuf::from(os)
}

fn open_audit_file(path: &Path) -> Result<BufWriter<File>> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| {
            Error::Config(format!(
                "failed to create audit log directory '{}': {e}",
                parent.display()
            ))
        })?;
    }
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| {
            Error::Config(format!(
                "failed to open audit log file '{}': {e}",
                path.display()
            ))
        })?;
    Ok(BufWriter::new(file))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_queue_counts_drops_and_retains_recent_events() {
        let mut logger = AuditLogger::new(&AuditConfig::default(), None, None).unwrap();
        let (tx, _rx) = mpsc::channel(1);
        Arc::get_mut(&mut logger).unwrap().tx = Some(tx);
        logger.record(AuditEvent::new("client", "dns_query", "responded"));
        logger.record(AuditEvent::new("client", "http_request", "responded"));
        assert_eq!(logger.dropped_count(), 1);
        assert_eq!(logger.write_errors(), 0);
        assert_eq!(logger.recent(10).len(), 2);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn disk_write_errors_are_counted_separately_from_queue_drops() {
        let logger = AuditLogger::new(
            &AuditConfig {
                enabled: true,
                path: Some("/dev/full".into()),
                ..Default::default()
            },
            None,
            None,
        )
        .unwrap();
        logger.record(AuditEvent::new("client", "http_request", "responded"));
        logger.drain(Duration::from_secs(2)).await;
        assert_eq!(logger.write_errors(), 1);
        assert_eq!(logger.dropped_count(), 0);
        assert_eq!(logger.recent(1).len(), 1);
    }
}
