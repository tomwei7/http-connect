use crate::common_config::{AuditConfig, DnsAuditConfig, HttpAuditConfig};
use crate::error::{Error, Result};
use crate::metrics::{EventLabels, Metrics};
use chrono::Utc;
use prometheus_client::metrics::counter::Counter;
use serde::Serialize;
use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::net::IpAddr;
use std::os::unix::fs::MetadataExt;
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
    pub request_id: Option<String>,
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
    instance_id: u128,
    request_seq: AtomicU64,
    write_errors: Counter,
    rotation_errors: Counter,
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
        Self::with_counters(
            cfg,
            on_emit,
            on_drop,
            Counter::default(),
            Counter::default(),
        )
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
            metrics.audit_rotation_errors.clone(),
        )
    }

    fn with_counters(
        cfg: &AuditConfig,
        on_emit: Option<EmitCallback>,
        on_drop: Option<DropCallback>,
        write_errors: Counter,
        rotation_errors: Counter,
    ) -> Result<Arc<Self>> {
        // A new prefix on each start keeps IDs unique across retained JSONL files.
        let mut instance_bytes = [0; 16];
        if cfg.http.enabled {
            getrandom::fill(&mut instance_bytes).map_err(|e| {
                Error::Config(format!("failed to initialize audit request IDs: {e}"))
            })?;
        }
        let recent_capacity = cfg.recent_capacity.max(50);
        let recent = Arc::new(Mutex::new(VecDeque::with_capacity(recent_capacity)));

        let tx = if cfg.enabled {
            let errors = write_errors.clone();
            let rotations = rotation_errors.clone();
            let path = cfg.path.clone().ok_or_else(|| {
                Error::Config("audit.enabled is true but audit.path is not set".into())
            })?;
            // Ensure parent directory exists and file can be opened immediately (fail fast!).
            let writer = open_audit_file(&path).map_err(|e| {
                Error::Config(format!(
                    "failed to open audit log '{}': {e}",
                    path.display()
                ))
            })?;
            let written_bytes = writer.get_ref().metadata()?.len();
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
                        written_bytes,
                        rotation_errors: rotations,
                    };

                    while let Some(cmd) = rx.blocking_recv() {
                        match cmd {
                            AuditCmd::Write(ev) => {
                                if let Ok(line) = serde_json::to_string(&ev)
                                    && let Err(error) = state.write_line(&line)
                                {
                                    report_file_error(&errors, &state.path, "write", error);
                                }
                            }
                            AuditCmd::Flush(done) => {
                                let _ = done.send(());
                            }
                            AuditCmd::Reopen => {
                                if let Err(error) = state.reopen() {
                                    tracing::error!(path = %state.path.display(), %error, "failed to reopen audit log");
                                }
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
            instance_id: u128::from_be_bytes(instance_bytes),
            request_seq: AtomicU64::new(1),
            write_errors,
            rotation_errors,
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

    pub(crate) fn next_request_id(&self) -> String {
        let seq = self.request_seq.fetch_add(1, Ordering::Relaxed);
        format!("{:032x}-{seq}", self.instance_id)
    }

    pub fn write_errors(&self) -> u64 {
        self.write_errors.get()
    }

    pub fn rotation_errors(&self) -> u64 {
        self.rotation_errors.get()
    }

    pub(crate) async fn finish_shutdown(
        &self,
        grace: Duration,
        wait_for_tasks: impl Future<Output = ()>,
    ) {
        let deadline = tokio::time::Instant::now() + grace;
        if tokio::time::timeout_at(deadline, wait_for_tasks)
            .await
            .is_err()
        {
            tracing::warn!("shutdown deadline reached while waiting for active tasks");
        }
        self.drain_until(deadline).await;
    }

    /// Wait for previously queued writes (each line is flushed by the writer).
    async fn drain_until(&self, deadline: tokio::time::Instant) {
        if let Some(tx) = &self.tx {
            let (done, ack) = tokio::sync::oneshot::channel();
            match tokio::time::timeout_at(deadline, async {
                tx.send(AuditCmd::Flush(done)).await.ok()?;
                ack.await.ok()
            })
            .await
            {
                Ok(Some(())) => {}
                Ok(None) => tracing::warn!("audit writer closed before draining"),
                Err(_) => {
                    tracing::warn!("shutdown deadline reached before the audit queue drained")
                }
            }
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
    rotation_errors: Counter,
}

impl FileWriterState {
    fn write_line(&mut self, line: &str) -> std::io::Result<()> {
        let len = line.len() as u64 + 1;
        if self.written_bytes.saturating_add(len) > self.max_bytes
            && let Err(error) = self.rotate()
        {
            // Preserve this event on the open descriptor and retry rotation on the next write.
            report_file_error(&self.rotation_errors, &self.path, "rotate", error);
        }
        writeln!(self.writer, "{line}")?;
        self.writer.flush()?;
        self.written_bytes += len;
        Ok(())
    }

    fn reopen(&mut self) -> io::Result<()> {
        self.writer.flush()?;
        let writer = open_audit_file(&self.path)?;
        self.written_bytes = writer.get_ref().metadata()?.len();
        self.writer = writer;
        Ok(())
    }

    fn rotate(&mut self) -> io::Result<()> {
        self.writer.flush()?;
        // External logrotate or a previous failed reopen may have replaced our file.
        let active = match std::fs::metadata(&self.path) {
            Ok(active) => active,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return self.reopen(),
            Err(e) => return Err(e),
        };
        let open = self.writer.get_ref().metadata()?;
        if (active.dev(), active.ino()) != (open.dev(), open.ino()) {
            return self.reopen();
        }
        if self.max_backups == 0 {
            self.writer.get_ref().set_len(0)?;
            self.written_bytes = 0;
            return Ok(());
        }

        // Move only the contiguous backups that must shift to free slot 1. If a
        // previous rotation stopped midway, reuse the resulting gap on retry.
        let mut last = 0;
        for i in 1..=self.max_backups {
            let src = backup_path(&self.path, i);
            match std::fs::symlink_metadata(&src) {
                Ok(meta) if meta.is_dir() => {
                    return Err(io::Error::other(format!(
                        "backup path is a directory: {}",
                        src.display()
                    )));
                }
                Ok(_) => last = i,
                Err(error) if error.kind() == io::ErrorKind::NotFound => break,
                Err(error) => return Err(error),
            }
        }
        for i in (1..=last.min(self.max_backups - 1)).rev() {
            std::fs::rename(backup_path(&self.path, i), backup_path(&self.path, i + 1))?;
        }
        std::fs::rename(&self.path, backup_path(&self.path, 1))?;
        self.reopen()
    }
}

fn report_file_error(counter: &Counter, path: &Path, operation: &str, error: io::Error) {
    let previous = counter.inc();
    if previous == 0 || previous.is_power_of_two() {
        tracing::error!(path = %path.display(), operation, %error, "audit log operation failed");
    }
}

fn backup_path(base: &Path, idx: usize) -> PathBuf {
    let mut os = base.as_os_str().to_os_string();
    os.push(format!(".{idx}"));
    PathBuf::from(os)
}

fn open_audit_file(path: &Path) -> io::Result<BufWriter<File>> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let file = OpenOptions::new().create(true).append(true).open(path)?;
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

    #[tokio::test(start_paused = true)]
    async fn shutdown_uses_one_deadline_for_tasks_and_queued_writes() {
        let mut logger = AuditLogger::new(&AuditConfig::default(), None, None).unwrap();
        let (tx, _stalled_writer) = mpsc::channel(1);
        Arc::get_mut(&mut logger).unwrap().tx = Some(tx);
        let started = tokio::time::Instant::now();
        let grace = Duration::from_secs(10);
        logger
            .finish_shutdown(grace, tokio::time::sleep(Duration::from_secs(8)))
            .await;
        assert_eq!(started.elapsed(), grace);
    }

    #[test]
    fn rotation_keeps_only_the_configured_number_of_backups() {
        for max_backups in [0, 1, 2] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("audit.jsonl");
            let mut state = FileWriterState {
                writer: open_audit_file(&path).unwrap(),
                path: path.clone(),
                max_bytes: 2,
                max_backups,
                written_bytes: 0,
                rotation_errors: Counter::default(),
            };
            for line in ["a", "b", "c", "d"] {
                state.write_line(line).unwrap();
            }
            assert_eq!(std::fs::read_to_string(&path).unwrap(), "d\n");
            for (offset, expected) in ["c\n", "b\n"].iter().take(max_backups).enumerate() {
                assert_eq!(
                    std::fs::read_to_string(backup_path(&path, offset + 1)).unwrap(),
                    *expected
                );
            }
            assert!(!backup_path(&path, max_backups + 1).exists());
            assert_eq!(state.rotation_errors.get(), 0);
        }
    }

    #[tokio::test]
    async fn failed_rotation_preserves_events_and_retries_after_repair() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let backup = backup_path(&path, 1);
        File::create(&path).unwrap().set_len(1024 * 1024).unwrap();
        std::fs::create_dir(&backup).unwrap();
        let metrics = Metrics::new();
        let logger = AuditLogger::for_runtime(
            &AuditConfig {
                enabled: true,
                path: Some(path.clone()),
                max_size_mb: 1,
                max_backups: 2,
                ..Default::default()
            },
            &metrics,
        )
        .unwrap();
        logger.record(AuditEvent::new("client", "first", "ok"));
        logger
            .drain_until(tokio::time::Instant::now() + Duration::from_secs(2))
            .await;
        assert_eq!(metrics.audit_rotation_errors.get(), 1);
        assert_eq!(logger.write_errors(), 0);
        std::fs::remove_dir(&backup).unwrap();
        logger.record(AuditEvent::new("client", "second", "ok"));
        logger
            .drain_until(tokio::time::Instant::now() + Duration::from_secs(2))
            .await;
        let old = std::fs::read(backup).unwrap();
        let first: serde_json::Value = serde_json::from_slice(&old[1024 * 1024..]).unwrap();
        let second: serde_json::Value = serde_json::from_reader(File::open(path).unwrap()).unwrap();
        assert_eq!(first["event"], "first");
        assert_eq!(second["event"], "second");
        assert_eq!(logger.rotation_errors(), 1);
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
        logger
            .drain_until(tokio::time::Instant::now() + std::time::Duration::from_secs(2))
            .await;
        assert_eq!(logger.write_errors(), 1);
        assert_eq!(logger.dropped_count(), 0);
        assert_eq!(logger.recent(1).len(), 1);
    }
}
