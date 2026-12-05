use crate::common_config::AuditConfig;
use crate::error::{Error, Result};
use chrono::Utc;
use serde::Serialize;
use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

/// Structured JSONL audit event. Never contains credentials or `Proxy-Authorization` values.
#[derive(Debug, Clone, Serialize)]
pub struct AuditEvent {
    pub ts: String,
    pub role: &'static str,
    pub event: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conn_id: Option<u64>,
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

type EmitCallback = Arc<dyn Fn(&str) + Send + Sync>;
type DropCallback = Arc<dyn Fn() + Send + Sync>;

enum AuditCmd {
    Write(Box<AuditEvent>),
    Reopen,
}

/// Non-blocking asynchronous JSONL audit logger with file size rotation, `SIGHUP` reopen,
/// and an in-memory ring buffer for the Web Dashboard.
pub struct AuditLogger {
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
        let recent_capacity = cfg.recent_capacity.max(50);
        let recent = Arc::new(Mutex::new(VecDeque::with_capacity(recent_capacity)));

        let tx = if cfg.enabled {
            let path = cfg.path.clone().ok_or_else(|| {
                Error::Config("audit.enabled is true but audit.path is not set".into())
            })?;
            // Ensure parent directory exists and file can be opened immediately (fail fast!).
            let writer = open_audit_file(&path)?;
            let max_bytes = cfg.max_size_mb.max(1) * 1024 * 1024;
            let max_backups = cfg.max_backups;
            let (tx, mut rx) = mpsc::channel::<AuditCmd>(cfg.buffer_size.max(64));

            tokio::spawn(async move {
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

                while let Some(cmd) = rx.recv().await {
                    match cmd {
                        AuditCmd::Write(ev) => {
                            if let Ok(line) = serde_json::to_string(&ev) {
                                state.write_line(&line);
                            }
                        }
                        AuditCmd::Reopen => {
                            state.reopen();
                        }
                    }
                }
                let _ = state.writer.flush();
            });
            Some(tx)
        } else {
            None
        };

        Ok(Arc::new(Self {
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
        self.recent
            .lock()
            .map(|g| g.iter().rev().take(limit).cloned().collect())
            .unwrap_or_default()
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
    fn write_line(&mut self, line: &str) {
        let len = line.len() as u64 + 1;
        if self.written_bytes + len > self.max_bytes {
            self.rotate();
        }
        if writeln!(self.writer, "{line}").is_ok() {
            let _ = self.writer.flush();
            self.written_bytes += len;
        }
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
