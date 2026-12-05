use crate::audit::{AuditEvent, AuditLogger};
use crate::client::config::{ReloadConfig, UpstreamsConfig, UpstreamsSource};
use crate::client::upstream::{UpstreamManager, UpstreamSnapshot};
use crate::error::{Error, Result};
use crate::metrics::{Metrics, ResultLabels};
use arc_swap::ArcSwap;
use chrono::Utc;
use notify::{EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use serde::Serialize;
use std::sync::{Arc, RwLock};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Live reload status exposed to the Web Dashboard and `/api/overview`.
#[derive(Debug, Clone, Serialize)]
pub struct ReloadStatus {
    pub reloadable: bool,
    pub source: String,
    pub version: u64,
    pub last_reloaded_at: Option<String>,
    pub last_trigger: Option<String>,
    pub last_error: Option<String>,
}

/// Manages the active `UpstreamManager` via lock-free `ArcSwap` and handles dynamic hot reload
/// **exclusively** when `upstreams_file` (external file mode) is configured.
///
/// When upstreams are defined inline in the main configuration file, reload is strictly disabled.
pub struct UpstreamsReloader {
    source: UpstreamsSource,
    current: Arc<ArcSwap<UpstreamManager>>,
    reload_lock: std::sync::Mutex<()>,
    status: RwLock<ReloadStatus>,
    metrics: Arc<Metrics>,
    audit: Arc<AuditLogger>,
}

impl UpstreamsReloader {
    pub fn new(
        source: UpstreamsSource,
        initial: UpstreamManager,
        metrics: Arc<Metrics>,
        audit: Arc<AuditLogger>,
    ) -> Arc<Self> {
        let now_rfc3339 = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let reloadable = source.is_reloadable();
        let source_desc = match &source {
            UpstreamsSource::ExternalFile(p) => p.display().to_string(),
            UpstreamsSource::Inline => "inline (reload disabled)".into(),
        };

        if reloadable {
            metrics
                .upstreams_last_reload_timestamp_seconds
                .set(Utc::now().timestamp());
        }

        Arc::new(Self {
            source,
            current: Arc::new(ArcSwap::from_pointee(initial)),
            reload_lock: std::sync::Mutex::new(()),
            status: RwLock::new(ReloadStatus {
                reloadable,
                source: source_desc,
                version: 1,
                last_reloaded_at: Some(now_rfc3339),
                last_trigger: Some("startup".into()),
                last_error: None,
            }),
            metrics,
            audit,
        })
    }

    /// Lock-free load of the currently active `UpstreamManager`.
    pub fn current(&self) -> Arc<UpstreamManager> {
        self.current.load_full()
    }

    pub fn is_reloadable(&self) -> bool {
        self.source.is_reloadable()
    }

    pub fn status(&self) -> ReloadStatus {
        self.status
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn snapshots(&self) -> Vec<UpstreamSnapshot> {
        self.current().snapshots()
    }

    /// Attempts to reload the external `upstreams_file`.
    /// Serialized so concurrent `file_watch`, `SIGHUP`, and API reloads never race out-of-order.
    /// Rejects immediately with `Error::ReloadDisabled` if upstreams are inline.
    pub fn reload(&self, trigger: &str) -> Result<ReloadStatus> {
        let path = match &self.source {
            UpstreamsSource::ExternalFile(p) => p.clone(),
            UpstreamsSource::Inline => {
                let msg = "upstreams are defined inline in the main config and cannot be reloaded; use 'upstreams_file' to enable hot reload";
                tracing::warn!(trigger = %trigger, "{msg}");
                return Err(Error::ReloadDisabled(msg.into()));
            }
        };

        let _guard = self.reload_lock.lock().unwrap_or_else(|e| e.into_inner());

        match self.try_reload_from_path(&path) {
            Ok(count) => {
                let now = Utc::now();
                let now_str = now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
                let new_status = {
                    let mut st = self.status.write().unwrap_or_else(|e| e.into_inner());
                    st.version += 1;
                    st.last_reloaded_at = Some(now_str);
                    st.last_trigger = Some(trigger.to_string());
                    st.last_error = None;
                    st.clone()
                };

                self.metrics
                    .upstreams_reload_total
                    .get_or_create(&ResultLabels {
                        result: "success".into(),
                    })
                    .inc();
                self.metrics
                    .upstreams_last_reload_timestamp_seconds
                    .set(now.timestamp());

                let mut ev = AuditEvent::new("client", "upstreams_reloaded", "ok");
                ev.target = Some(format!(
                    "{} (v{}, {} upstreams)",
                    path.display(),
                    new_status.version,
                    count
                ));
                self.audit.record(ev);

                tracing::info!(
                    trigger = %trigger,
                    path = %path.display(),
                    version = new_status.version,
                    upstreams = count,
                    "reloaded external upstreams configuration"
                );
                Ok(new_status)
            }
            Err(e) => {
                let err_msg = e.to_string();
                {
                    let mut st = self.status.write().unwrap_or_else(|e| e.into_inner());
                    st.last_trigger = Some(trigger.to_string());
                    st.last_error = Some(err_msg.clone());
                }
                self.metrics
                    .upstreams_reload_total
                    .get_or_create(&ResultLabels {
                        result: "error".into(),
                    })
                    .inc();

                let mut ev = AuditEvent::new("client", "upstreams_reload_failed", "error");
                ev.target = Some(path.display().to_string());
                ev.error = Some(err_msg.clone());
                self.audit.record(ev);

                tracing::error!(
                    trigger = %trigger,
                    path = %path.display(),
                    error = %err_msg,
                    "failed to reload external upstreams configuration; keeping previous config"
                );
                Err(Error::Reload(err_msg))
            }
        }
    }

    fn try_reload_from_path(&self, path: &std::path::Path) -> Result<usize> {
        let cfg = UpstreamsConfig::load_from_file(path)?;
        let count = cfg.upstreams.len();
        let manager = UpstreamManager::from_config(&cfg)?;
        self.current.store(Arc::new(manager));
        Ok(count)
    }

    /// Spawns a debounced filesystem watcher for `upstreams_file` when in external file mode
    /// and `reload_cfg.watch_file` is enabled. Does nothing in inline mode.
    pub fn spawn_file_watcher(
        self: &Arc<Self>,
        reload_cfg: &ReloadConfig,
        cancel: CancellationToken,
    ) {
        if !reload_cfg.watch_file {
            return;
        }
        let Some(target_path) = self.source.path().map(|p| p.to_path_buf()) else {
            return;
        };

        let canonical_target = std::fs::canonicalize(&target_path).unwrap_or(target_path.clone());
        let watch_dir = canonical_target
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .to_path_buf();
        let target_file_name = canonical_target.file_name().map(|s| s.to_os_string());
        let debounce = reload_cfg.debounce;
        let reloader = self.clone();

        let watch_target = canonical_target.clone();
        tokio::spawn(async move {
            let (tx, mut rx) = mpsc::channel::<()>(16);

            let mut watcher: RecommendedWatcher = match notify::recommended_watcher(
                move |res: notify::Result<notify::Event>| {
                    if let Ok(event) = res {
                        let relevant_kind = matches!(
                            event.kind,
                            EventKind::Modify(_) | EventKind::Create(_) | EventKind::Remove(_)
                        );
                        if !relevant_kind {
                            return;
                        }
                        let matches_file = event.paths.iter().any(|p| {
                            p == &watch_target
                                || (target_file_name.is_some()
                                    && p.file_name() == target_file_name.as_deref())
                        });
                        if matches_file {
                            let _ = tx.try_send(());
                        }
                    }
                },
            ) {
                Ok(w) => w,
                Err(e) => {
                    tracing::error!(error = %e, "failed to initialize file watcher for upstreams_file");
                    return;
                }
            };

            if let Err(e) = watcher.watch(&watch_dir, RecursiveMode::NonRecursive) {
                tracing::error!(
                    dir = %watch_dir.display(),
                    error = %e,
                    "failed to watch upstreams_file directory"
                );
                return;
            }

            tracing::info!(
                path = %canonical_target.display(),
                "watching external upstreams_file for hot reload"
            );

            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    maybe = rx.recv() => {
                        if maybe.is_none() {
                            break;
                        }
                        // Debounce rapid bursts of editor write/rename events.
                        tokio::time::sleep(debounce).await;
                        while rx.try_recv().is_ok() {}
                        let _ = reloader.reload("file_watch");
                    }
                }
            }
            drop(watcher);
        });
    }
}
