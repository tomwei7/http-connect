use crate::audit::{AuditEvent, AuditLogger};
use crate::client::config::{ReloadConfig, ReloadHookConfig, UpstreamsConfig, UpstreamsSource};
use crate::client::upstream::{UpstreamManager, UpstreamSnapshot, spawn_health_checks};
use crate::error::{Error, Result};
use crate::metrics::{Metrics, ResultLabels};
use arc_swap::ArcSwap;
use chrono::Utc;
use notify::{EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use serde::Serialize;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::mpsc;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

/// Maximum number of bytes retained in memory from hook stdout/stderr pipes.
/// Pipes are always drained to EOF to avoid deadlocking the child process.
const HOOK_OUTPUT_CAP_BYTES: usize = 8 * 1024;
/// Maximum number of characters included from hook stderr in error summaries.
const HOOK_ERROR_MAX_CHARS: usize = 512;

/// Live reload status exposed to the Web Dashboard and `/api/overview`.
#[derive(Debug, Clone, Serialize)]
pub struct ReloadStatus {
    pub reloadable: bool,
    pub source: String,
    pub version: u64,
    pub last_reloaded_at: Option<String>,
    pub last_checked_at: Option<String>,
    pub last_trigger: Option<String>,
    pub last_error: Option<String>,
}

enum HookRunError {
    Cancelled,
    Failed(String),
}

struct ReloadState {
    /// Exact raw bytes of the currently active `UpstreamManager`.
    last_loaded_bytes: Option<Vec<u8>>,
    /// Raw bytes observed on disk at the end of the latest hook/check attempt (even if the hook
    /// failed or the written file was invalid). Used by `file_watch` to prevent self-triggered
    /// spin loops while still allowing `periodic_check` and manual reloads to retry.
    last_observed_bytes: Option<Vec<u8>>,
}

/// DNS sessions belong to the published routing generation. A transparent tunnel holding an old
/// manager does not retain DNS sessions after the last DNS query from that generation finishes.
pub(super) struct Generation {
    pub manager: Arc<UpstreamManager>,
    pub dns_pool: std::sync::OnceLock<super::dns::DnsPool>,
}

impl Generation {
    fn new(manager: Arc<UpstreamManager>) -> Self {
        Self {
            manager,
            dns_pool: Default::default(),
        }
    }
}

/// Manages the active `UpstreamManager` via lock-free `ArcSwap` and handles dynamic hot reload
/// **exclusively** when `upstreams_file` (external file mode) is configured.
///
/// When upstreams are defined inline in the main configuration file, reload is strictly disabled.
pub struct UpstreamsReloader {
    source: UpstreamsSource,
    pre_check_hook: Option<ReloadHookConfig>,
    shutdown: CancellationToken,
    current: ArcSwap<Generation>,
    /// Per-generation cancellation token for active upstream health check tasks.
    /// `None` until `start_health_checks()` is called; replaced and cancelled on every reload.
    health_check_gen: std::sync::Mutex<Option<CancellationToken>>,
    /// Tracks all spawned active health-check tasks so graceful shutdown waits for them to exit.
    health_check_tasks: TaskTracker,
    /// Serializes all check/reload operations and tracks loaded/observed file snapshots.
    reload_state: tokio::sync::Mutex<ReloadState>,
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
        Self::with_reload_config(
            source,
            initial,
            None,
            &ReloadConfig::default(),
            CancellationToken::new(),
            metrics,
            audit,
        )
    }

    pub fn with_reload_config(
        source: UpstreamsSource,
        initial: UpstreamManager,
        initial_bytes: Option<Vec<u8>>,
        reload_cfg: &ReloadConfig,
        shutdown: CancellationToken,
        metrics: Arc<Metrics>,
        audit: Arc<AuditLogger>,
    ) -> Arc<Self> {
        let now_rfc3339 = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let reloadable = source.is_reloadable();
        let (source_desc, snapshot_bytes) = match &source {
            UpstreamsSource::ExternalFile(p) => (
                p.display().to_string(),
                initial_bytes.or_else(|| std::fs::read(p).ok()),
            ),
            UpstreamsSource::Inline => ("inline (reload disabled)".into(), None),
        };

        if reloadable {
            metrics
                .upstreams_last_reload_timestamp_seconds
                .set(Utc::now().timestamp());
        }

        Arc::new(Self {
            source,
            pre_check_hook: reload_cfg.pre_check_hook.clone(),
            shutdown,
            current: ArcSwap::from_pointee(Generation::new(Arc::new(initial))),
            health_check_gen: std::sync::Mutex::new(None),
            health_check_tasks: TaskTracker::new(),
            reload_state: tokio::sync::Mutex::new(ReloadState {
                last_loaded_bytes: snapshot_bytes.clone(),
                last_observed_bytes: snapshot_bytes,
            }),
            status: RwLock::new(ReloadStatus {
                reloadable,
                source: source_desc,
                version: 1,
                last_reloaded_at: Some(now_rfc3339),
                last_checked_at: None,
                last_trigger: Some("startup".into()),
                last_error: None,
            }),
            metrics,
            audit,
        })
    }

    /// Starts active health checks for the currently active `UpstreamManager` (works in both
    /// external-file and inline modes). Subsequent hot reloads automatically cancel the old
    /// generation's probes and start probes for the new generation.
    pub fn start_health_checks(&self) {
        if self.shutdown.is_cancelled() {
            return;
        }
        let (mgr, new_token) = {
            let mut guard = self
                .health_check_gen
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if self.shutdown.is_cancelled() {
                return;
            }
            if let Some(old_token) = guard.take() {
                old_token.cancel();
            }
            let next = self.shutdown.child_token();
            *guard = Some(next.clone());
            // Load `current` while holding `health_check_gen` to prevent a TOCTOU race with a
            // concurrent `swap_manager` from an early `/api/reload`.
            (self.current(), next)
        };
        self.metrics.sync_upstreams(&mgr.snapshots());
        spawn_health_checks(
            mgr,
            new_token,
            self.metrics.clone(),
            self.audit.clone(),
            Some(&self.health_check_tasks),
        );
    }

    /// Waits for all active health-check tasks to finish exiting during graceful shutdown.
    pub async fn wait_health_checks_stopped(&self) {
        {
            let mut guard = self
                .health_check_gen
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(token) = guard.take() {
                token.cancel();
            }
        }
        self.health_check_tasks.close();
        self.health_check_tasks.wait().await;
    }

    fn swap_manager(&self, new_mgr: Arc<UpstreamManager>) {
        let next_hc_token = {
            let mut guard = self
                .health_check_gen
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            self.current
                .store(Arc::new(Generation::new(new_mgr.clone())));
            if guard.is_none() || self.shutdown.is_cancelled() {
                None
            } else {
                if let Some(old_token) = guard.take() {
                    old_token.cancel();
                }
                let next = self.shutdown.child_token();
                *guard = Some(next.clone());
                Some(next)
            }
        };
        // Immediately sync & prune stale Prometheus gauge series for removed/renamed upstreams.
        self.metrics.sync_upstreams(&new_mgr.snapshots());
        if let Some(token) = next_hc_token {
            spawn_health_checks(
                new_mgr,
                token,
                self.metrics.clone(),
                self.audit.clone(),
                Some(&self.health_check_tasks),
            );
        }
    }

    /// Lock-free load of the currently active `UpstreamManager`.
    pub fn current(&self) -> Arc<UpstreamManager> {
        self.current.load().manager.clone()
    }

    pub(super) fn generation(&self) -> Arc<Generation> {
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

    /// Forces a reload of the external `upstreams_file` (used by `SIGHUP` and `POST /api/reload`).
    /// Runs `pre_check_hook` first when configured; aborts and preserves active upstreams on hook failure.
    /// Rejects immediately with `Error::ReloadDisabled` if upstreams are inline.
    pub async fn reload(&self, trigger: &str) -> Result<ReloadStatus> {
        let path = self.external_path(trigger)?;
        let Some(mut state) = self.lock_reload_state(Some(&self.shutdown)).await else {
            return Err(Error::Reload("reload cancelled during shutdown".into()));
        };

        if let Some(hook) = &self.pre_check_hook
            && let Err(err) = run_pre_check_hook(hook, &path, trigger, Some(&self.shutdown)).await
        {
            state.last_observed_bytes = tokio::fs::read(&path).await.ok();
            return match err {
                HookRunError::Cancelled => {
                    Err(Error::Reload("reload cancelled during shutdown".into()))
                }
                HookRunError::Failed(msg) => {
                    self.record_reload_failure(&path, trigger, &msg);
                    Err(Error::Reload(msg))
                }
            };
        }

        let raw_bytes = match read_upstreams_bytes(&path).await {
            Ok(b) => b,
            Err(e) => {
                state.last_observed_bytes = None;
                let msg = e.to_string();
                self.record_reload_failure(&path, trigger, &msg);
                return Err(Error::Reload(msg));
            }
        };

        state.last_observed_bytes = Some(raw_bytes.clone());

        match build_manager_from_bytes_async(path.clone(), raw_bytes.clone()).await {
            Ok((manager, count)) => {
                self.swap_manager(Arc::new(manager));
                state.last_loaded_bytes = Some(raw_bytes);
                Ok(self.record_reload_success(&path, trigger, count))
            }
            Err(e) => {
                let msg = e.to_string();
                self.record_reload_failure(&path, trigger, &msg);
                Err(Error::Reload(msg))
            }
        }
    }

    /// Runs `pre_check_hook` (if configured), checks whether `upstreams_file` content changed
    /// since the last loaded version, and reloads only if changed.
    ///
    /// Returns `Ok(Some(status))` when a reload occurred, or `Ok(None)` when the file was unchanged
    /// (or cancelled during shutdown).
    pub async fn check_and_reload(
        &self,
        trigger: &str,
        cancel: Option<&CancellationToken>,
    ) -> Result<Option<ReloadStatus>> {
        let path = self.external_path(trigger)?;
        let effective_cancel = cancel.unwrap_or(&self.shutdown);
        let Some(mut state) = self.lock_reload_state(Some(effective_cancel)).await else {
            return Ok(None);
        };
        self.run_hook_and_reload_if_changed(&path, trigger, &mut state, Some(effective_cancel))
            .await
    }

    /// Handles a debounced `notify` filesystem event for `upstreams_file`.
    ///
    /// First checks whether on-disk bytes differ from both `last_loaded_bytes` and
    /// `last_observed_bytes` so that writes made by our own `pre_check_hook` (including failed
    /// hooks or invalid generated configs) never trigger duplicate reloads or infinite watch loops.
    async fn handle_file_watch_event(
        &self,
        cancel: &CancellationToken,
    ) -> Result<Option<ReloadStatus>> {
        let path = self.external_path("file_watch")?;
        let Some(mut state) = self.lock_reload_state(Some(cancel)).await else {
            return Ok(None);
        };

        if let Ok(disk_bytes) = tokio::fs::read(&path).await
            && (state.last_loaded_bytes.as_deref() == Some(disk_bytes.as_slice())
                || state.last_observed_bytes.as_deref() == Some(disk_bytes.as_slice()))
        {
            tracing::debug!(
                path = %path.display(),
                "ignoring file_watch event because upstreams_file matches last loaded/observed snapshot"
            );
            return Ok(None);
        }

        self.run_hook_and_reload_if_changed(&path, "file_watch", &mut state, Some(cancel))
            .await
    }

    async fn run_hook_and_reload_if_changed(
        &self,
        path: &Path,
        trigger: &str,
        state: &mut ReloadState,
        cancel: Option<&CancellationToken>,
    ) -> Result<Option<ReloadStatus>> {
        if let Some(hook) = &self.pre_check_hook
            && let Err(err) = run_pre_check_hook(hook, path, trigger, cancel).await
        {
            state.last_observed_bytes = tokio::fs::read(path).await.ok();
            return match err {
                HookRunError::Cancelled => Ok(None),
                HookRunError::Failed(msg) => {
                    self.record_reload_failure(path, trigger, &msg);
                    Err(Error::Reload(msg))
                }
            };
        }

        let raw_bytes = match read_upstreams_bytes(path).await {
            Ok(b) => b,
            Err(e) => {
                state.last_observed_bytes = None;
                let msg = e.to_string();
                self.record_reload_failure(path, trigger, &msg);
                return Err(Error::Reload(msg));
            }
        };

        state.last_observed_bytes = Some(raw_bytes.clone());

        if state.last_loaded_bytes.as_deref() == Some(raw_bytes.as_slice()) {
            self.record_check_unchanged();
            tracing::debug!(
                trigger = %trigger,
                path = %path.display(),
                "upstreams_file unchanged after check; skipping reload"
            );
            return Ok(None);
        }

        match build_manager_from_bytes_async(path.to_path_buf(), raw_bytes.clone()).await {
            Ok((manager, count)) => {
                self.swap_manager(Arc::new(manager));
                state.last_loaded_bytes = Some(raw_bytes);
                Ok(Some(self.record_reload_success(path, trigger, count)))
            }
            Err(e) => {
                let msg = e.to_string();
                self.record_reload_failure(path, trigger, &msg);
                Err(Error::Reload(msg))
            }
        }
    }

    async fn lock_reload_state(
        &self,
        cancel: Option<&CancellationToken>,
    ) -> Option<tokio::sync::MutexGuard<'_, ReloadState>> {
        if let Some(token) = cancel {
            tokio::select! {
                biased;
                _ = token.cancelled() => None,
                guard = self.reload_state.lock() => Some(guard),
            }
        } else {
            Some(self.reload_state.lock().await)
        }
    }

    fn external_path(&self, trigger: &str) -> Result<PathBuf> {
        match &self.source {
            UpstreamsSource::ExternalFile(p) => Ok(p.clone()),
            UpstreamsSource::Inline => {
                let msg = "upstreams are defined inline in the main config and cannot be reloaded; use 'upstreams_file' to enable hot reload";
                tracing::warn!(trigger = %trigger, "{msg}");
                Err(Error::ReloadDisabled(msg.into()))
            }
        }
    }

    fn record_check_unchanged(&self) {
        let now_str = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let mut st = self.status.write().unwrap_or_else(|e| e.into_inner());
        st.last_checked_at = Some(now_str);
        st.last_error = None;
    }

    fn record_reload_success(&self, path: &Path, trigger: &str, count: usize) -> ReloadStatus {
        let now = Utc::now();
        let now_str = now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let new_status = {
            let mut st = self.status.write().unwrap_or_else(|e| e.into_inner());
            st.version += 1;
            st.last_reloaded_at = Some(now_str.clone());
            st.last_checked_at = Some(now_str);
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
            "{} (trigger={}, v{}, {} upstreams)",
            path.display(),
            trigger,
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
        new_status
    }

    fn record_reload_failure(&self, path: &Path, trigger: &str, err_msg: &str) {
        let now_str = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        {
            let mut st = self.status.write().unwrap_or_else(|e| e.into_inner());
            st.last_checked_at = Some(now_str);
            st.last_trigger = Some(trigger.to_string());
            st.last_error = Some(err_msg.to_string());
        }
        self.metrics
            .upstreams_reload_total
            .get_or_create(&ResultLabels {
                result: "error".into(),
            })
            .inc();

        let mut ev = AuditEvent::new("client", "upstreams_reload_failed", "error");
        ev.target = Some(format!("{} (trigger={trigger})", path.display()));
        ev.error = Some(err_msg.to_string());
        self.audit.record(ev);

        tracing::error!(
            trigger = %trigger,
            path = %path.display(),
            error = %err_msg,
            "failed to reload external upstreams configuration; keeping previous config"
        );
    }

    /// Spawns all enabled background reload tasks (`watch_file` and optional `check_interval`)
    /// into `tasks` so `ClientRuntime::shutdown` awaits clean termination (including hook cleanup).
    /// Does nothing in inline mode.
    pub fn spawn_watchers(
        self: &Arc<Self>,
        reload_cfg: &ReloadConfig,
        cancel: CancellationToken,
        tasks: &mut JoinSet<()>,
    ) {
        if !self.is_reloadable() {
            if reload_cfg.check_interval.is_some() || reload_cfg.pre_check_hook.is_some() {
                tracing::warn!(
                    "reload.check_interval / reload.pre_check_hook are ignored because upstreams are configured inline"
                );
            }
            return;
        }
        self.spawn_file_watcher_into(reload_cfg, cancel.clone(), tasks);
        self.spawn_periodic_checker_into(reload_cfg, cancel, tasks);
    }

    /// Spawns a debounced filesystem watcher for `upstreams_file` when in external file mode
    /// and `reload_cfg.watch_file` is enabled. Does nothing in inline mode.
    pub fn spawn_file_watcher(
        self: &Arc<Self>,
        reload_cfg: &ReloadConfig,
        cancel: CancellationToken,
    ) {
        if let Some(fut) = self.prepare_file_watcher(reload_cfg, cancel) {
            tokio::spawn(fut);
        }
    }

    fn spawn_file_watcher_into(
        self: &Arc<Self>,
        reload_cfg: &ReloadConfig,
        cancel: CancellationToken,
        tasks: &mut JoinSet<()>,
    ) {
        if let Some(fut) = self.prepare_file_watcher(reload_cfg, cancel) {
            tasks.spawn(fut);
        }
    }

    /// Synchronously arms the `notify` watcher (supporting both regular files and symlinks such as
    /// Kubernetes ConfigMap atomic rotations) and returns the async event loop future.
    fn prepare_file_watcher(
        self: &Arc<Self>,
        reload_cfg: &ReloadConfig,
        cancel: CancellationToken,
    ) -> Option<impl std::future::Future<Output = ()> + Send + 'static> {
        if !reload_cfg.watch_file {
            return None;
        }
        let target_path = self.source.path()?.to_path_buf();

        // Keep the non-dereferenced absolute path so symlink swaps (e.g. `ln -sfn` or Kubernetes
        // ConfigMap `..data`) are detected, and also watch the canonical target's parent if it
        // lives in a different directory.
        let abs_target = std::path::absolute(&target_path).unwrap_or_else(|_| target_path.clone());
        let watch_dir = abs_target
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        let canonical_target = std::fs::canonicalize(&target_path).ok();
        let canonical_watch_dir = canonical_target
            .as_ref()
            .and_then(|p| p.parent())
            .filter(|p| !p.as_os_str().is_empty() && *p != watch_dir.as_path())
            .map(Path::to_path_buf);

        let mut match_names: Vec<OsString> = Vec::new();
        if let Some(name) = abs_target.file_name() {
            match_names.push(name.to_os_string());
        }
        if let Some(canon_name) = canonical_target.as_ref().and_then(|p| p.file_name())
            && !match_names.iter().any(|n| n.as_os_str() == canon_name)
        {
            match_names.push(canon_name.to_os_string());
        }
        let is_symlink = std::fs::symlink_metadata(&abs_target)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false);
        if is_symlink {
            match_names.push(OsString::from("..data"));
        }

        let (tx, mut rx) = mpsc::channel::<()>(16);
        let abs_match_target = abs_target.clone();
        let canon_match_target = canonical_target.clone();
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
                        p == &abs_match_target
                            || canon_match_target.as_ref().is_some_and(|c| p == c)
                            || p.file_name()
                                .is_some_and(|name| match_names.iter().any(|m| m == name))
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
                return None;
            }
        };

        if let Err(e) = watcher.watch(&watch_dir, RecursiveMode::NonRecursive) {
            tracing::error!(
                dir = %watch_dir.display(),
                error = %e,
                "failed to watch upstreams_file directory"
            );
            return None;
        }
        if let Some(extra_dir) = &canonical_watch_dir
            && let Err(e) = watcher.watch(extra_dir, RecursiveMode::NonRecursive)
        {
            tracing::warn!(
                dir = %extra_dir.display(),
                error = %e,
                "failed to watch canonical symlink target directory for upstreams_file"
            );
        }

        tracing::info!(
            path = %abs_target.display(),
            "watching external upstreams_file for hot reload"
        );

        let debounce = reload_cfg.debounce;
        let reloader = self.clone();

        Some(async move {
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    maybe = rx.recv() => {
                        if maybe.is_none() {
                            break;
                        }
                        // Debounce rapid bursts of editor write/rename events.
                        tokio::select! {
                            _ = cancel.cancelled() => break,
                            _ = tokio::time::sleep(debounce) => {}
                        }
                        while rx.try_recv().is_ok() {}
                        let _ = reloader.handle_file_watch_event(&cancel).await;
                    }
                }
            }
            drop(watcher);
        })
    }

    /// Spawns a periodic check loop when `reload_cfg.check_interval` is configured in external file mode.
    /// Does not execute immediately at startup; waits one `check_interval` before the first check.
    pub fn spawn_periodic_checker(
        self: &Arc<Self>,
        reload_cfg: &ReloadConfig,
        cancel: CancellationToken,
    ) {
        if let Some(fut) = self.prepare_periodic_checker(reload_cfg, cancel) {
            tokio::spawn(fut);
        }
    }

    fn spawn_periodic_checker_into(
        self: &Arc<Self>,
        reload_cfg: &ReloadConfig,
        cancel: CancellationToken,
        tasks: &mut JoinSet<()>,
    ) {
        if let Some(fut) = self.prepare_periodic_checker(reload_cfg, cancel) {
            tasks.spawn(fut);
        }
    }

    fn prepare_periodic_checker(
        self: &Arc<Self>,
        reload_cfg: &ReloadConfig,
        cancel: CancellationToken,
    ) -> Option<impl std::future::Future<Output = ()> + Send + 'static> {
        let interval_dur = reload_cfg.check_interval?;
        let target_path = self.source.path()?.to_path_buf();

        if let Some(hook) = &reload_cfg.pre_check_hook
            && hook.timeout >= interval_dur
        {
            tracing::warn!(
                check_interval = ?interval_dur,
                hook_timeout = ?hook.timeout,
                "reload.pre_check_hook.timeout is >= reload.check_interval; slow hooks will delay subsequent ticks"
            );
        }

        let reloader = self.clone();
        let has_hook = reload_cfg.pre_check_hook.is_some();

        Some(async move {
            tracing::info!(
                path = %target_path.display(),
                interval = ?interval_dur,
                has_pre_check_hook = has_hook,
                "starting periodic upstreams_file checker"
            );

            let start = tokio::time::Instant::now() + interval_dur;
            let mut ticker = tokio::time::interval_at(start, interval_dur);
            ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);

            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        let _ = reloader.check_and_reload("periodic_check", Some(&cancel)).await;
                    }
                }
            }
        })
    }
}

async fn read_upstreams_bytes(path: &Path) -> Result<Vec<u8>> {
    tokio::fs::read(path).await.map_err(|e| {
        Error::Config(format!(
            "failed to read upstreams file '{}': {e}",
            path.display()
        ))
    })
}

async fn build_manager_from_bytes_async(
    path: PathBuf,
    raw_bytes: Vec<u8>,
) -> Result<(UpstreamManager, usize)> {
    tokio::task::spawn_blocking(move || build_manager_from_bytes(&path, &raw_bytes))
        .await
        .map_err(|e| Error::Reload(format!("upstreams builder task failed: {e}")))?
}

fn build_manager_from_bytes(path: &Path, raw_bytes: &[u8]) -> Result<(UpstreamManager, usize)> {
    let raw = std::str::from_utf8(raw_bytes).map_err(|e| {
        Error::Config(format!(
            "upstreams file '{}' is not valid UTF-8: {e}",
            path.display()
        ))
    })?;
    let base_dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let cfg = UpstreamsConfig::parse_str(raw, base_dir)?;
    let count = cfg.upstreams.len();
    let manager = UpstreamManager::from_config(&cfg)?;
    Ok((manager, count))
}

struct ProcessGroupGuard {
    #[cfg(unix)]
    pgid: Option<i32>,
}

impl ProcessGroupGuard {
    #[cfg(unix)]
    fn new(pid: Option<u32>) -> Self {
        let pgid = pid.and_then(|p| i32::try_from(p).ok()).filter(|&p| p > 0);
        Self { pgid }
    }

    #[cfg(not(unix))]
    fn new(_pid: Option<u32>) -> Self {
        Self {}
    }

    fn kill_now(&self) {
        #[cfg(unix)]
        if let Some(pgid) = self.pgid {
            // SAFETY: `pgid` belongs to the dedicated process group created via
            // `process_group(0)` and this guard is disarmed immediately once `child.wait()`
            // reaps the leader process, so `pgid` cannot be reused while armed.
            unsafe {
                libc::kill(-pgid, libc::SIGKILL);
            }
        }
    }

    fn disarm(&mut self) {
        #[cfg(unix)]
        {
            self.pgid = None;
        }
    }
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        self.kill_now();
    }
}

struct AbortOnDrop<T>(Option<JoinHandle<T>>);

impl<T> AbortOnDrop<T> {
    fn new(handle: JoinHandle<T>) -> Self {
        Self(Some(handle))
    }

    async fn join_with_timeout(mut self, timeout: Duration) -> Option<T> {
        let handle = self.0.take()?;
        let abort_handle = handle.abort_handle();
        match tokio::time::timeout(timeout, handle).await {
            Ok(Ok(val)) => Some(val),
            _ => {
                abort_handle.abort();
                None
            }
        }
    }
}

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

async fn read_pipe_bounded<R>(reader: Option<R>, cap: usize) -> Vec<u8>
where
    R: AsyncRead + Unpin,
{
    let Some(mut reader) = reader else {
        return Vec::new();
    };
    let mut captured = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if captured.len() < cap {
                    let take = (cap - captured.len()).min(n);
                    captured.extend_from_slice(&buf[..take]);
                }
            }
        }
    }
    captured
}

async fn run_pre_check_hook(
    hook: &ReloadHookConfig,
    upstreams_path: &Path,
    trigger: &str,
    cancel: Option<&CancellationToken>,
) -> std::result::Result<(), HookRunError> {
    if cancel.is_some_and(CancellationToken::is_cancelled) {
        return Err(HookRunError::Cancelled);
    }

    let abs_upstreams_path =
        std::path::absolute(upstreams_path).unwrap_or_else(|_| upstreams_path.to_path_buf());

    let mut cmd = if hook.use_shell() {
        let mut c = tokio::process::Command::new("/bin/sh");
        c.arg("-c").arg(&hook.command);
        c
    } else {
        let mut c = tokio::process::Command::new(&hook.command);
        c.args(&hook.args);
        c
    };

    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    // Apply user env first so built-in HC_* variables cannot be shadowed accidentally.
    for (k, v) in &hook.env {
        cmd.env(k, v);
    }
    cmd.env("HC_UPSTREAMS_FILE", &abs_upstreams_path)
        .env("HC_RELOAD_TRIGGER", trigger);

    if let Some(dir) = &hook.working_dir {
        cmd.current_dir(dir);
    }

    #[cfg(unix)]
    cmd.process_group(0);

    tracing::debug!(
        trigger = %trigger,
        use_shell = hook.use_shell(),
        timeout = ?hook.timeout,
        working_dir = ?hook.working_dir,
        "running pre_check_hook before checking upstreams_file"
    );

    let start = Instant::now();
    let mut child = cmd.spawn().map_err(|e| {
        if let Some(dir) = &hook.working_dir {
            HookRunError::Failed(format!(
                "pre_check_hook failed to start (working_dir='{}'): {e}",
                dir.display()
            ))
        } else {
            HookRunError::Failed(format!("pre_check_hook failed to start: {e}"))
        }
    })?;

    // Guard kills the entire process group if this future is dropped (e.g. HTTP client disconnect)
    // before `child.wait()` reaps the leader process.
    let mut pg_guard = ProcessGroupGuard::new(child.id());

    let stdout_task = AbortOnDrop::new(tokio::spawn(read_pipe_bounded(
        child.stdout.take(),
        HOOK_OUTPUT_CAP_BYTES,
    )));
    let stderr_task = AbortOnDrop::new(tokio::spawn(read_pipe_bounded(
        child.stderr.take(),
        HOOK_OUTPUT_CAP_BYTES,
    )));

    enum WaitOutcome {
        Exited(std::io::Result<std::process::ExitStatus>),
        TimedOut,
        Cancelled,
    }

    let wait_outcome = {
        let wait_fut = child.wait();
        tokio::pin!(wait_fut);
        let sleep = tokio::time::sleep(hook.timeout);
        tokio::pin!(sleep);

        if let Some(token) = cancel {
            tokio::select! {
                biased;
                _ = token.cancelled() => WaitOutcome::Cancelled,
                res = &mut wait_fut => WaitOutcome::Exited(res),
                _ = &mut sleep => WaitOutcome::TimedOut,
            }
        } else {
            tokio::select! {
                res = &mut wait_fut => WaitOutcome::Exited(res),
                _ = &mut sleep => WaitOutcome::TimedOut,
            }
        }
    };

    let status_res = match wait_outcome {
        WaitOutcome::Exited(res) => {
            // `child.wait()` returned, so the leader process has been reaped. Disarm immediately.
            pg_guard.disarm();
            res
        }
        WaitOutcome::TimedOut => {
            pg_guard.kill_now();
            pg_guard.disarm();
            let _ = tokio::time::timeout(Duration::from_secs(1), child.wait()).await;
            return Err(HookRunError::Failed(format!(
                "pre_check_hook timed out after {:?}",
                hook.timeout
            )));
        }
        WaitOutcome::Cancelled => {
            pg_guard.kill_now();
            pg_guard.disarm();
            let _ = tokio::time::timeout(Duration::from_secs(1), child.wait()).await;
            return Err(HookRunError::Cancelled);
        }
    };

    let status =
        status_res.map_err(|e| HookRunError::Failed(format!("pre_check_hook I/O error: {e}")))?;

    // Drain any remaining buffered stderr/stdout briefly (bounded so a detached grandchild holding
    // fds open cannot stall completion).
    let pipe_grace = Duration::from_millis(200);
    let (stdout_bytes, stderr_bytes) = tokio::join!(
        stdout_task.join_with_timeout(pipe_grace),
        stderr_task.join_with_timeout(pipe_grace),
    );
    let _stdout_bytes = stdout_bytes.unwrap_or_default();
    let stderr_bytes = stderr_bytes.unwrap_or_default();

    let elapsed_ms = start.elapsed().as_millis() as u64;
    if status.success() {
        tracing::debug!(
            trigger = %trigger,
            elapsed_ms,
            "pre_check_hook succeeded"
        );
        Ok(())
    } else {
        // Only expose sanitized stderr (never stdout or raw command string) to avoid leaking
        // credentials or rendered upstreams configs into ReloadStatus, API responses, or audit logs.
        let details = format_hook_stderr(&stderr_bytes);
        let status_desc = match status.code() {
            Some(code) => format!("exit code {code}"),
            None => format!("terminated by signal ({status})"),
        };
        if details.is_empty() {
            Err(HookRunError::Failed(format!(
                "pre_check_hook failed with {status_desc}"
            )))
        } else {
            Err(HookRunError::Failed(format!(
                "pre_check_hook failed with {status_desc}: {details}"
            )))
        }
    }
}

fn format_hook_stderr(stderr: &[u8]) -> String {
    let raw = String::from_utf8_lossy(stderr);
    let sanitized: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c == '\n' || c == '\r' || c == '\t' {
                ' '
            } else if c.is_control() {
                '?'
            } else {
                c
            }
        })
        .collect();
    if sanitized.chars().count() > HOOK_ERROR_MAX_CHARS {
        let truncated: String = sanitized.chars().take(HOOK_ERROR_MAX_CHARS).collect();
        format!("{truncated}...")
    } else {
        sanitized
    }
}
