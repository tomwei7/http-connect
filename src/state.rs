use crate::relay::RelayCounters;
use chrono::{DateTime, Utc};
use dashmap::DashMap;
use serde::Serialize;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio_util::sync::CancellationToken;

/// Metadata about a currently active proxied connection (client or server).
#[derive(Debug, Clone)]
pub struct NewConnMeta {
    pub inbound: String,
    pub mode: String,
    pub client_addr: String,
    pub orig_dst: Option<String>,
    pub sniffed_host: Option<String>,
    pub target: String,
    pub upstream: Option<String>,
    pub username: Option<String>,
    pub protocol: String,
}

struct ActiveConnEntry {
    id: u64,
    meta: NewConnMeta,
    started_at: DateTime<Utc>,
    started_instant: Instant,
    tx: Arc<AtomicU64>,
    rx: Arc<AtomicU64>,
    cancel: CancellationToken,
}

/// Serializable snapshot of an active connection for the Dashboard API.
#[derive(Debug, Clone, Serialize)]
pub struct ActiveConnSnapshot {
    pub id: u64,
    pub inbound: String,
    pub mode: String,
    pub client_addr: String,
    pub orig_dst: Option<String>,
    pub sniffed_host: Option<String>,
    pub target: String,
    pub upstream: Option<String>,
    pub username: Option<String>,
    pub protocol: String,
    pub started_at: String,
    pub duration_ms: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
}

/// One-second traffic rate sample for real-time Dashboard charts.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct RateSample {
    pub ts_ms: i64,
    pub tx_bps: u64,
    pub rx_bps: u64,
    pub active_conns: usize,
}

/// Global registry of active connections and real-time throughput counters.
pub struct ConnRegistry {
    next_id: AtomicU64,
    started_at: Instant,
    active: DashMap<u64, ActiveConnEntry>,
    active_count: AtomicUsize,
    max_active_conns: AtomicUsize,
    total_conns: AtomicU64,
    total_tx: Arc<AtomicU64>,
    total_rx: Arc<AtomicU64>,
    samples: Mutex<VecDeque<RateSample>>,
}

impl Default for ConnRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ConnRegistry {
    pub fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            started_at: Instant::now(),
            active: DashMap::new(),
            active_count: AtomicUsize::new(0),
            max_active_conns: AtomicUsize::new(0),
            total_conns: AtomicU64::new(0),
            total_tx: Arc::new(AtomicU64::new(0)),
            total_rx: Arc::new(AtomicU64::new(0)),
            samples: Mutex::new(VecDeque::with_capacity(120)),
        }
    }

    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    pub fn active_count(&self) -> usize {
        self.active_count.load(Ordering::Relaxed)
    }

    pub fn max_active_connections(&self) -> usize {
        self.max_active_conns.load(Ordering::Relaxed)
    }

    pub fn total_connections(&self) -> u64 {
        self.total_conns.load(Ordering::Relaxed)
    }

    pub fn total_tx(&self) -> u64 {
        self.total_tx.load(Ordering::Relaxed)
    }

    pub fn total_rx(&self) -> u64 {
        self.total_rx.load(Ordering::Relaxed)
    }

    /// Registers a new active connection and returns `(conn_id, RelayCounters, CancellationToken)`.
    /// The returned token is a child of `parent_cancel`, so cancelling `parent_cancel` automatically
    /// cancels this connection without needing an extra watcher task.
    pub fn register(
        &self,
        meta: NewConnMeta,
        parent_cancel: &CancellationToken,
        extra_on_tx: Option<Arc<dyn Fn(u64) + Send + Sync>>,
        extra_on_rx: Option<Arc<dyn Fn(u64) + Send + Sync>>,
    ) -> (u64, RelayCounters, CancellationToken) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.total_conns.fetch_add(1, Ordering::Relaxed);

        let tx = Arc::new(AtomicU64::new(0));
        let rx = Arc::new(AtomicU64::new(0));
        let cancel = parent_cancel.child_token();

        let global_tx = self.total_tx.clone();
        let on_tx: Arc<dyn Fn(u64) + Send + Sync> = Arc::new(move |n| {
            global_tx.fetch_add(n, Ordering::Relaxed);
            if let Some(cb) = &extra_on_tx {
                cb(n);
            }
        });

        let global_rx = self.total_rx.clone();
        let on_rx: Arc<dyn Fn(u64) + Send + Sync> = Arc::new(move |n| {
            global_rx.fetch_add(n, Ordering::Relaxed);
            if let Some(cb) = &extra_on_rx {
                cb(n);
            }
        });

        let counters = RelayCounters {
            tx: tx.clone(),
            rx: rx.clone(),
            on_tx: Some(on_tx),
            on_rx: Some(on_rx),
        };

        self.active.insert(
            id,
            ActiveConnEntry {
                id,
                meta,
                started_at: Utc::now(),
                started_instant: Instant::now(),
                tx,
                rx,
                cancel: cancel.clone(),
            },
        );
        let cur = self.active_count.fetch_add(1, Ordering::Relaxed) + 1;
        self.max_active_conns.fetch_max(cur, Ordering::Relaxed);

        (id, counters, cancel)
    }

    pub fn unregister(&self, id: u64) {
        if self.active.remove(&id).is_some() {
            self.active_count.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// Terminates an active connection by ID (e.g. from the Web Dashboard).
    pub fn terminate(&self, id: u64) -> bool {
        if let Some(entry) = self.active.get(&id) {
            entry.cancel.cancel();
            true
        } else {
            false
        }
    }

    /// Lists all active connections sorted by newest first.
    pub fn list_active(&self) -> Vec<ActiveConnSnapshot> {
        let mut out: Vec<ActiveConnSnapshot> = self
            .active
            .iter()
            .map(|e| {
                let v = e.value();
                ActiveConnSnapshot {
                    id: v.id,
                    inbound: v.meta.inbound.clone(),
                    mode: v.meta.mode.clone(),
                    client_addr: v.meta.client_addr.clone(),
                    orig_dst: v.meta.orig_dst.clone(),
                    sniffed_host: v.meta.sniffed_host.clone(),
                    target: v.meta.target.clone(),
                    upstream: v.meta.upstream.clone(),
                    username: v.meta.username.clone(),
                    protocol: v.meta.protocol.clone(),
                    started_at: v.started_at.to_rfc3339(),
                    duration_ms: v.started_instant.elapsed().as_millis() as u64,
                    bytes_tx: v.tx.load(Ordering::Relaxed),
                    bytes_rx: v.rx.load(Ordering::Relaxed),
                }
            })
            .collect();
        out.sort_by_key(|a| std::cmp::Reverse(a.id));
        out
    }

    /// Spawns a 1-second background sampler recording TX/RX throughput rates for Dashboard graphs.
    pub fn spawn_rate_sampler(self: &Arc<Self>, cancel: CancellationToken) {
        let reg = self.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(std::time::Duration::from_secs(1));
            let mut prev_tx = reg.total_tx();
            let mut prev_rx = reg.total_rx();
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        let cur_tx = reg.total_tx();
                        let cur_rx = reg.total_rx();
                        let sample = RateSample {
                            ts_ms: Utc::now().timestamp_millis(),
                            tx_bps: cur_tx.saturating_sub(prev_tx),
                            rx_bps: cur_rx.saturating_sub(prev_rx),
                            active_conns: reg.active_count(),
                        };
                        prev_tx = cur_tx;
                        prev_rx = cur_rx;
                        if let Ok(mut guard) = reg.samples.lock() {
                            if guard.len() >= 60 {
                                guard.pop_front();
                            }
                            guard.push_back(sample);
                        }
                    }
                }
            }
        });
    }

    pub fn rate_history(&self) -> Vec<RateSample> {
        self.samples
            .lock()
            .map(|g| g.iter().copied().collect())
            .unwrap_or_default()
    }

    pub fn latest_rate(&self) -> (u64, u64) {
        self.samples
            .lock()
            .ok()
            .and_then(|g| g.back().map(|s| (s.tx_bps, s.rx_bps)))
            .unwrap_or((0, 0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_meta(id: usize) -> NewConnMeta {
        NewConnMeta {
            inbound: "in1".into(),
            mode: "http".into(),
            client_addr: format!("127.0.0.1:{}", 10000 + id),
            orig_dst: None,
            sniffed_host: None,
            target: "example.com:443".into(),
            upstream: Some("u1".into()),
            username: None,
            protocol: "http2".into(),
        }
    }

    #[test]
    fn tracks_concurrent_peak_and_ignores_duplicate_unregister() {
        let reg = ConnRegistry::new();
        let cancel = CancellationToken::new();

        let mut ids = Vec::new();
        for i in 0..5 {
            let (id, _, _) = reg.register(dummy_meta(i), &cancel, None, None);
            ids.push(id);
        }
        assert_eq!(reg.active_count(), 5);
        assert_eq!(reg.max_active_connections(), 5);

        for id in &ids {
            reg.unregister(*id);
        }
        // Duplicate unregister must not underflow active_count.
        reg.unregister(ids[0]);
        assert_eq!(reg.active_count(), 0);
        assert_eq!(reg.max_active_connections(), 5);
        assert_eq!(reg.total_connections(), 5);

        // Register 2 more -> peak stays 5.
        let (a, _, _) = reg.register(dummy_meta(10), &cancel, None, None);
        let (b, _, _) = reg.register(dummy_meta(11), &cancel, None, None);
        assert_eq!(reg.active_count(), 2);
        assert_eq!(reg.max_active_connections(), 5);
        reg.unregister(a);
        reg.unregister(b);
        assert_eq!(reg.active_count(), 0);
    }
}
