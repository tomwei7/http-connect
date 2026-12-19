use crate::client::upstream::UpstreamSnapshot;
use prometheus_client::encoding::EncodeLabelSet;
use prometheus_client::encoding::text::encode;
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::metrics::histogram::{Histogram, exponential_buckets};
use prometheus_client::registry::Registry;
use std::sync::Arc;

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct ActiveConnLabels {
    pub inbound: String,
    pub mode: String,
    pub upstream: String,
    pub protocol: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct TotalConnLabels {
    pub inbound: String,
    pub mode: String,
    pub upstream: String,
    pub protocol: String,
    pub result: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct DurationLabels {
    pub inbound: String,
    pub upstream: String,
    pub protocol: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct BytesLabels {
    pub direction: String,
    pub inbound: String,
    pub upstream: String,
    pub protocol: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct UpstreamProtoLabels {
    pub upstream: String,
    pub protocol: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct UpstreamOnlyLabels {
    pub upstream: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct ResultLabels {
    pub result: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct HealthCheckResultLabels {
    pub upstream: String,
    pub mode: String,
    pub result: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct HealthCheckModeLabels {
    pub upstream: String,
    pub mode: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct EventLabels {
    pub event: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct DnsLabels {
    pub inbound: &'static str,
    pub resolver: &'static str,
    pub result: &'static str,
}

/// Prometheus metrics registry shared by `hc-client` and `hc-server`.
pub struct Metrics {
    registry: Registry,
    pub dns_queries: Family<DnsLabels, Counter>,
    pub dns_inflight: Gauge,
    pub dns_duration: Histogram,
    pub dns_truncated: Counter,
    pub http_parse_errors: Counter,
    pub socks5_handshakes: Family<ResultLabels, Counter>,
    pub connections_active: Family<ActiveConnLabels, Gauge>,
    pub connections_total: Family<TotalConnLabels, Counter>,
    pub connection_duration_seconds: Family<DurationLabels, Histogram>,
    pub bytes_total: Family<BytesLabels, Counter>,
    pub upstream_handshake_duration_seconds: Family<UpstreamProtoLabels, Histogram>,
    pub upstream_health: Family<UpstreamOnlyLabels, Gauge>,
    pub upstream_retries_total: Family<UpstreamOnlyLabels, Counter>,
    pub upstream_health_check_total: Family<HealthCheckResultLabels, Counter>,
    pub upstream_health_check_duration_seconds: Family<HealthCheckModeLabels, Histogram>,
    pub pool_connections_active: Family<UpstreamProtoLabels, Gauge>,
    pub pool_streams_active: Family<UpstreamProtoLabels, Gauge>,
    pub sniff_total: Family<ResultLabels, Counter>,
    pub upstreams_reload_total: Family<ResultLabels, Counter>,
    pub upstreams_last_reload_timestamp_seconds: Gauge,
    pub audit_events_total: Family<EventLabels, Counter>,
    pub audit_dropped_total: Counter,
    pub audit_write_errors: Counter,
    pub audit_rotation_errors: Counter,
    pub dns_dropped: Family<DnsLabels, Counter>,
    tracked_health_labels: std::sync::Mutex<std::collections::HashSet<UpstreamOnlyLabels>>,
    tracked_pool_labels: std::sync::Mutex<std::collections::HashSet<UpstreamProtoLabels>>,
}

impl Metrics {
    pub fn new() -> Arc<Self> {
        let mut registry = Registry::default();

        let connections_active = Family::<ActiveConnLabels, Gauge>::default();
        registry.register(
            "http_connect_connections_active",
            "Current number of active CONNECT tunnel connections",
            connections_active.clone(),
        );

        let connections_total = Family::<TotalConnLabels, Counter>::default();
        registry.register(
            "http_connect_connections",
            "Total number of processed CONNECT tunnel connections",
            connections_total.clone(),
        );

        let connection_duration_seconds =
            Family::<DurationLabels, Histogram>::new_with_constructor(|| {
                Histogram::new(exponential_buckets(0.01, 2.0, 14))
            });
        registry.register(
            "http_connect_connection_duration_seconds",
            "Duration of CONNECT tunnel connections in seconds",
            connection_duration_seconds.clone(),
        );

        let bytes_total = Family::<BytesLabels, Counter>::default();
        registry.register(
            "http_connect_bytes",
            "Total bytes transferred through CONNECT tunnels",
            bytes_total.clone(),
        );

        let upstream_handshake_duration_seconds =
            Family::<UpstreamProtoLabels, Histogram>::new_with_constructor(|| {
                Histogram::new(exponential_buckets(0.002, 2.0, 12))
            });
        registry.register(
            "http_connect_upstream_handshake_duration_seconds",
            "Upstream CONNECT handshake latency in seconds",
            upstream_handshake_duration_seconds.clone(),
        );

        let upstream_health = Family::<UpstreamOnlyLabels, Gauge>::default();
        registry.register(
            "http_connect_upstream_health",
            "Upstream health state (1=healthy, 0=unhealthy/circuit_open)",
            upstream_health.clone(),
        );

        let upstream_retries_total = Family::<UpstreamOnlyLabels, Counter>::default();
        registry.register(
            "http_connect_upstream_retries",
            "Total number of upstream connect failover retries",
            upstream_retries_total.clone(),
        );

        let upstream_health_check_total = Family::<HealthCheckResultLabels, Counter>::default();
        registry.register(
            "http_connect_upstream_health_check",
            "Total active upstream health check probes executed",
            upstream_health_check_total.clone(),
        );

        let upstream_health_check_duration_seconds =
            Family::<HealthCheckModeLabels, Histogram>::new_with_constructor(|| {
                Histogram::new(exponential_buckets(0.002, 2.0, 14))
            });
        registry.register(
            "http_connect_upstream_health_check_duration_seconds",
            "Active upstream health check probe duration in seconds",
            upstream_health_check_duration_seconds.clone(),
        );

        let pool_connections_active = Family::<UpstreamProtoLabels, Gauge>::default();
        registry.register(
            "http_connect_pool_connections_active",
            "Active underlying multiplexed H2/H3 connections per upstream",
            pool_connections_active.clone(),
        );

        let pool_streams_active = Family::<UpstreamProtoLabels, Gauge>::default();
        registry.register(
            "http_connect_pool_streams_active",
            "Active multiplexed H2/H3 streams per upstream",
            pool_streams_active.clone(),
        );

        let sniff_total = Family::<ResultLabels, Counter>::default();
        registry.register(
            "http_connect_sniff",
            "Protocol sniffing outcomes (tls, http, timeout, none, disabled)",
            sniff_total.clone(),
        );

        let upstreams_reload_total = Family::<ResultLabels, Counter>::default();
        registry.register(
            "http_connect_upstreams_reload",
            "Total external upstreams configuration reload attempts",
            upstreams_reload_total.clone(),
        );

        let upstreams_last_reload_timestamp_seconds = Gauge::default();
        registry.register(
            "http_connect_upstreams_last_reload_timestamp_seconds",
            "Unix timestamp of the last successful external upstreams reload",
            upstreams_last_reload_timestamp_seconds.clone(),
        );

        let audit_events_total = Family::<EventLabels, Counter>::default();
        registry.register(
            "http_connect_audit_events",
            "Total audit events emitted",
            audit_events_total.clone(),
        );

        let audit_dropped_total = Counter::default();
        registry.register(
            "http_connect_audit_dropped",
            "Total audit events dropped due to bounded queue saturation",
            audit_dropped_total.clone(),
        );

        let socks5_handshakes = Family::<ResultLabels, Counter>::default();
        registry.register(
            "http_connect_socks5_handshakes",
            "SOCKS5 client handshakes by result before upstream selection",
            socks5_handshakes.clone(),
        );

        let http_parse_errors = Counter::default();
        registry.register(
            "http_connect_http_proxy_parse_errors",
            "Invalid HTTP messages rejected before dispatch",
            http_parse_errors.clone(),
        );

        let audit_write_errors = Counter::default();
        registry.register(
            "http_connect_audit_write_errors",
            "Audit events that could not be written to disk",
            audit_write_errors.clone(),
        );
        let audit_rotation_errors = Counter::default();
        registry.register(
            "http_connect_audit_rotation_errors",
            "Failed audit log rotation attempts",
            audit_rotation_errors.clone(),
        );
        let dns_dropped = Family::default();
        registry.register(
            "http_connect_dns_dropped",
            "DNS inputs discarded before query processing",
            dns_dropped.clone(),
        );
        let dns_queries = Family::default();
        let dns_inflight = Gauge::default();
        let dns_duration = Histogram::new(exponential_buckets(0.001, 2.0, 16));
        let dns_truncated = Counter::default();
        registry.register(
            "http_connect_dns_queries",
            "DNS queries by transport and outcome",
            dns_queries.clone(),
        );
        registry.register(
            "http_connect_dns_inflight",
            "Current DNS queries",
            dns_inflight.clone(),
        );
        registry.register(
            "http_connect_dns_duration_seconds",
            "DNS processing duration",
            dns_duration.clone(),
        );
        registry.register(
            "http_connect_dns_udp_truncated",
            "Locally truncated UDP replies",
            dns_truncated.clone(),
        );

        Arc::new(Self {
            registry,
            dns_queries,
            dns_inflight,
            dns_duration,
            dns_truncated,
            http_parse_errors,
            socks5_handshakes,
            connections_active,
            connections_total,
            connection_duration_seconds,
            bytes_total,
            upstream_handshake_duration_seconds,
            upstream_health,
            upstream_retries_total,
            upstream_health_check_total,
            upstream_health_check_duration_seconds,
            pool_connections_active,
            pool_streams_active,
            sniff_total,
            upstreams_reload_total,
            upstreams_last_reload_timestamp_seconds,
            audit_events_total,
            audit_dropped_total,
            audit_write_errors,
            audit_rotation_errors,
            dns_dropped,
            tracked_health_labels: std::sync::Mutex::new(std::collections::HashSet::new()),
            tracked_pool_labels: std::sync::Mutex::new(std::collections::HashSet::new()),
        })
    }

    /// Updates a single upstream's health gauge and tracks its label for reload pruning.
    pub fn set_upstream_health(&self, upstream: String, healthy: bool) {
        let label = UpstreamOnlyLabels { upstream };
        self.upstream_health
            .get_or_create(&label)
            .set(if healthy { 1 } else { 0 });
        if let Ok(mut guard) = self.tracked_health_labels.lock() {
            guard.insert(label);
        }
    }

    /// Synchronizes upstream health & H2/H3 pool gauges from live `UpstreamSnapshot`s and
    /// prunes stale gauge series for upstreams removed by hot reload.
    pub fn sync_upstreams(&self, snapshots: &[UpstreamSnapshot]) {
        let mut current_health = std::collections::HashSet::with_capacity(snapshots.len());
        let mut current_pool = std::collections::HashSet::with_capacity(snapshots.len());

        for s in snapshots {
            let health_label = UpstreamOnlyLabels {
                upstream: s.name.clone(),
            };
            self.upstream_health
                .get_or_create(&health_label)
                .set(if s.healthy { 1 } else { 0 });
            current_health.insert(health_label);

            let proto_labels = UpstreamProtoLabels {
                upstream: s.name.clone(),
                protocol: s.protocol.clone(),
            };
            self.pool_connections_active
                .get_or_create(&proto_labels)
                .set(s.pool.active_connections as i64);
            self.pool_streams_active
                .get_or_create(&proto_labels)
                .set(s.pool.active_streams as i64);
            current_pool.insert(proto_labels);
        }

        if let Ok(mut tracked) = self.tracked_health_labels.lock() {
            for stale in tracked.difference(&current_health) {
                self.upstream_health.remove(stale);
            }
            *tracked = current_health;
        }
        if let Ok(mut tracked) = self.tracked_pool_labels.lock() {
            for stale in tracked.difference(&current_pool) {
                self.pool_connections_active.remove(stale);
                self.pool_streams_active.remove(stale);
            }
            *tracked = current_pool;
        }
    }

    /// Renders all metrics in standard Prometheus / OpenMetrics text exposition format.
    pub fn encode_openmetrics(&self) -> String {
        let mut out = String::new();
        let _ = encode(&mut out, &self.registry);
        out
    }
}
