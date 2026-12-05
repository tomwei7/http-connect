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
pub struct EventLabels {
    pub event: String,
}

/// Prometheus metrics registry shared by `hc-client` and `hc-server`.
pub struct Metrics {
    registry: Registry,
    pub connections_active: Family<ActiveConnLabels, Gauge>,
    pub connections_total: Family<TotalConnLabels, Counter>,
    pub connection_duration_seconds: Family<DurationLabels, Histogram>,
    pub bytes_total: Family<BytesLabels, Counter>,
    pub upstream_handshake_duration_seconds: Family<UpstreamProtoLabels, Histogram>,
    pub upstream_health: Family<UpstreamOnlyLabels, Gauge>,
    pub upstream_retries_total: Family<UpstreamOnlyLabels, Counter>,
    pub pool_connections_active: Family<UpstreamProtoLabels, Gauge>,
    pub pool_streams_active: Family<UpstreamProtoLabels, Gauge>,
    pub sniff_total: Family<ResultLabels, Counter>,
    pub upstreams_reload_total: Family<ResultLabels, Counter>,
    pub upstreams_last_reload_timestamp_seconds: Gauge,
    pub audit_events_total: Family<EventLabels, Counter>,
    pub audit_dropped_total: Counter,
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
            "Upstream health state (1=healthy, 0=circuit_open)",
            upstream_health.clone(),
        );

        let upstream_retries_total = Family::<UpstreamOnlyLabels, Counter>::default();
        registry.register(
            "http_connect_upstream_retries",
            "Total number of upstream connect failover retries",
            upstream_retries_total.clone(),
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

        Arc::new(Self {
            registry,
            connections_active,
            connections_total,
            connection_duration_seconds,
            bytes_total,
            upstream_handshake_duration_seconds,
            upstream_health,
            upstream_retries_total,
            pool_connections_active,
            pool_streams_active,
            sniff_total,
            upstreams_reload_total,
            upstreams_last_reload_timestamp_seconds,
            audit_events_total,
            audit_dropped_total,
        })
    }

    /// Synchronizes upstream health & H2/H3 pool gauges from live `UpstreamSnapshot`s.
    pub fn sync_upstreams(&self, snapshots: &[UpstreamSnapshot]) {
        for s in snapshots {
            self.upstream_health
                .get_or_create(&UpstreamOnlyLabels {
                    upstream: s.name.clone(),
                })
                .set(if s.healthy { 1 } else { 0 });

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
        }
    }

    /// Renders all metrics in standard Prometheus / OpenMetrics text exposition format.
    pub fn encode_openmetrics(&self) -> String {
        let mut out = String::new();
        let _ = encode(&mut out, &self.registry);
        out
    }
}
