use crate::audit::{AuditEvent, AuditLogger};
use crate::client::reload::{ReloadStatus, UpstreamsReloader};
use crate::client::upstream::UpstreamSnapshot;
use crate::common_config::AdminConfig;
use crate::error::{Error, Result};
use crate::metrics::Metrics;
use crate::state::{ActiveConnSnapshot, ConnRegistry, RateSample};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use futures_util::stream::Stream;
use serde::{Deserialize, Serialize};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::IntervalStream;
use tokio_util::sync::CancellationToken;

const DASHBOARD_HTML: &str = include_str!("../../assets/dashboard.html");

/// Shared state for the management HTTP server (Web Dashboard, REST/SSE API, Prometheus `/metrics`).
#[derive(Clone)]
pub struct AdminState {
    pub role: &'static str,
    pub listeners: Vec<String>,
    pub registry: Arc<ConnRegistry>,
    pub audit: Arc<AuditLogger>,
    pub metrics: Arc<Metrics>,
    pub reloader: Option<Arc<UpstreamsReloader>>,
    pub auth_token: Option<String>,
    pub dashboard_enabled: bool,
    pub metrics_enabled: bool,
}

#[derive(Debug, Serialize)]
pub struct OverviewResponse {
    pub role: &'static str,
    pub uptime_secs: u64,
    pub active_connections: usize,
    pub max_active_connections: usize,
    pub backend_max_active_connections: Option<usize>,
    pub total_connections: u64,
    pub total_tx: u64,
    pub total_rx: u64,
    pub tx_bps: u64,
    pub rx_bps: u64,
    pub audit_dropped: u64,
    pub audit_write_errors: u64,
    pub audit_rotation_errors: u64,
    pub listeners: Vec<String>,
    pub routing_strategy: Option<&'static str>,
    pub reload: Option<ReloadStatus>,
    pub rate_history: Vec<RateSample>,
}

#[derive(Debug, Serialize)]
struct LiveEventPayload {
    overview: OverviewResponse,
    connections: Vec<ActiveConnSnapshot>,
    upstreams: Vec<UpstreamSnapshot>,
    audit: Vec<AuditEvent>,
}

#[derive(Debug, Deserialize)]
struct AuditQuery {
    event: Option<String>,
    limit: Option<usize>,
}

/// Builds the Axum router for the admin server (also directly usable in tests).
pub fn build_router(state: AdminState) -> Router {
    let mut router = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(healthz))
        .route("/api/overview", get(api_overview))
        .route("/api/connections", get(api_connections))
        .route("/api/connections/{id}", delete(api_disconnect))
        .route("/api/upstreams", get(api_upstreams))
        .route("/api/audit/recent", get(api_audit_recent))
        .route("/api/reload", post(api_reload))
        .route("/api/events", get(api_events));

    if state.dashboard_enabled {
        router = router.route("/", get(dashboard_index));
    }
    if state.metrics_enabled {
        router = router.route("/metrics", get(prometheus_metrics));
    }

    router.with_state(state)
}

/// Binds and spawns the admin HTTP server, returning the actual bound `SocketAddr`.
pub async fn spawn_admin_server(
    cfg: &AdminConfig,
    state: AdminState,
    cancel: CancellationToken,
) -> Result<Option<SocketAddr>> {
    if !cfg.enabled {
        return Ok(None);
    }

    let listener = TcpListener::bind(cfg.listen).await?;
    let bound = listener.local_addr()?;
    let app = build_router(state);

    tracing::info!(
        addr = %bound,
        dashboard = cfg.dashboard,
        metrics = cfg.metrics,
        "admin HTTP server listening"
    );

    tokio::spawn(async move {
        let server = axum::serve(listener, app).with_graceful_shutdown(async move {
            cancel.cancelled().await;
        });
        if let Err(e) = server.await {
            tracing::error!(error = %e, "admin HTTP server exited with error");
        }
    });

    Ok(Some(bound))
}

fn check_auth(state: &AdminState, headers: &HeaderMap) -> std::result::Result<(), Response> {
    let Some(expected) = &state.auth_token else {
        return Ok(());
    };
    let provided = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim);

    let authorized = provided
        .is_some_and(|p| crate::server::auth::constant_time_eq(p.as_bytes(), expected.as_bytes()));
    if authorized {
        Ok(())
    } else {
        Err((
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer realm=\"http-connect\"")],
            Json(serde_json::json!({ "error": "unauthorized" })),
        )
            .into_response())
    }
}

fn make_overview(state: &AdminState) -> OverviewResponse {
    let (tx_bps, rx_bps) = state.registry.latest_rate();
    let current_mgr = state.reloader.as_ref().map(|r| r.current());
    OverviewResponse {
        role: state.role,
        uptime_secs: state.registry.uptime_secs(),
        active_connections: state.registry.active_count(),
        max_active_connections: state.registry.max_active_connections(),
        backend_max_active_connections: current_mgr.as_ref().map(|m| m.max_active_connections()),
        total_connections: state.registry.total_connections(),
        total_tx: state.registry.total_tx(),
        total_rx: state.registry.total_rx(),
        tx_bps,
        rx_bps,
        audit_dropped: state.audit.dropped_count(),
        audit_write_errors: state.audit.write_errors(),
        audit_rotation_errors: state.audit.rotation_errors(),
        listeners: state.listeners.clone(),
        routing_strategy: current_mgr.as_ref().map(|m| m.routing().strategy.as_str()),
        reload: state.reloader.as_ref().map(|r| r.status()),
        rate_history: state.registry.rate_history(),
    }
}

async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, Json(serde_json::json!({ "status": "ok" })))
}

async fn dashboard_index() -> Html<&'static str> {
    Html(DASHBOARD_HTML)
}

async fn prometheus_metrics(State(state): State<AdminState>) -> impl IntoResponse {
    if let Some(reloader) = &state.reloader {
        let snaps = reloader.snapshots();
        state.metrics.sync_upstreams(&snaps);
    }
    let body = state.metrics.encode_openmetrics();
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "application/openmetrics-text; version=1.0.0; charset=utf-8",
        )],
        body,
    )
}

async fn api_overview(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&state, &headers) {
        return resp;
    }
    Json(make_overview(&state)).into_response()
}

async fn api_connections(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&state, &headers) {
        return resp;
    }
    Json(state.registry.list_active()).into_response()
}

async fn api_disconnect(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Path(id): Path<u64>,
) -> Response {
    if let Err(resp) = check_auth(&state, &headers) {
        return resp;
    }
    if state.registry.terminate(id) {
        (
            StatusCode::OK,
            Json(serde_json::json!({ "terminated": id })),
        )
            .into_response()
    } else {
        (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "connection not found" })),
        )
            .into_response()
    }
}

async fn api_upstreams(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&state, &headers) {
        return resp;
    }
    let list = state
        .reloader
        .as_ref()
        .map(|r| r.snapshots())
        .unwrap_or_default();
    Json(list).into_response()
}

async fn api_audit_recent(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Query(q): Query<AuditQuery>,
) -> Response {
    if let Err(resp) = check_auth(&state, &headers) {
        return resp;
    }
    let limit = q.limit.unwrap_or(100).min(1000);
    Json(
        state
            .audit
            .recent_filtered(limit, q.event.as_deref().filter(|s| !s.is_empty())),
    )
    .into_response()
}

async fn api_reload(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&state, &headers) {
        return resp;
    }
    let Some(reloader) = &state.reloader else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "upstreams reload is only supported on hc-client" })),
        )
            .into_response();
    };
    match reloader.reload("api").await {
        Ok(status) => (StatusCode::OK, Json(status)).into_response(),
        Err(Error::ReloadDisabled(msg)) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": msg })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn api_events(
    State(state): State<AdminState>,
    Query(q): Query<AuditQuery>,
    headers: HeaderMap,
) -> std::result::Result<Sse<impl Stream<Item = std::result::Result<Event, Infallible>>>, Response>
{
    check_auth(&state, &headers)?;

    let interval = tokio::time::interval(Duration::from_secs(1));
    let stream = IntervalStream::new(interval).map(move |_| {
        let payload = LiveEventPayload {
            overview: make_overview(&state),
            connections: state.registry.list_active(),
            upstreams: state
                .reloader
                .as_ref()
                .map(|r| r.snapshots())
                .unwrap_or_default(),
            audit: state
                .audit
                .recent_filtered(50, q.event.as_deref().filter(|s| !s.is_empty())),
        };
        let data = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".into());
        Ok(Event::default().data(data))
    });

    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}
