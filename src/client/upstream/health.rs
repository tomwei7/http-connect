use crate::audit::{AuditEvent, AuditLogger};
use crate::client::config::{
    HealthCheckConfig, HealthCheckMode, ParsedProbeUrl, parse_http_probe_url,
};
use crate::client::upstream::UpstreamManager;
use crate::common_config::ClientTlsConfig;
use crate::error::{Error, Result};
use crate::metrics::{HealthCheckModeLabels, HealthCheckResultLabels, Metrics};
use crate::target::TargetAddr;
use crate::transport::tls::build_client_tls_config;
use crate::transport::tls::tls_server_name;
use chrono::Utc;
use serde::Serialize;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

/// Maximum bytes read for the HTTP response header block during `http_get` health checks.
const MAX_HTTP_PROBE_HEADER_BYTES: usize = 16 * 1024;
/// Maximum error summary length retained in `HealthCheckSnapshot::last_error`.
const MAX_ERROR_CHARS: usize = 256;

/// Live active health check snapshot exposed to the Web Dashboard and `/api/upstreams`.
#[derive(Debug, Clone, Serialize)]
pub struct HealthCheckSnapshot {
    pub mode: String,
    pub healthy: bool,
    pub consecutive_successes: u32,
    pub consecutive_failures: u32,
    pub last_checked_at: Option<String>,
    pub last_latency_ms: Option<u64>,
    pub last_error: Option<String>,
}

/// Per-`UpstreamManager` cache sharing at most two inner HTTPS `rustls::ClientConfig` instances
/// (verified vs `tls_insecure_skip_verify`) across all upstreams so root stores aren't reloaded N times.
#[derive(Default)]
pub(crate) struct InnerProbeTlsCache {
    verified: Option<Arc<rustls::ClientConfig>>,
    insecure: Option<Arc<rustls::ClientConfig>>,
}

impl InnerProbeTlsCache {
    fn get_or_build(&mut self, insecure_skip_verify: bool) -> Result<Arc<rustls::ClientConfig>> {
        let slot = if insecure_skip_verify {
            &mut self.insecure
        } else {
            &mut self.verified
        };
        if let Some(cfg) = slot {
            return Ok(cfg.clone());
        }
        let tls_cfg = ClientTlsConfig {
            insecure_skip_verify,
            ..ClientTlsConfig::default()
        };
        let built = build_client_tls_config(&tls_cfg, &[b"http/1.1"])?;
        *slot = Some(built.clone());
        Ok(built)
    }
}

pub(crate) enum ProbePlan {
    Handshake,
    Connect {
        target: TargetAddr,
    },
    HttpGet {
        parsed: ParsedProbeUrl,
        expected_status: Vec<u16>,
        inner_tls: Option<Arc<rustls::ClientConfig>>,
    },
}

struct ActiveHealthState {
    healthy: bool,
    consecutive_successes: u32,
    consecutive_failures: u32,
    /// Tracks fresh consecutive successes observed *after* a specific passive circuit-open epoch
    /// so `healthy_threshold` is strictly enforced for early circuit-breaker recovery without
    /// ever clearing passive failure counts while the circuit is closed.
    passive_recovery_for_epoch: Option<(u64, u32)>,
    last_checked_at: Option<String>,
    last_latency_ms: Option<u64>,
    last_error: Option<String>,
}

pub(crate) struct ActiveHealthRuntime {
    pub(crate) cfg: HealthCheckConfig,
    pub(crate) plan: ProbePlan,
    state: Mutex<ActiveHealthState>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProbeOutcomeTransition {
    None,
    MarkedUnhealthy,
    MarkedHealthy,
}

impl ActiveHealthRuntime {
    pub(crate) fn new(cfg: HealthCheckConfig, tls_cache: &mut InnerProbeTlsCache) -> Result<Self> {
        let plan = match cfg.mode {
            HealthCheckMode::Handshake => ProbePlan::Handshake,
            HealthCheckMode::Connect => {
                let target_str = cfg.target.as_deref().ok_or_else(|| {
                    Error::Config("health_check.target is required when mode = 'connect'".into())
                })?;
                let target = TargetAddr::parse_authority(target_str)?;
                ProbePlan::Connect { target }
            }
            HealthCheckMode::HttpGet => {
                let parsed = parse_http_probe_url(&cfg.url)?;
                let inner_tls = if parsed.is_https {
                    Some(tls_cache.get_or_build(cfg.tls_insecure_skip_verify)?)
                } else {
                    None
                };
                ProbePlan::HttpGet {
                    parsed,
                    expected_status: cfg.expected_status.clone(),
                    inner_tls,
                }
            }
        };

        Ok(Self {
            cfg,
            plan,
            state: Mutex::new(ActiveHealthState {
                healthy: true,
                consecutive_successes: 0,
                consecutive_failures: 0,
                passive_recovery_for_epoch: None,
                last_checked_at: None,
                last_latency_ms: None,
                last_error: None,
            }),
        })
    }

    pub(crate) fn is_healthy(&self) -> bool {
        self.state.lock().map(|s| s.healthy).unwrap_or(true)
    }

    pub(crate) fn snapshot(&self) -> HealthCheckSnapshot {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        HealthCheckSnapshot {
            mode: self.cfg.mode.as_str().to_string(),
            healthy: st.healthy,
            consecutive_successes: st.consecutive_successes,
            consecutive_failures: st.consecutive_failures,
            last_checked_at: st.last_checked_at.clone(),
            last_latency_ms: st.last_latency_ms,
            last_error: st.last_error.clone(),
        }
    }

    /// Records a single probe outcome and returns `(active_transition, passive_epoch_to_clear)`.
    ///
    /// - When `passive_open_epoch` is `Some(epoch)`, requires `healthy_threshold` **fresh**
    ///   consecutive successes observed after `epoch` before returning `Some(epoch)`.
    /// - When `passive_open_epoch` is `None`, never clears passive failure counters.
    pub(crate) fn record_result(
        &self,
        res: &std::result::Result<(), String>,
        latency_ms: u64,
        passive_open_epoch: Option<u64>,
    ) -> (ProbeOutcomeTransition, Option<u64>) {
        let now_str = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.last_checked_at = Some(now_str);
        st.last_latency_ms = Some(latency_ms);

        match res {
            Ok(()) => {
                st.consecutive_failures = 0;
                st.consecutive_successes = st.consecutive_successes.saturating_add(1);
                st.last_error = None;

                let passive_epoch_to_clear = match passive_open_epoch {
                    Some(epoch) => {
                        let fresh = match st.passive_recovery_for_epoch {
                            Some((prev_epoch, count)) if prev_epoch == epoch => {
                                count.saturating_add(1)
                            }
                            _ => 1,
                        };
                        st.passive_recovery_for_epoch = Some((epoch, fresh));
                        if fresh >= self.cfg.healthy_threshold {
                            st.passive_recovery_for_epoch = None;
                            Some(epoch)
                        } else {
                            None
                        }
                    }
                    None => {
                        st.passive_recovery_for_epoch = None;
                        None
                    }
                };

                let transition =
                    if !st.healthy && st.consecutive_successes >= self.cfg.healthy_threshold {
                        st.healthy = true;
                        ProbeOutcomeTransition::MarkedHealthy
                    } else {
                        ProbeOutcomeTransition::None
                    };

                (transition, passive_epoch_to_clear)
            }
            Err(err_msg) => {
                st.consecutive_successes = 0;
                st.consecutive_failures = st.consecutive_failures.saturating_add(1);
                st.passive_recovery_for_epoch = None;
                st.last_error = Some(truncate_error(err_msg));
                if st.healthy && st.consecutive_failures >= self.cfg.unhealthy_threshold {
                    st.healthy = false;
                    (ProbeOutcomeTransition::MarkedUnhealthy, None)
                } else {
                    (ProbeOutcomeTransition::None, None)
                }
            }
        }
    }
}

/// Spawns one independent background health-check task per enabled upstream in `manager`
/// tracked by `tracker` (if provided) so `ClientRuntime::shutdown` can await clean exit.
pub fn spawn_health_checks(
    manager: Arc<UpstreamManager>,
    cancel: CancellationToken,
    metrics: Arc<Metrics>,
    audit: Arc<AuditLogger>,
    tracker: Option<&TaskTracker>,
) {
    let enabled_indices: Vec<usize> = manager
        .upstreams
        .iter()
        .enumerate()
        .filter_map(|(i, u)| u.active_health.as_ref().map(|_| i))
        .collect();

    let total_enabled = enabled_indices.len();
    if total_enabled == 0 {
        return;
    }

    for (slot, idx) in enabled_indices.into_iter().enumerate() {
        let mgr = manager.clone();
        let token = cancel.clone();
        let metrics = metrics.clone();
        let audit = audit.clone();

        let fut = async move {
            let Some(u) = mgr.upstreams.get(idx) else {
                return;
            };
            let Some(hc) = u.active_health.as_ref() else {
                return;
            };

            let upstream_name = u.cfg.name.clone();
            let mode_str = hc.cfg.mode.as_str().to_string();

            tracing::info!(
                upstream = %upstream_name,
                mode = %mode_str,
                interval = ?hc.cfg.interval,
                unhealthy_interval = ?hc.cfg.effective_unhealthy_interval(),
                timeout = ?hc.cfg.timeout,
                check_on_startup = hc.cfg.check_on_startup,
                "starting active upstream health checker"
            );

            // Initial delay: probe immediately when `check_on_startup = true`, otherwise stagger
            // evenly across upstreams using exact nanosecond math.
            if !hc.cfg.check_on_startup {
                let initial_delay = if total_enabled > 1 {
                    let scaled_nanos = hc
                        .cfg
                        .interval
                        .as_nanos()
                        .saturating_mul((slot as u128) + 1)
                        / (total_enabled as u128);
                    let capped = scaled_nanos.min(u64::MAX as u128) as u64;
                    Duration::from_nanos(capped.max(1))
                } else {
                    hc.cfg.interval
                };
                tokio::select! {
                    biased;
                    _ = token.cancelled() => return,
                    _ = tokio::time::sleep(initial_delay) => {}
                }
            }

            loop {
                if token.is_cancelled() {
                    break;
                }

                let start = Instant::now();
                let probe_res = tokio::select! {
                    biased;
                    _ = token.cancelled() => break,
                    res = u.run_active_probe(hc) => res,
                };
                // Guard against race where cancellation fired right as the probe completed
                // (e.g. during hot reload) so old-generation tasks never write stale metrics.
                if token.is_cancelled() {
                    break;
                }

                let elapsed = start.elapsed();
                let latency_ms = elapsed.as_millis() as u64;

                let outcome_for_state = probe_res.as_ref().map(|_| ()).map_err(|e| e.to_string());
                let result_label = if outcome_for_state.is_ok() {
                    "ok"
                } else {
                    "error"
                };

                metrics
                    .upstream_health_check_total
                    .get_or_create(&HealthCheckResultLabels {
                        upstream: upstream_name.clone(),
                        mode: mode_str.clone(),
                        result: result_label.to_string(),
                    })
                    .inc();
                metrics
                    .upstream_health_check_duration_seconds
                    .get_or_create(&HealthCheckModeLabels {
                        upstream: upstream_name.clone(),
                        mode: mode_str.clone(),
                    })
                    .observe(elapsed.as_secs_f64());

                let passive_open_epoch = u.passive_open_epoch();
                let (transition, passive_epoch_to_clear) =
                    hc.record_result(&outcome_for_state, latency_ms, passive_open_epoch);
                let passive_recovered = match passive_epoch_to_clear {
                    Some(epoch) => u.clear_passive_circuit_breaker(epoch),
                    None => false,
                };
                if transition != ProbeOutcomeTransition::None {
                    u.sync_health_status();
                }

                let now_healthy = u.is_healthy();
                metrics.set_upstream_health(upstream_name.clone(), now_healthy);

                match transition {
                    ProbeOutcomeTransition::MarkedUnhealthy => {
                        let err_str = outcome_for_state.as_ref().err().cloned();
                        tracing::warn!(
                            upstream = %upstream_name,
                            mode = %mode_str,
                            latency_ms,
                            error = ?err_str,
                            "active health check marked upstream unhealthy"
                        );
                        let mut ev = AuditEvent::new("client", "upstream_unhealthy", "error");
                        ev.upstream = Some(upstream_name.clone());
                        ev.protocol = Some(u.cfg.protocol.as_str().to_string());
                        ev.target = Some(format!("health_check:{mode_str}"));
                        ev.duration_ms = Some(latency_ms);
                        ev.error = err_str.map(|s| truncate_error(&s));
                        audit.record(ev);
                    }
                    ProbeOutcomeTransition::MarkedHealthy => {
                        tracing::info!(
                            upstream = %upstream_name,
                            mode = %mode_str,
                            latency_ms,
                            "active health check marked upstream healthy"
                        );
                        let mut ev = AuditEvent::new("client", "upstream_healthy", "ok");
                        ev.upstream = Some(upstream_name.clone());
                        ev.protocol = Some(u.cfg.protocol.as_str().to_string());
                        ev.target = Some(format!("health_check:{mode_str}"));
                        ev.duration_ms = Some(latency_ms);
                        audit.record(ev);
                    }
                    ProbeOutcomeTransition::None if passive_recovered => {
                        tracing::info!(
                            upstream = %upstream_name,
                            mode = %mode_str,
                            latency_ms,
                            "active health check recovered upstream from passive circuit breaker"
                        );
                        let mut ev = AuditEvent::new("client", "upstream_healthy", "ok");
                        ev.upstream = Some(upstream_name.clone());
                        ev.protocol = Some(u.cfg.protocol.as_str().to_string());
                        ev.target = Some(format!("health_check:{mode_str} (circuit_recovered)"));
                        ev.duration_ms = Some(latency_ms);
                        audit.record(ev);
                    }
                    ProbeOutcomeTransition::None => {
                        if let Err(err) = &outcome_for_state {
                            tracing::debug!(
                                upstream = %upstream_name,
                                mode = %mode_str,
                                latency_ms,
                                error = %err,
                                "active health check probe failed"
                            );
                        } else {
                            tracing::trace!(
                                upstream = %upstream_name,
                                mode = %mode_str,
                                latency_ms,
                                "active health check probe succeeded"
                            );
                        }
                    }
                }

                let next_sleep = if now_healthy {
                    hc.cfg.interval
                } else {
                    hc.cfg.effective_unhealthy_interval()
                };

                tokio::select! {
                    biased;
                    _ = token.cancelled() => break,
                    _ = tokio::time::sleep(next_sleep) => {}
                }
            }
        };

        if let Some(t) = tracker {
            t.spawn(fut);
        } else {
            tokio::spawn(fut);
        }
    }
}

/// Issues an HTTP/1.1 `GET` request over an already-established CONNECT tunnel stream
/// (wrapping in inner TLS when `parsed.is_https` is true) and validates the response status code.
pub(crate) async fn execute_http_get_over_tunnel<S>(
    stream: S,
    parsed: &ParsedProbeUrl,
    expected_status: &[u16],
    inner_tls: Option<Arc<rustls::ClientConfig>>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if parsed.is_https {
        let tls_cfg = inner_tls
            .ok_or_else(|| Error::Tls("missing inner TLS config for https health probe".into()))?;
        let host = parsed.target.host_str();
        let server_name = tls_server_name(&host)
            .map_err(|_| Error::Tls(format!("invalid TLS server name '{host}' in probe URL")))?;
        let tls_stream = TlsConnector::from(tls_cfg)
            .connect(server_name, stream)
            .await
            .map_err(|e| Error::Tls(format!("inner HTTPS health probe TLS failed: {e}")))?;
        send_http1_get_and_check(tls_stream, parsed, expected_status).await
    } else {
        send_http1_get_and_check(stream, parsed, expected_status).await
    }
}

async fn send_http1_get_and_check<S>(
    mut stream: S,
    parsed: &ParsedProbeUrl,
    expected_status: &[u16],
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: http-connect-healthcheck\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        parsed.path_and_query, parsed.host_header
    );
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 1024];
    let status_code = loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            if let Some(code) = consume_http_status_from_buf(&mut buf)? {
                break code;
            }
            return Err(Error::Http1(
                "health probe target closed connection before HTTP status line".into(),
            ));
        }
        let remaining = MAX_HTTP_PROBE_HEADER_BYTES.saturating_sub(buf.len());
        let take = n.min(remaining);
        buf.extend_from_slice(&chunk[..take]);

        if let Some(code) = consume_http_status_from_buf(&mut buf)? {
            break code;
        }
        if buf.len() >= MAX_HTTP_PROBE_HEADER_BYTES {
            return Err(Error::Http1(
                "health probe HTTP response header exceeded 16 KiB limit".into(),
            ));
        }
    };

    let _ = stream.shutdown().await;

    if expected_status.contains(&status_code) {
        Ok(())
    } else {
        Err(Error::Http1(format!(
            "health probe unexpected HTTP status {status_code} (expected {:?})",
            expected_status
        )))
    }
}

/// Parses the final HTTP/1.x status code from `buf`, skipping any interim `1xx` informational
/// response blocks (e.g. `100 Continue`, `103 Early Hints`, excluding `101 Switching Protocols`).
///
/// Parses the status line alone once `\r\n` is received so responses with >64 headers never fail
/// with `httparse::Error::TooManyHeaders`.
fn consume_http_status_from_buf(buf: &mut Vec<u8>) -> Result<Option<u16>> {
    loop {
        let Some(line_end) = find_crlf(buf) else {
            return Ok(None);
        };
        let status_line_code = parse_status_line(&buf[..line_end + 2])?;
        if (100..=199).contains(&status_line_code) && status_line_code != 101 {
            // Drain the entire interim 1xx header block (`\r\n\r\n`) before parsing the next response.
            let Some(block_end) = find_header_end(buf) else {
                return Ok(None);
            };
            buf.drain(..block_end);
            continue;
        }
        return Ok(Some(status_line_code));
    }
}

fn parse_status_line(status_line_with_crlf: &[u8]) -> Result<u16> {
    let mut probe = Vec::with_capacity(status_line_with_crlf.len() + 2);
    probe.extend_from_slice(status_line_with_crlf);
    probe.extend_from_slice(b"\r\n");

    let mut headers = [httparse::EMPTY_HEADER; 1];
    let mut resp = httparse::Response::new(&mut headers);
    match resp.parse(&probe) {
        Ok(httparse::Status::Complete(_)) => resp.code.ok_or_else(|| {
            Error::Http1("malformed HTTP status line from health probe target".into())
        }),
        Ok(httparse::Status::Partial) => Err(Error::Http1(
            "incomplete HTTP status line from health probe target".into(),
        )),
        Err(e) => Err(Error::Http1(format!(
            "malformed HTTP response from health probe target: {e}"
        ))),
    }
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

fn truncate_error(msg: &str) -> String {
    let cleaned: String = msg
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
    if cleaned.chars().count() > MAX_ERROR_CHARS {
        let truncated: String = cleaned.chars().take(MAX_ERROR_CHARS).collect();
        format!("{truncated}...")
    } else {
        cleaned
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_status_parser_handles_1xx_many_headers_fragmentation_and_errors() {
        // Fragmented status line
        let mut buf = b"HTTP/1.1 20".to_vec();
        assert_eq!(consume_http_status_from_buf(&mut buf).unwrap(), None);
        buf.extend_from_slice(b"4 No Content\r\n");
        assert_eq!(consume_http_status_from_buf(&mut buf).unwrap(), Some(204));

        // 103 Early Hints followed by 200 OK
        let mut buf =
            b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\n"
                .to_vec();
        assert_eq!(consume_http_status_from_buf(&mut buf).unwrap(), Some(200));

        // Incomplete 100 Continue waits for \r\n\r\n
        let mut buf = b"HTTP/1.1 100 Continue\r\n".to_vec();
        assert_eq!(consume_http_status_from_buf(&mut buf).unwrap(), None);
        buf.extend_from_slice(b"\r\nHTTP/1.1 204 No Content\r\n\r\n");
        assert_eq!(consume_http_status_from_buf(&mut buf).unwrap(), Some(204));

        // > 64 headers must still decode status cleanly without TooManyHeaders
        let mut huge = b"HTTP/1.1 204 No Content\r\n".to_vec();
        for i in 0..80 {
            huge.extend_from_slice(format!("X-H-{i}: value\r\n").as_bytes());
        }
        huge.extend_from_slice(b"\r\n");
        assert_eq!(consume_http_status_from_buf(&mut huge).unwrap(), Some(204));

        // Malformed response errors
        let mut bad = b"NOT_HTTP\r\n".to_vec();
        assert!(consume_http_status_from_buf(&mut bad).is_err());
    }
}
