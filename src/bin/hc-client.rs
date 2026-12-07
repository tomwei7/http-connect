use clap::Parser;
use http_connect::client::ClientRuntime;
use http_connect::client::cli::ClientCli;
use http_connect::common_config::{init_crypto_provider, init_tracing};
use std::sync::Arc;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::Notify;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    init_crypto_provider();
    let cli = ClientCli::parse();
    let cfg = cli.build_config()?;
    init_tracing(&cfg.main.log);

    tracing::info!(
        inbounds = cfg.main.inbounds.len(),
        upstreams = cfg.upstreams.upstreams.len(),
        reloadable = cfg.upstreams_source.is_reloadable(),
        auto_iptables = cfg.main.iptables.enabled,
        "starting hc-client"
    );

    let runtime = ClientRuntime::start(cfg).await?;

    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sighup = signal(SignalKind::hangup())?;

    // Run SIGHUP reloads on a coalescing background task so SIGINT/SIGTERM remain immediately
    // responsive even when pre_check_hook takes seconds to run.
    let sighup_notify = Arc::new(Notify::new());
    let sighup_reloader = runtime.reloader.clone();
    let sighup_cancel = runtime.cancel.clone();
    let sighup_notify_worker = sighup_notify.clone();
    let sighup_worker = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = sighup_cancel.cancelled() => break,
                _ = sighup_notify_worker.notified() => {
                    if sighup_cancel.is_cancelled() {
                        break;
                    }
                    if let Err(e) = sighup_reloader.reload("sighup").await {
                        tracing::warn!(error = %e, "SIGHUP upstreams reload did not succeed");
                    }
                }
            }
        }
    });

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                tracing::info!("received SIGINT, shutting down hc-client");
                break;
            }
            _ = sigterm.recv() => {
                tracing::info!("received SIGTERM, shutting down hc-client");
                break;
            }
            _ = sighup.recv() => {
                tracing::info!("received SIGHUP");
                runtime.audit.reopen();
                sighup_notify.notify_one();
            }
        }
    }

    runtime.shutdown().await;
    let _ = sighup_worker.await;
    tracing::info!("hc-client stopped cleanly");
    Ok(())
}
