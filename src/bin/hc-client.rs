use clap::Parser;
use http_connect::client::ClientRuntime;
use http_connect::client::cli::ClientCli;
use http_connect::common_config::{init_crypto_provider, init_tracing};
use tokio::signal::unix::{SignalKind, signal};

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
                if let Err(e) = runtime.reloader.reload("sighup") {
                    tracing::warn!(error = %e, "SIGHUP upstreams reload did not succeed");
                }
            }
        }
    }

    runtime.shutdown().await;
    tracing::info!("hc-client stopped cleanly");
    Ok(())
}
