use clap::Parser;
use http_connect::common_config::{init_crypto_provider, init_tracing};
use http_connect::server::ServerRuntime;
use http_connect::server::cli::ServerCli;
use tokio::signal::unix::{SignalKind, signal};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    init_crypto_provider();
    let cli = ServerCli::parse();
    let cfg = cli.build_config()?;
    init_tracing(&cfg.log);

    tracing::info!(
        listeners = cfg.listeners.len(),
        auth_required = cfg.auth.required,
        "starting hc-server"
    );

    let runtime = ServerRuntime::start(cfg).await?;

    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sighup = signal(SignalKind::hangup())?;

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                tracing::info!("received SIGINT, shutting down hc-server");
                break;
            }
            _ = sigterm.recv() => {
                tracing::info!("received SIGTERM, shutting down hc-server");
                break;
            }
            _ = sighup.recv() => {
                tracing::info!("received SIGHUP, reopening audit log");
                runtime.audit.reopen();
            }
        }
    }

    runtime.shutdown().await;
    tracing::info!("hc-server stopped cleanly");
    Ok(())
}
