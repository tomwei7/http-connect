#[cfg(not(target_os = "linux"))]
compile_error!("http-connect is a Linux-only project (requires Linux REDIRECT/TPROXY/SO_MARK).");

pub const VERSION: &str = match option_env!("HC_VERSION") {
    Some(version) => version,
    None => "0.0.0-dev",
};

pub mod admin;
pub mod audit;
pub mod client;
pub mod common_config;
pub mod error;
pub mod metrics;
pub mod protocol;
pub mod relay;
pub mod server;
pub mod state;
pub mod target;
pub mod transport;
