pub mod h2_pool;
pub mod h3_pool;

use serde::Serialize;

/// Live snapshot of a multiplexing connection pool (HTTP/2 or HTTP/3).
#[derive(Debug, Default, Clone, Copy, Serialize)]
pub struct PoolSnapshot {
    pub active_connections: usize,
    pub active_streams: usize,
}
