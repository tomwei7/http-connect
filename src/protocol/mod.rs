pub mod auto;
pub mod h1;
pub mod h2;
pub mod h3;
pub mod headers;

use std::pin::Pin;
use tokio::io::{AsyncRead, AsyncWrite};

/// Unified bidirectional byte stream representing an established HTTP CONNECT tunnel
/// across HTTP/1.x, HTTP/2, or HTTP/3.
pub trait TunnelStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> TunnelStream for T {}

pub type BoxTunnelStream = Pin<Box<dyn TunnelStream>>;
