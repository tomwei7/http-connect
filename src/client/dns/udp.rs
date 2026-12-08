use quinn::udp::{RecvMeta, Transmit, UdpSocketState};
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use tokio::io::Interest;
use tokio::net::UdpSocket;

/// Preserve the destination IP of each datagram so a wildcard listener replies from the
/// address the client queried, including on multihomed hosts.
pub(super) struct Socket {
    io: UdpSocket,
    state: UdpSocketState,
}

impl Socket {
    pub async fn bind(addr: SocketAddr) -> io::Result<Self> {
        let io = UdpSocket::bind(addr).await?;
        let state = UdpSocketState::new((&io).into())?;
        Ok(Self { io, state })
    }

    pub async fn recv(&self, buf: &mut [u8]) -> io::Result<RecvMeta> {
        self.io
            .async_io(Interest::READABLE, || {
                let mut meta = [RecvMeta::default()];
                self.state
                    .recv((&self.io).into(), &mut [IoSliceMut::new(buf)], &mut meta)?;
                Ok(meta[0])
            })
            .await
    }

    pub fn try_reply(&self, meta: &RecvMeta, contents: &[u8]) -> io::Result<()> {
        self.state.try_send(
            (&self.io).into(),
            &Transmit {
                destination: meta.addr,
                src_ip: meta.dst_ip,
                contents,
                ecn: None,
                segment_size: None,
            },
        )
    }

    pub async fn reply(&self, meta: &RecvMeta, data: &[u8]) -> io::Result<()> {
        self.io
            .async_io(Interest::WRITABLE, || self.try_reply(meta, data))
            .await
    }
}
