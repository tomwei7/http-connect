use crate::error::{Error, Result};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep};
use tokio_util::sync::CancellationToken;

/// Statistics produced after a bidirectional relay finishes.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RelayStats {
    /// Bytes transferred from client -> remote (upload / tx).
    pub bytes_tx: u64,
    /// Bytes transferred from remote -> client (download / rx).
    pub bytes_rx: u64,
}

/// Optional live traffic hooks for real-time metrics / dashboard updates.
#[derive(Clone, Default)]
pub struct RelayCounters {
    pub tx: Arc<AtomicU64>,
    pub rx: Arc<AtomicU64>,
    pub on_tx: Option<Arc<dyn Fn(u64) + Send + Sync>>,
    pub on_rx: Option<Arc<dyn Fn(u64) + Send + Sync>>,
}

impl RelayCounters {
    pub fn record_tx(&self, n: u64) {
        self.tx.fetch_add(n, Ordering::Relaxed);
        if let Some(cb) = &self.on_tx {
            cb(n);
        }
    }

    pub fn record_rx(&self, n: u64) {
        self.rx.fetch_add(n, Ordering::Relaxed);
        if let Some(cb) = &self.on_rx {
            cb(n);
        }
    }
}

/// Configuration for bidirectional stream relaying.
#[derive(Debug, Clone, Copy)]
pub struct RelayOptions {
    pub buffer_size: usize,
    pub idle_timeout: Duration,
}

impl Default for RelayOptions {
    fn default() -> Self {
        Self {
            buffer_size: 64 * 1024,
            idle_timeout: Duration::from_secs(300),
        }
    }
}

enum TransferState {
    Running {
        buf: Vec<u8>,
        pos: usize,
        cap: usize,
        read_done: bool,
    },
    ShuttingDown,
    Done,
}

impl TransferState {
    fn new(buf_size: usize) -> Self {
        Self::Running {
            buf: vec![0u8; buf_size.max(1024)],
            pos: 0,
            cap: 0,
            read_done: false,
        }
    }
}

/// Polls one direction of copying, returning `Poll::Ready(Ok(()))` once EOF has been
/// observed and `poll_shutdown` has completed on `writer`.
/// Sets `*made_progress = true` whenever bytes were read or written so idle timers reset.
fn poll_copy_one_way<R, W>(
    cx: &mut Context<'_>,
    state: &mut TransferState,
    mut reader: Pin<&mut R>,
    mut writer: Pin<&mut W>,
    total: &mut u64,
    made_progress: &mut bool,
    on_bytes: impl Fn(u64),
) -> Poll<io::Result<()>>
where
    R: AsyncRead + ?Sized,
    W: AsyncWrite + ?Sized,
{
    loop {
        match state {
            TransferState::Running {
                buf,
                pos,
                cap,
                read_done,
            } => {
                // First flush any buffered data to writer.
                while *pos < *cap {
                    match writer.as_mut().poll_write(cx, &buf[*pos..*cap]) {
                        Poll::Ready(Ok(0)) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::WriteZero,
                                "write zero byte into writer",
                            )));
                        }
                        Poll::Ready(Ok(n)) => {
                            *pos += n;
                            *total += n as u64;
                            *made_progress = true;
                            on_bytes(n as u64);
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                }

                // Buffer is drained; if EOF was already reached, flush & shutdown writer.
                if *read_done {
                    match writer.as_mut().poll_flush(cx) {
                        Poll::Ready(Ok(())) => {
                            *state = TransferState::ShuttingDown;
                            continue;
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                }

                // Reset buffer pointers and read more data.
                *pos = 0;
                *cap = 0;
                let mut read_buf = ReadBuf::new(buf);
                match reader.as_mut().poll_read(cx, &mut read_buf) {
                    Poll::Ready(Ok(())) => {
                        let n = read_buf.filled().len();
                        if n == 0 {
                            *read_done = true;
                        } else {
                            *cap = n;
                            *made_progress = true;
                        }
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => {
                        // Flush writer while waiting for more input so interactive protocols don't stall.
                        if let Poll::Ready(Err(e)) = writer.as_mut().poll_flush(cx) {
                            return Poll::Ready(Err(e));
                        }
                        return Poll::Pending;
                    }
                }
            }
            TransferState::ShuttingDown => match writer.as_mut().poll_shutdown(cx) {
                Poll::Ready(Ok(())) => {
                    *state = TransferState::Done;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            },
            TransferState::Done => return Poll::Ready(Ok(())),
        }
    }
}

/// Bidirectionally relays bytes between `client` and `remote` with:
/// - Proper TCP/stream half-close (`poll_shutdown`) propagation in both directions
/// - Activity-based idle timeout
/// - Live byte counters for dashboard & Prometheus
/// - Cooperative cancellation (`CancellationToken`) for graceful shutdown or admin disconnect
pub async fn relay_bidirectional<A, B>(
    mut client: A,
    mut remote: B,
    opts: RelayOptions,
    counters: RelayCounters,
    cancel: CancellationToken,
) -> Result<RelayStats>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let mut c2r = TransferState::new(opts.buffer_size);
    let mut r2c = TransferState::new(opts.buffer_size);
    let mut bytes_tx = 0u64;
    let mut bytes_rx = 0u64;

    let idle_enabled = !opts.idle_timeout.is_zero();
    let sleep: Pin<Box<Sleep>> = Box::pin(tokio::time::sleep(if idle_enabled {
        opts.idle_timeout
    } else {
        Duration::from_secs(3600 * 24 * 365)
    }));
    let mut sleep = sleep;

    let mut cancelled = Box::pin(cancel.cancelled());

    std::future::poll_fn(|cx| {
        if cancelled.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(Error::Terminated));
        }

        let mut progress = false;

        let p1 = poll_copy_one_way(
            cx,
            &mut c2r,
            Pin::new(&mut client),
            Pin::new(&mut remote),
            &mut bytes_tx,
            &mut progress,
            |n| counters.record_tx(n),
        );
        if let Poll::Ready(Err(e)) = p1 {
            return Poll::Ready(Err(Error::Io(e)));
        }

        let p2 = poll_copy_one_way(
            cx,
            &mut r2c,
            Pin::new(&mut remote),
            Pin::new(&mut client),
            &mut bytes_rx,
            &mut progress,
            |n| counters.record_rx(n),
        );
        if let Poll::Ready(Err(e)) = p2 {
            return Poll::Ready(Err(Error::Io(e)));
        }

        if matches!(p1, Poll::Ready(Ok(()))) && matches!(p2, Poll::Ready(Ok(()))) {
            return Poll::Ready(Ok(RelayStats { bytes_tx, bytes_rx }));
        }

        if idle_enabled {
            if progress {
                sleep.as_mut().reset(Instant::now() + opts.idle_timeout);
            }
            if sleep.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Err(Error::Timeout("relay idle timeout".into())));
            }
        }

        Poll::Pending
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn relay_supports_half_close_and_counts_bytes() {
        let (mut client_end, client_stream) = tokio::io::duplex(4096);
        let (remote_stream, mut remote_end) = tokio::io::duplex(4096);

        let counters = RelayCounters::default();
        let cancel = CancellationToken::new();
        let relay_task = tokio::spawn(relay_bidirectional(
            client_stream,
            remote_stream,
            RelayOptions::default(),
            counters.clone(),
            cancel,
        ));

        // Client sends data and half-closes its write side.
        client_end.write_all(b"hello server").await.unwrap();
        client_end.shutdown().await.unwrap();

        // Remote reads until EOF, then responds and closes.
        let mut req = Vec::new();
        remote_end.read_to_end(&mut req).await.unwrap();
        assert_eq!(req, b"hello server");

        remote_end
            .write_all(b"hello back from remote")
            .await
            .unwrap();
        remote_end.shutdown().await.unwrap();

        let mut resp = Vec::new();
        client_end.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, b"hello back from remote");

        let stats = relay_task.await.unwrap().unwrap();
        assert_eq!(stats.bytes_tx, b"hello server".len() as u64);
        assert_eq!(stats.bytes_rx, b"hello back from remote".len() as u64);
        assert_eq!(counters.tx.load(Ordering::Relaxed), stats.bytes_tx);
        assert_eq!(counters.rx.load(Ordering::Relaxed), stats.bytes_rx);
    }

    #[tokio::test]
    async fn relay_honors_idle_timeout() {
        let (_client_end, client_stream) = tokio::io::duplex(1024);
        let (remote_stream, _remote_end) = tokio::io::duplex(1024);

        let err = relay_bidirectional(
            client_stream,
            remote_stream,
            RelayOptions {
                buffer_size: 1024,
                idle_timeout: Duration::from_millis(60),
            },
            RelayCounters::default(),
            CancellationToken::new(),
        )
        .await
        .unwrap_err();

        assert!(matches!(err, Error::Timeout(_)));
    }

    #[tokio::test]
    async fn relay_honors_cancellation() {
        let (_client_end, client_stream) = tokio::io::duplex(1024);
        let (remote_stream, _remote_end) = tokio::io::duplex(1024);
        let cancel = CancellationToken::new();
        let cancel_clone = cancel.clone();

        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            cancel_clone.cancel();
        });

        let err = relay_bidirectional(
            client_stream,
            remote_stream,
            RelayOptions::default(),
            RelayCounters::default(),
            cancel,
        )
        .await
        .unwrap_err();

        assert!(matches!(err, Error::Terminated));
    }
}
