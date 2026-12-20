//! Один сокет обслуживает одну проверку. У R2O 25 × 2 датаграмм — порог
//! проверки прогресса при повторах. Здесь это жёсткий предел для одного
//! обмена с учётом рукопожатия, повторных передач и обоих направлений.
use quinn::{
    AsyncUdpSocket, Runtime, TokioRuntime, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use std::{
    io::{self, IoSliceMut},
    net::{SocketAddr, UdpSocket},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::Relaxed},
    },
    task::{Context, Poll, ready},
};
use tokio::sync::Notify;

const DATAGRAMS: usize = 25 * 2;

#[derive(Debug)]
pub(super) struct Socket {
    inner: Arc<dyn AsyncUdpSocket>,
    target: SocketAddr,
    remaining: AtomicUsize,
    pub(super) exhausted: Notify,
}

impl Socket {
    pub(super) fn new(socket: UdpSocket, target: SocketAddr) -> io::Result<Arc<Self>> {
        socket.set_nonblocking(true)?;
        Ok(Arc::new(Self {
            inner: TokioRuntime.wrap_udp_socket(socket)?,
            target,
            remaining: AtomicUsize::new(DATAGRAMS),
            exhausted: Notify::new(),
        }))
    }

    fn reserve(&self, count: usize) -> io::Result<()> {
        self.remaining
            .try_update(Relaxed, Relaxed, |n| n.checked_sub(count))
            .map(|_| ())
            .map_err(|_| {
                self.exhausted.notify_one();
                io::ErrorKind::ConnectionAborted.into()
            })
    }
}

impl AsyncUdpSocket for Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }
    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }
    fn try_send(&self, tx: &Transmit<'_>) -> io::Result<()> {
        if tx.destination != self.target {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let count = tx
            .segment_size
            .map_or(1, |size| segments(tx.contents.len(), size));
        self.reserve(count)?;
        self.inner.try_send(tx).inspect_err(|_| {
            self.remaining.fetch_add(count, Relaxed);
        })
    }
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let n = ready!(self.inner.poll_recv(cx, bufs, meta))?;
        for m in &mut meta[..n] {
            self.reserve(segments(m.len, m.stride))?;
            if m.addr != self.target {
                m.len = 0;
            }
        }
        Poll::Ready(Ok(n))
    }
}

// При GSO/GRO один буфер может содержать несколько датаграмм.
fn segments(len: usize, stride: usize) -> usize {
    len.div_ceil(stride.max(1)).max(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn offloaded_datagrams_and_short_tail_share_the_limit() {
        let socket = Socket::new(
            UdpSocket::bind("127.0.0.1:0").unwrap(),
            "127.0.0.1:443".parse().unwrap(),
        )
        .unwrap();
        assert_eq!(segments(0, 0), 1);
        assert_eq!(segments(2401, 1200), 3);
        socket.reserve(DATAGRAMS - 3).unwrap();
        socket.reserve(segments(2401, 1200)).unwrap();
        assert!(socket.reserve(1).is_err());
        assert_eq!(socket.remaining.load(Relaxed), 0);
    }
}
