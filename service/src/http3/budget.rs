//! Один сокет обслуживает одну проверку. Порог наблюдения прогресса
//! относится к GET. Отдельный предел для сокета включает рукопожатие,
//! повторные передачи и оба направления.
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

const DATAGRAMS: usize = 320;
const PROGRESS_THRESHOLD: u64 = 25 * 2;

#[derive(Default)]
pub(super) struct Progress {
    mark: Option<(u64, u64)>,
    observed: Option<(u16, u64)>,
}

impl Progress {
    pub(super) fn observe(&mut self, status: u16, bytes: u64, rx: u64, tx: u64) {
        if !(200..400).contains(&status) || status == 304 || rx + tx < PROGRESS_THRESHOLD {
            return;
        }
        // После отметки требуем новые входящие датаграммы и новые DATA.
        // Одних ACK или дочитывания того же буфера недостаточно.
        let (first_rx, first_bytes) = *self.mark.get_or_insert((rx, bytes));
        if rx > first_rx && bytes > first_bytes {
            self.observed = Some((status, bytes));
        }
    }

    pub(super) fn finish(
        self,
        result: Result<super::Reply, super::Failure>,
    ) -> Result<super::Reply, super::Failure> {
        use super::Failure;
        match (result, self.observed) {
            (Err(Failure::Limit | Failure::Timeout), Some((status, body_bytes))) => {
                Err(Failure::Progress { status, body_bytes })
            }
            (other, _) => other,
        }
    }
}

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
    use super::super::{Failure, Reply};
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
        socket.reserve(317).unwrap();
        socket.reserve(segments(2401, 1200)).unwrap();
        assert!(socket.reserve(1).is_err());
        assert_eq!(socket.remaining.load(Relaxed), 0);
    }

    #[test]
    fn threshold_is_a_baseline_and_both_rx_and_data_must_advance() {
        for (rx, tx, bytes) in [(25, 25, 100), (25, 26, 101), (26, 25, 100)] {
            let mut progress = Progress::default();
            progress.observe(200, 20, 24, 25);
            progress.observe(200, 100, 25, 25);
            progress.observe(200, bytes, rx, tx);
            assert_eq!(
                progress.finish(Err(Failure::Timeout)),
                Err(Failure::Timeout)
            );
        }
    }

    #[test]
    fn confirmed_growth_is_distinct_from_fin_and_framing_errors() {
        for status in [200, 299, 302, 304, 399, 400, 503] {
            let growth = || {
                let mut progress = Progress::default();
                progress.observe(status, 100, 26, 24);
                progress.observe(status, 101, 27, 24);
                progress
            };
            let full = Ok(Reply {
                status,
                body_bytes: 101,
            });
            assert_eq!(growth().finish(full), full);
            assert_eq!(
                growth().finish(Err(Failure::Protocol)),
                Err(Failure::Protocol)
            );
            for reason in [Failure::Limit, Failure::Timeout] {
                let expected = if status < 400 && status != 304 {
                    Failure::Progress {
                        status,
                        body_bytes: 101,
                    }
                } else {
                    reason
                };
                assert_eq!(growth().finish(Err(reason)), Err(expected));
            }
        }
    }
}
