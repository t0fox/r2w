//! Один сокет обслуживает одну проверку. Порог наблюдения прогресса
//! относится к GET. Отдельный предел для сокета включает рукопожатие,
//! повторные передачи и оба направления.
use super::{BODY_LIMIT, Failure, Reply, Report, stream::Counter};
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
const PACKETS: u32 = 25;
const PROGRESS_THRESHOLD: u64 = 2 * PACKETS as u64;
// Минимальный повтор — GET и ответ. Оставляем по одному запросу на
// начальный замер после отправки и на рост после достижения порога.
pub(super) const MAX_REQUESTS: u32 = PACKETS + 2;

#[derive(Default)]
pub(super) struct Series {
    first_status: Option<u16>,
    last_completed_status: Option<u16>,
    requests: u32,
    completed: u32,
    completed_bytes: u64,
    current_bytes: u64,
    status: u16,
    app_bytes: Counter,
    start: u64,
    datagrams: u64,
    progress: Progress,
}

fn packets(stats: quinn::ConnectionStats) -> u64 {
    stats.udp_rx.datagrams + stats.udp_tx.datagrams
}

impl Series {
    pub(super) fn counter(&self) -> Counter {
        self.app_bytes.clone()
    }

    pub(super) fn sent(&mut self, now: quinn::ConnectionStats) {
        if self.requests == 0 {
            self.start = packets(now);
        }
        self.requests += 1;
        self.status = 0;
        self.current_bytes = 0;
    }

    pub(super) fn capacity(&self) -> u64 {
        BODY_LIMIT - self.completed_bytes
    }

    pub(super) fn sample(&mut self, now: quinn::ConnectionStats) {
        if self.requests > 0 {
            self.datagrams = packets(now).saturating_sub(self.start);
        }
    }

    pub(super) fn observe(&mut self, status: u16, body_bytes: u64, now: quinn::ConnectionStats) {
        self.first_status.get_or_insert(status);
        self.status = status;
        self.current_bytes = body_bytes.min(self.capacity());
        self.sample(now);
        if (200..400).contains(&status) && status != 304 {
            self.progress
                .observe(self.datagrams, self.app_bytes.load(Relaxed));
        }
    }

    pub(super) fn complete(&mut self, reply: Reply) -> bool {
        self.last_completed_status = Some(reply.status);
        self.completed += 1;
        self.completed_bytes += reply.body_bytes;
        self.current_bytes = 0;
        self.status = 0;
        reply.status < 400
            && self.requests < MAX_REQUESTS
            && self.capacity() > 0
            && self.progress.repeat(self.datagrams)
    }

    pub(super) fn finish(self, result: Result<Reply, Failure>) -> Report {
        let passed = self.progress.passed && !matches!(result, Err(Failure::Protocol));
        let result = match result {
            Err(Failure::Limit | Failure::Timeout) if passed && self.current_bytes > 0 => {
                Err(Failure::Progress {
                    status: self.status,
                    body_bytes: self.current_bytes,
                })
            }
            other => other,
        };
        Report {
            first_status: self.first_status,
            last_completed_status: self.last_completed_status,
            requests: self.requests,
            completed: self.completed,
            datagrams: self.datagrams,
            body_bytes: self.completed_bytes + self.current_bytes,
            completed_bytes: self.completed_bytes,
            app_bytes: self.app_bytes.load(Relaxed),
            budget_passed: passed,
            result,
        }
    }
}

// R2oQuicBudgetDriver (e34cb8a, AGPL-3.0-only). Счётчик приложения общий
// для всех клиентских потоков, поэтому на FIN заново прибавлять его нельзя.
#[derive(Default)]
struct Progress {
    mark: Option<u64>,
    asked_at: Option<u64>,
    passed: bool,
}

impl Progress {
    fn observe(&mut self, packets: u64, app_bytes: u64) {
        if packets >= PROGRESS_THRESHOLD {
            let mark = *self.mark.get_or_insert(app_bytes);
            self.passed |= app_bytes > mark;
        }
    }
    fn repeat(&mut self, packets: u64) -> bool {
        !self.passed
            && self
                .asked_at
                .replace(packets)
                .is_none_or(|last| packets > last)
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
    fn threshold_marks_total_stream_bytes_and_requires_later_growth() {
        let mut progress = Progress::default();
        progress.observe(49, 100);
        progress.observe(50, 200);
        progress.observe(55, 200);
        assert!(progress.repeat(55));
        progress.observe(57, 201);
        assert!(progress.passed);
        assert!(!progress.repeat(57));
    }

    #[test]
    fn r2o_budget_grew_and_complete_headers_pass() {
        // Сценарии quic_budget_io_oracle_regression из R2O e34cb8a.
        // Вместо тестовых порогов 6 и 2 здесь рабочий порог 50.
        let mut grew = Progress::default();
        grew.observe(50, 100);
        grew.observe(50, 120);
        assert!(grew.passed);

        let mut headers = Progress::default();
        headers.observe(0, 0);
        assert!(headers.repeat(0));
        headers.observe(50, 120);
        assert!(headers.repeat(50));
        headers.observe(50, 120 + 10);
        assert!(headers.passed);
        assert!(!headers.repeat(50));
    }

    #[test]
    fn unchanged_datagram_count_stops_repeats() {
        let mut progress = Progress::default();
        assert!(progress.repeat(4));
        assert!(progress.repeat(8));
        assert!(!progress.repeat(8));
        assert!(!progress.passed);
    }
}
