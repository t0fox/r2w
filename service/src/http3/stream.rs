//! Адаптация счётчиков r2o_quic_http3.rs (R2O e34cb8a, AGPL-3.0-only).
//! В штатном Quinn поток читается по порядку, без повторных байтов.
//! Учитываем только данные потоков GET, включая фреймы HEADERS и DATA.
//! Установление соединения, ACK, QPACK и управляющие потоки не учитываем.
use bytes::Bytes;
use h3::quic::{
    Connection, ConnectionErrorIncoming, OpenStreams, RecvStream, SendStream, StreamErrorIncoming,
    StreamId, WriteBuf,
};
use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    task::{Context, Poll},
};

pub(super) type Counter = Arc<AtomicU64>;
pub(super) struct Counted<T>(T, Option<Counter>);

impl Counted<h3_quinn::Connection> {
    pub(super) fn new(connection: quinn::Connection, counter: Counter) -> Self {
        Self(h3_quinn::Connection::new(connection), Some(counter))
    }
}

impl Connection<Bytes> for Counted<h3_quinn::Connection> {
    type RecvStream = h3_quinn::RecvStream;
    type OpenStreams = Counted<h3_quinn::OpenStreams>;

    fn poll_accept_recv(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::RecvStream, ConnectionErrorIncoming>> {
        Connection::<Bytes>::poll_accept_recv(&mut self.0, cx)
    }

    fn poll_accept_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, ConnectionErrorIncoming>> {
        Connection::<Bytes>::poll_accept_bidi(&mut self.0, cx)
            .map_ok(|stream| Counted(stream, None))
    }

    fn opener(&self) -> Self::OpenStreams {
        Counted(Connection::<Bytes>::opener(&self.0), self.1.clone())
    }
}

impl<T> OpenStreams<Bytes> for Counted<T>
where
    T: OpenStreams<Bytes>,
{
    type BidiStream = Counted<T::BidiStream>;
    type SendStream = T::SendStream;

    fn poll_open_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        self.0
            .poll_open_bidi(cx)
            .map_ok(|stream| Counted(stream, self.1.clone()))
    }
    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        self.0.poll_open_send(cx)
    }
    fn close(&mut self, code: h3::error::Code, reason: &[u8]) {
        self.0.close(code, reason);
    }
}

impl<T: SendStream<Bytes>> SendStream<Bytes> for Counted<T> {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.0.poll_ready(cx)
    }
    fn send_data<D: Into<WriteBuf<Bytes>>>(&mut self, data: D) -> Result<(), StreamErrorIncoming> {
        self.0.send_data(data)
    }
    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.0.poll_finish(cx)
    }
    fn reset(&mut self, code: u64) {
        self.0.reset(code);
    }
    fn send_id(&self) -> StreamId {
        self.0.send_id()
    }
}

impl<T: RecvStream> RecvStream for Counted<T> {
    type Buf = T::Buf;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Self::Buf>, StreamErrorIncoming>> {
        let data = self.0.poll_data(cx);
        if let (Some(counter), Poll::Ready(Ok(Some(bytes)))) = (&self.1, &data) {
            counter.fetch_add(bytes::Buf::remaining(bytes) as u64, Relaxed);
        }
        data
    }
    fn stop_sending(&mut self, code: u64) {
        self.0.stop_sending(code);
    }
    fn recv_id(&self) -> StreamId {
        self.0.recv_id()
    }
}
