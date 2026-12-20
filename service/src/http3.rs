//! Последовательная проверка HTTP/3 по ранее наблюдавшемуся адресу. Параметры
//! транспорта и порядок чтения ответа адаптированы из r2o_quic_http3.rs (R2O e34cb8a, AGPL-3.0-only).
//! Допуск, проверку DNS и защиту исходного порта выполняет вызывающая сторона.
mod budget;
mod stream;

use bytes::{Buf, Bytes};
use http::{Request, StatusCode, header};
use quinn::{
    Endpoint, TokioRuntime,
    crypto::rustls::{HandshakeData, QuicClientConfig},
};
use rustls::{RootCertStore, crypto::ring, version::TLS13};
use std::{
    future::poll_fn,
    net::{SocketAddr, UdpSocket},
    sync::Arc,
    time::Duration,
};

const TIME_LIMIT: Duration = Duration::from_secs(5);
const HEADER_LIMIT: u64 = 65_536;
const BODY_LIMIT: u64 = 256 * 1024;
const RANGE_END: u64 = BODY_LIMIT - 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Reply {
    pub status: u16,
    pub body_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    Local,
    Handshake,
    Protocol,
    Timeout,
    Limit,
    Progress { status: u16, body_bytes: u64 },
}

/// При обрыве повтора остаются первый код ответа и код последнего
/// полностью завершённого потока. Итог проверки хранится отдельно.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Report {
    pub result: Result<Reply, Failure>,
    pub first_status: Option<u16>,
    pub last_completed_status: Option<u16>,
    pub requests: u32,
    pub completed: u32,
    pub datagrams: u64,
    pub body_bytes: u64,
    pub completed_bytes: u64,
    pub app_bytes: u64,
    pub budget_passed: bool,
}

pub(crate) async fn probe(socket: UdpSocket, target: SocketAddr, host: &str) -> Report {
    if target.port() != 443 || !engine::public_endpoint(target.ip()) {
        return budget::Series::default().finish(Err(Failure::Local));
    }
    let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    exchange(socket, target, host, roots, TIME_LIMIT).await
}

fn request(host: &str) -> Result<Request<()>, Failure> {
    if !engine::Exclusions::valid_domain(host)
        || host.starts_with(['.', '*'])
        || host.ends_with('.')
    {
        return Err(Failure::Local);
    }
    let uri = http::Uri::builder()
        .scheme("https")
        .authority(host)
        .path_and_query("/")
        .build()
        .map_err(|_| Failure::Local)?;
    Request::get(uri)
        .header(header::RANGE, format!("bytes=0-{RANGE_END}"))
        .header(header::ACCEPT_ENCODING, "identity")
        .body(())
        .map_err(|_| Failure::Local)
}

// В R2W и общей библиотеке SOCKS используется один поставщик ring.
#[allow(deprecated)]
fn tls_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(ring::default_provider())
}

fn client_config(roots: RootCertStore) -> Result<quinn::ClientConfig, Failure> {
    let mut tls = rustls::ClientConfig::builder_with_provider(tls_provider())
        .with_protocol_versions(&[&TLS13])
        .map_err(|_| Failure::Local)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = QuicClientConfig::try_from(tls).map_err(|_| Failure::Local)?;
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport
        .receive_window(1_048_576u32.into())
        .stream_receive_window(262_144u32.into())
        .max_concurrent_bidi_streams(16u32.into())
        .max_concurrent_uni_streams(16u32.into())
        .datagram_receive_buffer_size(None);
    config.transport_config(Arc::new(transport));
    Ok(config)
}

// Отмена внешнего задания также закрывает Endpoint, в том числе до конца TLS.
struct Session(Endpoint);
impl Drop for Session {
    fn drop(&mut self) {
        self.0.close(0u32.into(), b"");
    }
}

async fn exchange(
    socket: UdpSocket,
    target: SocketAddr,
    host: &str,
    roots: RootCertStore,
    limit: Duration,
) -> Report {
    let mut series = budget::Series::default();
    let result = run(socket, target, host, roots, limit, &mut series).await;
    series.finish(result)
}

async fn run(
    socket: UdpSocket,
    target: SocketAddr,
    host: &str,
    roots: RootCertStore,
    limit: Duration,
    series: &mut budget::Series,
) -> Result<Reply, Failure> {
    let deadline = tokio::time::sleep(limit);
    tokio::pin!(deadline);
    let request = request(host)?;
    if socket.local_addr().map_err(|_| Failure::Local)?.is_ipv4() != target.is_ipv4()
        || socket.peer_addr().is_ok_and(|peer| peer != target)
    {
        return Err(Failure::Local);
    }
    let client = client_config(roots)?;
    let mut config = quinn::EndpointConfig::default();
    config
        .max_udp_payload_size(1452)
        .map_err(|_| Failure::Local)?;
    let udp = budget::Socket::new(socket, target).map_err(|_| Failure::Local)?;
    let endpoint = Session(
        Endpoint::new_with_abstract_socket(config, None, udp.clone(), Arc::new(TokioRuntime))
            .map_err(|_| Failure::Local)?,
    );
    let handshake = endpoint
        .0
        .connect_with(client, target, host)
        .map_err(|_| Failure::Local)?;
    let conn = tokio::select! {
        biased;
        _ = udp.exhausted.notified() => return Err(Failure::Limit),
        _ = &mut deadline => return Err(Failure::Timeout),
        result = handshake => result.map_err(|_| Failure::Handshake)?,
    };
    let alpn = conn
        .handshake_data()
        .and_then(|data| data.downcast::<HandshakeData>().ok())
        .and_then(|data| data.protocol);
    if alpn.as_deref() != Some(b"h3") {
        return Err(Failure::Handshake);
    }
    let result = tokio::select! {
        biased;
        _ = udp.exhausted.notified() => Err(Failure::Limit),
        _ = &mut deadline => Err(Failure::Timeout),
        result = get(&conn, request, series) => result,
    };
    // Учитываем и последний отправленный GET, если на него не было HEADERS.
    series.sample(conn.stats());
    result
}

async fn get(
    conn: &quinn::Connection,
    request: Request<()>,
    series: &mut budget::Series,
) -> Result<Reply, Failure> {
    let tracked = stream::Counted::new(conn.clone(), series.counter());
    let (mut driver, mut client) = h3::client::builder()
        .max_field_section_size(HEADER_LIMIT)
        .build::<_, _, Bytes>(tracked)
        .await
        .map_err(|_| Failure::Protocol)?;

    // На каждом шаге открываем новый клиентский поток той же сессии.
    // Драйвер, сокет, бюджет и таймер общие для всех запросов.
    let responses = async {
        loop {
            let mut stream = client
                .send_request(request.clone())
                .await
                .map_err(stream_error)?;
            stream.finish().await.map_err(stream_error)?;
            series.sent(conn.stats());
            let (response, retry_after) = read_response(&mut stream, conn, series).await?;
            if !series.complete(response) || retry_after || conn.close_reason().is_some() {
                return Ok(response);
            }
        }
    };
    tokio::select! {
        biased;
        result = responses => result,
        _ = poll_fn(|cx| driver.poll_close(cx)) => Err(Failure::Protocol),
    }
}

async fn read_response<T: h3::quic::RecvStream>(
    stream: &mut h3::client::RequestStream<T, Bytes>,
    conn: &quinn::Connection,
    series: &mut budget::Series,
) -> Result<(Reply, bool), Failure> {
    let mut response = stream.recv_response().await.map_err(stream_error)?;
    while response.status().is_informational() {
        if response.status() == StatusCode::SWITCHING_PROTOCOLS {
            return Err(Failure::Protocol);
        }
        response = stream.recv_response().await.map_err(stream_error)?;
    }
    let status = response.status().as_u16();
    let length = expected_length(&response)?;
    let retry_after = response.headers().contains_key(header::RETRY_AFTER);
    let mut body_bytes = 0_u64;
    series.observe(status, body_bytes, conn.stats());
    while let Some(data) = stream.recv_data().await.map_err(stream_error)? {
        body_bytes += data.remaining() as u64;
        if length.is_some_and(|n| body_bytes > n) {
            return Err(Failure::Protocol);
        }
        series.observe(status, body_bytes, conn.stats());
        if body_bytes > series.capacity()
            || (body_bytes == series.capacity() && length.is_some_and(|n| n > body_bytes))
        {
            return Err(Failure::Limit);
        }
    }
    // До FIN и проверки трейлеров следующий поток открывать нельзя.
    let trailers = stream.recv_trailers().await.map_err(stream_error)?;
    if length.is_some_and(|n| n != body_bytes)
        || trailers.is_some_and(|h| h.contains_key(header::CONTENT_LENGTH))
    {
        return Err(Failure::Protocol);
    }
    series.observe(status, body_bytes, conn.stats());
    Ok((Reply { status, body_bytes }, retry_after))
}

fn stream_error(err: h3::error::StreamError) -> Failure {
    match err {
        h3::error::StreamError::HeaderTooBig { .. } => Failure::Limit,
        _ => Failure::Protocol,
    }
}

fn expected_length(response: &http::Response<()>) -> Result<Option<u64>, Failure> {
    let headers = response.headers();
    if headers.contains_key(header::TRANSFER_ENCODING) {
        return Err(Failure::Protocol);
    }
    let mut values = headers.get_all(header::CONTENT_LENGTH).iter();
    let length = values
        .next()
        .map(|value| decimal(value.to_str().map_err(|_| Failure::Protocol)?))
        .transpose()?;
    if values.next().is_some() {
        return Err(Failure::Protocol);
    }
    // Проба не отправляет валидаторы кеша. Подтвердить ответом 304 её нельзя.
    match response.status().as_u16() {
        204 | 205 if length.unwrap_or_default() != 0 => Err(Failure::Protocol),
        304 => Err(Failure::Protocol),
        204 | 205 => Ok(Some(0)),
        206 => {
            // Запрошен один диапазон от нуля. Даже без Content-Length
            // последний байт Content-Range задаёт точный размер тела.
            let mut ranges = headers.get_all(header::CONTENT_RANGE).iter();
            let (last, total) = ranges
                .next()
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.split_once(' '))
                .filter(|(unit, _)| unit.eq_ignore_ascii_case("bytes"))
                .and_then(|(_, s)| s.strip_prefix("0-"))
                .and_then(|s| s.split_once('/'))
                .ok_or(Failure::Protocol)?;
            let end = decimal(last)?;
            if ranges.next().is_some()
                || end > RANGE_END
                || (total != "*" && decimal(total)? <= end)
                || length.is_some_and(|n| n != end + 1)
            {
                return Err(Failure::Protocol);
            }
            Ok(Some(end + 1))
        }
        200..=599 => Ok(length),
        _ => Err(Failure::Protocol),
    }
}

fn decimal(value: &str) -> Result<u64, Failure> {
    if !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Failure::Protocol);
    }
    value.parse().map_err(|_| Failure::Protocol)
}

#[cfg(test)]
mod tests;
