//! Opt-in checks use the same isolation as diagnostics. Only names accepted
//! by r2o_core::meta are sent to the HTTPS resolver. No traffic under the lock.
use engine::{Engine, MetaJob};
use native_tls::{TlsConnector, TlsStream};
use socket2::{Domain, Socket, Type};
use std::{
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

pub fn verify(engine: Arc<Mutex<Engine>>, job: MetaJob) {
    let result = checked(&engine, &job).ok();
    engine.lock().unwrap().meta_result(job, result);
}
fn connect(
    engine: &Mutex<Engine>,
    job: &MetaJob,
    tls: &TlsConnector,
    ip: Ipv4Addr,
    host: &str,
) -> io::Result<TlsStream<TcpStream>> {
    let peer = SocketAddr::new(ip.into(), 443);
    let s = Socket::new(Domain::IPV4, Type::STREAM, None)?;
    s.bind(&SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0).into())?;
    {
        let mut state = engine.lock().unwrap();
        if !state.meta_current(job) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        state.exclude_probe(s.local_addr()?.as_socket().unwrap().port(), peer);
    }
    let limit = Duration::from_secs(3);
    s.connect_timeout(&peer.into(), limit)?;
    s.set_read_timeout(Some(limit))?;
    s.set_write_timeout(Some(limit))?;
    tls.connect(host, TcpStream::from(s))
        .map_err(io::Error::other)
}
fn checked(engine: &Mutex<Engine>, job: &MetaJob) -> io::Result<(Ipv4Addr, u32)> {
    let tls = TlsConnector::new().map_err(io::Error::other)?;
    let query = job.query().ok_or(io::ErrorKind::InvalidInput)?;
    const RESOLVER: &str = "cloudflare-dns.com";
    let mut stream = connect(engine, job, &tls, Ipv4Addr::new(1, 1, 1, 1), RESOLVER)?;
    write!(
        stream,
        "POST /dns-query HTTP/1.1\r\nHost: {RESOLVER}\r\nAccept: application/dns-message\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        query.len()
    )?;
    stream.write_all(&query)?;
    let mut response = Vec::new();
    let mut chunk = [0; 2048];
    let start = Instant::now();
    loop {
        if response.len() > 12288 || start.elapsed() > Duration::from_secs(6) {
            break;
        }
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        response.extend_from_slice(&chunk[..n]);
        let Some(end) = response.windows(4).position(|w| w == b"\r\n\r\n") else {
            continue;
        };
        let header = std::str::from_utf8(&response[..end])
            .map_err(io::Error::other)?
            .to_ascii_lowercase();
        if !header.starts_with("http/1.1 200 ")
            || !header
                .lines()
                .any(|line| line == "content-type: application/dns-message")
        {
            break;
        }
        let Some(len) = header
            .lines()
            .find_map(|s| s.strip_prefix("content-length: ")?.parse::<usize>().ok())
            .filter(|n| *n <= 4096)
        else {
            break;
        };
        let Some(answer) = response.get(end + 4..end + 4 + len) else {
            continue;
        };
        for (ip, ttl) in job.addresses(answer) {
            if connect(engine, job, &tls, ip, &job.host).is_ok() {
                return Ok((ip, ttl.saturating_sub(start.elapsed().as_secs() as u32)));
            }
        }
        break;
    }
    Err(io::ErrorKind::InvalidData.into())
}
