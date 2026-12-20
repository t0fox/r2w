//! Изолируем проверки так же, как диагностику. Резолвер HTTPS получает только
//! имена, принятые r2o_core::meta. Сетевой обмен идёт вне блокировки.
use engine::{Engine, MetaJob};
use native_tls::{TlsConnector, TlsStream};
use socket2::{Domain, Socket, Type};
use std::{
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

pub fn verify(engine: Arc<Mutex<Engine>>, job: MetaJob) {
    let (address, status) = match checked(&engine, &job) {
        Ok((ip, ttl, status)) => (Some((ip, ttl)), status),
        Err(_) => (None, None),
    };
    engine.lock().unwrap().meta_checked(job, address, status);
}
fn connect(
    engine: &Mutex<Engine>,
    job: &MetaJob,
    tls: &TlsConnector,
    ip: IpAddr,
    host: &str,
) -> io::Result<TlsStream<TcpStream>> {
    let peer = SocketAddr::new(ip, 443);
    let s = Socket::new(Domain::for_address(peer), Type::STREAM, None)?;
    let any = match ip {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    s.bind(&SocketAddr::new(any, 0).into())?;
    {
        let mut state = engine.lock().unwrap();
        if !state.meta_current(job)
            || state.config.exclusions.contains(ip)
            || state.config.exclusions.contains_host(host)
        {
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
fn checked(engine: &Mutex<Engine>, job: &MetaJob) -> io::Result<(IpAddr, u32, Option<u16>)> {
    let tls = TlsConnector::new().map_err(io::Error::other)?;
    let query = job.query().ok_or(io::ErrorKind::InvalidInput)?;
    const RESOLVER: &str = "cloudflare-dns.com";
    let mut stream = connect(
        engine,
        job,
        &tls,
        Ipv4Addr::new(1, 1, 1, 1).into(),
        RESOLVER,
    )?;
    write!(
        stream,
        "POST /dns-query HTTP/1.1\r\nHost: {RESOLVER}\r\nAccept: application/dns-message\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        query.len()
    )?;
    stream.write_all(&query)?;
    let start = Instant::now();
    let mut reader = |buf: &mut [u8]| {
        let left = Duration::from_secs(6)
            .checked_sub(start.elapsed())
            .ok_or(io::ErrorKind::TimedOut)?;
        stream
            .get_ref()
            .set_read_timeout(Some(left.min(Duration::from_secs(3))))?;
        stream.read(buf)
    };
    let answer = engine::read_meta_answer(&mut reader)?;
    let addresses = job.addresses(&answer, &engine.lock().unwrap().config.exclusions);
    for (ip, ttl) in addresses {
        if let Ok(mut edge) = connect(engine, job, &tls, ip, &job.host) {
            let status = if job.manual && engine.lock().unwrap().meta_current(job) {
                crate::network::head_status(&mut edge, &job.host).ok()
            } else {
                None
            };
            return Ok((
                ip,
                ttl.saturating_sub(start.elapsed().as_secs() as u32),
                status,
            ));
        }
    }
    Err(io::ErrorKind::InvalidData.into())
}
