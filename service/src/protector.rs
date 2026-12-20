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

const IO_TIMEOUT: Duration = Duration::from_secs(3);
// У всех адресов одного ответа общий срок. Медленные первые два TCP
// подключения оставляют время на проверку следующего адреса.
const EDGE_WINDOW: Duration = Duration::from_secs(9);

pub fn verify(engine: Arc<Mutex<Engine>>, job: MetaJob) {
    let (address, status) = match checked(&engine, &job) {
        Ok((ip, ttl, status)) => (Some((ip, ttl)), status),
        Err(_) => (None, None),
    };
    engine.lock().unwrap().meta_checked(job, address, status);
}

fn io_timeout(deadline: Option<Instant>) -> io::Result<Duration> {
    let remaining = deadline.map_or(IO_TIMEOUT, |d| d.saturating_duration_since(Instant::now()));
    if remaining.is_zero() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(remaining.min(IO_TIMEOUT))
}

fn connect(
    engine: &Mutex<Engine>,
    job: &MetaJob,
    tls: &TlsConnector,
    ip: IpAddr,
    host: &str,
    deadline: Option<Instant>,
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
    s.connect_timeout(&peer.into(), io_timeout(deadline)?)?;
    let limit = io_timeout(deadline)?;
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
        None,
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
            .set_read_timeout(Some(left.min(IO_TIMEOUT)))?;
        stream.read(buf)
    };
    let answer = engine::read_meta_answer(&mut reader)?;
    let addresses = job.addresses(&answer, &engine.lock().unwrap().config.exclusions);
    first_verified(
        addresses,
        start,
        Instant::now() + EDGE_WINDOW,
        |ip, deadline| {
            let mut edge = connect(engine, job, &tls, ip, &job.host, Some(deadline))?;
            if job.manual && Instant::now() < deadline && engine.lock().unwrap().meta_current(job) {
                Ok(crate::network::head_status(&mut edge, &job.host).ok())
            } else {
                Ok(None)
            }
        },
    )
}

fn first_verified(
    addresses: Vec<(IpAddr, u32)>,
    start: Instant,
    deadline: Instant,
    mut verify: impl FnMut(IpAddr, Instant) -> io::Result<Option<u16>>,
) -> io::Result<(IpAddr, u32, Option<u16>)> {
    for (ip, ttl) in addresses {
        let now = Instant::now();
        if now >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let expiry = start + Duration::from_secs(ttl.into());
        if now >= expiry {
            continue;
        }
        match verify(ip, deadline.min(expiry)) {
            Ok(status) => {
                let remaining = ttl.saturating_sub(start.elapsed().as_secs() as u32);
                if remaining > 0 {
                    return Ok((ip, remaining, status));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => return Err(error),
            Err(_) => continue,
        }
    }
    Err(io::ErrorKind::InvalidData.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn addresses() -> Vec<(IpAddr, u32)> {
        (1..=4)
            .map(|i| (IpAddr::from([157, 240, 1, i]), 60))
            .collect()
    }

    #[test]
    fn failed_first_pair_does_not_hide_working_address_or_probe_past_it() {
        let now = Instant::now();
        let deadline = now + EDGE_WINDOW;
        let mut attempts = 0;
        let (ip, _, status) = first_verified(addresses(), now, deadline, |_, limit| {
            assert_eq!(limit, deadline);
            attempts += 1;
            if attempts <= 2 {
                return Err(io::ErrorKind::ConnectionRefused.into());
            }
            Ok(Some(403))
        })
        .unwrap();
        assert_eq!((attempts, ip, status), (3, addresses()[2].0, Some(403)));
    }

    #[test]
    fn skips_expired_addresses_and_stops_on_cancel_or_deadline() {
        let now = Instant::now();
        let mut candidates = addresses();
        candidates[0].1 = 1;
        let start = now - Duration::from_secs(2);
        let mut attempts = vec![];
        let result = first_verified(candidates, start, now + EDGE_WINDOW, |ip, _| {
            attempts.push(ip);
            Err(io::ErrorKind::Interrupted.into())
        });
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Interrupted);
        assert_eq!(attempts, [addresses()[1].0]);
        let result = first_verified(addresses(), start, now, |_, _| unreachable!());
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(
            io_timeout(Some(now)).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }
}
