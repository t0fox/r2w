pub(crate) mod interruptible;
mod resolve;
use engine::{Engine, Routing};
use sha2::{Digest, Sha256};
use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpStream, ToSocketAddrs},
    sync::{Arc, Mutex},
    time::Duration,
};
use windows_sys::Win32::NetworkManagement::{IpHelper::*, Ndis::IfOperStatusUp};

pub struct Adapters;
impl Routing for Adapters {
    fn context(&self) -> io::Result<String> {
        Ok(self.snapshot()?.catalog)
    }
}

// Постоянный ключ прежних каталогов не зависит от аренды DHCP и временных
// адресов IPv6. Отпечаток текущего набора адресов живёт только в памяти.
#[derive(Default, Eq, PartialEq)]
pub struct Network {
    pub catalog: String,
    addresses: [u8; 32],
}
impl Network {
    fn from_parts(mut names: Vec<[u8; 32]>, mut local: Vec<[u8; 32]>) -> Self {
        if names.is_empty() {
            return Self::default();
        }
        names.sort_unstable();
        let mut hash = Sha256::new();
        for name in names {
            hash.update(name)
        }
        local.sort_unstable();
        let mut addresses = Sha256::new();
        for row in local {
            addresses.update(row);
        }
        Self {
            catalog: format!("{:x}", hash.finalize())[..24].to_string(),
            addresses: addresses.finalize().into(),
        }
    }
}

impl Adapters {
    pub fn snapshot(&self) -> io::Result<Network> {
        let mut local = vec![];
        let mut len = 16384;
        let mut names = vec![];
        loop {
            if len > 1024 * 1024 {
                return Err(io::ErrorKind::OutOfMemory.into());
            }
            let mut buf = vec![0u64; (len as usize).div_ceil(8)];
            let mut p = buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
            unsafe {
                let rc = GetAdaptersAddresses(
                    0,
                    GAA_FLAG_INCLUDE_GATEWAYS
                        | GAA_FLAG_SKIP_FRIENDLY_NAME
                        | GAA_FLAG_SKIP_MULTICAST
                        | GAA_FLAG_SKIP_ANYCAST,
                    std::ptr::null(),
                    p,
                    &mut len,
                );
                if rc == 111 {
                    continue;
                }
                if rc == 232 {
                    return Ok(Network::default());
                }
                if rc != 0 {
                    return Err(io::Error::from_raw_os_error(rc as i32));
                }
                while let Some(a) = p.as_ref() {
                    p = a.Next;
                    if a.OperStatus != IfOperStatusUp
                        || a.IfType == 24
                        || a.FirstUnicastAddress.is_null()
                    {
                        continue;
                    }
                    let mut digest = Sha256::new();
                    digest.update(a.NetworkGuid.data1.to_le_bytes());
                    digest.update(a.NetworkGuid.data2.to_le_bytes());
                    digest.update(a.NetworkGuid.data3.to_le_bytes());
                    digest.update(a.NetworkGuid.data4);
                    digest.update(a.Luid.Value.to_le_bytes());
                    digest.update(a.Ipv4Metric.to_le_bytes());
                    digest.update(a.Ipv6Metric.to_le_bytes());
                    let mut g = a.FirstGatewayAddress;
                    while let Some(row) = g.as_ref() {
                        let addr = row.Address;
                        if !addr.lpSockaddr.is_null() && (1..=128).contains(&addr.iSockaddrLength) {
                            digest.update(std::slice::from_raw_parts(
                                addr.lpSockaddr.cast::<u8>(),
                                addr.iSockaddrLength as usize,
                            ));
                        }
                        g = row.Next;
                    }
                    names.push(digest.finalize().into());
                    let mut unicast = a.FirstUnicastAddress;
                    while let Some(row) = unicast.as_ref() {
                        unicast = row.Next;
                        let addr = row.Address;
                        if addr.lpSockaddr.is_null() || !(1..=128).contains(&addr.iSockaddrLength) {
                            continue;
                        }
                        let mut identity = Sha256::new();
                        identity.update(a.Luid.Value.to_le_bytes());
                        identity.update([row.OnLinkPrefixLength]);
                        identity.update(std::slice::from_raw_parts(
                            addr.lpSockaddr.cast::<u8>(),
                            addr.iSockaddrLength as usize,
                        ));
                        local.push(identity.finalize().into());
                    }
                }
            }
            break;
        }
        Ok(Network::from_parts(names, local))
    }
}
// По кнопке диагностики проверяем только ранее наблюдавшийся путь TLS.
// Повторно разрешаем SNI в Windows и изолируем сокет до соединения.
pub fn probe(engine: Arc<Mutex<Engine>>) -> io::Result<String> {
    let t = {
        let e = engine.lock().unwrap();
        e.config
            .catalog
            .rows
            .iter()
            .find(|b| {
                b.target.transport == 6
                    && b.target.endpoint.port() == 443
                    && b.target.network == e.network
            })
            .map(|b| b.target.clone())
            .ok_or_else(|| io::Error::other("Сначала откройте HTTPS-сайт"))?
    };
    let mut attempted = false;
    let mut stream = session(&engine, &t, None, &mut attempted, TcpStream::from)?;
    // Пользователь мог изменить правила или сеть, пока шло рукопожатие.
    {
        let state = engine.lock().unwrap();
        if state.network != t.network || state.config.exclusions.matches(&t) {
            return Err(io::ErrorKind::Interrupted.into());
        }
    }
    let status = head_status(&mut stream, &t.host)?;
    Ok(format!("Отдельная проба · TLS · HTTP {status}"))
}

// Из r2o-telegram/src/meta_edge.rs. Строка статуса подтверждает только ответ
// HTTP сервера. Для пробы не нужны тело страницы и данные клиента.
fn status_line(buffer: &[u8]) -> Option<u16> {
    let end = buffer.iter().position(|&byte| byte == b'\n')?;
    let line = std::str::from_utf8(&buffer[..end]).ok()?.trim_end();
    let (version, status) = line.split_once(' ')?;
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        return None;
    }
    status
        .split_ascii_whitespace()
        .next()?
        .parse::<u16>()
        .ok()
        .filter(|code| (100..=599).contains(code))
}

pub fn head_status(stream: &mut native_tls::TlsStream<TcpStream>, host: &str) -> io::Result<u16> {
    let deadline = std::time::Instant::now() + Duration::from_millis(800);
    stream
        .get_ref()
        .set_write_timeout(Some(Duration::from_millis(800)))?;
    write!(
        stream,
        "HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    )?;
    let mut buffer = [0; 256];
    let mut used = 0;
    while used < buffer.len() {
        let left = deadline
            .checked_duration_since(std::time::Instant::now())
            .ok_or(io::ErrorKind::TimedOut)?;
        stream.get_ref().set_read_timeout(Some(left))?;
        let n = stream.read(&mut buffer[used..])?;
        if n == 0 {
            break;
        }
        used += n;
        if buffer[..used].contains(&b'\n') {
            break;
        }
    }
    status_line(&buffer[..used]).ok_or_else(|| io::Error::other("Нет HTTP-статуса"))
}

// Проверяем прямое рукопожатие TLS с тем же сервером. Не воспроизводим
// файлы cookie, пути, данные приложений и учётные данные клиентских сертификатов.
pub fn recheck(
    engine: &Mutex<Engine>,
    job: &engine::Check,
    stop: &crate::checks::Control,
) -> Option<bool> {
    let mut attempted = false;
    let result = session(
        engine,
        &job.target,
        Some((job, stop)),
        &mut attempted,
        |s| interruptible::Stream::new(s, stop, Duration::from_secs(3)),
    );
    attempted.then_some(result.is_ok())
}

fn session<S: Read + Write>(
    engine: &Mutex<Engine>,
    t: &engine::Target,
    job: Option<(&engine::Check, &crate::checks::Control)>,
    attempted: &mut bool,
    wrap: impl FnOnce(socket2::Socket) -> S,
) -> io::Result<native_tls::TlsStream<S>> {
    use socket2::{Domain, Socket, Type};
    {
        let state = engine.lock().unwrap();
        if state.config.exclusions.matches(t)
            || job.is_some_and(|(job, stop)| stop.stopped() || !state.check_current(job))
        {
            return Err(io::ErrorKind::Interrupted.into());
        }
    }
    let addr = t.endpoint;
    let matched = if let Some((_, stop)) = job {
        resolve::matches(&t.host, addr.ip(), stop)?
    } else {
        (t.host.as_str(), 443).to_socket_addrs()?.any(|a| a == addr)
    };
    if !matched {
        return Err(io::Error::other("DNS вернул другой адрес"));
    }
    // VPN или изменение маршрута могут переключить интерфейс при том же наборе
    // подключённых адаптеров. Результат с другого пути не учитываем при выборе.
    let destination = socket2::SockAddr::from(addr);
    let same_path = || {
        let mut interface = 0;
        // Безопасность вызова обеспечена временем жизни и инициализацией адреса IPv4 или IPv6 в destination.
        let error = unsafe { GetBestInterfaceEx(destination.as_ptr().cast(), &mut interface) };
        if error != 0 {
            return Err(io::Error::from_raw_os_error(error as i32));
        }
        if interface != t.interface {
            return Err(io::Error::other("Изменился сетевой интерфейс"));
        }
        Ok(())
    };
    same_path()?;
    let s = Socket::new(Domain::for_address(addr), Type::STREAM, None)?;
    let any: SocketAddr = if addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    }
    .parse()
    .unwrap();
    s.bind(&any.into())?;
    let port = s.local_addr()?.as_socket().unwrap().port();
    {
        let mut e = engine.lock().unwrap();
        if e.config.exclusions.matches(t) {
            return Err(io::Error::other("Адрес исключён из обработки"));
        }
        if e.network != t.network
            || job.is_some_and(|(job, stop)| stop.stopped() || !e.check_current(job))
        {
            return Err(io::Error::other("Сеть изменилась"));
        }
        e.exclude_probe(port, addr);
    }
    let deadline = Duration::from_secs(3);
    let tls = native_tls::TlsConnector::new().map_err(io::Error::other)?;
    let connected = if let Some((_, stop)) = job {
        interruptible::Stream::connect(s, &destination, stop, deadline)
    } else {
        s.set_read_timeout(Some(deadline))?;
        s.set_write_timeout(Some(deadline))?;
        s.connect_timeout(&destination, deadline).map(|_| s)
    };
    let s = match connected {
        Ok(s) => s,
        Err(error) => {
            same_path()?;
            *attempted = matches!(
                error.kind(),
                io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionRefused
                    | io::ErrorKind::TimedOut
            );
            return Err(error);
        }
    };
    if let Some((job, stop)) = job
        && (stop.stopped() || !engine.lock().unwrap().check_current(job))
    {
        return Err(io::ErrorKind::Interrupted.into());
    }
    let stream = tls.connect(&t.host, wrap(s)).map_err(|e| match e {
        native_tls::HandshakeError::Failure(error) => io::Error::other(error),
        native_tls::HandshakeError::WouldBlock(_) => io::ErrorKind::WouldBlock.into(),
    });
    same_path()?;
    *attempted = true;
    stream
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn address_change_retires_flows_without_changing_the_catalog_key() {
        let first = Network::from_parts(vec![[1; 32], [2; 32]], vec![[3; 32], [4; 32]]);
        let reordered = Network::from_parts(vec![[2; 32], [1; 32]], vec![[4; 32], [3; 32]]);
        let renewed = Network::from_parts(vec![[1; 32], [2; 32]], vec![[4; 32], [5; 32]]);
        let moved = Network::from_parts(vec![[1; 32]], vec![[4; 32]]);
        assert!(first == reordered);
        assert!(first != renewed);
        assert_eq!(first.catalog, renewed.catalog);
        let mut old = Sha256::new();
        old.update([1; 32]);
        old.update([2; 32]);
        assert_eq!(first.catalog, format!("{:x}", old.finalize())[..24]);
        assert_ne!(first.catalog, moved.catalog);
        assert!(Network::from_parts(vec![], vec![]) == Network::default());
    }

    #[test]
    fn status_line_is_bounded_and_distinguishes_errors() {
        assert_eq!(status_line(b"HTTP/1.1 403 Forbidden\r\n"), Some(403));
        assert_eq!(status_line(b"HTTP/1.0 200 OK\n"), Some(200));
        for line in [
            "HTTP/1.1 200",
            "HTTP/1.2 200\n",
            "HTTP/1.1 600\n",
            "HTTP/1.0 xx\n",
        ] {
            assert!(status_line(line.as_bytes()).is_none());
        }
    }

    #[test]
    fn windows_supplies_a_consistent_address_set() {
        let snapshot = Adapters.snapshot().unwrap();
        assert!(snapshot.catalog.is_empty() || snapshot.catalog.len() == 24);
        assert_eq!(snapshot.catalog.is_empty(), snapshot.addresses == [0; 32]);
    }
}
