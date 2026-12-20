pub(crate) mod interruptible;
mod resolve;
use engine::{CheckOutcome, Engine, Routing};
use sha2::{Digest, Sha256};
use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpStream},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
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
// Для кнопки выбираем по одной уже наблюдавшейся цели на протокол.
// Если DNS больше не подтверждает IP, до открытия сокета можно выбрать
// следующую пару из снимка. Системный DNS и маршруты Windows не меняем.
fn manual_target(engine: &Mutex<Engine>, transport: u8, epoch: u64) -> io::Result<engine::Target> {
    let targets = engine
        .lock()
        .unwrap()
        .manual_targets(transport, Instant::now());
    if targets.is_empty() {
        return Err(io::Error::other("Нет недавних подключений"));
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    let stop = crate::checks::Control::default();
    for t in targets {
        if engine.lock().unwrap().network_epoch() != epoch {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if same_path(&t).is_ok()
            && resolve::matches_until(&t.host, t.endpoint.ip(), &stop, deadline).unwrap_or(false)
        {
            return Ok(t);
        }
    }
    Err(io::Error::other("Нет совпадения DNS и маршрута"))
}

pub fn probe(engine: Arc<Mutex<Engine>>) -> io::Result<String> {
    let epoch = engine.lock().unwrap().network_epoch();
    let h3 = match manual_target(&engine, 17, epoch) {
        Ok(t) => {
            let mut e = engine.lock().unwrap();
            if e.network_epoch() == epoch && e.request_http3(&t, Instant::now()) {
                "см. «Система»".to_owned()
            } else {
                "отменено".to_owned()
            }
        }
        Err(e) => e.to_string(),
    };
    let tls = probe_tcp(&engine, epoch).unwrap_or_else(|e| format!("TLS · {e}"));
    Ok(format!("{tls} · HTTP/3 · {h3}"))
}

fn probe_tcp(engine: &Mutex<Engine>, epoch: u64) -> io::Result<String> {
    let t = manual_target(engine, 6, epoch)?;
    let mut attempted = false;
    let mut proof = None;
    let stream = session(
        engine,
        &t,
        Session::Manual(epoch),
        &mut attempted,
        &mut proof,
        TcpStream::from,
    );
    // Пользователь мог изменить правила или сеть, пока шло рукопожатие.
    {
        let state = engine.lock().unwrap();
        if state.network_epoch() != epoch
            || state.network != t.network
            || state.config.exclusions.matches(&t)
        {
            return Err(io::ErrorKind::Interrupted.into());
        }
    }
    let mut stream = stream.map_err(|error| match proof {
        Some(p) => io::Error::new(error.kind(), format!("{p} · {error}")),
        None => error,
    })?;
    let proof = proof.ok_or(io::ErrorKind::InvalidData)?;
    match head_status(&mut stream, &t.host) {
        Ok(status) => Ok(format!("{proof} · HTTP {status}")),
        Err(_) => Ok(format!("{proof} · нет HTTP-статуса")),
    }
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
    let code = status.split_ascii_whitespace().next()?;
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    code.parse::<u16>()
        .ok()
        .filter(|code| (100..=599).contains(code))
}

// Один HEAD может дать несколько промежуточных ответов (например, 103).
// Сохраняем единый лимит и срок чтения для всех заголовков.
fn final_status(mut read: impl FnMut(&mut [u8]) -> io::Result<usize>) -> io::Result<u16> {
    let mut buffer = [0; 4096];
    let (mut start, mut used) = (0, 0);
    let mut headers = false;
    while used < buffer.len() {
        let n = read(&mut buffer[used..])?;
        if n == 0 {
            break;
        }
        for i in used..used + n {
            if buffer[i] != b'\n' {
                continue;
            }
            let line = &buffer[start..=i];
            start = i + 1;
            if headers {
                headers = !matches!(line, b"\n" | b"\r\n");
                continue;
            }
            match status_line(line) {
                None | Some(101) => return Err(io::ErrorKind::InvalidData.into()),
                Some(100..=199) => headers = true,
                Some(code) => return Ok(code),
            }
        }
        used += n;
    }
    Err(io::Error::other("Нет HTTP-статуса"))
}

pub fn head_status(stream: &mut native_tls::TlsStream<TcpStream>, host: &str) -> io::Result<u16> {
    let deadline = std::time::Instant::now() + Duration::from_millis(800);
    stream
        .get_ref()
        .set_write_timeout(Some(Duration::from_millis(800)))?;
    let request = format!("HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes())?;
    final_status(|output| {
        let left = deadline
            .checked_duration_since(std::time::Instant::now())
            .filter(|t| !t.is_zero())
            .ok_or(io::ErrorKind::TimedOut)?;
        stream.get_ref().set_read_timeout(Some(left))?;
        stream.read(output)
    })
}

pub type CheckReport = (CheckOutcome, Option<engine::QuicSeries>);

// Результат пробы относится только к сокету исполнителя. В проверку не
// передаются заголовки приложения, cookies, URL и данные клиентских сертификатов.
pub fn recheck(
    engine: &Mutex<Engine>,
    job: &engine::Check,
    stop: &crate::checks::Control,
) -> CheckReport {
    if job.target.transport == 17 {
        return h3_recheck(engine, job, stop).unwrap_or((CheckOutcome::Unknown, None));
    }
    (raw_recheck(engine, job, stop), None)
}

fn raw_recheck(
    engine: &Mutex<Engine>,
    job: &engine::Check,
    stop: &crate::checks::Control,
) -> CheckOutcome {
    let mut attempted = false;
    let mut proof = None;
    let _ = session(
        engine,
        &job.target,
        Session::Check(job, stop),
        &mut attempted,
        &mut proof,
        |s| interruptible::Stream::new(s, stop, Duration::from_secs(3)),
    );
    let Some(p) = proof else {
        return CheckOutcome::Raw(engine::RawEvidence {
            local: !attempted,
            ..Default::default()
        });
    };
    CheckOutcome::Raw(engine::RawEvidence {
        syn_ack: p.syn_ack,
        sent: p.sent > 0 && !p.failed,
        ack: p.ack,
        tls: p.tls,
        local: !attempted || p.failed || p.tls && !p.verified(),
    })
}

fn same_path(t: &engine::Target) -> io::Result<()> {
    let destination = socket2::SockAddr::from(t.endpoint);
    let mut interface = 0;
    // Адрес IPv4/IPv6 в destination и выходной индекс живут до возврата Windows.
    let error = unsafe { GetBestInterfaceEx(destination.as_ptr().cast(), &mut interface) };
    if error != 0 {
        return Err(io::Error::from_raw_os_error(error as i32));
    }
    if interface != t.interface {
        return Err(io::Error::other("Изменился сетевой интерфейс"));
    }
    Ok(())
}

fn any_address(addr: SocketAddr) -> SocketAddr {
    if addr.is_ipv4() {
        SocketAddr::from(([0; 4], 0))
    } else {
        SocketAddr::from(([0; 16], 0))
    }
}

fn h3_recheck(
    engine: &Mutex<Engine>,
    job: &engine::Check,
    stop: &crate::checks::Control,
) -> io::Result<CheckReport> {
    use crate::http3::{self, Failure};
    let t = &job.target;
    let current = || !stop.stopped() && engine.lock().unwrap().check_current(job);
    if !current() {
        return Ok((CheckOutcome::Unknown, None));
    }
    match resolve::matches(&t.host, t.endpoint.ip(), stop) {
        Ok(true) => {}
        Ok(false) => {
            engine.lock().unwrap().check_dns_changed(job);
            return Ok((CheckOutcome::H3Dns, None));
        }
        Err(_) => return Ok((CheckOutcome::H3Dns, None)),
    }
    same_path(t)?;
    let socket = std::net::UdpSocket::bind(any_address(t.endpoint))?;
    socket.set_nonblocking(true)?;
    let port = socket.local_addr()?.port();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    if stop.stopped() || !engine.lock().unwrap().register_http3(job, port) {
        return Ok((CheckOutcome::Unknown, None));
    }
    let result = runtime.block_on(async {
        tokio::select! {
            biased;
            _=async {
                while current() {
                   tokio::time::sleep(Duration::from_millis(40)).await;
                }
            }=>None,
            report=http3::probe(socket,t.endpoint,&t.host)=>Some(report),
        }
    });
    // Завершаем фоновые задачи Quinn до снятия исключения сокета.
    drop(runtime);
    engine.lock().unwrap().unregister_http3(job, port);
    same_path(t)?;
    let Some(report) = result.filter(|_| current()) else {
        return Ok((CheckOutcome::Unknown, None));
    };
    let outcome = match report.result {
        Ok(r) => CheckOutcome::Http3 {
            status: r.status,
            body_bytes: r.body_bytes,
        },
        Err(Failure::Timeout) => CheckOutcome::H3Timeout,
        Err(Failure::Handshake | Failure::Protocol) => CheckOutcome::H3Failed,
        Err(Failure::Progress { status, body_bytes }) => {
            CheckOutcome::H3Progress { status, body_bytes }
        }
        Err(Failure::Limit) => CheckOutcome::H3Limit,
        Err(Failure::Local) => CheckOutcome::Unknown,
    };
    Ok((
        outcome,
        Some(engine::QuicSeries {
            first_status: report.first_status,
            last_completed_status: report.last_completed_status,
            requests: report.requests,
            completed: report.completed,
            datagrams: report.datagrams,
            body_bytes: report.body_bytes,
            completed_bytes: report.completed_bytes,
            app_bytes: report.app_bytes,
            budget_passed: report.budget_passed,
        }),
    ))
}

enum Session<'a> {
    // manual_target уже сверил имя, адрес и интерфейс.
    Manual(u64),
    Check(&'a engine::Check, &'a crate::checks::Control),
}
impl Session<'_> {
    fn current(&self, e: &Engine) -> bool {
        match self {
            Self::Manual(epoch) => e.network_epoch() == *epoch,
            Self::Check(c, stop) => !stop.stopped() && e.check_current(c),
        }
    }
}
fn session<S: Read + Write>(
    engine: &Mutex<Engine>,
    t: &engine::Target,
    job: Session<'_>,
    attempted: &mut bool,
    proof: &mut Option<crate::raw_probe::Proof>,
    wrap: impl FnOnce(socket2::Socket) -> S,
) -> io::Result<native_tls::TlsStream<S>> {
    use socket2::{Domain, Socket, Type};
    {
        let state = engine.lock().unwrap();
        if state.config.exclusions.matches(t) || !job.current(&state) {
            return Err(io::ErrorKind::Interrupted.into());
        }
    }
    let addr = t.endpoint;
    if let Session::Check(check, stop) = job
        && !resolve::matches(&t.host, addr.ip(), stop)?
    {
        engine.lock().unwrap().check_dns_changed(check);
        return Err(io::Error::other("DNS вернул другой адрес"));
    }
    // VPN или изменение маршрута могут переключить интерфейс при том же наборе
    // подключённых адаптеров. Результат с другого пути не учитываем при выборе.
    let destination = socket2::SockAddr::from(addr);
    same_path(t)?;
    let s = Socket::new(Domain::for_address(addr), Type::STREAM, None)?;
    s.bind(&any_address(addr).into())?;
    let port = s.local_addr()?.as_socket().unwrap().port();
    {
        let mut e = engine.lock().unwrap();
        if e.config.exclusions.matches(t) {
            return Err(io::Error::other("Адрес исключён из обработки"));
        }
        if e.network != t.network || !job.current(&e) {
            return Err(io::Error::other("Сеть изменилась"));
        }
        e.exclude_probe(port, addr);
    }
    let deadline = Duration::from_secs(3);
    let tls = native_tls::TlsConnector::new().map_err(io::Error::other)?;
    let recipe = match job {
        Session::Manual(_) => engine::Recipe::Direct,
        Session::Check(c, _) => c.recipe(),
    };
    let trace = crate::raw_probe::Trace::start(port, t, recipe)?;
    let connected = if let Session::Check(_, stop) = job {
        interruptible::Stream::connect(s, &destination, stop, deadline)
    } else {
        s.set_read_timeout(Some(deadline))?;
        s.set_write_timeout(Some(deadline))?;
        s.connect_timeout(&destination, deadline).map(|_| s)
    };
    let s = match connected {
        Ok(s) => s,
        Err(error) => {
            same_path(t)?;
            *proof = Some(trace.finish(false));
            *attempted = matches!(
                error.kind(),
                io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionRefused
                    | io::ErrorKind::TimedOut
            );
            return Err(error);
        }
    };
    if !job.current(&engine.lock().unwrap()) {
        return Err(io::ErrorKind::Interrupted.into());
    }
    trace.connected(
        s.local_addr()?
            .as_socket()
            .ok_or(io::ErrorKind::InvalidData)?,
    )?;
    let stream = tls.connect(&t.host, wrap(s)).map_err(|e| match e {
        native_tls::HandshakeError::Failure(error) => io::Error::other(error),
        native_tls::HandshakeError::WouldBlock(_) => io::ErrorKind::WouldBlock.into(),
    });
    let observed = trace.finish(stream.is_ok());
    same_path(t)?;
    *proof = Some(observed);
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
            "HTTP/1.1 +200\n",
            "HTTP/1.1 0200\n",
        ] {
            assert!(status_line(line.as_bytes()).is_none());
        }
    }

    #[test]
    fn head_uses_the_final_status_even_across_fragmented_early_hints() {
        let response = b"HTTP/1.1 103 Early Hints\r\nX: HTTP/1.1 204\r\n\r\nHTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 403 Forbidden\r\n";
        for size in 1..=response.len() {
            let mut input = response.as_slice();
            let code = final_status(|out| input.read(&mut out[..size])).unwrap();
            assert_eq!(code, 403);
        }
        for response in [
            "HTTP/1.1 103 Early Hints\r\n\r\n",
            "HTTP/1.1 101 Switching Protocols\r\n\r\nHTTP/1.1 200 OK\r\n",
            "HTTP/1.1 103 Early Hints\nHTTP/1.1 200 OK\n",
        ] {
            let mut input = response.as_bytes();
            assert!(final_status(|out| input.read(out)).is_err());
        }
        let mut input = io::repeat(b'x');
        let mut bytes = 0;
        assert!(
            final_status(|out| {
                bytes += out.len();
                input.read(out)
            })
            .is_err()
        );
        assert_eq!(bytes, 4096);
    }

    #[test]
    fn windows_supplies_a_consistent_address_set() {
        let snapshot = Adapters.snapshot().unwrap();
        assert!(snapshot.catalog.is_empty() || snapshot.catalog.len() == 24);
        assert_eq!(snapshot.catalog.is_empty(), snapshot.addresses == [0; 32]);
    }
}
