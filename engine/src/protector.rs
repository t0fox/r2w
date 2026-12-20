//! Meta Protector для Windows. Классификатор имён и сети взяты из R2O.
//! Не меняем hosts, системный резолвер и службы DNS.
use crate::{Command, Config, Engine, Stats};
use r2o_core::{dns, http_response::HttpResponseParser, meta};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::{Duration, Instant},
};
const START: &[&str] = &[
    "www.facebook.com",
    "www.instagram.com",
    "web.whatsapp.com",
    "www.messenger.com",
    "www.threads.com",
    "www.meta.com",
    "static.xx.fbcdn.net",
];
pub const META_HOSTS: &[&str] = &[
    "www.facebook.com",
    "graph.facebook.com",
    "www.messenger.com",
    "edge-chat.facebook.com",
    "www.threads.com",
    "www.threads.net",
    "www.meta.com",
    "auth.meta.com",
    "www.oculus.com",
    "graph.oculus.com",
    "oculus.com",
    "instagram.com",
    "www.instagram.com",
    "graph.instagram.com",
    "api.instagram.com",
    "i.instagram.com",
    "static.cdninstagram.com",
    "scontent.cdninstagram.com",
    "static.xx.fbcdn.net",
    "scontent.xx.fbcdn.net",
    "web.whatsapp.com",
    "www.whatsapp.com",
    "scontent.whatsapp.net",
    "graph.whatsapp.com",
    "v.whatsapp.com",
    "static.whatsapp.net",
    "mmg.whatsapp.net",
    "pps.whatsapp.net",
];
const CAP: usize = 256;
// Как в r2o-telegram/src/meta_dns.rs, это лимит кандидатов одного семейства
// до проверки TLS, а не число адресов, возвращаемых клиенту.
const MAX_PROBE_CANDIDATES: usize = 8;

pub fn meta_edge(ip: IpAddr) -> bool {
    let IpAddr::V4(ip) = ip else {
        // Префиксы AS32934 из источника meta-as32934-v6 в R2O.
        return matches!(ip, IpAddr::V6(v6) if matches!(v6.segments(),
            [0x2a03, 0x2880, ..] | [0x2620, 0, 0x1c00..=0x1cff, ..]));
    };
    include_str!("meta-ranges.txt")
        .lines()
        .filter_map(|line| line.split_once('/'))
        .any(|(net, bits)| {
            net.parse::<Ipv4Addr>()
                .ok()
                .zip(bits.parse::<u32>().ok())
                .is_some_and(|(net, b)| {
                    b > 0 && b <= 32 && (ip.to_bits() ^ net.to_bits()).leading_zeros() >= b
                })
        })
}
impl Config {
    pub fn set_meta(&mut self, cmd: Command) {
        match cmd {
            Command::MetaOn | Command::MetaOff => self.meta_enabled = cmd == Command::MetaOn,
            Command::MetaProduct(i, on) if (i as usize) < meta::PRODUCTS.len() => {
                if on {
                    self.meta_disabled &= !(1 << i);
                } else {
                    self.meta_disabled |= 1 << i;
                }
            }
            _ => (),
        }
    }
    fn product(&self, host: &str) -> Option<usize> {
        if !self.meta_enabled || self.exclusions.contains_host(host) {
            return None;
        }
        let name = meta::product(host)?;
        meta::PRODUCTS
            .iter()
            .position(|&s| s == name)
            .filter(|i| self.meta_disabled & (1 << i) == 0)
    }
}
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Protection {
    pub http_replies: usize,
    pub http_errors: usize,
    pub seen: usize,
    pub verified: usize,
    pub failed: usize,
    pub checking: bool,
}
struct Candidate {
    product: usize,
    seen: Instant,
    next: Instant,
    checked: Option<(IpAddr, Instant)>,
    failed: bool,
    checking: bool,
    observed: bool,
    manual: bool,
    http_status: Option<u16>,
}
impl Candidate {
    fn valid(&self, at: Instant) -> Option<(IpAddr, u32)> {
        let (ip, end) = self.checked?;
        let ttl = end.saturating_duration_since(at).as_secs().min(60) as u32;
        (ttl > 0).then_some((ip, ttl))
    }
}
type Path = (SocketAddr, SocketAddr, u32);
struct Question {
    at: Instant,
    host: String,
    v6: bool,
    query: Vec<u8>,
}
#[derive(Default)]
pub(crate) struct Protector {
    epoch: u64,
    hosts: HashMap<(String, bool), Candidate>,
    questions: HashMap<(Path, u16), Question>,
    seeded: bool,
}
pub struct MetaJob {
    pub host: String,
    pub manual: bool,
    v6: bool,
    epoch: u64,
}
impl Protector {
    pub(crate) fn reset(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
        self.hosts.clear();
        self.questions.clear();
        self.seeded = false;
    }
    pub(crate) fn learn(&mut self, cfg: &Config, host: &str, v6: bool, at: Instant) {
        self.add(cfg, host, v6, at, true);
    }
    fn add(&mut self, cfg: &Config, host: &str, v6: bool, at: Instant, observed: bool) {
        let Some(product) = cfg.product(host) else {
            return;
        };
        let key = (host.to_owned(), v6);
        if let Some(h) = self.hosts.get_mut(&key) {
            h.seen = at;
            h.observed |= observed;
            return;
        }
        if self.hosts.len() < CAP {
            self.hosts.insert(
                key,
                Candidate {
                    product,
                    seen: at,
                    next: at,
                    checked: None,
                    failed: false,
                    checking: false,
                    observed,
                    manual: false,
                    http_status: None,
                },
            );
        }
    }
    pub(crate) fn tick(&mut self, at: Instant) {
        self.questions
            .retain(|_, q| at.duration_since(q.at) < Duration::from_secs(8));
        self.hosts
            .retain(|_, h| at.duration_since(h.seen) < Duration::from_secs(900));
    }
    pub(crate) fn process(
        &mut self,
        cfg: &Config,
        stats: &mut Stats,
        path: Path,
        data: &[u8],
        out: bool,
        at: Instant,
    ) -> Option<Vec<u8>> {
        if !cfg.meta_enabled || data.len() < 17 {
            return None;
        }
        let key = (path, u16::from_be_bytes([data[0], data[1]]));
        if out {
            self.questions.remove(&key);
            if self.questions.len() >= CAP {
                return None;
            }
            let (host, question) = dns::observed_address_question(data)?;
            cfg.product(&host)?;
            // R2O проверил класс IN и тип A или AAAA. Сохраняем защиту DNSSEC.
            let v6 = question[question.len() - 3] == 28;
            if data[2..6] != [1, 0, 0, 1] || data[6..10] != [0; 4] {
                return None;
            }
            let extra = &data[question.len()..];
            if !(extra.is_empty() && data[10..12] == [0, 0]
                || data[10..12] == [0, 1]
                    && extra.len() == 11
                    && extra[..3] == [0, 0, 41]
                    && extra[5..] == [0; 6])
            {
                return None;
            }
            self.learn(cfg, &host, v6, at);
            self.questions.insert(
                key,
                Question {
                    at,
                    host,
                    v6,
                    query: question.to_vec(),
                },
            );
            return None;
        }
        let q = self.questions.get(&key)?;
        if data[3] & 0x30 != 0
            || data[2] & 0xfa != 0x80
            || data[4..6] != [0, 1]
            || data.get(12..q.query.len())? != &q.query[12..]
        {
            return None;
        }
        let q = self.questions.remove(&key)?;
        if at.duration_since(q.at) >= Duration::from_secs(8) {
            return None;
        }
        cfg.product(&q.host)?;
        stats.meta += 1;
        match dns::parse_address_reply(data, &q.query, &q.host) {
            Ok(ips)
                if !ips.is_empty()
                    && ips.iter().all(|ip| ip.is_unspecified() || ip.is_loopback()) => {}
            Err(dns::DnsError::NameNotFound) => (),
            _ => return None,
        }
        let (ip, ttl) = self.hosts.get(&(q.host, q.v6))?.valid(at)?;
        let mut reply = q.query;
        reply[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
        reply.extend_from_slice(&[0xc0, 12, 0, if q.v6 { 28 } else { 1 }, 0, 1]);
        reply.extend_from_slice(&ttl.to_be_bytes());
        match ip {
            IpAddr::V4(ip) => {
                reply.extend_from_slice(&[0, 4]);
                reply.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                reply.extend_from_slice(&[0, 16]);
                reply.extend_from_slice(&ip.octets());
            }
        }
        Some(reply)
    }
}
impl Engine {
    pub fn meta_config(&mut self, cmd: Command) {
        self.config.set_meta(cmd.clone());
        if matches!(cmd, Command::MetaOff | Command::MetaOn) {
            self.protector.reset();
            return;
        }
        let p = &mut self.protector;
        p.epoch = p.epoch.wrapping_add(1);
        p.seeded = false;
        p.questions.clear();
        p.hosts
            .retain(|(host, _), _| self.config.product(host).is_some());
        if cmd == Command::MetaCheck {
            let at = Instant::now();
            for host in META_HOSTS {
                p.add(&self.config, host, false, at, false);
            }
        }
        for v in p.hosts.values_mut() {
            v.checking = false;
            if cmd == Command::MetaCheck {
                v.manual = true;
                v.seen = Instant::now();
                v.next = v.seen;
            }
        }
    }
    pub fn protection(&self) -> Vec<Protection> {
        if !self.config.meta_enabled {
            return vec![];
        }
        let mut products = vec![Protection::default(); meta::PRODUCTS.len()];
        let at = Instant::now();
        for v in self.protector.hosts.values() {
            let r = &mut products[v.product];
            r.seen += 1;
            if v.valid(at).is_some() {
                r.verified += 1;
                r.http_replies += usize::from(v.http_status.is_some());
                r.http_errors += usize::from(v.http_status.is_some_and(|s| s >= 400));
            }
            r.failed += usize::from(v.failed);
            r.checking |= v.checking;
        }
        products
    }
    pub fn meta_job(&mut self, at: Instant) -> Option<MetaJob> {
        if !self.config.meta_enabled || self.network.is_empty() {
            return None;
        }
        let p = &mut self.protector;
        if !p.seeded {
            for host in START {
                p.add(&self.config, host, false, at, false);
            }
            p.seeded = true;
        }
        let ((host, v6), v) = p
            .hosts
            .iter_mut()
            .filter(|(_, v)| {
                !v.checking && v.next <= at && at.duration_since(v.seen) < Duration::from_secs(300)
            })
            .min_by_key(|(_, v)| (!v.observed, v.next))?;
        v.checking = true;
        Some(MetaJob {
            host: host.clone(),
            manual: v.manual,
            v6: *v6,
            epoch: p.epoch,
        })
    }
    pub fn meta_current(&self, job: &MetaJob) -> bool {
        job.epoch == self.protector.epoch
            && self.config.product(&job.host).is_some()
            && self
                .protector
                .hosts
                .get(&(job.host.clone(), job.v6))
                .is_some_and(|v| v.checking)
    }
    pub fn meta_result(&mut self, job: MetaJob, verified: Option<(IpAddr, u32)>) {
        self.meta_checked(job, verified, None);
    }
    pub fn meta_checked(
        &mut self,
        job: MetaJob,
        verified: Option<(IpAddr, u32)>,
        http_status: Option<u16>,
    ) {
        if !self.meta_current(&job) {
            return;
        }
        let Some(v) = self.protector.hosts.get_mut(&(job.host, job.v6)) else {
            return;
        };
        let at = Instant::now();
        v.checking = false;
        v.manual = false;
        if let Some((ip, ttl)) = verified.filter(|(ip, t)| {
            *t > 0
                && ip.is_ipv6() == job.v6
                && meta_edge(*ip)
                && !self.config.exclusions.contains(*ip)
        }) {
            let ttl = ttl.min(300);
            v.checked = Some((ip, at + Duration::from_secs(ttl.into())));
            v.http_status = http_status.filter(|s| job.manual && (100..=599).contains(s));
            v.failed = false;
            v.next = at + Duration::from_secs(ttl.saturating_sub(5).max(1).into());
        } else {
            v.failed = true;
            v.next = at + Duration::from_secs(90);
        }
    }
}
impl MetaJob {
    pub fn query(&self) -> Option<Vec<u8>> {
        dns::build_address_query(0, &self.host, if self.v6 { 28 } else { 1 }).ok()
    }
    pub fn addresses(&self, response: &[u8], exclusions: &crate::Exclusions) -> Vec<(IpAddr, u32)> {
        self.query()
            .and_then(|q| dns::parse_address_reply_with_ttl(response, &q, &self.host).ok())
            .unwrap_or_default()
            .into_iter()
            .filter(|(ip, ttl)| *ttl > 0 && ip.is_ipv6() == self.v6 && meta_edge(*ip))
            .filter(|(ip, _)| !exclusions.contains(*ip))
            .take(MAX_PROBE_CANDIDATES)
            .collect()
    }
}

// Разбираем тело ответа штатным автоматом R2O. Учитываем только байты
// полезных данных после проверки границ заголовков и отдельных фрагментов.
pub fn read_meta_answer(
    mut read: impl FnMut(&mut [u8]) -> std::io::Result<usize>,
) -> std::io::Result<Vec<u8>> {
    use std::io::ErrorKind;
    let mut parser = HttpResponseParser::new(false);
    let mut body = Vec::new();
    let mut buf = [0; 2048];
    let mut total = 0;
    while !parser.is_complete() {
        let n = read(&mut buf)?;
        total += n;
        if total > 12288 {
            return Err(ErrorKind::InvalidData.into());
        }
        if n == 0 {
            parser.feed(&[], true);
            break;
        }
        for byte in &buf[..n] {
            let at = parser.body_bytes();
            parser.feed(std::slice::from_ref(byte), false);
            if parser.is_invalid() || parser.is_halted() || parser.body_bytes() > 4096 {
                return Err(ErrorKind::InvalidData.into());
            }
            if parser.body_bytes() != at {
                body.push(*byte);
            }
        }
    }
    if !parser.is_complete() || parser.status() != 200 || body.is_empty() {
        return Err(ErrorKind::InvalidData.into());
    }
    let headers = std::str::from_utf8(parser.headers()).map_err(|_| ErrorKind::InvalidData)?;
    let mut types = headers.lines().filter_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case("content-type")
            .then(|| value.trim())
    });
    if types
        .next()
        .is_none_or(|v| !v.eq_ignore_ascii_case("application/dns-message"))
        || types.next().is_some()
    {
        return Err(ErrorKind::InvalidData.into());
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn meta_checks_up_to_eight_distinct_dns_addresses_and_respects_exclusions() {
        let job = MetaJob {
            host: "www.instagram.com".into(),
            v6: false,
            epoch: 0,
            manual: false,
        };
        let mut reply = job.query().unwrap();
        reply[2..4].copy_from_slice(&[0x81, 0x80]);
        let answers = [1, 2, 3, 3, 4, 5, 6, 7, 8, 9];
        reply[7] = answers.len() as u8;
        for last in answers {
            reply.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 157, 240, 1, last]);
        }
        let expected = (1..=8)
            .map(|last| (IpAddr::from([157, 240, 1, last]), 60))
            .collect::<Vec<_>>();
        assert_eq!(
            job.addresses(&reply, &crate::Exclusions::default()),
            expected
        );
        let rules = crate::Exclusions::parse("157.240.1.1".into()).unwrap();
        assert_eq!(job.addresses(&reply, &rules), &expected[1..]);
    }

    #[test]
    fn meta_body_requires_unambiguous_complete_framing() {
        use std::io::Read;
        fn read_meta_answer(mut body: &[u8]) -> std::io::Result<Vec<u8>> {
            super::read_meta_answer(|buf| body.read(buf))
        }
        let header = "HTTP/1.1 200 OK\r\nContent-Type:application/dns-message\r\n";
        let chunked =
            format!("{header}Transfer-Encoding: chunked\r\n\r\n1\r\na\r\n2\r\nbc\r\n0\r\n\r\n");
        assert_eq!(read_meta_answer(chunked.as_bytes()).unwrap(), b"abc");
        let fixed = format!("{header}Content-Length: 3\r\n\r\nabc");
        assert_eq!(read_meta_answer(fixed.as_bytes()).unwrap(), b"abc");
        for s in [&chunked, &fixed] {
            for len in 0..s.len() {
                assert!(read_meta_answer(&s.as_bytes()[..len]).is_err());
            }
        }
        for bad in [
            fixed.replace("200", "403"),
            fixed.replace("application/dns-message", "text/html"),
            fixed.replace(
                "Content-Length",
                "Content-Type: text/html\r\nContent-Length",
            ),
            chunked.replace(
                "Transfer-Encoding",
                "Content-Length: 3\r\nTransfer-Encoding",
            ),
            format!("{header}Content-Length: 4097\r\n\r\n{}", "x".repeat(4097)),
            format!("{fixed}x"),
        ] {
            assert!(read_meta_answer(bad.as_bytes()).is_err());
        }
    }
    #[test]
    fn manual_http_result_is_scoped_to_the_verified_address_and_generation() {
        let mut e = Engine::default();
        e.reset("A".into());
        e.meta_config(Command::MetaOn);
        let ip = "157.240.1.1".parse().unwrap();
        let stale = e.meta_job(Instant::now()).unwrap();
        assert!(!stale.manual);
        e.meta_config(Command::MetaCheck);
        let job = e.meta_job(Instant::now()).unwrap();
        assert!(job.manual);
        e.meta_checked(stale, Some((ip, 60)), Some(200));
        assert_eq!(e.protection().iter().map(|p| p.verified).sum::<usize>(), 0);
        e.meta_checked(job, Some((ip, 60)), Some(403));
        let p = e
            .protection()
            .into_iter()
            .find(|p| p.verified != 0)
            .unwrap();
        assert_eq!((p.verified, p.http_replies, p.http_errors), (1, 1, 1));
        assert_eq!(e.stats.application, 0);
        e.reset("B".into());
        assert!(e.protection().iter().all(|p| p.http_replies == 0));
    }
}
