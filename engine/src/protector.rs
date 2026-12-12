//! Meta Protector for Windows. The domain classifier and edge ranges come
//! from R2O. No persistent hosts entries, resolver changes or DNS service.
use crate::{Command, Config, Engine, Stats};
use r2o_core::{dns, meta};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr},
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
const CAP: usize = 256;

pub fn meta_edge(ip: Ipv4Addr) -> bool {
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
        if !self.meta_enabled {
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
pub struct Protection {
    pub seen: usize,
    pub verified: usize,
    pub failed: usize,
    pub checking: bool,
}
struct Candidate {
    product: usize,
    seen: Instant,
    next: Instant,
    checked: Option<(Ipv4Addr, Instant)>,
    failed: bool,
    checking: bool,
}
impl Candidate {
    fn valid(&self, at: Instant) -> Option<(Ipv4Addr, u32)> {
        let (ip, end) = self.checked?;
        let ttl = end.saturating_duration_since(at).as_secs().min(60) as u32;
        (ttl > 0).then_some((ip, ttl))
    }
}
type Path = (SocketAddr, SocketAddr, u32);
struct Question {
    at: Instant,
    host: String,
    query: Vec<u8>,
}
#[derive(Default)]
pub(crate) struct Protector {
    epoch: u64,
    hosts: HashMap<String, Candidate>,
    questions: HashMap<(Path, u16), Question>,
    seeded: bool,
}
pub struct MetaJob {
    pub host: String,
    epoch: u64,
}
impl Protector {
    pub(crate) fn reset(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
        self.hosts.clear();
        self.questions.clear();
        self.seeded = false;
    }
    pub(crate) fn learn(&mut self, cfg: &Config, host: &str, at: Instant) {
        let Some(product) = cfg.product(host) else {
            return;
        };
        if let Some(h) = self.hosts.get_mut(host) {
            h.seen = at;
            return;
        }
        if self.hosts.len() < CAP {
            self.hosts.insert(
                host.into(),
                Candidate {
                    product,
                    seen: at,
                    next: at,
                    checked: None,
                    failed: false,
                    checking: false,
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
            self.learn(cfg, &host, at);
            // Plain IN A and optional empty EDNS0 only. Never downgrade DNSSEC.
            if question[question.len() - 4..] != [0, 1, 0, 1]
                || data[2..6] != [1, 0, 0, 1]
                || data[6..10] != [0; 4]
            {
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
            self.questions.insert(
                key,
                Question {
                    at,
                    host,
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
        let (ip, ttl) = self.hosts.get(&q.host)?.valid(at)?;
        let mut reply = q.query;
        reply[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
        reply.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1]);
        reply.extend_from_slice(&ttl.to_be_bytes());
        reply.extend_from_slice(&[0, 4]);
        reply.extend_from_slice(&ip.octets());
        Some(reply)
    }
}
impl Engine {
    pub fn meta_config(&mut self, cmd: Command) {
        self.config.set_meta(cmd);
        if matches!(cmd, Command::MetaOff | Command::MetaOn) {
            self.protector.reset();
            return;
        }
        let p = &mut self.protector;
        p.epoch = p.epoch.wrapping_add(1);
        p.seeded = false;
        p.questions.clear();
        p.hosts
            .retain(|host, _| self.config.product(host).is_some());
        for v in p.hosts.values_mut() {
            v.checking = false;
            if cmd == Command::MetaCheck {
                v.next = Instant::now();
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
            r.verified += usize::from(v.valid(at).is_some());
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
                p.learn(&self.config, host, at);
            }
            p.seeded = true;
        }
        let (host, v) = p
            .hosts
            .iter_mut()
            .filter(|(_, v)| {
                !v.checking && v.next <= at && at.duration_since(v.seen) < Duration::from_secs(300)
            })
            .min_by_key(|(_, v)| v.next)?;
        v.checking = true;
        Some(MetaJob {
            host: host.clone(),
            epoch: p.epoch,
        })
    }
    pub fn meta_current(&self, job: &MetaJob) -> bool {
        job.epoch == self.protector.epoch && self.config.product(&job.host).is_some()
    }
    pub fn meta_result(&mut self, job: MetaJob, verified: Option<(Ipv4Addr, u32)>) {
        if !self.meta_current(&job) {
            return;
        }
        let Some(v) = self.protector.hosts.get_mut(&job.host) else {
            return;
        };
        let at = Instant::now();
        v.checking = false;
        if let Some((ip, ttl)) = verified.filter(|(ip, t)| *t > 0 && meta_edge(*ip)) {
            let ttl = ttl.min(300);
            v.checked = Some((ip, at + Duration::from_secs(ttl.into())));
            v.failed = false;
            v.next = at + Duration::from_secs(ttl.saturating_sub(5).max(30).into());
        } else {
            v.failed = true;
            v.next = at + Duration::from_secs(90);
        }
    }
}
impl MetaJob {
    pub fn query(&self) -> Option<Vec<u8>> {
        dns::build_a_query(0, &self.host).ok()
    }
    pub fn addresses(&self, response: &[u8]) -> Vec<(Ipv4Addr, u32)> {
        self.query()
            .and_then(|q| dns::parse_address_reply_with_ttl(response, &q, &self.host).ok())
            .unwrap_or_default()
            .into_iter()
            .filter_map(|(ip, ttl)| match ip {
                std::net::IpAddr::V4(a) if ttl > 0 && meta_edge(a) => Some((a, ttl)),
                _ => None,
            })
            .take(2)
            .collect()
    }
}
