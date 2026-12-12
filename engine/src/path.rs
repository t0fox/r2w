//! Client evidence follows the checks in r2o-datapath/src/client_tls.rs.
//! One worker orders sends, outcomes and generation changes on a given path.
use crate::*;
use r2o_core::{
    control::*,
    http_response::HttpResponseParser,
    httpup,
    packet::{PacketView, client_tcp_profile},
    plan::PacketInput,
    quic, tls,
};
use std::{
    collections::HashMap,
    net::SocketAddr,
    time::{Duration, Instant},
};

pub const MAX_FLOWS: usize = 2048;
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Key {
    local: SocketAddr,
    peer: SocketAddr,
    transport: u8,
    interface: u32,
}
struct Flow {
    id: u64,
    attempt: usize,
    target: Target,
    recipe: Recipe,
    warm: bool,
    start: Instant,
    acked: bool,
    end: u32,
    next: u32,
    http: Option<Box<HttpResponseParser>>,
    quic: Option<(u32, Vec<u8>)>,
    generation: u64,
}
impl Flow {
    fn observation(&self, at: Instant, stage: &str) -> Observation {
        Observation {
            id: self.id,
            attempt: self.attempt,
            acked: self.acked,
            at: now(),
            host: self.target.host.clone(),
            endpoint: self.target.endpoint,
            transport: self.target.transport,
            shape: self.target.shape,
            recipe: self.recipe,
            warm: self.warm,
            ms: at.saturating_duration_since(self.start).as_millis() as u64,
            stage: stage.into(),
        }
    }
}
mod voice;
use voice::Media;
#[derive(Default)]
pub struct Engine {
    pub config: Config,
    pub stats: Stats,
    pub network: String,
    pub dirty: bool,
    pub catalog_revision: u64,
    flows: HashMap<Key, Flow>,
    syn: HashMap<Key, (u32, Instant)>,
    latest_rtc: u64,
    voice_serial: u64,
    next_id: u64,
    failed: HashMap<Target, (usize, Instant)>,
    generation: u64,
    pub(crate) protector: Protector,
    media: HashMap<Key, Media>,
    own: HashMap<(u16, SocketAddr), Instant>,
    pub outcomes: std::collections::VecDeque<Observation>,
    pub log: std::collections::VecDeque<String>,
}
impl Engine {
    pub fn live_stats(&self) -> Stats {
        Stats {
            active: self.flows.len(),
            ..self.stats.clone()
        }
    }
    pub fn latest(&self) -> Vec<Observation> {
        self.flows
            .values()
            .max_by_key(|flow| flow.id)
            .map(|f| f.observation(Instant::now(), if f.acked { "ACK" } else { "pending" }))
            .into_iter()
            .collect()
    }
    pub fn activity(&self) -> Vec<Observation> {
        let at = Instant::now();
        let mut active: Vec<_> = self.flows.values().collect();
        active.sort_unstable_by_key(|f| std::cmp::Reverse(f.id));
        active
            .into_iter()
            .take(24)
            .map(|f| f.observation(at, if f.acked { "ACK" } else { "pending" }))
            .collect()
    }
    fn observe(&mut self, f: &Flow, at: Instant, stage: &str) {
        if f.id == self.latest_rtc && f.target.is_rtc() {
            self.stats.rtc_stage = match stage {
                "protocol" => 2,
                "reset" => 3,
                "alert" => 4,
                _ => 5,
            };
        }
        self.outcomes.push_front(f.observation(at, stage));
        self.outcomes.truncate(80);
    }
    pub fn record(&mut self, s: impl AsRef<str>) {
        self.log.push_front(format!("{}  {}", now(), s.as_ref()));
        self.log.truncate(80);
    }
    pub fn reset(&mut self, context: String) {
        self.network = context;
        self.flows.clear();
        self.syn.clear();
        self.outcomes.clear();
        self.protector.reset();
        self.media.clear();
        self.failed.clear();
        self.stats = Stats::default();
        self.generation += 1;
    }
    pub fn clear(&mut self) {
        self.reset(self.network.clone());
        self.catalog_revision += 1;
        self.config.catalog.rows.clear();
        self.dirty = true;
        self.record("Каталог очищен");
    }
    pub fn exclude_probe(&mut self, local_port: u16, peer: SocketAddr) {
        self.own.insert((local_port, peer), Instant::now());
    }
    fn reject(&mut self, f: Flow, at: Instant) {
        if f.generation != self.generation || f.target.shape == SHAPE_HTTP {
            return;
        }
        if self.failed.len() >= MAX_FLOWS {
            self.failed.clear()
        }
        let entry = self.failed.entry(f.target).or_insert((0, at));
        entry.0 = entry.0.saturating_add(1);
        entry.1 = at;
    }
    pub fn tick(&mut self, at: Instant) {
        self.own.retain(|_, t| at.duration_since(*t).as_secs() < 30);
        self.protector.tick(at);
        self.syn
            .retain(|_, (_, t)| at.duration_since(*t) < Duration::from_secs(30));
        self.failed
            .retain(|_, (_, t)| at.duration_since(*t).as_secs() < 90);
        self.voice_tick(at);
        let lost: Vec<_> = self
            .flows
            .extract_if(|_, f| at.duration_since(f.start) > Duration::from_secs(5))
            .map(|(_, f)| f)
            .collect();
        for f in lost {
            self.observe(&f, at, "timeout");
            self.stats.timeouts += 1;
            self.reject(f, at)
        }
        self.stats.active = self.flows.len();
    }
    fn confirm(&mut self, f: Flow, at: Instant, evidence: Evidence) {
        if f.generation != self.generation || f.target.network != self.network {
            return;
        }
        self.observe(
            &f,
            at,
            if evidence == Evidence::Application {
                "application"
            } else {
                "protocol"
            },
        );
        self.stats.protocol += 1;
        if f.target.is_rtc() {
            self.stats.rtc_reply += 1;
        }
        if evidence == Evidence::Application {
            self.stats.application += 1
        }
        let ms = at.duration_since(f.start).as_millis() as u64;
        self.stats.last_ms = Some(ms);
        if f.warm {
            self.stats.warm_ms = Some(ms)
        } else {
            self.stats.cold_ms = Some(ms)
        }
        self.failed.remove(&f.target);
        if f.warm
            && self.config.catalog.rows.iter().any(|b| {
                b.target == f.target && b.recipe == f.recipe && now().saturating_sub(b.at) < 3600
            })
        {
            return;
        }
        self.catalog_revision += 1;
        self.config.catalog.save(Binding {
            target: f.target,
            recipe: f.recipe,
            evidence,
            at: now(),
            ms,
        });
        self.dirty = true;
    }
    pub fn process(&mut self, packet: &[u8], out: bool, interface: u32, io: &mut impl PacketIo) {
        self.stats.packets += 1;
        let at = Instant::now();
        if self.inspect(packet, out, interface, at, io) != Some(true) && io.send(packet).is_err() {
            self.stats.local_errors += 1
        }
    }
    fn inspect(
        &mut self,
        p: &[u8],
        out: bool,
        interface: u32,
        at: Instant,
        io: &mut impl PacketIo,
    ) -> Option<bool> {
        let v = PacketView::parse(p)?;
        if p.len() < v.l4_offset + 4
            || v.total_len != p.len()
            || v.fragment & 0x3fff != 0
            || v.l4_offset != if v.family == 4 { 20 } else { 40 }
        {
            return None;
        }
        let sport = u16::from_be_bytes(p[v.l4_offset..v.l4_offset + 2].try_into().ok()?);
        let dport = u16::from_be_bytes(p[v.l4_offset + 2..v.l4_offset + 4].try_into().ok()?);
        let src = SocketAddr::new(v.src.as_ip_addr(), sport);
        let dst = SocketAddr::new(v.dst.as_ip_addr(), dport);
        let (local, peer) = if out { (src, dst) } else { (dst, src) };
        let k = Key {
            local,
            peer,
            transport: v.protocol,
            interface,
        };
        if self.own.contains_key(&(local.port(), peer)) {
            return None;
        }
        let tcp = v.tcp_segment(p);
        let data = if let Some(t) = &tcp {
            &p[t.payload.clone()]
        } else {
            &p[v.udp_payload_range(p)?]
        };
        if v.protocol == 17 && peer.port() == 53 {
            if let Some(answer) = self.protector.process(
                &self.config,
                &mut self.stats,
                (local, peer, interface),
                data,
                out,
                at,
            ) {
                let revised = udp_with_payload(p, &answer)?;
                if io.send(&revised).is_ok() {
                    self.stats.meta_repaired += 1;
                    return Some(true);
                }
                self.stats.local_errors += 1;
            }
            return None;
        }
        if v.protocol == 17
            && (peer.port() != 443
                || (data.len() == 74 && data[0] == 0)
                || self.media.contains_key(&k))
        {
            self.voice(k, p, data, out, at, io);
            return None;
        }
        if !out {
            if let Some(t) = tcp.as_ref().filter(|t| t.flags & 0x16 == 0x12) {
                if self.syn.get(&k).is_some_and(|(ack, time)| {
                    *ack == t.acknowledgment && at.duration_since(*time) < Duration::from_secs(30)
                }) {
                    self.syn.remove(&k);
                    self.stats.connected += 1;
                }
                return None;
            }
            let f = self.flows.get_mut(&k)?;
            if at.duration_since(f.start) > Duration::from_secs(5) {
                return None;
            }
            let evidence = if let Some(t) = tcp {
                if t.flags & 4 != 0 {
                    if t.sequence == f.next {
                        let f = self.flows.remove(&k)?;
                        self.observe(&f, at, "reset");
                        self.reject(f, at);
                    }
                    return None;
                }
                if t.flags & 0x12 != 0x10
                    || (t.acknowledgment.wrapping_sub(f.end) as i32) < 0
                    || t.sequence != f.next
                {
                    return None;
                }
                if !f.acked {
                    f.acked = true;
                    self.stats.ack += 1
                }
                if f.http.is_none()
                    && t.acknowledgment == f.end
                    && matches!(data, [21, 3, 1..=3, 0, 2, 2, 1..=255])
                {
                    let f = self.flows.remove(&k)?;
                    self.stats.tls_alerts += 1;
                    self.observe(&f, at, "alert");
                    self.reject(f, at);
                    return None;
                }
                if let Some(http) = &mut f.http {
                    http.feed(data, t.flags & 1 != 0);
                    f.next = f.next.wrapping_add(data.len() as u32);
                    if !http.is_complete()
                        || http.is_invalid()
                        || !(200..400).contains(&http.status())
                    {
                        return None;
                    }
                    Evidence::Application
                } else {
                    let reply = tls::parse(data);
                    if !reply.is_server_hello || reply.record_end.is_none() || data.len() < 47 {
                        return None;
                    }
                    Evidence::Protocol
                }
            } else {
                let (version, id) = f.quic.as_ref()?;
                if !quic::r2o_quic_is_initial(data)
                    || !quic::r2o_quic_donor_response_matches(*version, id, data)
                {
                    return None;
                }
                Evidence::Protocol
            };
            let f = self.flows.remove(&k)?;
            self.confirm(f, at, evidence);
            return None;
        }
        if let Some(t) = &tcp {
            if t.flags & 2 != 0 {
                if t.flags & 0x14 == 0 && self.syn.len() < MAX_FLOWS {
                    self.syn.insert(k, (t.sequence.wrapping_add(1), at));
                }
                self.flows.remove(&k);
                return None;
            }
            if t.flags & !0x18 != 0 || t.flags & 0x10 == 0 || data.is_empty() {
                return None;
            }
        }
        if self.network.is_empty() || self.flows.len() >= MAX_FLOWS && !self.flows.contains_key(&k)
        {
            return None;
        }
        let mut input = PacketInput::new(data, 0);
        let mut qid = None;
        let mut http = None;
        let mut next = 0;
        let mut expected = data.len();
        let target = if let Some(t) = tcp {
            input.seq = t.sequence;
            input.tcp_flags = Some(t.wire_flags);
            next = t.acknowledgment;
            let profile = client_tcp_profile(true, &p[t.options]);
            if peer.port() == 80 {
                let request = httpup::r2o_http_plan_request(data)?;
                if request.end_offset != Some(data.len())
                    || !(data.starts_with(b"GET ") || data.starts_with(b"HEAD "))
                {
                    return None;
                }
                http = Some(Box::new(HttpResponseParser::new(
                    data.starts_with(b"HEAD "),
                )));
                Target::new(
                    &self.network,
                    interface,
                    peer,
                    &data[request.host_range],
                    SHAPE_HTTP,
                    profile,
                )?
            } else {
                let hello = tls::parse(data);
                if !hello.is_client_hello {
                    return None;
                }
                let range = match hello.record_end {
                    Some(end) => tls::complete_sni(&data[..end])?,
                    None if hello.extensions_truncated => {
                        // Require a coherent upstream ClientHello prefix and a complete
                        // SNI. Only the server ACK for the *whole record* can count.
                        expected = tls::ClientHelloRecordSplit::at_prefix(data)?.end;
                        hello.sni_range?
                    }
                    None => return None,
                };
                // Match the upstream RTC WebSocket endpoint on BOTH host and port.
                // A TLS service merely sharing a Discord port must pass untouched.
                if peer.port() != 443
                    && !tls::is_discord_rtc_websocket(&data[range.clone()], peer.port())
                {
                    return None;
                }
                input.have_sni = true;
                input.sni_off = range.start;
                input.sni_len = range.len();
                input.is_tls13 = hello.is_tls13;
                let shape = if hello.ech_offer {
                    SHAPE_ECH_TCP
                } else if hello.is_tls13 {
                    SHAPE_MODERN
                } else {
                    SHAPE_LEGACY
                };
                let mut t =
                    Target::new(&self.network, interface, peer, &data[range], shape, profile)?;
                t.prefix = hello.record_end.is_none();
                t
            }
        } else {
            if !quic::r2o_quic_is_initial(data) {
                return None;
            }
            let host = quic::initial_client_hello_sni(data)?;
            qid = Some(quic::r2o_quic_initial_flight_id(data)?);
            Target::new(&self.network, interface, peer, &host, SHAPE_QUIC, 0)?
        };
        if target.transport == 17 || target.endpoint.port() == 443 {
            self.protector.learn(&self.config, &target.host, at);
        }
        let end = input.seq.wrapping_add(expected as u32);
        // A retransmission shares its ACK and server response with the first
        // attempt. Keep the same recipe and deadline even if parallel flows
        // changed the ranking in the meantime.
        let prior = self.flows.remove(&k).filter(|old| {
            old.target == target
                && old.end == end
                && old.next == next
                && old.quic == qid
                && old.http.is_none()
        });
        let choices = prior.as_ref().map(|old| vec![old.recipe]);
        let timestamp = now();
        let cached = self.config.catalog.exact(&target, timestamp);
        let candidate = cached.or_else(|| self.config.catalog.family_candidate(&target, timestamp));
        let step = self.failed.get(&target).map_or(0, |f| f.0);
        let mut chosen = Recipe::Direct;
        for recipe in choices.unwrap_or_else(|| candidates(&target, candidate, step)) {
            if recipe == Recipe::Direct {
                break;
            }
            if let Some(batch) = recipe.packets(p, &input) {
                for frame in &batch {
                    if io.send(frame).is_err() {
                        self.stats.local_errors += 1;
                        return None;
                    }
                }
                chosen = recipe;
                self.stats.applied += 1;
                break;
            }
        }
        if let Some(old) = prior {
            if old.recipe != chosen {
                return None;
            }
            self.flows.insert(k, old);
            return Some(chosen != Recipe::Direct);
        }
        if chosen == Recipe::Direct && io.send(p).is_err() {
            self.stats.local_errors += 1;
            return Some(true);
        }
        let warm = cached == Some(chosen);
        if warm {
            self.stats.cached += 1
        }
        if !warm && Some(chosen) == candidate {
            self.stats.family_trials += 1;
        }
        self.next_id = self.next_id.wrapping_add(1);
        if target.is_rtc() {
            self.voice_serial = self.voice_serial.wrapping_add(1);
            self.latest_rtc = self.next_id;
            self.stats.rtc_port = Some(target.endpoint.port());
            self.stats.rtc_hello += 1;
            self.stats.rtc_stage = 1;
            self.stats.voice_stage = 0;
            self.stats.voice_ms = None;
        }
        self.flows.insert(
            k,
            Flow {
                id: self.next_id,
                attempt: step.saturating_add(1),
                target,
                recipe: chosen,
                warm,
                start: at,
                acked: false,
                end,
                next,
                http,
                quic: qid,
                generation: self.generation,
            },
        );
        Some(true)
    }
}

// Called only for a parsed UDP packet with a fixed IPv4/IPv6 header.
// Sender always recalculates the IP and UDP checksums before injection.
fn udp_with_payload(packet: &[u8], payload: &[u8]) -> Option<Vec<u8>> {
    let off = PacketView::parse(packet)?.udp_payload_range(packet)?.start;
    let mut reply = packet[..off].to_vec();
    reply.extend_from_slice(payload);
    let n = u16::try_from(reply.len()).ok()?;
    if reply[0] >> 4 == 4 {
        reply[2..4].copy_from_slice(&n.to_be_bytes())
    } else {
        reply[4..6].copy_from_slice(&(n - 40).to_be_bytes())
    }
    reply[off - 4..off - 2].copy_from_slice(&(payload.len() as u16 + 8).to_be_bytes());
    Some(reply)
}
