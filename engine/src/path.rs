//! Проверки клиентских ответов основаны на r2o-datapath/src/client_tls.rs.
//! Для одного пути отправка, учёт исходов и смена поколений согласованы.
use crate::*;
use r2o_core::{
    control::*,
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
    // Независимые соединения QUIC могут использовать общий сокет UDP.
    // Первым байтом хранится длина SCID клиента. Сервер возвращает этот SCID как DCID в Initial.
    client_cid: [u8; 21],
}
fn client_cid(data: &[u8], outbound: bool) -> Option<[u8; 21]> {
    let offset = if outbound {
        6 + usize::from(*data.get(5)?)
    } else {
        5
    };
    let mut id = [0; 21];
    let size = usize::from(*data.get(offset)?) + 1;
    id.get_mut(..size)?
        .copy_from_slice(data.get(offset..offset + size)?);
    Some(id)
}
struct Trial {
    direct_reset: Option<Instant>,
    fingerprint: boxes::Fingerprint,
    signal: Option<BoxSignal>,
    attempt: usize,
    tried: u16,
    last: Instant,
    last_flow: u64,
}
struct Flow {
    group_plan: Option<String>,
    resource: Option<u64>,
    reference_ttl: Option<u8>,
    repeated: bool,
    received_payload: bool,
    signal: Option<BoxSignal>,
    id: u64,
    catalog_revision: u64,
    level: Option<ClientTlsLevel>,
    superseded: bool,
    address_only: bool,
    attempt: usize,
    target: Target,
    recipe: Recipe,
    warm: bool,
    start: Instant,
    acked: bool,
    first_seq: u32,
    end: u32,
    next: u32,
    http: Option<Box<http::Exchange>>,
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
mod client_tls;
pub use client_tls::ClientDiagnostics;
mod followup;
mod http;
mod volume;
pub use followup::{Check, public as public_endpoint};
mod voice;
struct Opening {
    reference_ttl: Option<u8>,
    ack: u32,
    start: Instant,
    connected: bool,
    hint: Option<(Binding, u64)>,
}
struct PartialQuic {
    at: Instant,
    id: (u32, Vec<u8>),
    assembly: Box<quic::R2oQuicAssembly>,
}

use voice::Media;
#[derive(Default)]
pub struct Engine {
    pub config: Config,
    pub stats: Stats,
    pub network: String,
    pub dirty: bool,
    pub catalog_revision: u64,
    pending_counters: Option<Instant>,
    last_prune: Option<Instant>,
    // Адаптер диагностики удерживает сильную ссылку только во время проверки.
    // При отмене ссылка освобождается даже при аварийной остановке задачи.
    pub diagnostic_hosts: std::sync::Weak<Vec<String>>,
    flows: HashMap<Key, Flow>,
    syn: HashMap<Key, Opening>,
    checks: followup::Followup,
    samples: volume::Samples,
    alerts: client_tls::Alerts,
    partials: HashMap<Key, PartialQuic>,
    latest_rtc: u64,
    voice_serial: u64,
    next_id: u64,
    failed: HashMap<Target, Trial>,
    domains: Domains,
    generation: u64,
    pub(crate) protector: Protector,
    media: HashMap<Key, Media>,
    own: HashMap<(u16, SocketAddr), Instant>,
    pub outcomes: std::collections::VecDeque<Observation>,
    pub log: std::collections::VecDeque<String>,
}
impl Engine {
    pub fn network_epoch(&self) -> u64 {
        self.generation
    }
    pub fn live_stats(&self) -> Stats {
        Stats {
            active: self.flows.len(),
            voice_recent: self.recent_media(Instant::now()),
            learned: self.config.catalog.experience.len(),
            domain_groups: self.config.catalog.domain_state.groups.len(),
            domain_observations: self.config.catalog.domain_state.observations.len(),
            groups_frozen: self.config.catalog.domain_state.frozen,
            groups_disabled: self.config.catalog.domain_state.disabled,
            pending_checks: self.checks.pending(),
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
                "closed" => 6,
                "cancelled" => 7,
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
        self.publish_counters();
        if context != self.network {
            self.domains = Default::default();
        }
        self.network = context;
        self.flows.clear();
        self.syn.clear();
        self.checks = Default::default();
        self.samples = Default::default();
        self.alerts = Default::default();
        self.partials.clear();
        self.outcomes.clear();
        self.protector.reset();
        self.media.clear();
        self.failed.clear();
        self.own.clear();
        self.latest_rtc = 0;
        self.stats = Stats::default();
        self.generation += 1;
    }
    pub fn clear(&mut self) {
        self.domains = Default::default();
        self.reset(self.network.clone());
        self.catalog_revision += 1;
        self.config.catalog.clear();
        self.dirty = true;
        self.record("Каталог очищен");
    }
    pub fn exclude_probe(&mut self, local_port: u16, peer: SocketAddr) {
        self.own.insert((local_port, peer), Instant::now());
    }
    fn reject(&mut self, f: &Flow, at: Instant) {
        if f.resource.is_some() && !f.superseded && f.generation == self.generation {
            self.samples.partial(f, at);
        }
        if f.superseded
            || f.address_only
            || f.generation != self.generation
            || f.target.shape == SHAPE_HTTP
        {
            return;
        }
        if self.failed.len() >= MAX_FLOWS && !self.failed.contains_key(&f.target) {
            self.failed
                .retain(|_, state| at.saturating_duration_since(state.last).as_secs() < 30);
            if self.failed.len() >= MAX_FLOWS {
                return;
            }
        }
        let entry = self.failed.entry(f.target.clone()).or_insert(Trial {
            direct_reset: None,
            fingerprint: Default::default(),
            signal: None,
            attempt: 0,
            tried: 0,
            last: at,
            last_flow: 0,
        });
        if f.id <= entry.last_flow {
            return;
        }
        self.checks.schedule(f, at);
        // Для переноса опыта нужен разрыв прямой попытки после отправки
        // запроса и последующий ответ на новом соединении той же цели.
        // Тайм-аут, локальная отмена и RST после ответа такого сравнения не дают.
        if matches!(f.signal, Some(BoxSignal::Rst { .. }))
            && !f.received_payload
            && (f.acked || f.reference_ttl.is_some())
        {
            if f.recipe == Recipe::Direct {
                entry.direct_reset = Some(at);
            } else if let Some(id) = &f.group_plan
                && self
                    .config
                    .catalog
                    .domain_state
                    .failed(&f.target, id, now())
            {
                self.catalog_revision += 1;
                self.dirty = true;
            }
        }
        if let Some(signal) = f.signal {
            entry.fingerprint.observe(signal, f.reference_ttl);
            if f.repeated && !f.received_payload {
                entry.fingerprint.observe(BoxSignal::Repeat, None);
            }
            if f.warm
                && let Some(row) = self
                    .config
                    .catalog
                    .rows
                    .iter_mut()
                    .find(|b| b.target == f.target && b.recipe == f.recipe)
                && row.report.recheck_since.is_none()
            {
                row.report.recheck_since = Some(now().max(1));
                self.catalog_revision += 1;
                self.dirty = true;
            }
        }
        entry.signal = f.signal.or(entry.signal);
        entry.last_flow = f.id;
        entry.attempt = entry.attempt.saturating_add(1);
        entry.tried |= f.recipe.bit();
        entry.last = at;
    }
    fn publish_counters(&mut self) {
        if self.pending_counters.take().is_some() {
            self.catalog_revision += 1;
        }
    }

    pub fn tick(&mut self, at: Instant) {
        if self
            .pending_counters
            .is_some_and(|start| at.saturating_duration_since(start) >= Duration::from_secs(10))
        {
            self.publish_counters();
        }
        if self
            .last_prune
            .is_none_or(|last| at.saturating_duration_since(last) >= Duration::from_secs(60))
        {
            self.last_prune = Some(at);
            self.samples.prune(at);
            let catalog = &mut self.config.catalog;
            let count = catalog.rows.len()
                + catalog.experience.len()
                + catalog.boxes.len()
                + catalog.domain_state.observations.len();
            catalog.prune(now());
            if count
                != catalog.rows.len()
                    + catalog.experience.len()
                    + catalog.boxes.len()
                    + catalog.domain_state.observations.len()
            {
                self.domains = Default::default();
                self.catalog_revision += 1;
                self.dirty = true;
            }
        }
        self.own.retain(|_, t| at.duration_since(*t).as_secs() < 30);
        self.protector.tick(at);
        self.checks.prune(at);
        self.alerts.prune(at);
        self.syn
            .retain(|_, t| at.saturating_duration_since(t.start) < Duration::from_secs(30));
        self.partials
            .retain(|_, part| at.saturating_duration_since(part.at) < Duration::from_secs(5));
        self.failed
            .retain(|_, t| at.saturating_duration_since(t.last).as_secs() < 90);
        self.voice_tick(at);
        let lost: Vec<_> = self
            .flows
            .extract_if(|_, f| at.duration_since(f.start) > Duration::from_secs(5))
            .map(|(_, f)| f)
            .collect();
        for mut f in lost {
            if f.http.as_ref().is_some_and(|response| response.gap()) {
                self.observe(&f, at, "incomplete");
                continue;
            }
            self.stats
                .client_tls
                .promote(&mut f, ClientTlsLevel::Recheck, "recheck-only");
            // Только уже истёкший запрос TLS без данных от сервера.
            if f.target.transport == 6 && f.http.is_none() && !f.received_payload {
                f.signal = Some(BoxSignal::Silent);
            }
            self.observe(&f, at, "timeout");
            self.stats.timeouts += 1;
            self.reject(&f, at)
        }
        self.stats.active = self.flows.len();
    }
    fn confirm(&mut self, mut f: Flow, at: Instant, evidence: Evidence) {
        if f.generation != self.generation || f.target.network != self.network {
            return;
        }
        self.stats
            .client_tls
            .promote(&mut f, ClientTlsLevel::ServerHello, "handshake-progress");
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
        if f.group_plan.is_some() {
            self.stats.group_replies += 1;
        }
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
        // Для цели без имени ServerHello не доказывает получение Finished.
        // Поздний ответ остаётся виден в истории и сохраняет более новое решение.
        if f.address_only
            || f.superseded
            || self
                .failed
                .get(&f.target)
                .is_some_and(|s| s.last_flow > f.id)
        {
            return;
        }
        for other in self.flows.values_mut() {
            if other.id < f.id && other.target == f.target {
                other.superseded = true;
            }
        }
        let trial = self.failed.remove(&f.target);
        let signal = trial.as_ref().and_then(|trial| trial.signal);
        let measured_pair = f.recipe != Recipe::Direct
            && !f.target.prefix
            && trial
                .as_ref()
                .and_then(|s| s.direct_reset)
                .and_then(|reset| f.start.checked_duration_since(reset))
                .is_some_and(|age| age < Duration::from_secs(30));
        let mut fingerprint = trial.map(|trial| trial.fingerprint).unwrap_or_default();
        if f.resource.is_some()
            && let Some(measured) = self.samples.confirmed(&f, at)
        {
            fingerprint.merge_observed(&boxes::Fingerprint {
                method: boxes::FINGERPRINT_METHOD,
                signals: vec![measured],
            });
        }
        self.checks.cancel(&f.target);
        let wall = now();
        // После восьми свежих подтверждений объединяем уведомления панели.
        // Сам снимок содержит все ответы, в том числе при немедленном выходе.
        let counters_only = f.warm
            && fingerprint.signals.is_empty()
            && !self
                .config
                .catalog
                .rows
                .iter()
                .any(|b| b.target == f.target && b.report.recheck_since.is_some())
            && self.config.catalog.experience.iter().any(|entry| {
                entry.target == f.target
                    && entry.recipe == f.recipe
                    && entry.successes >= 8
                    && wall.saturating_sub(entry.success_at) < 60
                    && !entry.suspended(wall)
            });
        let row = Binding {
            target: f.target,
            recipe: f.recipe,
            report: BindingReport {
                signal,
                ..Default::default()
            },
            evidence,
            at: wall,
            ms,
        };
        if counters_only {
            self.config.catalog.repeat_success(row, f.attempt);
            self.pending_counters.get_or_insert(at);
        } else {
            self.pending_counters = None;
            self.catalog_revision += 1;
            self.config
                .catalog
                .save_observed(row, f.attempt, &fingerprint);
            if measured_pair {
                let catalog = &mut self.config.catalog;
                catalog.domain_state.confirmed(&catalog.rows[0]);
            }
        }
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
        let mut k = Key {
            local,
            peer,
            transport: v.protocol,
            interface,
            client_cid: [0; 21],
        };
        if v.protocol == 6 && self.own.contains_key(&(local.port(), peer)) {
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
                || (data.first().is_some_and(|b| *b < 192) && self.media.contains_key(&k)))
        {
            self.voice(k, p, data, out, at, io);
            return None;
        }
        if v.protocol == 17 {
            if !quic::r2o_quic_is_initial(data) {
                return None;
            }
            k.client_cid = client_cid(data, out)?;
        }
        if !out {
            if let Some(t) = tcp.as_ref().filter(|t| t.flags & 0x16 == 0x12) {
                if let Some(opening) = self.syn.get_mut(&k)
                    && !opening.connected
                    && opening.ack == t.acknowledgment
                    && at.saturating_duration_since(opening.start) < Duration::from_secs(30)
                {
                    opening.connected = true;
                    opening.reference_ttl = Some(v.hop_limit);
                    self.stats.connected += 1;
                }
                return None;
            }
            let Some(f) = self.flows.get_mut(&k) else {
                if let Some(t) = tcp.filter(|t| t.flags & 0x16 == 0x10) {
                    self.later_hello(&k, t.sequence, t.acknowledgment, data, at);
                }
                return None;
            };
            if at.duration_since(f.start) > Duration::from_secs(5) {
                return None;
            }
            let evidence = if let Some(t) = tcp {
                if t.flags & 4 != 0 {
                    if t.sequence == f.next && (t.flags & 0x10 == 0 || t.acknowledgment == f.end) {
                        let mut f = self.flows.remove(&k)?;
                        self.stats.client_tls.promote(
                            &mut f,
                            ClientTlsLevel::Recheck,
                            "recheck-only",
                        );
                        f.signal = Some(BoxSignal::Rst {
                            ttl: v.hop_limit,
                            tos: v.traffic_class,
                            ipid: v.ip_id,
                        });
                        self.observe(&f, at, "reset");
                        self.reject(&f, at);
                    }
                    return None;
                }
                if t.flags & 0x12 != 0x10
                    || (t.acknowledgment.wrapping_sub(f.end) as i32) < 0
                    || f.http.is_none() && t.sequence != f.next
                {
                    return None;
                }
                let closed = if let Some(http) = &mut f.http {
                    match http.feed(&mut f.next, t.sequence, data, t.flags & 1 != 0) {
                        Ok(Some(fin)) => fin,
                        Ok(None) => return None,
                        Err(()) => {
                            let f = self.flows.remove(&k)?;
                            self.observe(&f, at, "incomplete");
                            return None;
                        }
                    }
                } else {
                    false
                };
                f.received_payload |= !data.is_empty();
                if !f.acked {
                    f.acked = true;
                    self.stats
                        .client_tls
                        .promote(f, ClientTlsLevel::Ack, "transport-only");
                    self.stats.ack += 1
                }
                if f.http.is_none()
                    && t.acknowledgment == f.end
                    && matches!(data, [21, 3, 1..=3, 0, 2, 2, 1..=255])
                {
                    let f = self.flows.remove(&k)?;
                    self.client_alert(k, f, at);
                    return None;
                }
                if let Some(response) = &f.http {
                    let http = &response.parser;
                    let stage = if http.is_invalid() || http.is_halted() {
                        "invalid"
                    } else if http.is_complete() && !(200..400).contains(&http.status()) {
                        "http_error"
                    } else if !http.is_complete() && closed {
                        "closed"
                    } else if !http.is_complete() {
                        return None;
                    } else {
                        "application"
                    };
                    if stage != "application" {
                        let f = self.flows.remove(&k)?;
                        if stage == "closed" && !f.superseded {
                            self.samples.partial(&f, at);
                        }
                        self.observe(&f, at, stage);
                        return None;
                    }
                    Evidence::Application
                } else {
                    let reply = tls::parse(data);
                    if reply.record_type == 23 && reply.record_end.is_some() {
                        self.stats.client_tls.promote(
                            f,
                            ClientTlsLevel::EncryptedRecord,
                            "encrypted-content-unknown",
                        );
                    }
                    if !reply.is_server_hello || reply.record_end.is_none() || data.len() < 47 {
                        if t.flags & 1 != 0 {
                            let f = self.flows.remove(&k)?;
                            self.observe(&f, at, "closed");
                            self.reject(&f, at);
                        }
                        return None;
                    }
                    Evidence::Protocol
                }
            } else {
                let (version, id) = f.quic.as_ref()?;
                if !quic::r2o_quic_donor_response_matches(*version, id, data) {
                    return None;
                }
                Evidence::Protocol
            };
            let f = self.flows.remove(&k)?;
            self.confirm(f, at, evidence);
            return None;
        }
        if let Some(t) = &tcp {
            if t.flags & 4 != 0 {
                // Прерывание со стороны клиента не даёт оснований штрафовать план.
                if self.flows.get(&k).is_some_and(|f| f.end == t.sequence)
                    && let Some(f) = self.flows.remove(&k)
                {
                    self.observe(&f, at, "cancelled");
                }
                return None;
            }
            if t.flags & 2 != 0 {
                self.alerts.forget(&k);
                if t.flags & 0x14 == 0 && self.syn.len() < MAX_FLOWS {
                    let ack = t.sequence.wrapping_add(1);
                    if self
                        .syn
                        .get(&k)
                        .is_some_and(|s| s.ack == ack && !s.connected)
                    {
                        self.stats.retries += 1;
                        return None;
                    }
                    // Ищем адрес заранее, пропуская SYN без задержки.
                    // Используем подсказку только после полной сверки контекста клиента.
                    let hint = self
                        .config
                        .catalog
                        .rows
                        .iter()
                        .find(|row| {
                            row.target.endpoint == peer
                                && row.target.network == self.network
                                && row.target.interface == interface
                                && row.target.transport == 6
                        })
                        .map(|row| (row.clone(), self.catalog_revision));
                    self.syn.insert(
                        k,
                        Opening {
                            reference_ttl: None,
                            ack,
                            start: at,
                            connected: false,
                            hint,
                        },
                    );
                }
                // WATCH и ACTIVE читают разные очереди. Запоздалый SYN того же
                // соединения не должен удалить уже полученный ClientHello.
                if self
                    .flows
                    .get(&k)
                    .is_some_and(|f| f.first_seq != t.sequence.wrapping_add(1))
                {
                    self.flows.remove(&k);
                }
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
        let mut address_only = false;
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
                let request_id = self.samples.request_id(data);
                if let Some(prev) = self.flows.get(&k)
                    && let Some(reply) = &prev.http
                    && prev.first_seq == input.seq
                    && reply.request == request_id
                    && (reply.origin == next || prev.next == next)
                {
                    self.stats.retries += 1;
                    return None;
                }
                http = Some(Box::new(http::Exchange::new(
                    data.starts_with(b"HEAD "),
                    request_id,
                    next,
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
                self.alerts.forget(&k);
                if peer.port() == 443
                    && hello.sni_range.is_none()
                    && valid_no_sni_client_hello(data)
                {
                    address_only = true;
                    Target::address(
                        &self.network,
                        interface,
                        peer,
                        if hello.is_tls13 {
                            SHAPE_MODERN
                        } else {
                            SHAPE_LEGACY
                        },
                        profile,
                    )
                } else {
                    let range = match hello.record_end {
                        Some(end) => tls::complete_sni(&data[..end])?,
                        None if hello.extensions_truncated => {
                            // Нужны корректный префикс ClientHello по правилам R2O и полный SNI.
                            // Засчитываем только ACK от сервера за всю запись.
                            expected = tls::ClientHelloRecordSplit::at_prefix(data)?.end;
                            hello.sni_range?
                        }
                        None => return None,
                    };
                    // Для сигнального канала RTC сверяем и имя, и порт по правилам R2O.
                    // Остальные службы TLS на этих портах пропускаем без изменений.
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
            }
        } else {
            let id = quic::r2o_quic_initial_flight_id_structural(data)?;
            let (host, assembled) = if let Some(host) = quic::initial_client_hello_sni(data) {
                self.partials.remove(&k);
                (host, false)
            } else {
                let mut part = self
                    .partials
                    .remove(&k)
                    .filter(|v| {
                        v.id == id && at.saturating_duration_since(v.at) < Duration::from_secs(5)
                    })
                    .unwrap_or_else(|| PartialQuic {
                        at,
                        id: id.clone(),
                        assembly: Box::default(),
                    });
                let host = part.assembly.feed(data)?;
                if !part.assembly.complete() {
                    if self.partials.len() < 32 {
                        self.partials.insert(k, part);
                    }
                    return None;
                }
                (host?, true)
            };
            qid = Some(id);
            let mut t = Target::new(&self.network, interface, peer, &host, SHAPE_QUIC, 0)?;
            t.prefix = assembled;
            if assembled {
                self.stats.reassembled += 1;
            }
            t
        };
        if self
            .diagnostic_hosts
            .upgrade()
            .is_some_and(|hosts| hosts.contains(&target.host))
        {
            return None;
        }
        if target.transport == 17 || target.endpoint.port() == 443 {
            self.protector
                .learn(&self.config, &target.host, peer.is_ipv6(), at);
        }
        let end = input.seq.wrapping_add(expected as u32);
        // Для повтора и первой отправки сервер возвращает общий ACK и ответ.
        // Сохраняем план и срок ожидания, даже если параллельные потоки
        // успели изменить порядок кандидатов.
        let prior = self.flows.remove(&k).filter(|old| {
            old.target == target
                && old.address_only == address_only
                && old.first_seq == input.seq
                && old.end == end
                && old.next == next
                && old.quic == qid
                && old.http.is_none()
        });
        let choices = if address_only {
            Some(vec![Recipe::Direct])
        } else {
            prior.as_ref().map(|old| vec![old.recipe])
        };
        let timestamp = now();
        let reference_ttl = self
            .syn
            .get(&k)
            .filter(|s| s.ack == input.seq)
            .and_then(|s| s.reference_ttl);
        let cached = if address_only {
            self.syn.remove(&k);
            None
        } else if let Some(opening) = self.syn.remove(&k)
            && opening.ack == input.seq
            && let Some((row, revision)) = opening.hint
            && revision == self.catalog_revision
            && self.config.catalog.usable(&row, &target, timestamp)
        {
            self.stats.early += 1;
            Some(row.recipe)
        } else {
            self.config.catalog.exact(&target, timestamp)
        };
        let group = if address_only || cached.is_some() || prior.is_some() {
            None
        } else {
            self.config
                .catalog
                .group_candidate(&target, timestamp)
                .map(|(r, id)| (r, id.to_owned()))
        };
        let candidate = if address_only || prior.is_some() {
            None
        } else {
            cached
                .or_else(|| group.as_ref().map(|(r, _)| *r))
                .or_else(|| {
                    self.config
                        .catalog
                        .family_candidate(&target, timestamp, &mut self.domains)
                })
        };
        let step = self.failed.get(&target).map_or(0, |f| f.attempt);
        let choices = choices.unwrap_or_else(|| {
            let mut list = candidates(&target, candidate, 0);
            list.retain(|r| !self.config.catalog.paused(&target, *r, timestamp));
            let tried = if let Some(state) = self.failed.get_mut(&target) {
                if list.iter().all(|r| r.bit() & state.tried != 0) {
                    state.tried = 0;
                }
                state.tried
            } else {
                0
            };
            let before = list.first().copied();
            self.config
                .catalog
                .rank(&target, timestamp, &mut list, tried, cached);
            if self.checks.prefer_direct(&target, at)
                && tried & Recipe::Direct.bit() == 0
                && !self
                    .config
                    .catalog
                    .paused(&target, Recipe::Direct, timestamp)
                && let Some(i) = list.iter().position(|v| *v == Recipe::Direct)
            {
                list[..=i].rotate_right(1);
            }
            if tried != 0 {
                self.stats.fallbacks += 1;
            }
            if list.first().copied() != before {
                self.stats.ranked += 1;
            }
            list
        });
        let mut chosen = Recipe::Direct;
        for recipe in choices {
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
        if let Some(mut old) = prior {
            if old.recipe != chosen {
                return None;
            }
            self.stats.retries += 1;
            old.repeated |= old.target.transport == 6 && !old.acked;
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
        let group_plan = group.and_then(|(r, id)| (r == chosen).then_some(id));
        if group_plan.is_some() {
            self.stats.group_trials += 1;
        } else if !warm && Some(chosen) == candidate {
            self.stats.family_trials += 1;
        }
        self.next_id = self.next_id.wrapping_add(1);
        if target.is_rtc() {
            self.latest_rtc = self.next_id;
            self.stats.rtc_port = Some(target.endpoint.port());
            self.stats.rtc_hello += 1;
            self.stats.rtc_stage = 1;
            // Сигнальный сокет стрима может открыться во время разговора.
            if !matches!(self.stats.voice_stage, 1..=3) {
                self.stats.voice_stage = 0;
                self.stats.voice_ms = None;
            }
        }
        let mut f = Flow {
            group_plan,
            resource: if http.is_some() {
                self.samples.resource(data)
            } else {
                None
            },
            reference_ttl,
            repeated: false,
            received_payload: false,
            signal: None,
            id: self.next_id,
            catalog_revision: self.catalog_revision,
            level: None,
            superseded: false,
            address_only,
            attempt: step.saturating_add(1),
            target,
            recipe: chosen,
            warm,
            start: at,
            acked: false,
            first_seq: input.seq,
            end,
            next,
            http,
            quic: qid,
            generation: self.generation,
        };
        self.stats
            .client_tls
            .promote(&mut f, ClientTlsLevel::Applied, "execution-only");
        self.flows.insert(k, f);
        Some(true)
    }
}

// Только для разобранного UDP с фиксированным заголовком IPv4 или IPv6.
// Перед отправкой Sender пересчитывает контрольные суммы IP и UDP.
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
