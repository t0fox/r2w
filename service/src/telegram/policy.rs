//! Адаптация RouterPolicy и WssFeedback из r2o-telegram/src/upstream.rs.
//! Прозрачная маршрутизация Linux не участвует в локальном режиме SOCKS5.
mod telemetry;

use super::cf_h2;
use super::response::MtprotoResponseObserver;
use engine::TelegramActivity;
use futures_util::{StreamExt, stream::FuturesUnordered};
use std::{
    collections::{HashMap, VecDeque},
    future::Future,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};
use telemetry::{Connection, Counters};
use tg_ws_proxy_rs::{
    config::Config,
    crypto::{AesCtr256, ProtoTag},
    router::{
        BridgeEnd, InterceptedRoute, RouteRequest, RouterPolicy, RouterUpstream, TcpObserver,
        WsObserver,
    },
    ws_client::{self, WsConnectResult},
};
use tokio::{
    net::TcpStream,
    sync::Notify,
    time::{Instant, sleep_until, timeout},
};

type Task<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
const FIRST_RESPONSE_TIMEOUT: Duration = Duration::from_secs(10);
const MEDIA_RESPONSE_TIMEOUT: Duration = Duration::from_secs(20);
const RETRY: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Edge {
    path: Transport,
    dc: u32,
    media: bool,
    name: String,
    endpoint: SocketAddr,
}

#[derive(Default, Debug)]
pub(crate) struct Activity {
    stats: Mutex<Counters>,
    failed: Mutex<HashMap<Edge, Instant>>,
    preferred: Mutex<HashMap<(Transport, u32, bool), String>>,
    offsets: Mutex<HashMap<(u32, bool), usize>>,
    limited: Mutex<HashMap<String, (u8, Instant)>>,
    probes: Mutex<HashMap<SocketAddr, (u8, bool, &'static str)>>,
}

impl Activity {
    fn limited(&self, zone: &str) -> bool {
        self.limited
            .lock()
            .unwrap()
            .get(zone)
            .is_some_and(|(_, until)| *until > Instant::now())
    }

    // Как в cf_domain_pool R2O, HTTP 429 относится ко всей зоне, включая WebSocket.
    fn rate_limit(&self, zone: &str) {
        let now = Instant::now();
        let mut limits = self.limited.lock().unwrap();
        limits.retain(|_, (_, until)| {
            now.saturating_duration_since(*until) < Duration::from_secs(86400)
        });
        let (failures, until) = limits.entry(zone.into()).or_insert((0, now));
        *until = now + Duration::from_secs((45u64 << (*failures).min(3)).min(300));
        *failures = failures.saturating_add(1);
    }

    fn available(&self, edge: &Edge) -> bool {
        self.failed
            .lock()
            .unwrap()
            .get(edge)
            .is_none_or(|until| *until <= Instant::now())
    }
    fn pause(&self, edge: &Edge) {
        let now = Instant::now();
        let mut failed = self.failed.lock().unwrap();
        failed.retain(|_, until| *until > now);
        if failed.len() < 128 {
            failed.insert(edge.clone(), now + RETRY);
        }
    }
    fn dial_failure(&self, path: Transport, dc: u32, media: bool, reason: &str) {
        let stats = &mut self.stats.lock().unwrap().current;
        stats.dial_failures += 1;
        let kind = if media {
            "медиа"
        } else {
            "сообщения"
        };
        stats.last_dial_error = format!("{} · DC{dc} · {kind} · {reason}", path.label());
    }
    fn failure(&self, edge: &Edge, reason: &str, stalled: bool) {
        self.pause(edge);
        let mut counters = self.stats.lock().unwrap();
        counters.failure(edge.path);
        let stats = &mut counters.current;
        stats.failures += 1;
        stats.stalls += u64::from(stalled);
        let kind = if edge.media {
            "медиа"
        } else {
            "сообщения"
        };
        stats.last_error = format!("{} · DC{} · {kind} · {reason}", edge.path.label(), edge.dc);
    }
    fn selected(&self, peer: SocketAddr, path: Transport) {
        if let Some((_, _, via)) = self.probes.lock().unwrap().get_mut(&peer) {
            *via = path.label();
        }
    }
    pub(crate) fn probe<'a>(
        &'a self,
        peer: SocketAddr,
        dc: u8,
        media: bool,
        via: &'a mut String,
    ) -> Probe<'a> {
        self.probes.lock().unwrap().insert(peer, (dc, media, ""));
        Probe(self, peer, via)
    }
}

pub(crate) struct Probe<'a>(&'a Activity, SocketAddr, &'a mut String);
impl Drop for Probe<'_> {
    fn drop(&mut self) {
        if let Some((_, _, path)) = self.0.probes.lock().unwrap().remove(&self.1) {
            *self.2 = path.into();
        }
    }
}

#[derive(Default)]
struct Pending {
    client: Option<Arc<Connection>>,
    first_sent: Option<Instant>,
    observer: Option<MtprotoResponseObserver>,
    since: Option<Instant>,
    confirmed: bool,
    active: bool,
}

pub(super) struct Session {
    id: u64,
    activity: Arc<Activity>,
    edge: Edge,
    diagnostic: bool,
    pending: Mutex<Pending>,
    request: Notify,
}
impl Session {
    #[cfg(test)]
    fn new(activity: Arc<Activity>, edge: Edge, diagnostic: bool) -> Self {
        let client = (!diagnostic).then(|| Connection::begin(&activity, edge.dc, edge.media));
        Self::for_client(activity, edge, client.as_ref())
    }

    fn for_client(activity: Arc<Activity>, edge: Edge, client: Option<&Arc<Connection>>) -> Self {
        Self {
            id: client.map_or(0, |c| c.id),
            activity,
            edge,
            diagnostic: client.is_none(),
            pending: Mutex::new(Pending {
                client: client.cloned(),
                ..Default::default()
            }),
            request: Notify::new(),
        }
    }
    fn activate(&self, observer: Option<MtprotoResponseObserver>) {
        let mut p = self.pending.lock().unwrap();
        if p.client.is_none() || p.active {
            return;
        }
        p.active = true;
        p.observer = observer;
        let mut counters = self.activity.stats.lock().unwrap();
        counters.connected(self.id, &self.edge);
        let stats = &mut counters.current;
        stats.active += 1;
        stats.media += usize::from(self.edge.media);
        *self.edge.path.count(stats) += 1;
        stats.dc203 += usize::from(self.edge.dc == 203);
    }
    fn confirm(&self, p: &mut Pending, ttfb: Duration) {
        if let Some(client) = &p.client {
            p.confirmed = true;
            let elapsed = client.started.elapsed();
            self.activity
                .stats
                .lock()
                .unwrap()
                .response(self.id, &self.edge, ttfb, elapsed);
        }
    }
    pub(super) fn media_confirmed(&self, ttfb: Duration) {
        let mut p = self.pending.lock().unwrap();
        if p.active && !p.confirmed {
            self.confirm(&mut p, ttfb);
        }
    }
    fn close(&self) {
        let mut p = self.pending.lock().unwrap();
        if !p.active {
            return;
        }
        p.active = false;
        // Последняя ссылка на сеанс освобождается после снятия блокировки счётчиков.
        let _client = p.client.take();
        let stats = &mut self.activity.stats.lock().unwrap().current;
        stats.active -= 1;
        stats.media -= usize::from(self.edge.media);
        *self.edge.path.count(stats) -= 1;
        stats.dc203 -= usize::from(self.edge.dc == 203);
        stats.confirmed -= usize::from(p.confirmed);
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        self.close();
    }
}

impl WsObserver for Session {
    fn start(&self, proto: ProtoTag, cipher: Option<AesCtr256>) {
        self.activate(Some(MtprotoResponseObserver::with_cipher(cipher, proto)));
    }
    fn upload(&self, bytes: usize) {
        let mut p = self.pending.lock().unwrap();
        if !p.active || bytes == 0 {
            return;
        }
        self.activity
            .stats
            .lock()
            .unwrap()
            .traffic(self.id, bytes, 0);
        if p.since.is_none() && (!p.confirmed || self.edge.media) {
            let now = Instant::now();
            p.first_sent.get_or_insert(now);
            p.since = Some(now);
            self.request.notify_one();
        }
    }
    fn download(&self, payload: &[u8]) {
        let mut p = self.pending.lock().unwrap();
        if !p.active || payload.is_empty() {
            return;
        }
        self.activity
            .stats
            .lock()
            .unwrap()
            .traffic(self.id, 0, payload.len());
        let Some(observer) = &mut p.observer else {
            return;
        };
        let Ok(complete) = observer.observe(payload) else {
            p.observer = None;
            return;
        };
        let partial = observer.packet_pending();
        let Some(first) = p.first_sent else { return };
        if complete && !p.confirmed {
            self.confirm(&mut p, first.elapsed());
            self.activity.failed.lock().unwrap().remove(&self.edge);
            if matches!(self.edge.path, Transport::Worker | Transport::Proxy) {
                self.activity.preferred.lock().unwrap().insert(
                    (self.edge.path, self.edge.dc, self.edge.media),
                    self.edge.name.clone(),
                );
            }
            if !self.edge.media {
                p.observer = None;
            }
        }
        if p.confirmed && (!self.edge.media || complete && !partial) {
            p.since = None;
        } else if (partial || p.since.is_some()) && p.since.replace(Instant::now()).is_none() {
            self.request.notify_one();
        }
    }
    fn client_write_resumed(&self) {
        if let Some(last) = &mut self.pending.lock().unwrap().since {
            *last = Instant::now();
        }
    }
    fn finished(&self, reason: BridgeEnd) {
        if self.diagnostic {
            return;
        }
        let p = self.pending.lock().unwrap();
        if !p.active {
            return;
        }
        let message = match reason {
            BridgeEnd::Stalled if p.confirmed => Some("остановилась передача медиа"),
            BridgeEnd::Stalled => Some("нет первого ответа MTProto"),
            BridgeEnd::UpstreamClosed if p.since.is_some() => Some("WSS закрыт до полного ответа"),
            BridgeEnd::UpstreamReadError => Some("ошибка чтения WSS"),
            BridgeEnd::UpstreamSendError => Some("ошибка отправки WSS"),
            _ => None,
        };
        drop(p);
        if let Some(msg) = message {
            self.activity
                .failure(&self.edge, msg, reason == BridgeEnd::Stalled);
        }
        self.close();
    }
    fn wait_for_stall(&self) -> Task<'_, ()> {
        Box::pin(async move {
            loop {
                let deadline = {
                    let p = self.pending.lock().unwrap();
                    p.since.map(|last| {
                        last + if p.confirmed {
                            MEDIA_RESPONSE_TIMEOUT
                        } else {
                            FIRST_RESPONSE_TIMEOUT
                        }
                    })
                };
                match deadline {
                    Some(end) if end <= Instant::now() => return,
                    Some(end) => sleep_until(end).await,
                    None => self.request.notified().await,
                }
            }
        })
    }
}

impl TcpObserver for Session {
    fn connected(&self) {
        self.activate(None);
    }
    fn failed(&self, timed_out: bool) {
        if !self.diagnostic {
            self.activity.failure(
                &self.edge,
                if timed_out {
                    "тайм-аут TCP"
                } else {
                    "ошибка TCP"
                },
                false,
            );
        }
    }
    fn upload(&self, bytes: usize) {
        if !self.diagnostic {
            self.activity
                .stats
                .lock()
                .unwrap()
                .traffic(self.id, bytes, 0);
        }
    }
    fn download(&self, bytes: usize) {
        // TCP сообщает только число байтов. Для подтверждения MTProto этого недостаточно.
        if !self.diagnostic {
            self.activity
                .stats
                .lock()
                .unwrap()
                .traffic(self.id, 0, bytes);
        }
    }
}

// Встроенный список R2O 7481507, r2o-telegram/src/default_domains.rs, AGPL-3.0-only.
static FALLBACK_ENCODED: &[&str] = &[
    "virkgj.com",
    "vmmzovy.com",
    "mkuosckvso.com",
    "zaewayzmplad.com",
    "twdmbzcm.com",
    "awzwsldi.com",
    "clngqrflngqin.com",
    "tjacxbqtj.com",
    "bxaxtxmrw.com",
    "dmohrsgmohcrwb.com",
    "vwbmtmoi.com",
    "khgrre.com",
    "ulihssf.com",
    "tmhqsdqmfpmk.com",
    "xwuwoqbm.com",
    "orgcnunpj.com",
    "zhkuldz.com",
    "zypoljnslxa.com",
    "efabnxaowuzs.com",
    "zaftuzsftqdq.com",
];

// Очередь и ограничение параллелизма из r2o-telegram/src/ws_client.rs.
type CandidateFuture<'a, T, E> = Pin<Box<dyn Future<Output = (String, Result<T, E>)> + Send + 'a>>;

fn queue_ws_candidate<'a, T, E, F, Fut>(
    domain: String,
    pending: &mut FuturesUnordered<CandidateFuture<'a, T, E>>,
    connect: &F,
) where
    T: Send + 'a,
    E: Send + 'a,
    F: Fn(String) -> Fut + Clone + Send + 'a,
    Fut: Future<Output = Result<T, E>> + Send + 'a,
{
    let result_domain = domain.clone();
    let future = connect.clone()(domain);
    pending.push(Box::pin(async move { (result_domain, future.await) }));
}

pub(crate) async fn race_ws_candidates<'a, T, E, F, Fut>(
    domains: Vec<String>,
    hedge_delay: impl Into<Option<Duration>>,
    connect: F,
    should_stop: impl Fn(&[(String, E)]) -> bool + Send,
) -> (Option<(String, T)>, Vec<(String, E)>)
where
    T: Send + 'a,
    E: Send + 'a,
    F: Fn(String) -> Fut + Clone + Send + 'a,
    Fut: Future<Output = Result<T, E>> + Send + 'a,
{
    let mut remaining = VecDeque::from(domains);
    let mut pending = FuturesUnordered::new();
    if let Some(domain) = remaining.pop_front() {
        queue_ws_candidate(domain, &mut pending, &connect);
    }

    let hedge_delay = hedge_delay.into();
    let delay = tokio::time::sleep(hedge_delay.unwrap_or_default());
    tokio::pin!(delay);
    let mut hedge_started = false;
    let mut failures = Vec::new();

    while !pending.is_empty() || !remaining.is_empty() {
        if pending.is_empty() {
            if let Some(domain) = remaining.pop_front() {
                queue_ws_candidate(domain, &mut pending, &connect);
            }
            continue;
        }

        tokio::select! {
            outcome = pending.next() => {
                if let Some((domain, result)) = outcome {
                    match result {
                        Ok(value) => return (Some((domain, value)), failures),
                        Err(error) => {
                            failures.push((domain, error));
                            if should_stop(&failures) {
                                return (None, failures);
                            }
                        }
                    }
                    if let Some(domain) = remaining.pop_front() {
                        queue_ws_candidate(domain, &mut pending, &connect);
                    }
                }
            }
            _ = &mut delay, if hedge_delay.is_some() && !hedge_started && pending.len() < 2 && !remaining.is_empty() => {
                hedge_started = true;
                if let Some(domain) = remaining.pop_front() {
                    queue_ws_candidate(domain, &mut pending, &connect);
                }
            }
        }
    }

    (None, failures)
}

const DIRECT_WS_HEDGE_DELAY: Duration = Duration::from_millis(125);
static DIRECT_WS_DIALS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(8);
const CF_EDGE_HEDGE_DELAY: Duration = Duration::from_millis(125);

#[derive(Debug)]
pub(crate) struct Policy {
    pub activity: Arc<Activity>,
    media_pool: cf_h2::Pool,
    direct: HashMap<u32, String>,
    domains: Vec<String>,
    routes: super::Routes,
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
enum Transport {
    Worker,
    MediaH2,
    Proxy,
    Direct,
    Tcp,
}

impl Transport {
    fn label(self) -> &'static str {
        match self {
            Self::Worker => "CFWorker",
            Self::MediaH2 => "HTTP/2",
            Self::Proxy => "CFProxy",
            Self::Direct => "Прямой WSS",
            Self::Tcp => "Прямой TCP",
        }
    }
    fn count(self, stats: &mut TelegramActivity) -> &mut usize {
        match self {
            Self::Worker => &mut stats.cf_worker,
            Self::MediaH2 => &mut stats.cf_h2,
            Self::Proxy => &mut stats.cf_proxy,
            Self::Direct => &mut stats.direct_wss,
            Self::Tcp => &mut stats.tcp,
        }
    }
}

impl Policy {
    pub fn new(cfg: &Config, routes: &super::Routes) -> Self {
        Self {
            activity: Arc::default(),
            media_pool: cf_h2::Pool::default(),
            direct: cfg.dc_redirects(),
            domains: if routes.cf {
                FALLBACK_ENCODED
                    .iter()
                    .filter_map(|s| tg_ws_proxy_rs::default_domains::deobfuscate(s))
                    .collect()
            } else {
                vec![]
            },
            routes: routes.clone(),
        }
    }

    // В обычном режиме R2O прямой WSS выключен. Прямой TCP разрешён только
    // после исчерпания очереди и только если пользователь оставил этот резерв.
    fn order(&self, dc: u32, media: bool) -> impl Iterator<Item = Transport> {
        [
            (self.routes.cf && !self.routes.workers.hosts().is_empty())
                .then_some(Transport::Worker),
            (self.routes.cf && !self.domains.is_empty() && media && (1..=5).contains(&dc))
                .then_some(Transport::MediaH2),
            (self.routes.cf && !self.domains.is_empty()).then_some(Transport::Proxy),
            (!self.routes.cf).then_some(Transport::Direct),
            (!self.routes.no_tcp).then_some(Transport::Tcp),
        ]
        .into_iter()
        .flatten()
    }

    fn hosts(&self, path: Transport, dc: u32, media: bool) -> Vec<String> {
        match path {
            Transport::Worker => self.routes.workers.hosts().to_vec(),
            Transport::Proxy => cf_ws_domains(dc, &self.domains, media),
            Transport::Direct => ws_client::ws_domains(dc, media),
            Transport::MediaH2 => self.domains.clone(),
            Transport::Tcp => vec![],
        }
    }

    pub fn names(&self, dc: u32, media: bool) -> Vec<String> {
        self.order(dc, media)
            .flat_map(|path| self.hosts(path, dc, media))
            .collect()
    }

    async fn attempt(
        &self,
        edge: Edge,
        client: Option<&Arc<Connection>>,
    ) -> Result<RouterUpstream, bool> {
        if client.is_some() && !self.activity.available(&edge) {
            return Err(false);
        }
        let _slot = DIRECT_WS_DIALS.acquire().await.map_err(|_| true)?;
        if client.is_some() && !self.activity.available(&edge) {
            return Err(false);
        }
        let limit = Duration::from_secs(2);
        let dial = timeout(limit, async {
            if edge.path == Transport::Worker {
                // Проверяем TLS и используем тот же публичный адрес, который проверили после DNS.
                let Some(dst) = crate::tg_check::dc_address(edge.dc, edge.media)
                    .or_else(|| crate::tg_check::dc_address(edge.dc, false))
                else {
                    return WsConnectResult::Failed("Неизвестный DC".into());
                };
                let options = ws_client::CfDialOpts {
                    cf_ips: &[edge.endpoint.ip()],
                    disable_tls: false,
                    fail_cooldown: Duration::ZERO,
                };
                ws_client::connect_cf_worker_ws_for_dc_with_outbound_opts(
                    &edge.name,
                    &dst.to_string(),
                    edge.dc,
                    edge.media,
                    false,
                    limit,
                    &tg_ws_proxy_rs::outbound::OutboundConnector::direct(),
                    options,
                )
                .await
                .map_or_else(
                    || WsConnectResult::Failed("CFWorker".into()),
                    WsConnectResult::Connected,
                )
            } else {
                ws_client::connect_ws(&edge.endpoint.ip().to_string(), &edge.name, false, limit)
                    .await
            }
        })
        .await
        .unwrap_or(WsConnectResult::TimedOut);
        if let WsConnectResult::Connected(stream) = dial {
            return Ok(RouterUpstream::Ws {
                stream,
                packet_framing: edge.path != Transport::Worker,
                observer: Arc::new(Session::for_client(self.activity.clone(), edge, client)),
            });
        }
        if client.is_some() {
            let reason = match dial {
                WsConnectResult::Redirect(_) => "перенаправление WSS",
                WsConnectResult::TimedOut => "тайм-аут WSS",
                WsConnectResult::ConnectTimedOut(_) => "тайм-аут TCP",
                _ => "ошибка соединения WSS",
            };
            self.activity.pause(&edge);
            self.activity
                .dial_failure(edge.path, edge.dc, edge.media, reason);
        }
        Err(matches!(dial, WsConnectResult::ConnectTimedOut(_)))
    }

    async fn cloud_host(
        &self,
        path: Transport,
        dc: u32,
        media: bool,
        name: String,
        client: Option<&Arc<Connection>>,
    ) -> Result<RouterUpstream, ()> {
        let mut candidates = Vec::new();
        if let Ok(Ok(addrs)) = timeout(
            Duration::from_millis(800),
            tokio::net::lookup_host((name.as_str(), 443)),
        )
        .await
        {
            for addr in addrs.filter(|a| engine::public_endpoint(a.ip())) {
                let key = addr.to_string();
                if !candidates.contains(&key) {
                    candidates.push(key);
                }
                if candidates.len() == 4 {
                    break;
                }
            }
        }
        if candidates.is_empty() {
            if client.is_some() {
                self.activity
                    .dial_failure(path, dc, media, "DNS не вернул публичный адрес");
            }
            return Err(());
        }
        let (winner, _) = race_ws_candidates(
            candidates,
            CF_EDGE_HEDGE_DELAY,
            |addr| {
                let name = name.clone();
                async move {
                    let endpoint = addr.parse().map_err(|_| false)?;
                    self.attempt(
                        Edge {
                            path,
                            dc,
                            media,
                            name,
                            endpoint,
                        },
                        client,
                    )
                    .await
                }
            },
            |_| false,
        )
        .await;
        winner.map(|(_, route)| route).ok_or(())
    }

    async fn try_host(
        &self,
        path: Transport,
        dc: u32,
        media: bool,
        name: String,
        client: Option<&Arc<Connection>>,
    ) -> Result<RouterUpstream, ()> {
        // Один домен с несколькими недоступными адресами не должен исчерпать
        // всё время CFProxy. Worker с одним заданным доменом получает свой срок целиком.
        let dial = self.cloud_host(path, dc, media, name, client);
        if path != Transport::Proxy || self.domains.len() < 3 {
            return dial.await;
        }
        match timeout(Duration::from_millis(1500), dial).await {
            Ok(result) => result,
            Err(_) => {
                if client.is_some() {
                    self.activity
                        .dial_failure(path, dc, media, "домен не ответил вовремя");
                }
                Err(())
            }
        }
    }

    // Сначала перебираем зоны, как в cf_proxy_domain_order R2O. Оба имени
    // медиа в пределах зоны делят время и общий лимит одновременных соединений.
    fn proxy_order(&self, dc: u32, media: bool) -> Vec<String> {
        let mut zones = self.domains.clone();
        if zones.is_empty() {
            return zones;
        }
        let preferred = self
            .activity
            .preferred
            .lock()
            .unwrap()
            .get(&(Transport::Proxy, dc, media))
            .cloned();
        let sticky = preferred
            .as_deref()
            .and_then(|host| host.split_once('.'))
            .map(|(_, zone)| zone);
        let first = zones
            .iter()
            .position(|name| Some(name.as_str()) == sticky)
            .unwrap_or_else(|| {
                self.activity
                    .offsets
                    .lock()
                    .unwrap()
                    .get(&(dc, media))
                    .copied()
                    .unwrap_or_default()
                    % zones.len()
            });
        zones.rotate_left(first);
        zones.retain(|name| !self.activity.limited(name));
        zones
    }

    fn advance_proxy(&self, dc: u32, media: bool, first: &str, failed: usize) {
        let Some(index) = self.domains.iter().position(|domain| domain == first) else {
            return;
        };
        let mut preferred = self.activity.preferred.lock().unwrap();
        let key = (Transport::Proxy, dc, media);
        if preferred
            .get(&key)
            .is_some_and(|host| host.split_once('.').is_some_and(|(_, zone)| zone != first))
        {
            return;
        }
        preferred.remove(&key);
        let step = if failed >= self.domains.len() {
            1
        } else {
            failed.max(1)
        };
        self.activity
            .offsets
            .lock()
            .unwrap()
            .insert((dc, media), (index + step) % self.domains.len());
    }

    async fn proxy_zone(
        &self,
        dc: u32,
        media: bool,
        zone: String,
        client: Option<&Arc<Connection>>,
    ) -> Result<RouterUpstream, ()> {
        let mut hosts = cf_ws_domains(dc, &[zone], media);
        if !media {
            return self
                .try_host(Transport::Proxy, dc, media, hosts.remove(0), client)
                .await;
        }
        let (winner, _) = race_ws_candidates(
            hosts,
            CF_EDGE_HEDGE_DELAY,
            |name| self.try_host(Transport::Proxy, dc, media, name, client),
            |_| false,
        )
        .await;
        winner.map(|(_, route)| route).ok_or(())
    }

    async fn websocket(
        &self,
        path: Transport,
        req: &RouteRequest,
        client: Option<&Arc<Connection>>,
    ) -> Option<RouterUpstream> {
        let dc = req.dc;
        let media = req.media;
        if path == Transport::Proxy {
            let zones = self.proxy_order(dc, media);
            let first = zones.first()?.clone();
            let (winner, failures) = race_ws_candidates(
                zones,
                CF_EDGE_HEDGE_DELAY,
                |zone| self.proxy_zone(dc, media, zone, client),
                |_| false,
            )
            .await;
            if client.is_some() && winner.is_none() {
                self.advance_proxy(dc, media, &first, failures.len());
            }
            return winner.map(|(_, route)| route);
        }
        let mut hosts = self.hosts(path, dc, media);
        if path == Transport::Direct {
            let endpoint = SocketAddr::new(self.direct.get(&dc)?.parse().ok()?, 443);
            let (winner, _) = race_ws_candidates(
                hosts,
                DIRECT_WS_HEDGE_DELAY,
                |name| {
                    self.attempt(
                        Edge {
                            path,
                            dc,
                            media,
                            name,
                            endpoint,
                        },
                        client,
                    )
                },
                |failures| failures.iter().any(|(_, tcp_timeout)| *tcp_timeout),
            )
            .await;
            return winner.map(|(_, route)| route);
        }
        // Предпочтение получает адрес с ответом MTProto в этом DC и классе трафика.
        if client.is_some()
            && let Some(host) = self
                .activity
                .preferred
                .lock()
                .unwrap()
                .get(&(path, dc, media))
            && let Some(i) = hosts.iter().position(|name| name == host)
        {
            hosts[..=i].rotate_right(1);
        }
        let (winner, _) = race_ws_candidates(
            hosts,
            CF_EDGE_HEDGE_DELAY,
            |name| self.try_host(path, dc, media, name, client),
            |_| false,
        )
        .await;
        winner.map(|(_, route)| route)
    }

    async fn cf_media(&self, dc: u32, client: Option<&Arc<Connection>>) -> Option<RouterUpstream> {
        let preferred = self
            .activity
            .preferred
            .lock()
            .unwrap()
            .get(&(Transport::Proxy, dc, true))
            .cloned();
        let sticky = preferred
            .as_deref()
            .and_then(|host| host.split_once('.'))
            .map(|(_, zone)| zone);
        let qualifies = |zone: &str| {
            !self.activity.limited(zone) && (client.is_none() || !self.media_pool.cooling(dc, zone))
        };
        let zone = sticky
            .filter(|z| self.domains.iter().any(|name| name == z) && qualifies(z))
            .or_else(|| {
                self.domains
                    .iter()
                    .find(|zone| qualifies(zone))
                    .map(String::as_str)
            })?;
        // Проверка из панели не расходует единственную попытку живого клиента.
        let route = if client.is_none() {
            cf_h2::LiveRoute::admit(&cf_h2::Pool::default(), dc)?
        } else {
            cf_h2::LiveRoute::admit(&self.media_pool, dc)?
        };
        match cf_h2::connect(&self.media_pool, dc, zone).await {
            Ok(Some((upstream, _))) => {
                let edge = Edge {
                    path: Transport::MediaH2,
                    dc,
                    media: true,
                    name: upstream.host.clone(),
                    endpoint: upstream.peer,
                };
                Some(RouterUpstream::Media(Box::new(RouterMedia {
                    upstream,
                    zone: zone.into(),
                    route,
                    session: Session::for_client(self.activity.clone(), edge, client),
                })))
            }
            #[cfg(test)]
            Err(error) if client.is_none() => {
                eprintln!("DC{dc} HTTP/2 · {} · {}", error.stage, error.reason);
                None
            }
            Err(error) if client.is_some() && error.is_upstream_failure() => {
                route.failed(zone);
                if error.http_status == Some(429) {
                    self.activity.rate_limit(zone);
                }
                self.activity
                    .dial_failure(Transport::MediaH2, dc, true, &error.reason);
                None
            }
            _ => None,
        }
    }

    async fn route(&self, req: &RouteRequest, diagnostic: bool) -> Option<RouterUpstream> {
        // Все попытки выбора маршрута относятся к одному подключению клиента.
        let guard = (!diagnostic).then(|| Connection::begin(&self.activity, req.dc, req.media));
        let client = guard.as_ref();
        // Как в cf_tiers R2O, Worker получает до половины общего времени.
        let budget = Duration::from_secs(if self.routes.cf { 10 } else { 5 });
        let deadline = Instant::now() + budget;
        for path in self.order(req.dc, req.media) {
            if let Some(connection) = client {
                connection.connecting(path);
            }
            if path == Transport::Tcp {
                let edge = Edge {
                    path,
                    dc: req.dc,
                    media: req.media,
                    name: String::new(),
                    endpoint: req.destination,
                };
                if !diagnostic && !self.activity.available(&edge) {
                    return None;
                }
                if diagnostic {
                    self.activity.selected(req.peer, path);
                }
                return Some(RouterUpstream::Tcp {
                    observer: Arc::new(Session::for_client(self.activity.clone(), edge, client)),
                });
            }
            let now = Instant::now();
            let end = if path == Transport::MediaH2 {
                now + deadline.saturating_duration_since(now) / 2
            } else if path == Transport::Worker && !self.domains.is_empty() {
                deadline - budget / 2
            } else {
                deadline
            };
            let connect = async {
                if path == Transport::MediaH2 {
                    self.cf_media(req.dc, client).await
                } else {
                    self.websocket(path, req, client).await
                }
            };
            match tokio::time::timeout_at(end, connect).await {
                Ok(Some(route)) => {
                    if diagnostic {
                        self.activity.selected(req.peer, path);
                    }
                    return Some(route);
                }
                Err(_) if !diagnostic => {
                    if path == Transport::Proxy
                        && let Some(first) = self.proxy_order(req.dc, req.media).first()
                    {
                        self.advance_proxy(req.dc, req.media, first, 1);
                    }
                    self.activity
                        .dial_failure(path, req.dc, req.media, "время подключения истекло")
                }
                _ => (),
            }
        }
        if !diagnostic {
            let stats = &mut self.activity.stats.lock().unwrap().current;
            stats.failures += 1;
            stats.last_error = format!("DC{} · нет доступного маршрута · TCP отключён", req.dc);
        }
        None
    }
}

struct RouterMedia {
    upstream: cf_h2::MediaClient,
    zone: String,
    route: cf_h2::LiveRoute,
    session: Session,
}

impl tg_ws_proxy_rs::router::MediaBridge for RouterMedia {
    fn relay(self: Box<Self>, client: tg_ws_proxy_rs::router::MediaClient) -> Task<'static, ()> {
        Box::pin(async move {
            let Self {
                upstream,
                zone,
                mut route,
                session,
            } = *self;
            session.activate(None);
            let result = upstream
                .relay_with_ciphers(
                    (client.reader, client.writer),
                    (client.decrypt, client.encrypt),
                    client.proto,
                    &mut route,
                    &session,
                )
                .await;
            if let Err(error) = result
                && error.is_upstream_failure()
                && !session.diagnostic
            {
                route.failed(&zone);
                if error.http_status == Some(429) {
                    session.activity.rate_limit(&zone);
                }
                let stalled =
                    error.reason.starts_with("тайм-аут") || error.reason.starts_with("нет первого");
                session
                    .activity
                    .failure(&session.edge, &error.reason, stalled);
            }
        })
    }
}

impl RouterPolicy for Policy {
    fn interception_ip(&self) -> Option<IpAddr> {
        None
    }
    fn original_destination(&self, _: &TcpStream) -> Option<SocketAddr> {
        None
    }
    fn intercepted_route(&self, _: SocketAddr, _: &mut [u8; 64]) -> Option<InterceptedRoute> {
        None
    }
    fn dc_destination(&self, dc: u32, media: bool) -> Option<SocketAddr> {
        Some(SocketAddr::new(
            crate::tg_check::dc_address(dc, media)
                .or_else(|| crate::tg_check::dc_address(dc, false))?
                .into(),
            443,
        ))
    }
    fn select_upstream(&self, mut req: RouteRequest) -> Task<'_, Option<RouterUpstream>> {
        Box::pin(async move {
            let probe = self.activity.probes.lock().unwrap().get(&req.peer).copied();
            if let Some((dc, media, _)) = probe {
                if u32::from(dc) != req.dc || (dc != 203 && media != req.media) {
                    return None;
                }
                // У DC203 один адрес для обоих классов. Уточняем только свою пробу.
                req.media = media;
            }
            self.route(&req, probe.is_some()).await
        })
    }
}

// Из r2o-telegram/src/ws_client.rs на ревизии 15bcf86.
pub fn cf_ws_domains(dc: u32, cf_domains: &[String], is_media: bool) -> Vec<String> {
    let mut hosts = Vec::with_capacity(cf_domains.len() * if is_media { 2 } else { 1 });
    for cf_domain in cf_domains {
        if is_media {
            hosts.push(format!("kws{dc}-1.{cf_domain}"));
        }
        hosts.push(format!("kws{dc}.{cf_domain}"));
    }
    hosts
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_policy(cf: bool, workers: &str, no_tcp: bool) -> Policy {
        let routes = super::super::Routes {
            cf,
            workers: engine::Workers::parse(workers).unwrap(),
            no_tcp,
        };
        Policy::new(&Config::embedded_defaults().with_defaults(), &routes)
    }

    #[test]
    fn cloud_routes_precede_last_resort_and_never_race_direct_wss() {
        use Transport::*;
        let defaults = test_policy(true, "", false);
        assert_eq!(defaults.order(1, false).collect::<Vec<_>>(), [Proxy, Tcp]);
        assert_eq!(defaults.domains.len(), 20);
        let full = test_policy(true, "w.example.org, backup.example.org", false);
        assert_eq!(
            full.order(1, false).collect::<Vec<_>>(),
            [Worker, Proxy, Tcp]
        );
        let cloud_only = test_policy(true, "w.example.org", true);
        assert_eq!(
            cloud_only.order(1, false).collect::<Vec<_>>(),
            [Worker, Proxy]
        );
        let legacy = test_policy(false, "w.example.org", false);
        assert_eq!(legacy.order(1, false).collect::<Vec<_>>(), [Direct, Tcp]);
        for dc in [1, 2, 3, 4, 5, 203] {
            for media in [true, false] {
                let names = full.names(dc, media);
                let h2 = media && dc <= 5;
                assert_eq!(
                    full.order(dc, media).collect::<Vec<_>>(),
                    if h2 {
                        vec![Worker, MediaH2, Proxy, Tcp]
                    } else {
                        vec![Worker, Proxy, Tcp]
                    }
                );
                assert_eq!(legacy.order(dc, media).collect::<Vec<_>>(), [Direct, Tcp]);
                assert_eq!(&names[..2], ["w.example.org", "backup.example.org"]);
                assert!(
                    names[2 + usize::from(h2) * full.domains.len()]
                        .starts_with(&format!("kws{dc}{}.", if media { "-1" } else { "" }))
                );
                assert!(!names.iter().any(|name| name.ends_with("web.telegram.org")));
                assert_eq!(legacy.names(dc, media), ws_client::ws_domains(dc, media));
            }
        }
        assert_eq!(
            ws_client::cf_worker_path("192.0.2.1", 203, true),
            "/apiws?dst=192.0.2.1&dc=203&media=1"
        );
    }

    #[tokio::test]
    async fn no_cloud_upstream_never_silently_switches_to_direct_wss() {
        let mut policy = test_policy(true, "", false);
        policy.domains.clear();
        let req = RouteRequest {
            peer: "127.0.0.1:50000".parse().unwrap(),
            destination: "192.0.2.1:443".parse().unwrap(),
            dc: 203,
            media: true,
            intercepted: false,
            worker_port: tg_ws_proxy_rs::router::WorkerPort::Standard,
        };
        let Some(RouterUpstream::Tcp { observer }) = policy.route(&req, false).await else {
            panic!("Нет разрешённого резерва")
        };
        observer.connected();
        assert_eq!(policy.activity.snapshot(true).tcp, 1);
        drop(observer);
        policy.routes.no_tcp = true;
        assert!(policy.route(&req, true).await.is_none());
        assert_eq!(policy.activity.snapshot(true).failures, 0);
        assert!(policy.route(&req, false).await.is_none());
        assert_eq!(policy.activity.snapshot(true).failures, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn media_diagnostics_do_not_consume_a_live_trial_or_confirm_traffic() {
        let activity = Arc::<Activity>::default();
        let create = |diagnostic| {
            Session::new(
                activity.clone(),
                Edge {
                    path: Transport::MediaH2,
                    ..edge()
                },
                diagnostic,
            )
        };
        let diagnostic = create(true);
        diagnostic.activate(None);
        diagnostic.media_confirmed(Duration::from_millis(12));
        TcpObserver::download(&diagnostic, 80);
        let live = create(false);
        live.activate(None);
        TcpObserver::upload(&live, 40);
        let s = activity.snapshot(true);
        assert_eq!(
            (s.cf_h2, s.media, s.confirmed, s.received, s.sent),
            (1, 1, 0, 0, 40)
        );
        live.media_confirmed(Duration::from_millis(12));
        live.media_confirmed(Duration::from_millis(12));
        assert_eq!(activity.snapshot(true).confirmed, 1);
        drop(live);
        let s = activity.snapshot(true);
        assert_eq!((s.cf_h2, s.media, s.confirmed), (0, 0, 0));
        for seconds in [45, 90, 180, 300, 300] {
            activity.rate_limit("zone.example");
            tokio::time::advance(Duration::from_secs(seconds - 1)).await;
            assert!(activity.limited("zone.example"));
            assert!(!activity.limited("other.example"));
            tokio::time::advance(Duration::from_secs(1)).await;
            assert!(!activity.limited("zone.example"));
        }
    }

    #[test]
    fn proxy_offset_is_local_to_dc_and_class_and_preserves_a_new_winner() {
        let p = test_policy(true, "", true);
        let original = p.proxy_order(3, true);
        p.advance_proxy(3, true, &original[0], 3);
        assert_eq!(p.proxy_order(3, true)[0], original[3]);
        assert_eq!(p.proxy_order(3, false), original);
        assert_eq!(p.proxy_order(2, true), original);
        p.activity
            .preferred
            .lock()
            .unwrap()
            .insert((Transport::Proxy, 3, true), format!("kws3.{}", original[1]));
        p.advance_proxy(3, true, &original[3], 2);
        assert_eq!(p.proxy_order(3, true)[0], original[1]);
        p.activity.rate_limit(&original[1]);
        assert!(!p.proxy_order(3, true).contains(&original[1]));
    }

    #[test]
    fn sessions_by_transport_are_live_and_dial_errors_are_not_session_failures() {
        let activity = Arc::<Activity>::default();
        activity.dial_failure(Transport::Proxy, 203, true, "тайм-аут TCP");
        let routes = [Transport::Proxy, Transport::Worker, Transport::Direct];
        let sessions = routes.map(|path| {
            Session::new(
                activity.clone(),
                Edge {
                    dc: 203,
                    path,
                    ..edge()
                },
                false,
            )
        });
        for session in &sessions {
            session.start(ProtoTag::Intermediate, None);
        }
        let s = activity.snapshot(true);
        assert_eq!(
            (
                s.active,
                s.cf_proxy,
                s.cf_worker,
                s.direct_wss,
                s.tcp,
                s.dc203
            ),
            (3, 1, 1, 1, 0, 3)
        );
        assert_eq!((s.failures, s.dial_failures), (0, 1));
        assert!(s.last_dial_error.contains("CFProxy · DC203 · медиа"));
        drop(sessions);
        let s = activity.snapshot(true);
        assert_eq!(
            (
                s.active,
                s.cf_proxy,
                s.cf_worker,
                s.direct_wss,
                s.tcp,
                s.dc203
            ),
            (0, 0, 0, 0, 0, 0)
        );
    }

    fn edge() -> Edge {
        Edge {
            path: Transport::Proxy,
            dc: 4,
            media: true,
            name: "kws4-1.example.org".into(),
            endpoint: "192.0.2.1:443".parse().unwrap(),
        }
    }

    #[test]
    fn pause_is_local_to_one_endpoint_record_and_traffic_class() {
        let activity = Activity::default();
        let first = edge();
        activity.pause(&first);
        assert!(!activity.available(&first));
        for other in [
            Edge {
                endpoint: "192.0.2.2:443".parse().unwrap(),
                ..edge()
            },
            Edge {
                endpoint: "192.0.2.1:5222".parse().unwrap(),
                ..edge()
            },
            Edge {
                name: "kws4.example.org".into(),
                ..edge()
            },
            Edge {
                media: false,
                ..edge()
            },
        ] {
            assert!(activity.available(&other));
        }
        assert_eq!(
            cf_ws_domains(4, &["example.org".into()], true),
            ["kws4-1.example.org", "kws4.example.org"]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn latency_keeps_the_first_upload_and_includes_route_selection_only_for_the_client() {
        let activity = Arc::<Activity>::default();
        let connection = Connection::begin(&activity, 4, true);
        connection.connecting(Transport::Worker);
        tokio::time::advance(Duration::from_millis(50)).await;
        connection.connecting(Transport::Proxy);
        let pending = activity.snapshot(true).runtime.unwrap();
        assert_eq!(
            (pending.active_connections, pending.accepted_connections),
            (1, 1)
        );
        assert_eq!(pending.active_sessions[0].transport, "CFProxy");
        assert!(!pending.active_sessions[0].connected);
        let session = Session::for_client(activity.clone(), edge(), Some(&connection));
        drop(connection);
        session.start(ProtoTag::Intermediate, None);
        tokio::time::advance(Duration::from_millis(7)).await;
        WsObserver::upload(&session, 40);
        tokio::time::advance(Duration::from_millis(11)).await;
        WsObserver::download(&session, &[0, 0, 0, 128]);
        let mut frame = vec![40, 0, 0, 0];
        frame.extend([1; 40]);
        WsObserver::download(&session, &frame[..43]);
        assert_eq!(activity.snapshot(true).runtime.unwrap().mtproto_success, 0);
        tokio::time::advance(Duration::from_millis(3)).await;
        session.client_write_resumed();
        tokio::time::advance(Duration::from_micros(4500)).await;
        WsObserver::download(&session, &frame[43..]);
        WsObserver::upload(&session, 40);
        WsObserver::download(&session, &frame);
        let snapshot = activity.snapshot(true).runtime.unwrap();
        assert_eq!(
            (
                snapshot.mtproto_success,
                snapshot.client_response_latency_samples
            ),
            (1, 1)
        );
        assert_eq!(snapshot.client_response_latency_last_us, 75500);
        assert_eq!(snapshot.client_response_latency_p50_us, 75500);
        assert_eq!(snapshot.ttfb["dc4:cf-proxy"].p95_ms, 18);
        let s = &snapshot.active_sessions[0];
        assert_eq!(
            (
                s.first_response_ms,
                s.bytes_from_clients,
                s.bytes_from_upstreams
            ),
            (Some(18), 80, 92)
        );
        assert!(s.connected && s.is_media);
        assert_eq!(s.wire, "wss/443");
        assert!(activity.snapshot(false).runtime.is_none());
        session.finished(BridgeEnd::ClientClosed);
        let done = activity.snapshot(true).runtime.unwrap();
        assert_eq!((done.active_connections, done.mtproto_success), (0, 1));
        assert!(done.active_sessions.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn guards_cover_cancelled_selection_tcp_and_overflow_without_false_replies() {
        let activity = Arc::<Activity>::default();
        let mut connections: Vec<_> = (0..96)
            .map(|_| Connection::begin(&activity, 4, true))
            .collect();
        let pending = activity.snapshot(true).runtime.unwrap();
        assert_eq!(
            (
                pending.accepted_connections,
                pending.active_connections,
                pending.active_sessions.len()
            ),
            (96, 96, 64)
        );
        let active = Session::for_client(activity.clone(), edge(), connections.last());
        connections.clear();
        active.activate(None);
        active.media_confirmed(Duration::from_millis(33));
        let limited = activity.snapshot(true).runtime.unwrap();
        assert_eq!(
            (limited.active_connections, limited.mtproto_success),
            (1, 1)
        );
        assert!(limited.active_sessions.is_empty());
        drop(active);
        let tcp = Session::new(
            activity.clone(),
            Edge {
                path: Transport::Tcp,
                ..edge()
            },
            false,
        );
        tcp.connected();
        TcpObserver::upload(&tcp, 72);
        TcpObserver::download(&tcp, 72);
        drop(tcp);
        let ws = Session::new(activity.clone(), edge(), false);
        ws.start(ProtoTag::Intermediate, None);
        WsObserver::upload(&ws, 40);
        ws.finished(BridgeEnd::Stalled);
        ws.finished(BridgeEnd::UpstreamClosed);
        let done = activity.snapshot(true).runtime.unwrap();
        assert_eq!(
            (
                done.active_connections,
                done.accepted_connections,
                done.mtproto_success,
                done.mtproto_failure
            ),
            (0, 98, 1, 1)
        );
        assert_eq!(done.client_response_latency_samples, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn percentiles_keep_separate_windows_and_round_like_the_controller() {
        let activity = Arc::<Activity>::default();
        for n in 1..=140 {
            let session = Session::new(
                activity.clone(),
                Edge {
                    path: Transport::MediaH2,
                    ..edge()
                },
                false,
            );
            session.activate(None);
            tokio::time::advance(Duration::from_millis(n)).await;
            session.media_confirmed(Duration::from_millis(n));
        }
        let s = activity.snapshot(true).runtime.unwrap();
        assert_eq!(
            (s.mtproto_success, s.client_response_latency_samples),
            (140, 128)
        );
        assert_eq!(
            (
                s.client_response_latency_p50_us,
                s.client_response_latency_p95_us,
                s.client_response_latency_last_us
            ),
            (76000, 134000, 140000)
        );
        let r = &s.ttfb["dc4:cf-h2"];
        assert_eq!((r.count, r.p50_ms, r.p95_ms, r.p99_ms), (128, 77, 134, 139));
        let one = Session::new(
            activity.clone(),
            Edge {
                path: Transport::Worker,
                ..edge()
            },
            false,
        );
        one.activate(None);
        one.media_confirmed(Duration::from_millis(29));
        let s = activity.snapshot(true).runtime.unwrap();
        assert_eq!(s.ttfb["dc4:cf-h2"].count, 128);
        assert_eq!(s.ttfb["dc4:cf-worker"].count, 1);
        assert_eq!(s.last_success_latency_ms, 29);
    }

    #[test]
    fn only_a_live_session_with_a_full_reply_counts() {
        let activity = Arc::<Activity>::default();
        let session = Session::new(activity.clone(), edge(), false);
        session.start(ProtoTag::Intermediate, None);
        WsObserver::upload(&session, 40);
        WsObserver::download(&session, &[0, 0, 0, 128]);
        let mut frame = vec![40, 0, 0, 0];
        frame.extend([1; 40]);
        WsObserver::download(&session, &frame[..43]);
        assert_eq!(activity.snapshot(true).confirmed, 0);
        WsObserver::download(&session, &frame[43..]);
        assert_eq!(activity.snapshot(true).confirmed, 1);
        session.finished(BridgeEnd::ClientClosed);
        drop(session);
        let stats = activity.snapshot(true);
        assert_eq!(
            (stats.active, stats.confirmed, stats.media, stats.failures),
            (0, 0, 0, 0)
        );
        let test = Session::new(activity.clone(), edge(), true);
        test.start(ProtoTag::Intermediate, None);
        WsObserver::upload(&test, 40);
        WsObserver::download(&test, &frame);
        test.finished(BridgeEnd::Stalled);
        let stats = activity.snapshot(true);
        assert_eq!(
            (stats.active, stats.confirmed, stats.failures, stats.sent),
            (0, 0, 0, 40)
        );
    }

    #[tokio::test]
    async fn slow_first_edge_does_not_consume_the_whole_timeout() {
        let start = Instant::now();
        let race = race_ws_candidates(
            vec!["first".into(), "second".into(), "unused".into()],
            DIRECT_WS_HEDGE_DELAY,
            |name| async move {
                match name.as_str() {
                    "first" => std::future::pending().await,
                    "second" => Ok::<_, ()>(42),
                    _ => panic!("Лишнее подключение"),
                }
            },
            |_| false,
        );
        let (winner, errors) = timeout(Duration::from_secs(1), race).await.unwrap();
        assert_eq!(winner, Some(("second".to_string(), 42)));
        assert!(errors.is_empty());
        assert!(start.elapsed() >= DIRECT_WS_HEDGE_DELAY);
    }

    #[tokio::test]
    async fn stall_is_reported_only_after_a_request() {
        let activity = Arc::<Activity>::default();
        let s = Session::new(activity.clone(), edge(), false);
        s.start(ProtoTag::Intermediate, None);
        assert!(
            timeout(Duration::from_millis(5), s.wait_for_stall())
                .await
                .is_err()
        );
        WsObserver::upload(&s, 32);
        s.pending.lock().unwrap().since = Some(Instant::now() - FIRST_RESPONSE_TIMEOUT);
        timeout(Duration::from_secs(1), s.wait_for_stall())
            .await
            .unwrap();
        s.finished(BridgeEnd::Stalled);
        assert!(!activity.available(&edge()));
        assert_eq!(activity.snapshot(true).stalls, 1);
    }
}
