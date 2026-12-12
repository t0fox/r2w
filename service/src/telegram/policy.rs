//! Адаптация RouterPolicy и WssFeedback из r2o-telegram/src/upstream.rs.
//! Прозрачная маршрутизация Linux не участвует в локальном режиме SOCKS5.
use super::response::MtprotoResponseObserver;
use engine::TelegramActivity;
use std::{
    collections::{HashMap, HashSet},
    future::Future,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};
use tg_ws_proxy_rs::{
    config::{self, Config},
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
    dc: u32,
    media: bool,
    name: String,
    endpoint: SocketAddr,
}

#[derive(Default, Debug)]
pub(crate) struct Activity {
    pub stats: Mutex<TelegramActivity>,
    failed: Mutex<HashMap<Edge, Instant>>,
    probes: Mutex<HashSet<SocketAddr>>,
}

impl Activity {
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
    fn failure(&self, edge: &Edge, reason: &str, stalled: bool) {
        self.pause(edge);
        let mut stats = self.stats.lock().unwrap();
        stats.failures += 1;
        stats.stalls += u64::from(stalled);
        let kind = if edge.media {
            "медиа"
        } else {
            "сообщения"
        };
        stats.last_error = format!("DC{} · {kind} · {reason}", edge.dc);
    }
    pub(crate) fn probe(&self, peer: SocketAddr) -> Probe<'_> {
        self.probes.lock().unwrap().insert(peer);
        Probe(self, peer)
    }
}

pub(crate) struct Probe<'a>(&'a Activity, SocketAddr);
impl Drop for Probe<'_> {
    fn drop(&mut self) {
        self.0.probes.lock().unwrap().remove(&self.1);
    }
}

#[derive(Default)]
struct Pending {
    observer: Option<MtprotoResponseObserver>,
    since: Option<Instant>,
    confirmed: bool,
    active: bool,
}

struct Session {
    activity: Arc<Activity>,
    edge: Edge,
    diagnostic: bool,
    tcp: bool,
    pending: Mutex<Pending>,
    request: Notify,
}
impl Session {
    fn new(activity: Arc<Activity>, edge: Edge, diagnostic: bool, tcp: bool) -> Self {
        Self {
            activity,
            edge,
            diagnostic,
            tcp,
            pending: Mutex::default(),
            request: Notify::new(),
        }
    }
    fn activate(&self, observer: Option<MtprotoResponseObserver>) {
        let mut p = self.pending.lock().unwrap();
        if self.diagnostic || p.active {
            return;
        }
        p.active = true;
        p.observer = observer;
        let mut stats = self.activity.stats.lock().unwrap();
        stats.active += 1;
        stats.media += usize::from(self.edge.media);
        stats.tcp += usize::from(self.tcp);
    }
    fn close(&self) {
        let mut p = self.pending.lock().unwrap();
        if !p.active {
            return;
        }
        p.active = false;
        let mut stats = self.activity.stats.lock().unwrap();
        stats.active -= 1;
        stats.media -= usize::from(self.edge.media);
        stats.tcp -= usize::from(self.tcp);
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
        self.activity.stats.lock().unwrap().sent += bytes as u64;
        if p.since.is_none() && (!p.confirmed || self.edge.media) {
            p.since = Some(Instant::now());
            self.request.notify_one();
        }
    }
    fn download(&self, payload: &[u8]) {
        let mut p = self.pending.lock().unwrap();
        if !p.active || payload.is_empty() {
            return;
        }
        self.activity.stats.lock().unwrap().received += payload.len() as u64;
        let Some(observer) = &mut p.observer else {
            return;
        };
        let Ok(complete) = observer.observe(payload) else {
            p.observer = None;
            return;
        };
        let partial = observer.packet_pending();
        if p.since.is_none() && !p.confirmed {
            return;
        }
        if complete && !p.confirmed {
            p.confirmed = true;
            self.activity.failed.lock().unwrap().remove(&self.edge);
            self.activity.stats.lock().unwrap().confirmed += 1;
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
            self.activity.stats.lock().unwrap().sent += bytes as u64;
        }
    }
    fn download(&self, bytes: usize) {
        // TCP сообщает только число байтов. Для подтверждения MTProto этого недостаточно.
        if !self.diagnostic {
            self.activity.stats.lock().unwrap().received += bytes as u64;
        }
    }
}

#[derive(Debug)]
pub(crate) struct Policy {
    pub activity: Arc<Activity>,
    direct: HashMap<u32, String>,
    domains: Vec<String>,
}

impl Policy {
    pub fn new(cfg: &Config, cf: bool) -> Self {
        Self {
            activity: Arc::default(),
            direct: cfg.dc_redirects(),
            domains: if cf {
                tg_ws_proxy_rs::default_domains::fallback_domains()
            } else {
                vec![]
            },
        }
    }
    pub fn names(&self, dc: u32, media: bool) -> Vec<String> {
        let mut names = ws_client::ws_domains(dc, media);
        names.extend(cf_ws_domains(dc, &self.domains, media));
        names
    }
    async fn attempt(&self, edge: Edge, diagnostic: bool) -> Option<RouterUpstream> {
        if !diagnostic && !self.activity.available(&edge) {
            return None;
        }
        let dial = ws_client::connect_ws(
            &edge.endpoint.ip().to_string(),
            &edge.name,
            false,
            Duration::from_secs(2),
        )
        .await;
        if let WsConnectResult::Connected(stream) = dial {
            return Some(RouterUpstream::Ws {
                stream,
                packet_framing: true,
                observer: Arc::new(Session::new(self.activity.clone(), edge, diagnostic, false)),
            });
        }
        if !diagnostic {
            let reason = match dial {
                WsConnectResult::Redirect(_) => "перенаправление WSS",
                WsConnectResult::TimedOut => "тайм-аут WSS",
                WsConnectResult::ConnectTimedOut(_) => "тайм-аут TCP",
                _ => "ошибка соединения WSS",
            };
            self.activity.failure(&edge, reason, false);
        }
        None
    }
    async fn websocket(&self, req: &RouteRequest, diagnostic: bool) -> Option<RouterUpstream> {
        let dc = req.dc;
        let media = req.media;
        if let Some(ip) = self.direct.get(&dc).and_then(|v| v.parse().ok()) {
            for name in ws_client::ws_domains(dc, media) {
                let edge = Edge {
                    dc,
                    media,
                    name,
                    endpoint: SocketAddr::new(ip, 443),
                };
                if let Some(route) = self.attempt(edge, diagnostic).await {
                    return Some(route);
                }
            }
        }
        for name in cf_ws_domains(dc, &self.domains, media) {
            let Ok(Ok(addrs)) = timeout(
                Duration::from_millis(800),
                tokio::net::lookup_host((name.as_str(), 443)),
            )
            .await
            else {
                continue;
            };
            for endpoint in addrs.filter(|a| engine::public_endpoint(a.ip())).take(4) {
                let edge = Edge {
                    dc,
                    media,
                    name: name.clone(),
                    endpoint,
                };
                if let Some(route) = self.attempt(edge, diagnostic).await {
                    return Some(route);
                }
            }
        }
        None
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
    fn dc_destination(&self, dc: u32, _: bool) -> Option<SocketAddr> {
        Some(SocketAddr::new(
            config::default_dc_ip(dc)?.parse().ok()?,
            443,
        ))
    }
    fn select_upstream(&self, req: RouteRequest) -> Task<'_, Option<RouterUpstream>> {
        Box::pin(async move {
            let diagnostic = self.activity.probes.lock().unwrap().contains(&req.peer);
            if let Ok(Some(route)) =
                timeout(Duration::from_secs(5), self.websocket(&req, diagnostic)).await
            {
                return Some(route);
            }
            let edge = Edge {
                dc: req.dc,
                media: req.media,
                name: String::new(),
                endpoint: req.destination,
            };
            Some(RouterUpstream::Tcp {
                observer: Arc::new(Session::new(self.activity.clone(), edge, diagnostic, true)),
            })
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

    fn edge() -> Edge {
        Edge {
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

    #[test]
    fn only_a_live_session_with_a_full_reply_counts() {
        let activity = Arc::<Activity>::default();
        let session = Session::new(activity.clone(), edge(), false, false);
        session.start(ProtoTag::Intermediate, None);
        WsObserver::upload(&session, 40);
        WsObserver::download(&session, &[0, 0, 0, 128]);
        let mut frame = vec![40, 0, 0, 0];
        frame.extend([1; 40]);
        WsObserver::download(&session, &frame[..43]);
        assert_eq!(activity.stats.lock().unwrap().confirmed, 0);
        WsObserver::download(&session, &frame[43..]);
        assert_eq!(activity.stats.lock().unwrap().confirmed, 1);
        session.finished(BridgeEnd::ClientClosed);
        drop(session);
        let stats = activity.stats.lock().unwrap().clone();
        assert_eq!(
            (stats.active, stats.confirmed, stats.media, stats.failures),
            (0, 0, 0, 0)
        );
        let test = Session::new(activity.clone(), edge(), true, false);
        test.start(ProtoTag::Intermediate, None);
        WsObserver::upload(&test, 40);
        WsObserver::download(&test, &frame);
        test.finished(BridgeEnd::Stalled);
        let stats = activity.stats.lock().unwrap();
        assert_eq!(
            (stats.active, stats.confirmed, stats.failures, stats.sent),
            (0, 0, 0, 40)
        );
    }

    #[tokio::test]
    async fn stall_is_reported_only_after_a_request() {
        let activity = Arc::<Activity>::default();
        let s = Session::new(activity.clone(), edge(), false, false);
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
        assert_eq!(activity.stats.lock().unwrap().stalls, 1);
    }
}
