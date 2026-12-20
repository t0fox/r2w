//! Из r2o-telegram/src/stats.rs (af00613, AGPL-3.0-only).
//! Таймер клиента включает подбор маршрута, а задержка маршрута начинается
//! с первой отправки. Проверки панели не создают клиентский сеанс.
use super::{Activity, Edge, Transport};
use engine::{TelegramActivity, TelegramPercentiles, TelegramRuntime, TelegramSession};
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;

const MAX_COUNTER_KEYS: usize = 96;
const MAX_TTFB_SAMPLES: usize = 128;
const MAX_ACTIVE_ROUTE_SESSIONS: usize = 64;
const CLIENT_LATENCY_SAMPLES: usize = 128;

#[derive(Default, Debug)]
pub(super) struct Counters {
    pub(super) current: TelegramActivity,
    runtime: TelegramRuntime,
    sessions: BTreeMap<u64, TelegramSession>,
    recent: VecDeque<TelegramSession>,
    samples: VecDeque<u64>,
    by_route: BTreeMap<String, VecDeque<u64>>,
}

#[derive(Debug)]
pub(super) struct Connection {
    activity: Arc<Activity>,
    pub(super) id: u64,
    pub(super) started: Instant,
}

impl Connection {
    pub(super) fn begin(activity: &Arc<Activity>, dc: u32, is_media: bool) -> Arc<Self> {
        let started = Instant::now();
        let mut counters = activity.stats.lock().unwrap();
        counters.runtime.accepted_connections += 1;
        counters.runtime.active_connections += 1;
        let id = counters.runtime.accepted_connections;
        if counters.sessions.len() < MAX_ACTIVE_ROUTE_SESSIONS {
            counters.sessions.insert(
                id,
                TelegramSession {
                    id,
                    dc,
                    is_media,
                    ..Default::default()
                },
            );
        }
        Arc::new(Self {
            activity: activity.clone(),
            id,
            started,
        })
    }

    pub(super) fn connecting(&self, path: Transport) {
        if let Some(session) = self
            .activity
            .stats
            .lock()
            .unwrap()
            .sessions
            .get_mut(&self.id)
        {
            session.transport = path.label().into();
            if session.attempts.len() < engine::TG_ATTEMPT_LIMIT {
                session.attempts.push(session.transport.clone());
            }
        }
    }

    pub(super) fn end(&self, reason: &str) {
        self.activity.edit_session(self.id, |s| {
            if s.end.is_empty() {
                s.end = reason.to_owned();
            }
        });
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        let mut counters = self.activity.stats.lock().unwrap();
        if let Some(mut s) = counters.sessions.remove(&self.id) {
            s.duration_ms = self.started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
            if s.end.is_empty() {
                s.end = "cancelled".into();
            }
            // Во время выбора transport показывает текущую попытку. В истории
            // маршрут есть только у установленного соединения, как в R2O.
            if !s.connected {
                s.transport.clear();
            }
            // Имена Worker и адреса нужны лишь для живого подключения.
            s.upstream_host = String::new();
            s.edge_ip = None;
            if counters.recent.len() == engine::TG_HISTORY_LIMIT {
                counters.recent.pop_back();
            }
            counters.recent.push_front(s);
        }
        counters.runtime.active_connections -= 1;
    }
}

impl Activity {
    pub(super) fn edit_session(&self, id: u64, f: impl FnOnce(&mut TelegramSession)) {
        if let Some(session) = self.stats.lock().unwrap().sessions.get_mut(&id) {
            f(session);
        }
    }

    pub(crate) fn snapshot(&self, detailed: bool) -> TelegramActivity {
        let counters = self.stats.lock().unwrap();
        let mut snapshot = counters.current.clone();
        snapshot.supports_monitor = true;
        if detailed {
            let mut runtime = counters.runtime.clone();
            runtime.active_sessions = counters.sessions.values().cloned().collect();
            runtime.recent_sessions = counters.recent.iter().cloned().collect();
            snapshot.runtime = Some(runtime);
        }
        snapshot
    }
}

impl Counters {
    pub(super) fn connected(&mut self, id: u64, edge: &Edge) {
        if let Some(s) = self.sessions.get_mut(&id) {
            s.connected = true;
            s.transport = edge.path.label().into();
            s.upstream_host.clone_from(&edge.name);
            s.edge_ip = Some(edge.endpoint.ip());
            s.wire = format!(
                "{}/{}",
                match edge.path {
                    Transport::MediaH2 => "h2",
                    Transport::Tcp => "tcp",
                    _ if edge.endpoint.port() == 80 => "ws",
                    _ => "wss",
                },
                edge.endpoint.port()
            );
        }
    }

    pub(super) fn traffic(&mut self, id: u64, sent: usize, received: usize) {
        self.current.sent += sent as u64;
        self.current.received += received as u64;
        if let Some(s) = self.sessions.get_mut(&id) {
            s.bytes_from_clients += sent as u64;
            s.bytes_from_upstreams += received as u64;
        }
    }

    pub(super) fn failure(&mut self, path: Transport) {
        if path != Transport::Tcp {
            self.runtime.mtproto_failure += 1;
        }
    }

    pub(super) fn response(&mut self, id: u64, edge: &Edge, ttfb: Duration, elapsed: Duration) {
        let transport = match edge.path {
            Transport::Direct => "direct-wss",
            Transport::Worker => "cf-worker",
            Transport::Proxy => "cf-proxy",
            Transport::MediaH2 => "cf-h2",
            Transport::Tcp => return,
        };
        self.current.confirmed += 1;
        let millis = ttfb.as_millis().min(u128::from(u64::MAX)) as u64;
        if let Some(s) = self.sessions.get_mut(&id) {
            s.first_response_ms = Some(millis);
        }
        let r = &mut self.runtime;
        r.mtproto_success = r.mtproto_success.saturating_add(1);
        r.last_success_dc = edge.dc;
        r.last_success_route = edge.path.label().into();
        r.last_success_latency_ms = millis;
        let key = format!("dc{}:{transport}", edge.dc);
        if self.by_route.len() < MAX_COUNTER_KEYS || self.by_route.contains_key(&key) {
            let total = r.sessions_by_route.entry(key.clone()).or_default();
            *total = total.saturating_add(1);
            let values = self.by_route.entry(key.clone()).or_default();
            if values.len() == MAX_TTFB_SAMPLES {
                values.pop_front();
            }
            values.push_back(millis);
            if let Some(stats) = percentile_stats(values) {
                r.ttfb.insert(key, stats);
            }
        }

        // Пересчитываем процентили только при новом первом ответе. Во время
        // опроса интерфейса и передачи остальных блоков выборка не сортируется.
        let micros = elapsed.as_micros().min(u128::from(u64::MAX)) as u64;
        if self.samples.len() == CLIENT_LATENCY_SAMPLES {
            self.samples.pop_front();
        }
        self.samples.push_back(micros);
        r.client_response_latency_last_us = micros;
        r.client_response_latency_samples = self.samples.len();
        let mut sorted = self.samples.iter().copied().collect::<Vec<_>>();
        sorted.sort_unstable();
        let percentile = |p: usize| {
            if sorted.is_empty() {
                0
            } else {
                let index = ((sorted.len() * p).div_ceil(100)).saturating_sub(1);
                sorted[index]
            }
        };
        r.client_response_latency_p50_us = percentile(50);
        r.client_response_latency_p95_us = percentile(95);
    }
}

fn percentile_stats(samples: &VecDeque<u64>) -> Option<TelegramPercentiles> {
    if samples.is_empty() {
        return None;
    }
    let mut sorted = samples.iter().copied().collect::<Vec<_>>();
    sorted.sort_unstable();
    let percentile = |p: usize| {
        let index = ((sorted.len() - 1) * p).div_ceil(100);
        sorted[index]
    };
    Some(TelegramPercentiles {
        count: sorted.len(),
        p50_ms: percentile(50),
        p95_ms: percentile(95),
        p99_ms: percentile(99),
    })
}
