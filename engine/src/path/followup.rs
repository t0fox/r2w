//! Очередь контрольных соединений после ошибки клиента. Порядок и обновление
//! приоритета из R2oDiscoveryQueue (R2O 8c91218, AGPL-3.0-only).
use super::*;
mod limit;
pub use limit::CheckResources;

const LIMIT: usize = 64;
// На Windows проверяется путь конкретного сокета. Сохраняем короткий срок
// пригодности такого измерения и прежний бюджет обращений к одному адресу.
const RETAIN: Duration = Duration::from_secs(30);
const REFRESH: Duration = Duration::from_secs(90);
const ADDRESS_LIMIT: usize = 32;

#[derive(Clone, Debug)]
pub struct Check {
    pub target: Target,
    generation: u64,
    request: u64,
    at: Instant,
}
impl Check {
    pub fn deadline(&self) -> Instant {
        self.at + RETAIN
    }
    fn same(&self, c: &Check) -> bool {
        self.generation == c.generation && self.request == c.request && self.target == c.target
    }
}

struct Queued {
    check: Check,
    queued_event: u64,
    hot_event: u64,
}
impl Queued {
    fn rank(&self, now: Instant) -> (bool, u64, u64) {
        if now.saturating_duration_since(self.check.at) >= RETAIN / 2 {
            (false, self.queued_event, 0)
        } else {
            (true, u64::MAX - self.hot_event, self.queued_event)
        }
    }
}

struct Active {
    check: Check,
    started: Instant,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct CheckStatus {
    pub target: Target,
    pub wait_ms: u64,
    pub elapsed_ms: Option<u64>,
    pub cancelled: bool,
    pub promoted: bool,
}

#[derive(Default)]
pub(super) struct Followup {
    queue: Vec<Queued>,
    event_sequence: u64,
    recent: HashMap<SocketAddr, Instant>,
    direct: HashMap<Target, Instant>,
    running: Vec<Active>,
    gate: limit::Gate,
    expired: u64,
    cancelled: u64,
    deferred: u64,
}

impl Followup {
    pub(super) fn schedule(&mut self, f: &Flow, at: Instant) {
        let t = &f.target;
        if f.recipe == Recipe::Direct {
            self.cancel(t);
            return;
        }
        if t.transport != 6
            || t.endpoint.port() != 443
            || !matches!(t.shape, SHAPE_MODERN | SHAPE_LEGACY)
            || t.prefix
            || !public(t.endpoint.ip())
            || t.host.parse::<std::net::IpAddr>().is_ok()
            || !t.host.contains('.')
            || t.host.ends_with('.')
            || t.host.ends_with(".local")
            || t.host.ends_with(".internal")
        {
            return;
        }
        self.enqueue(Check {
            target: t.clone(),
            generation: f.generation,
            request: f.id,
            at,
        });
    }

    fn enqueue(&mut self, c: Check) {
        self.prune(c.at);
        if let Some(entry) = self
            .queue
            .iter_mut()
            .find(|job| job.check.target == c.target)
        {
            self.event_sequence = self.event_sequence.wrapping_add(1);
            entry.hot_event = self.event_sequence;
            entry.check.request = c.request;
            return;
        }
        let peer = c.target.endpoint;
        if self.recent.contains_key(&peer)
            || self
                .queue
                .iter()
                .any(|entry| entry.check.target.endpoint == peer)
        {
            return;
        }
        if self.queue.len() >= LIMIT {
            self.deferred += 1;
            return;
        }
        self.event_sequence = self.event_sequence.wrapping_add(1);
        self.queue.push(Queued {
            check: c,
            queued_event: self.event_sequence,
            hot_event: self.event_sequence,
        });
    }
    pub(super) fn cancel(&mut self, target: &Target) {
        let n = self.queue.len();
        self.queue.retain(|c| &c.check.target != target);
        self.cancelled += (n - self.queue.len()) as u64;
        self.direct.remove(target);
    }
    fn prune(&mut self, at: Instant) {
        self.recent
            .retain(|_, t| at.saturating_duration_since(*t) < REFRESH);
        self.direct
            .retain(|_, t| at.saturating_duration_since(*t) < RETAIN);
        let n = self.queue.len();
        self.queue.retain(|entry| at <= entry.check.deadline());
        self.expired += (n - self.queue.len()) as u64;
    }
    pub(super) fn tick(&mut self, at: Instant) {
        self.gate.tick(at);
        self.prune(at);
    }
    pub(super) fn stats(&self, stats: &mut Stats) {
        stats.pending_checks = self.queue.len() + self.running.len();
        stats.running_checks = self.running.len();
        stats.check_limit = self.gate.limit();
        stats.expired_checks = self.expired;
        stats.cancelled_checks = self.cancelled;
        stats.dropped_checks = self.deferred;
    }
    pub(super) fn prefer_direct(&self, t: &Target, at: Instant) -> bool {
        self.direct
            .get(t)
            .is_some_and(|time| at.saturating_duration_since(*time) < RETAIN)
    }
    fn pop(&mut self, at: Instant) -> Option<Check> {
        let i = self
            .queue
            .iter()
            .enumerate()
            .min_by_key(|(_, entry)| entry.rank(at))?
            .0;
        Some(self.queue.swap_remove(i).check)
    }
}

pub fn public(ip: std::net::IpAddr) -> bool {
    use std::net::IpAddr::*;
    match ip {
        V4(ip) => {
            !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_documentation()
                && !ip.is_multicast()
                && !matches!(
                    ip.octets(),
                    [0 | 224..=255, ..]
                        | [100, 64..=127, ..]
                        | [192, 0, 0, _]
                        | [198, 18..=19, ..]
                        | [192, 88, 99, _]
                )
        }
        V6(ip) => {
            matches!(ip.segments()[0], 0x2000..=0x3fff)
                && !matches!(
                    ip.segments(),
                    [0x2001, 0xdb8, ..] | [0x2001, 0..=0x1ff, ..] | [0x2002, ..]
                )
        }
    }
}
impl Engine {
    pub fn check_resources(&mut self, at: Instant, reading: CheckResources) {
        let s = &mut self.checks;
        s.gate.sample(at, reading, s.running.len(), s.queue.len());
    }
    pub fn check_status(&self, at: Instant) -> Vec<CheckStatus> {
        let mut queued = self.checks.queue.iter().collect::<Vec<_>>();
        queued.sort_unstable_by_key(|e| e.rank(at));
        let running = self.checks.running.iter().map(|a| CheckStatus {
            target: a.check.target.clone(),
            wait_ms: a.started.saturating_duration_since(a.check.at).as_millis() as u64,
            elapsed_ms: Some(at.saturating_duration_since(a.started).as_millis() as u64),
            cancelled: at > a.check.deadline() || !self.check_matches(&a.check),
            promoted: false,
        });
        running
            .chain(queued.into_iter().map(|e| CheckStatus {
                target: e.check.target.clone(),
                wait_ms: at.saturating_duration_since(e.check.at).as_millis() as u64,
                elapsed_ms: None,
                cancelled: at > e.check.deadline() || !self.check_matches(&e.check),
                promoted: e.hot_event != e.queued_event,
            }))
            .collect()
    }
    pub fn next_check(&mut self, at: Instant) -> Option<Check> {
        self.next_check_with_workers(at, 0)
    }
    pub fn next_check_with_workers(&mut self, at: Instant, busy: usize) -> Option<Check> {
        let s = &mut self.checks;
        if s.queue.is_empty() {
            return None;
        }
        s.prune(at);
        if s.queue.is_empty()
            || s.recent.len() >= ADDRESS_LIMIT
            || !s.gate.ready(at, s.running.len().max(busy))
        {
            return None;
        }
        while let Some(c) = self.checks.pop(at) {
            if self.check_matches(&c) {
                // Частоту считаем от реального старта. Отменённая до запуска
                // задача не расходует бюджет обращений к серверу.
                self.checks.recent.insert(c.target.endpoint, at);
                self.checks.running.push(Active {
                    check: c.clone(),
                    started: at,
                });
                self.checks.gate.started(at);
                self.stats.started += 1;
                return Some(c);
            }
            self.checks.cancelled += 1;
        }
        None
    }
    fn check_matches(&self, c: &Check) -> bool {
        self.generation == c.generation
            && self
                .failed
                .get(&c.target)
                .is_some_and(|trial| trial.last_flow == c.request)
            && c.target.network == self.network
    }
    pub fn check_current(&self, c: &Check) -> bool {
        self.check_matches(c)
            && Instant::now() <= c.deadline()
            && self.checks.running.iter().any(|a| a.check.same(c))
    }
    pub fn end_check(&mut self, c: Check, ok: bool) {
        self.finish_check(c, Some(ok))
    }
    pub fn finish_check(&mut self, c: Check, result: Option<bool>) {
        let Some(i) = self.checks.running.iter().position(|a| a.check.same(&c)) else {
            return;
        };
        self.checks.running.swap_remove(i);
        if !self.check_matches(&c) {
            self.checks.cancelled += 1;
            return;
        }
        if Instant::now() > c.deadline() {
            self.checks.expired += 1;
            return;
        }
        match result {
            Some(true) => {
                self.stats.probe_ok += 1;
                // Верифицированный прямой ответ отменяет предшествующий
                // разрыв. Более поздний ответ по плану уже не даёт пары.
                if let Some(trial) = self.failed.get_mut(&c.target) {
                    trial.direct_reset = None;
                }
                // Выполнено прямое рукопожатие TLS на том же интерфейсе.
                // Для группы это исключение, точная привязка здесь не создаётся.
                let wall = now();
                let mono = Instant::now();
                let catalog = &mut self.config.catalog;
                let changed = catalog.update_direct_clear_bindings(&c.target, wall, mono);
                if catalog.domain_state.direct_clear(&c.target, wall) || changed {
                    self.catalog_revision += 1;
                    self.dirty = true;
                }
                self.checks.direct.insert(c.target, mono);
            }
            Some(false) => self.stats.probe_fail += 1,
            None => self.stats.probe_unknown += 1,
        }
    }
}
