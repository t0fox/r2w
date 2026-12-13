//! После сбоя клиентского соединения возможна ограниченная повторная проверка.
//! Сетью занимается адаптер Windows. Сама проверка не создаёт привязку.
use super::*;
use std::collections::VecDeque;

const LIMIT: usize = 8;
const RETAIN: Duration = Duration::from_secs(30);
const REFRESH: Duration = Duration::from_secs(90);

pub struct Check {
    pub target: Target,
    generation: u64,
    request: u64,
    at: Instant,
}
#[derive(Default)]
pub(super) struct Followup {
    queue: VecDeque<Check>,
    recent: HashMap<SocketAddr, Instant>,
    direct: HashMap<Target, Instant>,
    running: Option<u64>,
}
impl Followup {
    pub(super) fn schedule(&mut self, f: &Flow, at: Instant) {
        let t = &f.target;
        if f.recipe == Recipe::Direct {
            self.cancel(t);
            return;
        }
        // Уже запланированная проверка нужна последней попытке. Не сдвигаем
        // срок и не расширяем лимит обращений к одному серверу.
        if let Some(queued) = self.queue.iter_mut().find(|job| &job.target == t) {
            queued.request = f.id;
            return;
        }
        if t.transport != 6
            || t.endpoint.port() != 443
            || !matches!(t.shape, SHAPE_MODERN | SHAPE_LEGACY)
            || t.prefix
            || self.queue.len() >= LIMIT
            || self.recent.len() >= 32
            || self.recent.contains_key(&t.endpoint)
            || !public(t.endpoint.ip())
            || t.host.parse::<std::net::IpAddr>().is_ok()
            || !t.host.contains('.')
            || t.host.ends_with('.')
            || t.host.ends_with(".local")
            || t.host.ends_with(".internal")
        {
            return;
        }
        self.recent.insert(t.endpoint, at);
        self.queue.push_back(Check {
            target: t.clone(),
            generation: f.generation,
            request: f.id,
            at,
        });
    }
    pub(super) fn cancel(&mut self, target: &Target) {
        self.queue.retain(|c| &c.target != target);
        self.direct.remove(target);
    }
    pub(super) fn prune(&mut self, at: Instant) {
        self.recent
            .retain(|_, t| at.saturating_duration_since(*t) < REFRESH);
        self.direct
            .retain(|_, t| at.saturating_duration_since(*t) < RETAIN);
        self.queue
            .retain(|c| at.saturating_duration_since(c.at) < RETAIN);
    }
    pub(super) fn pending(&self) -> usize {
        self.queue.len() + usize::from(self.running.is_some())
    }
    pub(super) fn prefer_direct(&self, t: &Target, at: Instant) -> bool {
        self.direct
            .get(t)
            .is_some_and(|time| at.saturating_duration_since(*time) < RETAIN)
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
    pub fn next_check(&mut self, at: Instant) -> Option<Check> {
        if self.checks.running.is_some() || self.checks.queue.is_empty() {
            return None;
        }
        self.checks.prune(at);
        while let Some(c) = self.checks.queue.pop_front() {
            if self.check_matches(&c) {
                self.checks.running = Some(c.request);
                self.stats.started += 1;
                return Some(c);
            }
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
        self.checks.running == Some(c.request) && self.check_matches(c) && c.at.elapsed() < RETAIN
    }
    pub fn end_check(&mut self, c: Check, ok: bool) {
        self.finish_check(c, Some(ok))
    }
    pub fn finish_check(&mut self, c: Check, result: Option<bool>) {
        let current = self.check_current(&c);
        if self.checks.running == Some(c.request) {
            self.checks.running = None;
        }
        if !current {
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
