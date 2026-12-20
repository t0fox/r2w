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
    // Номер клиентского потока начинается с 1. Ноль оставлен для кнопки диагностики.
    request: u64,
    recipe: Recipe,
    at: Instant,
}
#[derive(Clone, Copy, Debug, Default)]
pub struct RawEvidence {
    pub syn_ack: bool,
    pub sent: bool,
    pub ack: bool,
    pub tls: bool,
    pub local: bool,
}

/// Суммы по всем потокам одного подключения. Итог последнего запроса
/// передаётся отдельно, чтобы ранний успех не скрыл последующий отказ.
#[derive(Clone, Copy, Debug, Default)]
pub struct QuicSeries {
    pub first_status: Option<u16>,
    pub requests: u32,
    pub completed: u32,
    pub datagrams: u64,
    pub body_bytes: u64,
    pub app_bytes: u64,
    pub budget_passed: bool,
}

#[derive(Clone, Copy, Debug)]
pub enum CheckOutcome {
    Raw(RawEvidence),
    Http3 { status: u16, body_bytes: u64 },
    H3Progress { status: u16, body_bytes: u64 },
    H3Dns,
    H3Limit,
    H3Timeout,
    H3Failed,
    Unknown,
}

impl Check {
    pub fn recipe(&self) -> Recipe {
        self.recipe
    }
    pub fn deadline(&self) -> Instant {
        self.at + RETAIN
    }
    fn same(&self, c: &Check) -> bool {
        self.recipe == c.recipe
            && self.generation == c.generation
            && self.request == c.request
            && self.target == c.target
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
    // Прямое измерение и одна проба с синтезом стоят по одному запуску.
    recent: HashMap<(u8, SocketAddr, bool), Instant>,
    hints: HashMap<Target, (Recipe, Instant)>,
    last_quic: std::collections::VecDeque<(Target, Instant)>,
    running: Vec<Active>,
    gate: limit::Gate,
    expired: u64,
    cancelled: u64,
    deferred: u64,
}

impl Followup {
    fn eligible(t: &Target) -> bool {
        matches!(
            (t.transport, t.shape),
            (6, SHAPE_MODERN | SHAPE_LEGACY) | (17, SHAPE_QUIC)
        ) && t.endpoint.port() == 443
            && (t.transport == 17 || !t.prefix)
            && public(t.endpoint.ip())
            && Exclusions::valid_domain(&t.host)
            && t.interface != 0
            && !t.network.is_empty()
            && t.host.contains('.')
            && !t.host.ends_with('.')
            && !t.host.ends_with(".local")
            && !t.host.ends_with(".internal")
            && (t.transport != 17 || !video_host(&t.host))
    }
    pub(super) fn confirmed(&mut self, t: &Target, at: Instant) {
        self.cancel(t);
        if t.transport == 17 && Self::eligible(t) {
            self.last_quic.retain(|(old, _)| old != t);
            self.last_quic.push_front((t.clone(), at));
            self.last_quic.truncate(8);
        }
    }
    pub(super) fn schedule(&mut self, f: &Flow, at: Instant) {
        let t = &f.target;
        self.hints.remove(t);
        if !Self::eligible(t) {
            return;
        }
        self.enqueue(Check {
            target: t.clone(),
            generation: f.generation,
            request: f.id,
            // До извлечения из очереди это последний неудачный план клиента.
            recipe: f.recipe,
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
            entry.check.recipe = c.recipe;
            return;
        }
        let peer = (c.target.transport, c.target.endpoint);
        if [true, false]
            .iter()
            .any(|&direct| self.recent.contains_key(&(peer.0, peer.1, direct)))
            || self
                .queue
                .iter()
                .any(|entry| (entry.check.target.transport, entry.check.target.endpoint) == peer)
        {
            return;
        }
        self.push(c);
    }
    fn push(&mut self, c: Check) {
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
        self.hints.remove(target);
    }
    fn prune(&mut self, at: Instant) {
        self.last_quic
            .retain(|(_, last)| at.saturating_duration_since(*last) < REFRESH);
        self.recent
            .retain(|_, t| at.saturating_duration_since(*t) < REFRESH);
        self.hints
            .retain(|_, (_, t)| at.saturating_duration_since(*t) < RETAIN);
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
    pub(super) fn preferred(&self, t: &Target, at: Instant) -> Option<Recipe> {
        let &(recipe, time) = self.hints.get(t)?;
        (at.saturating_duration_since(time) < RETAIN).then_some(recipe)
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
    /// Только ранее наблюдавшиеся пары. Замена IP по ответу DNS недопустима.
    pub fn manual_targets(&self, transport: u8, at: Instant) -> Vec<Target> {
        let eligible = |t: &Target| {
            t.transport == transport
                && t.network == self.network
                && !self.config.exclusions.matches(t)
                && Followup::eligible(t)
        };
        if transport == 17 {
            return self
                .checks
                .last_quic
                .iter()
                .filter(|(t, last)| {
                    at.saturating_duration_since(*last) < REFRESH
                        && eligible(t)
                        && !self.failed.contains_key(t)
                        && self
                            .checks
                            .recent
                            .get(&(17, t.endpoint, true))
                            .is_none_or(|started| at.saturating_duration_since(*started) >= REFRESH)
                })
                .map(|(t, _)| t.clone())
                .collect();
        }
        let mut recent: Vec<&Binding> = Vec::with_capacity(9);
        for b in &self.config.catalog.rows {
            if b.target.transport != 6
                || recent
                    .last()
                    .is_some_and(|last| recent.len() == 8 && last.at >= b.at)
                || !eligible(&b.target)
            {
                continue;
            }
            if let Some(i) = recent.iter().position(|v| {
                v.target.host == b.target.host && v.target.endpoint == b.target.endpoint
            }) {
                if recent[i].at >= b.at {
                    continue;
                }
                recent.remove(i);
            }
            let pos = recent.partition_point(|v| v.at >= b.at);
            recent.insert(pos, b);
            recent.truncate(8);
        }
        recent.into_iter().map(|b| b.target.clone()).collect()
    }
    /// Повторная сверка после DNS. Сеть и каталог могли измениться.
    pub fn request_http3(&mut self, target: &Target, at: Instant) -> bool {
        if !self.manual_targets(17, at).contains(target) {
            return false;
        }
        self.checks.enqueue(Check {
            target: target.clone(),
            generation: self.generation,
            request: 0,
            recipe: Recipe::Direct,
            at,
        });
        self.checks
            .queue
            .iter()
            .any(|q| &q.check.target == target && q.check.request == 0)
    }

    fn check_plan(&self, c: &Check) -> Option<Recipe> {
        if c.target.transport == 17 {
            return Some(Recipe::Direct);
        }
        let catalog = &self.config.catalog;
        let wall = now();
        if c.recipe != Recipe::Direct
            && !self
                .checks
                .recent
                .contains_key(&(6, c.target.endpoint, true))
            && !catalog.paused(&c.target, Recipe::Direct, wall)
        {
            return Some(Recipe::Direct);
        }
        let mut tried = self.failed.get(&c.target)?.tried;
        while let Some(recipe) = Recipe::synthesize(&c.target, tried) {
            if !catalog.paused(&c.target, recipe, wall) {
                return Some(recipe);
            }
            tried |= recipe.bit();
        }
        None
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
        while let Some(mut c) = self.checks.pop(at) {
            if self.check_matches(&c)
                && let Some(recipe) = self.check_plan(&c)
            {
                c.recipe = recipe;
                if c.target.transport == 17 {
                    self.stats.h3_started += 1;
                } else {
                    self.stats.raw_started += 1;
                }
                // Частоту считаем от реального старта. Отменённая до запуска
                // задача не расходует бюджет обращений к серверу.
                self.checks.recent.insert(
                    (
                        c.target.transport,
                        c.target.endpoint,
                        c.recipe == Recipe::Direct,
                    ),
                    at,
                );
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
            && !self.config.exclusions.matches(&c.target)
            && self
                .failed
                .get(&c.target)
                .map_or(c.request == 0, |trial| trial.last_flow == c.request)
            && c.target.network == self.network
    }
    pub fn check_current(&self, c: &Check) -> bool {
        self.check_matches(c)
            && Instant::now() <= c.deadline()
            && self.checks.running.iter().any(|a| a.check.same(c))
    }
    pub fn register_http3(&mut self, c: &Check, port: u16) -> bool {
        if port == 0 || c.target.transport != 17 || !self.check_current(c) {
            return false;
        }
        if let std::collections::hash_map::Entry::Vacant(slot) =
            self.own_udp.entry((port, c.target.endpoint))
        {
            slot.insert((c.generation, c.request));
            return true;
        }
        false
    }
    pub fn unregister_http3(&mut self, c: &Check, port: u16) {
        let key = (port, c.target.endpoint);
        if self.own_udp.get(&key) == Some(&(c.generation, c.request)) {
            self.own_udp.remove(&key);
        }
    }
    pub fn end_check(&mut self, c: Check, ok: bool) {
        self.finish_check(c, Some(ok))
    }
    // Совместимость с проверками прямого TLS на записях. Такой ответ не может
    // подтвердить синтезированную программу или обмен HTTP/3.
    pub fn finish_check(&mut self, c: Check, result: Option<bool>) {
        let result = if c.target.transport == 6 && c.recipe == Recipe::Direct {
            result
        } else {
            None
        };
        self.finish(c, result, None, None);
    }
    pub fn complete_check(&mut self, c: Check, outcome: CheckOutcome) {
        self.complete_report(c, outcome, None);
    }
    pub fn complete_report(&mut self, c: Check, outcome: CheckOutcome, series: Option<QuicSeries>) {
        self.finish(c, None, Some(outcome), series);
    }
    fn finish(
        &mut self,
        c: Check,
        mut result: Option<bool>,
        outcome: Option<CheckOutcome>,
        series: Option<QuicSeries>,
    ) {
        if c.target.transport == 17 {
            self.own_udp.retain(|(_, peer), id| {
                *peer != c.target.endpoint || *id != (c.generation, c.request)
            });
        }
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
        if let Some(outcome) = outcome {
            use CheckOutcome::*;
            let s = &mut self.stats;
            if let Some(batch) = series.filter(|_| c.target.transport == 17) {
                s.h3_first_status = batch.first_status;
                s.h3_series += u64::from(batch.requests > 1);
                s.h3_requests += u64::from(batch.requests);
                s.h3_responses += u64::from(batch.completed);
                s.h3_datagrams += batch.datagrams;
                s.h3_series_bytes += batch.body_bytes;
                s.h3_app_bytes += batch.app_bytes;
                s.h3_budget_passed += u64::from(batch.budget_passed);
            }
            result = match (c.target.transport, outcome) {
                (6, Raw(p)) => {
                    s.raw_syn_ack += u64::from(p.syn_ack);
                    s.raw_sent += u64::from(p.sent);
                    s.raw_ack += u64::from(p.ack);
                    s.raw_tls += u64::from(p.tls);
                    if p.local {
                        s.raw_local += 1;
                        None
                    } else if p.syn_ack && p.sent && p.ack && p.tls {
                        s.raw_verified += 1;
                        Some(true)
                    } else if p.tls {
                        None
                    } else {
                        Some(false)
                    }
                }
                (
                    17,
                    Http3 {
                        status: status @ 200..=599,
                        body_bytes,
                    },
                ) if body_bytes <= 256 * 1024 && status != 304 => {
                    s.h3_completed += 1;
                    s.h3_last_status = Some(status);
                    s.h3_bytes += body_bytes;
                    if status < 400 {
                        s.h3_ok += 1;
                        Some(true)
                    } else {
                        s.h3_http_error += 1;
                        None
                    }
                }
                (
                    17,
                    H3Progress {
                        status: status @ 200..=399,
                        body_bytes,
                    },
                ) if status != 304 && (1..=256 * 1024).contains(&body_bytes) => {
                    s.h3_progress += 1;
                    s.h3_progress_status = Some(status);
                    s.h3_partial_bytes += body_bytes;
                    // Данные продолжают поступать, но конец ответа не проверен.
                    None
                }
                (17, H3Timeout) => {
                    s.h3_timeout += 1;
                    Some(false)
                }
                (17, H3Failed) => {
                    s.h3_failed += 1;
                    Some(false)
                }
                (17, other) => {
                    match other {
                        H3Dns => s.h3_dns += 1,
                        H3Limit => s.h3_limit += 1,
                        _ => s.h3_local += 1,
                    }
                    s.h3_unknown += 1;
                    None
                }
                _ => None,
            };
        }
        match result {
            Some(true) => {
                self.stats.probe_ok += 1;
                if c.request == 0 {
                    return;
                }
                let mono = Instant::now();
                self.checks.hints.insert(c.target.clone(), (c.recipe, mono));
                if c.target.transport != 6 || c.recipe != Recipe::Direct {
                    return;
                }
                // Верифицированный прямой ответ отменяет предшествующий
                // разрыв. Более поздний ответ по плану уже не даёт пары.
                if let Some(trial) = self.failed.get_mut(&c.target) {
                    trial.direct_reset = None;
                }
                // Выполнено прямое рукопожатие TLS на том же интерфейсе.
                // Для группы это исключение, точная привязка здесь не создаётся.
                let wall = now();

                let catalog = &mut self.config.catalog;
                let changed = catalog.update_direct_clear_bindings(&c.target, wall, mono);
                if catalog.domain_state.direct_clear(&c.target, wall) || changed {
                    self.catalog_revision += 1;
                    self.dirty = true;
                }
            }
            Some(false) => {
                self.stats.probe_fail += 1;
                // После подтверждённой отправки и неудачи прямого TLS измеряем
                // одну альтернативу на новом сокете. Дедлайн и бюджет общие.
                if c.recipe == Recipe::Direct
                    && matches!(
                        outcome,
                        Some(CheckOutcome::Raw(RawEvidence {
                            syn_ack: true,
                            sent: true,
                            local: false,
                            tls: false,
                            ..
                        }))
                    )
                    && c.target.transport == 6
                    && self.check_plan(&c).is_some()
                {
                    self.checks.push(c);
                }
            }
            None => self.stats.probe_unknown += 1,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn manual_http3_uses_only_recent_quic_and_does_not_promote_a_plan() {
        let at = Instant::now();
        let mut e = Engine::default();
        e.reset("A".into());
        let mut t = Target::new(
            "A",
            1,
            "93.184.216.34:443".parse().unwrap(),
            b"example.org",
            SHAPE_QUIC,
            0,
        )
        .unwrap();
        t.prefix = true;
        assert!(!e.request_http3(&t, at));
        e.checks.confirmed(&t, at);
        assert!(e.request_http3(&t, at));
        assert!(e.request_http3(&t, at));
        let c = e.next_check(at).unwrap();
        assert_eq!(e.live_stats().pending_checks, 1);
        e.complete_check(
            c,
            CheckOutcome::Http3 {
                status: 200,
                body_bytes: 17,
            },
        );
        assert_eq!(e.stats.h3_ok, 1);
        assert_eq!(e.checks.preferred(&t, at), None);
        assert!(e.config.catalog.rows.is_empty());
        assert!(!e.request_http3(&t, at + Duration::from_secs(1)));
        assert!(!e.request_http3(&t, at + REFRESH));
        e.checks.confirmed(&t, at + REFRESH);
        assert!(e.request_http3(&t, at + REFRESH));
        e.reset("A".into());
        assert!(!e.request_http3(&t, at + REFRESH));
    }
    #[test]
    fn first_response_cannot_mask_failed_retry_or_count_twice() {
        let at = Instant::now();
        let mut e = Engine::default();
        e.reset("A".into());
        e.tick(at);
        let t = Target::new(
            "A",
            1,
            "93.184.216.10:443".parse().unwrap(),
            b"example.org",
            SHAPE_QUIC,
            0,
        )
        .unwrap();
        e.checks.confirmed(&t, at);
        assert!(e.request_http3(&t, at));
        let c = e.next_check(at).unwrap();
        let report = Some(QuicSeries {
            first_status: Some(200),
            requests: 2,
            completed: 1,
            datagrams: 9,
            body_bytes: 143,
            app_bytes: 190,
            budget_passed: false,
        });
        e.complete_report(c.clone(), CheckOutcome::H3Timeout, report);
        e.complete_report(
            c,
            CheckOutcome::Http3 {
                status: 200,
                body_bytes: 143,
            },
            report,
        );
        let s = e.live_stats();
        assert_eq!((s.h3_first_status, s.h3_last_status), (Some(200), None));
        assert_eq!(
            (s.h3_series, s.h3_requests, s.h3_responses, s.h3_timeout),
            (1, 2, 1, 1)
        );
        assert_eq!(
            (s.h3_completed, s.h3_ok, s.h3_bytes, s.h3_budget_passed),
            (0, 0, 0, 0)
        );
        assert_eq!(
            (s.h3_datagrams, s.h3_series_bytes, s.h3_app_bytes),
            (9, 143, 190)
        );
        assert!(e.checks.preferred(&t, at).is_none());
        assert!(e.config.catalog.rows.is_empty());
    }
    #[test]
    fn manual_quic_preserves_matching_addresses_and_separates_progress_from_success() {
        let at = Instant::now();
        let mut e = Engine::default();
        e.reset("A".into());
        e.tick(at);
        for i in 1..=12 {
            let t = Target::new(
                "A",
                1,
                SocketAddr::from(([93, 184, 216, i], 443)),
                b"example.org",
                SHAPE_QUIC,
                0,
            )
            .unwrap();
            e.checks.confirmed(&t, at);
            e.checks.confirmed(&t, at);
        }
        let targets = e.manual_targets(17, at);
        assert_eq!(targets.len(), 8);
        assert_eq!(targets[0].endpoint.ip().to_string(), "93.184.216.12");
        e.config.exclusions = Exclusions::parse("93.184.216.12".into()).unwrap();
        assert!(!e.request_http3(&targets[0], at));
        for (i, outcome) in [
            CheckOutcome::H3Dns,
            CheckOutcome::H3Limit,
            CheckOutcome::Unknown,
            CheckOutcome::H3Progress {
                status: 200,
                body_bytes: 180_000,
            },
            CheckOutcome::Http3 {
                status: 206,
                body_bytes: 200_000,
            },
        ]
        .into_iter()
        .enumerate()
        {
            let time = at + Duration::from_secs(i as u64);
            let t = &targets[i + 1];
            assert!(e.request_http3(t, time));
            let c = e.next_check(time).unwrap();
            assert_eq!(c.target, *t);
            e.complete_check(c, outcome);
            assert!(e.checks.preferred(t, time).is_none());
        }
        let s = e.live_stats();
        assert_eq!(
            (s.h3_dns, s.h3_limit, s.h3_local, s.h3_unknown),
            (1, 1, 1, 3)
        );
        assert_eq!(
            (s.h3_progress_status, s.h3_progress, s.h3_partial_bytes),
            (Some(200), 1, 180_000)
        );
        assert_eq!(
            (s.h3_last_status, s.h3_completed, s.h3_bytes, s.h3_ok),
            (Some(206), 1, 200_000, 1)
        );
        assert_eq!(s.probe_ok, 1);
        assert!(e.config.catalog.rows.is_empty());
    }
    #[test]
    fn manual_tls_uses_the_most_recent_eligible_pairs_only() {
        let mut e = Engine::default();
        e.reset("A".into());
        for i in [3, 8, 2, 7, 5, 9, 10, 6, 1, 4, 11, 12] {
            let target = Target::new(
                "A",
                1,
                SocketAddr::from(([93, 184, 216, i], 443)),
                b"example.org",
                SHAPE_MODERN,
                1,
            )
            .unwrap();
            let b = Binding {
                target,
                at: u64::from(i),
                ms: 1,
                report: Default::default(),
                recipe: Recipe::Direct,
                evidence: Evidence::Protocol,
            };
            e.config.catalog.rows.extend([b.clone(), b]);
        }
        e.config.exclusions = Exclusions::parse("93.184.216.12".into()).unwrap();
        let candidates = e.manual_targets(6, Instant::now());
        assert_eq!(candidates.len(), 8);
        for (index, t) in candidates.iter().enumerate() {
            assert_eq!(
                t.endpoint,
                SocketAddr::from(([93, 184, 216, 11 - index as u8], 443))
            );
        }
        e.reset("B".into());
        assert!(e.manual_targets(6, Instant::now()).is_empty());
    }
}
