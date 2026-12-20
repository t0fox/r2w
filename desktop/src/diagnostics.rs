//! Ограниченный отчёт панели, как в r2o-controller/src/diagnostics/report.rs.
//! IPC и файл остаются разными границами доверия. В отчёт не попадают
//! имена, сетевые интерфейсы, адреса, настройки Worker, правила Geneva
//! и свободный текст.
use crate::resources::Point;
use engine::{Observation, Snapshot, Target};
use serde::Serialize;
use std::{
    cmp::Reverse,
    collections::VecDeque,
    io::{self, Write},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    sync::mpsc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub const WAIT: Duration = Duration::from_millis(1800);
const MAX_BYTES: usize = 448 * 1024;
const MAX_ROWS: usize = 1024;
const ACTIVITY: usize = 24;
const OUTCOMES: usize = 80;
const CHECKS: usize = 80;

mod connections;
pub use connections::Connections;

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub fn versions_match(engine_version: &str) -> Option<bool> {
    let running = semver::Version::parse(engine_version).ok()?;
    let panel = semver::Version::parse(engine::VERSION).ok()?;
    Some(running == panel)
}

fn mask(endpoint: &mut SocketAddr) {
    // set_ip не очищает scope_id IPv6.
    *endpoint = SocketAddr::new(
        if endpoint.is_ipv4() {
            Ipv4Addr::UNSPECIFIED.into()
        } else {
            Ipv6Addr::UNSPECIFIED.into()
        },
        endpoint.port(),
    );
}

fn hide_target(t: &mut Target) {
    t.host.clear();
    t.network.clear();
    t.interface = 0;
    mask(&mut t.endpoint);
}

fn check_ids(group: &mut String, plan: &mut String) {
    if !matches!(
        group.as_str(),
        engine::boxes::GENERIC | engine::boxes::VOICE
    ) && !group
        .strip_prefix("box-")
        .is_some_and(|id| id.len() == 8 && id.bytes().all(|c| c.is_ascii_hexdigit()))
    {
        group.clear();
    }
    if plan.len() != 32 || !plan.bytes().all(|c| c.is_ascii_hexdigit()) {
        plan.clear();
    }
}

fn measurement(mut event: Observation) -> Observation {
    event.host.clear();
    mask(&mut event.endpoint);
    if !matches!(
        event.stage.as_str(),
        "pending"
            | "ACK"
            | "cancelled"
            | "incomplete"
            | "timeout"
            | "reset"
            | "alert"
            | "quic-denied"
            | "invalid"
            | "http_error"
            | "closed"
            | "protocol"
            | "application"
    ) {
        event.stage.clear();
    }
    if let Some(run) = &mut event.execution {
        run.network.clear();
        run.interface = 0;
        for id in run.picked.iter_mut().chain(&mut run.saved) {
            check_ids(&mut id.box_id, &mut id.plan_id);
        }
    }
    event
}

fn route(label: &str) -> bool {
    matches!(
        label,
        "Прямой WSS" | "Прямой TCP" | "CFProxy" | "CFWorker" | "HTTP/2"
    )
}

fn route_key(key: &str) -> bool {
    key.strip_prefix("dc")
        .and_then(|v| v.split_once(':'))
        .is_some_and(|(dc, path)| {
            dc.parse::<u32>().is_ok()
                && matches!(path, "direct-wss" | "cf-proxy" | "cf-worker" | "cf-h2")
        })
}

// Нельзя копировать Snapshot целиком. В нём есть настройки и журнал, а
// каталог, группы и дубликаты программ могут занимать несколько мегабайт.
fn sanitized(s: &Snapshot, catalog_current: bool) -> Snapshot {
    let mut out = Snapshot {
        version: semver::Version::parse(&s.version)
            .map(|v| format!("{}.{}.{}", v.major, v.minor, v.patch))
            .unwrap_or_default(),
        running: s.running,
        enabled: s.enabled,
        desired: s.desired,
        cpu: s.cpu,
        memory: s.memory,
        capacity: s.capacity,
        stats: s.stats.clone(),
        meta_enabled: s.meta_enabled,
        meta_disabled: s.meta_disabled,
        protection: s.protection.iter().take(7).cloned().collect(),
        telegram: s.telegram,
        telegram_cf: s.telegram_cf,
        telegram_no_tcp: s.telegram_no_tcp,
        telegram_activity: s.telegram_activity.clone(),
        dc_checks: s
            .dc_checks
            .iter()
            .take(engine::TELEGRAM_DCS.len() * 2)
            .cloned()
            .collect(),
        activity: s
            .activity
            .iter()
            .take(ACTIVITY)
            .cloned()
            .map(measurement)
            .collect(),
        outcomes: s
            .outcomes
            .iter()
            .take(OUTCOMES)
            .cloned()
            .map(measurement)
            .collect(),
        path_checks: s.path_checks.iter().take(CHECKS).cloned().collect(),
        ..Default::default()
    };
    out.stats.client_tls.last = out.stats.client_tls.last.take().filter(|v| {
        matches!(
            v.as_ref(),
            "execution-only"
                | "recheck-only"
                | "transport-only"
                | "encrypted-content-unknown"
                | "handshake-progress"
                | "unmatched-execution"
                | "catalog-changed"
                | "unknown-client-profile"
                | "no-current-owner"
                | "no-comparable-local-success"
                | "preference-withdrawn"
                | "later-server-hello"
        )
    });
    if catalog_current {
        let mut rows: Vec<_> = s.catalog.iter().collect();
        if rows.len() > MAX_ROWS {
            rows.select_nth_unstable_by_key(MAX_ROWS, |row| Reverse(row.at));
            rows.truncate(MAX_ROWS);
        }
        rows.sort_unstable_by_key(|row| Reverse(row.at));
        out.catalog = rows.into_iter().cloned().collect();
        for row in &mut out.catalog {
            hide_target(&mut row.target);
            check_ids(&mut row.report.box_id, &mut row.report.plan_id);
        }
    }
    for check in &mut out.path_checks {
        hide_target(&mut check.target);
    }
    let tg = &mut out.telegram_activity;
    tg.last_error.clear();
    tg.last_dial_error.clear();
    if let Some(runtime) = &mut tg.runtime {
        runtime.active_sessions.clear();
        runtime.recent_sessions.clear();
        if !route(&runtime.last_success_route) {
            runtime.last_success_route.clear();
        }
        runtime.sessions_by_route.retain(|key, _| route_key(key));
        runtime.ttfb.retain(|key, _| route_key(key));
    }
    for check in &mut out.dc_checks {
        if !route(&check.via) {
            check.via.clear();
        }
        if !matches!(
            check.stage.as_str(),
            "ok" | "timeout" | "invalid" | "unavailable" | "pending"
        ) {
            check.stage.clear();
        }
    }
    out
}

/// Состояние очереди в момент снимка. Отменённая задача ещё может
/// занимать слот, но уже не относится к выполняемым проверкам.
#[derive(Serialize, Default)]
pub struct Progress {
    pub waiting: usize,
    pub running: usize,
    pub cancelled: usize,
}

#[derive(Serialize, Default)]
pub struct ProbeQueue {
    pub raw_tls: Progress,
    pub http3: Progress,
}

impl ProbeQueue {
    pub fn from_snapshot(s: &Snapshot) -> Self {
        let mut queue = Self::default();
        for check in s.path_checks.iter().take(CHECKS) {
            let stage = if check.target.transport == 17 {
                &mut queue.http3
            } else {
                &mut queue.raw_tls
            };
            if check.cancelled {
                stage.cancelled += 1;
            } else if check.elapsed_ms.is_some() {
                stage.running += 1;
            } else {
                stage.waiting += 1;
            }
        }
        queue
    }
}

/// Сводка только по видимому окну событий. Локальный отказ, протокольный
/// ответ и воспроизведение видео имеют разный смысл.
#[derive(Serialize, Default)]
pub struct Video {
    pub active: usize,
    pub outcomes: usize,
    pub quic_denied: usize,
    pub tls_replies: usize,
    pub timeouts: usize,
}
impl Video {
    pub fn from_snapshot(s: &Snapshot) -> Self {
        let mut v = Self::default();
        v.active = s
            .activity
            .iter()
            .take(ACTIVITY)
            .filter(|r| engine::video_host(&r.host))
            .count();
        for r in s
            .outcomes
            .iter()
            .take(OUTCOMES)
            .filter(|r| engine::video_host(&r.host))
        {
            v.outcomes += 1;
            match r.stage.as_str() {
                "quic-denied" => v.quic_denied += 1,
                "protocol" | "application" if r.transport == 6 && r.shape != 7 => {
                    v.tls_replies += 1
                }
                "timeout" => v.timeouts += 1,
                _ => {}
            }
        }
        v
    }
}

#[derive(Serialize)]
struct Budget {
    max_bytes: usize,
    omitted_bindings: usize,
    omitted_samples: usize,
}

// Такой же расчёт, как в diagnostics/report.rs R2O. Считаем размер
// сериализованных объектов один раз, включая запятые между строками.
fn json_size(value: &impl Serialize) -> io::Result<usize> {
    #[derive(Default)]
    struct Count(usize);
    impl Write for Count {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.0 += data.len();
            Ok(data.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut counter = Count::default();
    serde_json::to_writer(&mut counter, value)?;
    Ok(counter.0)
}

fn reserve_rows(rows: &[impl Serialize], kept: usize, free: &mut usize) -> io::Result<usize> {
    let mut count = kept;
    for row in &rows[kept..] {
        let cost = json_size(row)? + usize::from(count > 0);
        if cost > *free {
            break;
        }
        *free -= cost;
        count += 1;
    }
    Ok(count)
}

#[derive(Serialize)]
pub struct Report {
    schema: &'static str,
    panel_version: &'static str,
    portable: bool,
    captured_at_ms: u64,
    exported_at_ms: u64,
    refresh: &'static str,
    catalog_current: bool,
    engine_error: bool,
    panel_commit: Option<&'static str>,
    versions_match: Option<bool>,
    connections: Connections,
    video: Video,
    probe_queue: ProbeQueue,
    report_budget: Budget,
    // Самые новые точки идут первыми. Значения CPU в процентах, память в байтах.
    resources: Vec<Point>,
    #[serde(flatten)]
    snapshot: Snapshot,
}

impl Report {
    pub fn capture(
        s: &Snapshot,
        received: u64,
        current: bool,
        recent: &VecDeque<Point>,
        history: Option<&VecDeque<Point>>,
    ) -> Self {
        let mut resources: Vec<_> = recent.iter().rev().take(301).copied().collect();
        let oldest = resources.last().map_or(u64::MAX, |p| p.at);
        if let Some(history) = history {
            resources.extend(
                history
                    .iter()
                    .rev()
                    .filter(|p| p.at < oldest)
                    .take(5760)
                    .copied(),
            );
        }
        let mut report = Self {
            schema: "r2w-diagnostics-v1",
            panel_version: engine::VERSION,
            portable: crate::PORTABLE,
            captured_at_ms: received,
            exported_at_ms: 0,
            refresh: "cached",
            catalog_current: current,
            engine_error: !s.error.is_empty(),
            panel_commit: option_env!("GITHUB_SHA")
                .filter(|v| v.len() == 40 && v.bytes().all(|c| c.is_ascii_hexdigit())),
            versions_match: versions_match(&s.version),
            connections: Connections::from_snapshot(s),
            video: Video::from_snapshot(s),
            probe_queue: ProbeQueue::from_snapshot(s),
            report_budget: Budget {
                max_bytes: MAX_BYTES,
                omitted_bindings: 0,
                omitted_samples: 0,
            },
            resources,
            snapshot: sanitized(s, current),
        };
        report.report_budget.omitted_bindings = s.catalog.len() - report.snapshot.catalog.len();
        report
    }

    pub fn refresh(&mut self, deadline: Instant, rx: mpsc::Receiver<Snapshot>) {
        self.refresh = match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(s) => {
                self.captured_at_ms = now_ms();
                self.catalog_current = true;
                self.engine_error = !s.error.is_empty();
                self.versions_match = versions_match(&s.version);
                self.connections = Connections::from_snapshot(&s);
                self.video = Video::from_snapshot(&s);
                self.probe_queue = ProbeQueue::from_snapshot(&s);
                self.snapshot = sanitized(&s, true);
                self.report_budget.omitted_bindings = s.catalog.len() - self.snapshot.catalog.len();
                "ok"
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => "unavailable",
            Err(mpsc::RecvTimeoutError::Timeout) => "timeout",
        };
    }

    pub fn used_fallback(&self) -> bool {
        matches!(self.refresh, "timeout" | "unavailable")
    }

    fn encode(&mut self) -> io::Result<Vec<u8>> {
        self.exported_at_ms = now_ms();
        // Резервируем обязательные поля, события и максимальное число
        // цифр в счётчиках пропусков. Без выделения ещё одной копии снимка.
        let mut samples = std::mem::take(&mut self.resources);
        let mut bindings = std::mem::take(&mut self.snapshot.catalog);
        self.report_budget.omitted_samples += samples.len();
        self.report_budget.omitted_bindings += bindings.len();
        let base = json_size(self)?;
        let mut free = MAX_BYTES
            .checked_sub(base)
            .ok_or_else(|| io::Error::other("Превышен размер отчёта"))?;
        // Приоритет у последних пяти минут и свежих привязок.
        let recent = reserve_rows(&samples[..samples.len().min(301)], 0, &mut free)?;
        let rows = reserve_rows(&bindings, 0, &mut free)?;
        let points = reserve_rows(&samples, recent, &mut free)?;
        samples.truncate(points);
        bindings.truncate(rows);
        self.resources = samples;
        self.snapshot.catalog = bindings;
        self.report_budget.omitted_samples -= points;
        self.report_budget.omitted_bindings -= rows;
        let mut bytes = vec![0; MAX_BYTES - free];
        let mut writer = &mut bytes[..];
        serde_json::to_writer(&mut writer, self)?;
        let rest = writer.len();
        bytes.truncate(bytes.len() - rest);
        Ok(bytes)
    }

    pub fn save(&mut self, file: &Path) -> io::Result<()> {
        let bytes = self.encode()?;
        let mut output = std::fs::File::create_new(file)?;
        if let Err(e) = output.write_all(&bytes).and_then(|()| output.flush()) {
            drop(output);
            let _ = std::fs::remove_file(file);
            return Err(e);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
