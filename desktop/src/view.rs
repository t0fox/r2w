use super::*;
use resources::Resources;
use screen::{Index, strings, sync, unit};
use serde::{Deserialize, Serialize};
use slint::Model;
use std::{collections::BTreeSet, time::Instant};
pub(crate) mod geneva;

// Slint принимает смещения в байтах UTF-8. Проверяем тем же разбором,
// что и при записи, включая ограничение числа различных доменов.
fn invalid_worker_range(input: &str) -> (i32, i32) {
    let mut start = 0;
    let mut hosts = BTreeSet::new();
    for (end, c) in input
        .char_indices()
        .chain(std::iter::once((input.len(), ',')))
    {
        if c != ',' && !c.is_whitespace() {
            continue;
        }
        if start < end {
            let Ok(entry) = engine::Workers::parse(&input[start..end]) else {
                return (start as i32, end as i32);
            };
            hosts.extend(entry.hosts().iter().cloned());
            if hosts.len() > 8 {
                return (start as i32, end as i32);
            }
        }
        start = end + c.len_utf8();
    }
    (0, input.len() as i32)
}

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct Preferences {
    light: bool,
    still: bool,
    compact: bool,
    collect: bool,
    cpu_folded: bool,
    ram_folded: bool,
    cpu_mobile_folded: bool,
    // В узком окне по умолчанию видна только сводка RSS.
    ram_mobile_open: bool,
}
#[test]
fn resource_cards_keep_both_layouts_in_legacy_preferences() {
    let mut prefs: Preferences = serde_json::from_str(r#"{"light":true,"still":true}"#).unwrap();
    assert!(!prefs.cpu_folded && !prefs.ram_folded);
    assert!(!prefs.cpu_mobile_folded && !prefs.ram_mobile_open);
    prefs.cpu_folded = true;
    prefs.ram_mobile_open = true;
    let saved = serde_json::to_string(&prefs).unwrap();
    let restored: Preferences = serde_json::from_str(&saved).unwrap();
    assert!(restored.light && restored.still);
    assert!(restored.cpu_folded && !restored.ram_folded);
    assert!(!restored.cpu_mobile_folded && restored.ram_mobile_open);
}

fn load<T: serde::de::DeserializeOwned + Default>(name: &str) -> T {
    local_data()
        .ok()
        .and_then(|path| {
            let p = path.join(name);
            if std::fs::metadata(&p).ok()?.len() > 2_000_000 {
                return None;
            }
            serde_json::from_slice(&std::fs::read(p).ok()?).ok()
        })
        .unwrap_or_default()
}
pub struct View {
    pub ui: Panel,
    pub minimized: bool,
    pub waiting: bool,
    refresh_diagnostics: bool,
    received_at_ms: u64,
    brief: bool,
    tx: mpsc::Sender<Job>,
    snapshot: Snapshot,
    index: Index,
    prefs: Preferences,
    pub resources: Resources,
    open: BTreeSet<String>,
    dialog: String,
    exclusion_base: Option<String>,
    exclusion_edit: Option<engine::ExclusionEdit>,
    geneva_edit: Option<Command>,
    last: Instant,
    clock: Instant,
    wave_clock: graphics::wave::Clock,
    telegram_flow: graphics::telegram::Flow,
    toast_at: Instant,
    ready: bool,
    pending: usize,
    pub(super) worker_request: Option<u64>,
    archive: graphics::Series,
    recent: graphics::Series,
    plot_at: u64,
    archive_at: u64,
    needs_graph: bool,
    live: screen::LiveState,
    frozen: Option<Snapshot>,
}
impl View {
    pub fn new(ui: Panel, tx: mpsc::Sender<Job>, page: i32, update: &str) -> Self {
        let d = ui.global::<D>();
        let prefs: Preferences = load("panel.json");
        graphics::wave::bind(&ui);
        d.set_portable(PORTABLE);
        d.set_light(prefs.light);
        d.set_motion(!prefs.still);
        d.set_collecting(prefs.collect);
        d.set_compact(prefs.compact);
        d.set_cpu_folded(prefs.cpu_folded);
        d.set_ram_folded(prefs.ram_folded);
        d.set_cpu_mobile_folded(prefs.cpu_mobile_folded);
        d.set_ram_mobile_folded(!prefs.ram_mobile_open);
        d.set_titles(strings(&screen::TITLES));
        d.set_update(update.into());
        d.set_version(format!("R2W   v{}", engine::VERSION).into());
        let mut v = Self {
            ui,
            tx,
            prefs,
            waiting: false,
            refresh_diagnostics: false,
            received_at_ms: 0,
            brief: true,
            minimized: false,
            snapshot: Snapshot::default(),
            index: Index::default(),
            resources: Resources::default(),
            open: Default::default(),
            dialog: String::new(),
            exclusion_base: None,
            exclusion_edit: None,
            geneva_edit: None,
            pending: 0,
            worker_request: None,
            ready: false,
            last: Instant::now(),
            clock: Instant::now(),
            wave_clock: graphics::wave::Clock::default(),
            telegram_flow: Default::default(),
            toast_at: Instant::now(),
            archive: Default::default(),
            recent: Default::default(),
            plot_at: 0,
            archive_at: 0,
            needs_graph: true,
            live: Default::default(),
            frozen: None,
        };
        let now = engine::now();
        v.resources.history = load("history.json");
        v.resources
            .history
            .retain(|p| p.at <= now && now - p.at <= 86400);
        v.navigate(page);
        v
    }
    fn save(&self, name: &str, data: &impl Serialize) {
        if let (Ok(path), Ok(json)) = (local_data(), serde_json::to_vec(data)) {
            let _ = self.tx.send(Job::Write(path.join(name), json));
        }
    }
    pub fn toast(&mut self, text: impl AsRef<str>) {
        self.toast_at = Instant::now();
        self.ui.global::<D>().set_toast(text.as_ref().into());
    }
    pub(super) fn copy_text(&self) -> String {
        self.ui
            .global::<D>()
            .get_rows()
            .iter()
            .map(|r| format!("{}  {}  {}", r.label, r.value, r.note))
            .collect::<Vec<_>>()
            .join("\r\n")
    }

    fn copy(&mut self, text: impl Into<String>) {
        match arboard::Clipboard::new().and_then(|mut c| c.set_text(text.into())) {
            Ok(()) => self.toast("Скопировано"),
            Err(e) => self.toast(e.to_string()),
        }
    }
    pub fn request(&mut self, op: Command) {
        let command = !op.query();
        if command {
            if self.pending > 0 {
                return;
            }
            self.pending += 1;
            self.ui.global::<D>().set_busy(true);
        } else if self.waiting || self.pending > 0 {
            return;
        }
        if matches!(
            op,
            Command::Monitor | Command::TelegramMonitor | Command::Status
        ) {
            self.refresh_diagnostics = false;
        }
        self.last = Instant::now();
        self.waiting = true;
        let _ = self.tx.send(Job::Query(op));
    }
    // Сводка, ссылки живых поисков, каталог и общий поиск используют индекс.
    // Другим страницам достаточно краткого ответа до перехода к этим данным.
    fn needs_catalog(&self) -> bool {
        let d = self.ui.global::<D>();
        !self.minimized && (d.get_page() <= 2 || d.get_palette())
    }
    fn shows_history(&self) -> bool {
        let d = self.ui.global::<D>();
        d.get_page() == 2
            && d.get_inspector().is_empty()
            && (d.get_filter() == 5
                || d.get_filter() == 3
                    && self.open.contains("experience-families")
                    && d.get_query().trim().is_empty()
                    && d.get_protocol() == screen::PROTOCOLS[0]
                    && !d.get_network())
    }
    pub(super) fn query(&self) -> Command {
        let d = self.ui.global::<D>();
        if !self.ready || self.needs_catalog() && !self.index.current(&self.snapshot) {
            Command::Status
        } else if d.get_page() == 3 && self.snapshot.telegram_activity.supports_monitor {
            Command::TelegramMonitor
        } else if matches!(d.get_page(), 3 | 7 | 8)
            || d.get_page() == 1 && !d.get_frozen()
            || self.shows_history()
        {
            Command::Monitor
        } else {
            Command::Overview
        }
    }
    pub fn tick(&mut self) {
        if self.minimized {
            return;
        }
        let d = self.ui.global::<D>();
        if self.toast_at.elapsed().as_secs() >= 5 && !d.get_toast().is_empty() {
            d.set_toast("".into())
        }
        let interval = match d.get_page() {
            0 | 1 | 3 | 4 | 5 | 7 | 8 => 950,
            2 => 2900,
            _ => 4900,
        };
        if self.last.elapsed().as_millis() >= interval {
            self.request(self.query())
        }
    }
    pub fn failure(&mut self, e: io::Error, query: bool) {
        self.ui.global::<D>().set_exclusions_loading(false);
        self.ui.global::<D>().set_geneva_loading(false);
        if !query {
            self.pending = 0;
            self.toast(e.to_string());
            self.request(Command::Status);
            return;
        }
        self.ready = false;
        self.snapshot = Snapshot {
            error: e.to_string(),
            ..Default::default()
        };
        self.index = Index::default();
        self.resources.read(&self.snapshot, false);
        self.unfreeze();
        self.live.reset(&self.ui.global::<D>());
        self.render();
        if self.refresh_diagnostics {
            self.request(Command::Status);
        }
    }
    pub fn receive(&mut self, reply: Reply) {
        let Reply {
            op,
            mut snapshot,
            index,
        } = reply;
        self.received_at_ms = diagnostics::now_ms();
        self.brief = matches!(op, Command::Overview | Command::TelegramMonitor);
        let prev = &mut self.snapshot;
        let changed = snapshot.network_epoch != prev.network_epoch
            || snapshot.network != prev.network
            || snapshot.enabled != prev.enabled;
        let full = index.is_some();
        let stale = !full && !self.index.current(&snapshot);
        let history_changed = op == Command::Monitor && self.index.history != snapshot.outcomes;
        if let Some(i) = index {
            self.index = i
        } else {
            if history_changed {
                self.index.history.clone_from(&snapshot.outcomes);
            } else if changed && op != Command::Monitor {
                self.index.history.clear();
            }
            snapshot.exclusions = prev.exclusions.take();
            snapshot.geneva = prev.geneva.take();
            snapshot.catalog = std::mem::take(&mut prev.catalog);
            snapshot.boxes = std::mem::take(&mut prev.boxes);
            snapshot.experience = std::mem::take(&mut prev.experience);
            snapshot.prior_plans = std::mem::take(&mut prev.prior_plans);
            snapshot.domain_state = std::mem::take(&mut prev.domain_state);
        }
        if !op.query() {
            self.pending = 0;
        }
        let workers_saved = matches!(
            op,
            Command::TelegramWorkers(_) | Command::TelegramRoutes(..)
        );
        self.snapshot = snapshot;
        self.ready = true;
        if full {
            self.receive_exclusions(&op);
            self.receive_geneva(&op);
        }
        if workers_saved {
            if self.snapshot.error.is_empty() {
                self.ui.global::<D>().set_worker_edit(false);
                self.toast("Маршруты Telegram сохранены");
            } else {
                self.ui
                    .global::<D>()
                    .set_worker_error(self.snapshot.error.as_str().into());
            }
        }
        if changed {
            self.live.reset(&self.ui.global::<D>());
            self.unfreeze()
        }
        let d = self.ui.global::<D>();
        if matches!(d.get_page(), 0 | 7) || self.prefs.collect {
            if self.resources.read(&self.snapshot, self.prefs.collect) {
                self.needs_graph = true;
                self.save("history.json", &self.resources.history)
            }
        }
        let page = d.get_page();
        d.set_dirty(stale && page == 2);
        if full && d.get_palette() {
            screen::commands(&d, &self.snapshot, &self.index, true);
        }
        // Последние замеры меняются независимо от ревизии каталога.
        // При смене ревизии заменяем таблицу только вместе с её индексом.
        let keep_catalog =
            page == 2 && (stale || !changed && !(history_changed && self.shows_history()));
        if !full && (keep_catalog || !changed && matches!(page, 6 | 9)) {
            screen::top(&d, &self.snapshot, true, self.pending > 0);
        } else {
            self.render()
        }
        if stale && self.needs_catalog() {
            self.request(Command::Status)
        } else if self.refresh_diagnostics {
            self.request(self.query())
        }
    }
    pub fn navigate(&mut self, page: i32) {
        if !(0..10).contains(&page) {
            return;
        }
        self.dismiss();
        if self.ui.global::<D>().get_page() == 1 || page == 1 {
            self.live.reset(&self.ui.global::<D>());
            self.unfreeze();
        }
        let d = self.ui.global::<D>();
        self.close_box();
        self.worker_request = None;
        d.set_worker_edit(false);
        d.set_tg_details(false);
        d.set_telegram_hover(false);
        d.set_telegram_focus(-1);
        d.set_exclusions_open(false);
        d.set_geneva_open(false);
        d.set_program_scope("".into());
        if d.get_page() == 0 && page != 0 {
            d.set_ram_hover(0);
            d.invoke_wave_fade(true);
            self.wave_clock.tick(Instant::now(), false);
        }
        d.set_page(page);
        // Если ответ предыдущей страницы ещё в пути, запрашиваем отчёт
        // сразу после него. Повторные переходы не создают очередь запросов.
        self.refresh_diagnostics = matches!(page, 3 | 7) && (self.waiting || self.pending > 0);
        d.set_query("".into());
        d.set_filter(0);
        d.set_live_stage(0);
        d.set_network(false);
        d.set_protocol(screen::PROTOCOLS[0].into());
        d.set_filters(strings(screen::filters(page)));
        d.set_hero_visible(true);
        self.needs_graph = true;
        self.frame();
        self.render();
        if self.ready {
            self.request(self.query())
        }
    }
    pub fn render(&mut self) {
        let d = self.ui.global::<D>();
        let s = &self.snapshot;
        let page = d.get_page();
        screen::top(&d, s, self.ready, self.pending > 0);
        if page == 2 && !d.get_inspector().is_empty() {
            if screen::inspector(&d, s, &self.index) {
                return;
            }
            self.close_box();
        }
        if page == 0 || page == 2 {
            self.index.summary(&d)
        }
        if page == 0 || page == 1 {
            screen::counts(&d, self.frozen.as_ref().filter(|_| page == 1).unwrap_or(s))
        }
        if page == 0 || page == 7 {
            self.graphs()
        }
        let d = self.ui.global::<D>();
        let s = &self.snapshot;
        let mut rows = match page {
            0 => {
                screen::overview(&d, s);
                return;
            }
            1 => self.live.rows(&d, self.frozen.as_ref().unwrap_or(s)),
            2 => screen::boxes(&d, s, &self.index, &self.open),
            3 => {
                let rows = screen::services(&d, s, page);
                let t = self.clock.elapsed().as_secs_f32();
                self.telegram_flow.update(s, self.motion(), t);
                self.telegram_flow.frame(&d, t);
                rows
            }
            4..=5 => screen::services(&d, s, page),
            8 => screen::logs(&d, s),
            _ => screen::system(&d, s, page, &self.open),
        };
        if rows.is_empty() {
            rows.push(screen::row(
                "Нет записей",
                "",
                "Измените фильтр или дождитесь новых событий.",
                0,
            ))
        }
        sync(d.get_rows(), rows, |m| d.set_rows(m));
    }
    pub fn motion(&self) -> bool {
        let d = self.ui.global::<D>();
        !self.minimized
            && d.get_motion()
            && (d.get_page() == 0 && d.get_hero_visible()
                || d.get_page() == 3
                    && d.get_diagram()
                    && !d.get_telegram_paused()
                    && !d.get_worker_edit()
                    && d.get_hero_visible())
    }
    pub fn frame(&mut self) {
        let d = self.ui.global::<D>();
        let t = self.clock.elapsed().as_secs_f32();
        if d.get_motion() {
            d.set_brand_step((t * 40. / 7.5) as i32 % 40);
        }
        match d.get_page() {
            0 => {
                let playing =
                    self.motion() && d.get_enabled() && !d.get_failed() && !d.get_wave_paused();
                let (swell, drift) = self.wave_clock.tick(Instant::now(), playing);
                if playing {
                    d.set_swell(swell);
                    d.set_drift(drift);
                }
            }
            3 => self.telegram_flow.frame(&d, t),
            _ => (),
        }
    }
    fn graphs(&mut self) {
        let d = self.ui.global::<D>();
        let s = &self.snapshot;
        let p = self.resources.recent.back().copied().unwrap_or_default();
        d.set_cpu(unit(p.system, true).into());
        d.set_cpu_engine(unit(p.service, true).into());
        d.set_cpu_gui(unit(p.gui, true).into());
        d.set_ram(unit(p.value(0, false), false).into());
        d.set_ram_engine(unit(p.value(1, false), false).into());
        d.set_ram_gui(unit(p.value(2, false), false).into());
        d.set_load((p.system.unwrap_or_default() / 100.) as f32);
        d.set_cpu_engine_load((p.service.unwrap_or_default() / 100.) as f32);
        d.set_cpu_gui_load((p.gui.unwrap_or_default() / 100.) as f32);
        d.set_slot_count(s.capacity.min(16) as i32);
        d.set_capacity((s.stats.active as f32 / s.capacity.max(1) as f32).min(1.));
        d.set_slots(if s.capacity == 0 {
            "Нет замеров".into()
        } else {
            format!("{} / {}", s.stats.active, s.capacity).into()
        });
        let now = engine::now();
        if d.get_page() == 0 {
            let total = p.engine as f64 + p.panel as f64;
            let share = if total == 0. {
                -1.
            } else {
                p.engine as f64 / total
            };
            d.set_ram_share(share as f32);
            d.set_ram_engine_kib(p.engine as f32 / 1024.);
            d.set_ram_gui_kib(p.panel as f32 / 1024.);
            if d.get_active_cpu_folded() {
                // При раскрытии обработчик «cpu» сразу запросит свежий график.
                self.needs_graph = false;
                return;
            }
            self.plot_at = now;
            self.recent = self
                .resources
                .recent
                .iter()
                .map(|p| (p.at, p.system))
                .collect();
            let span = if d.get_cpu_range() == 0 { 60 } else { 300 };
            let peak = self
                .recent
                .iter()
                .filter(|(at, _)| now.saturating_sub(*at) <= span)
                .filter_map(|(_, n)| *n)
                .reduce(f64::max);
            d.set_chart_ceiling(peak.map_or_else(Default::default, |v| {
                format!("{}%", graphics::ceiling(v)).into()
            }));
            let chart = graphics::Plot {
                points: self.recent.clone(),
                end: now,
                span,
                cpu: true,
            };
            d.on_chart(move |w, h, light, _| chart.render(w, h, light));
            d.set_chart_serial(d.get_chart_serial().wrapping_add(1));
        } else if self.needs_graph || now.abs_diff(self.archive_at) >= 15 {
            let span = if d.get_graph_range() == 0 {
                7200
            } else {
                86400
            };
            let cpu = d.get_graph_mode() == 1;
            self.archive = self
                .resources
                .history
                .iter()
                .filter(|p| p.at <= now && now - p.at <= span)
                .map(|p| (p.at, p.value(d.get_graph_source(), cpu)))
                .collect();
            let peak = self.archive.iter().filter_map(|(_, v)| *v).reduce(f64::max);
            self.archive_at = now;
            let chart = graphics::Plot {
                points: self.archive.clone(),
                end: now,
                span,
                cpu,
            };
            d.on_history(move |w, h, light, _| chart.render(w, h, light));
            d.set_history_serial(d.get_history_serial().wrapping_add(1));
            let text = if self.archive.is_empty() {
                "Нет измерений за период. Для записи включите сбор при открытой панели.".to_owned()
            } else {
                format!(
                    "Точек {}   ·   Пик {}   ·   Последнее значение {}",
                    self.archive.len(),
                    unit(peak, cpu),
                    unit(self.archive.last().and_then(|p| p.1), cpu)
                )
            };
            d.set_graph_stats(text.into());
        }
        self.needs_graph = false;
    }
    pub fn cursor(&self, x: f32, archive: bool) {
        let d = self.ui.global::<D>();
        let (points, end, span) = if archive {
            (
                &self.archive,
                self.archive_at,
                if d.get_graph_range() == 0 {
                    7200
                } else {
                    86400
                },
            )
        } else {
            (
                &self.recent,
                self.plot_at,
                if d.get_cpu_range() == 0 { 60 } else { 300 },
            )
        };
        let at = end.saturating_sub(((1. - x.clamp(0., 1.)) * span as f32) as u64);
        let i = points.partition_point(|p| p.0 < at);
        let result = points[i.saturating_sub(1)..]
            .iter()
            .take(2)
            .min_by_key(|p| p.0.abs_diff(at))
            .filter(|p| p.0.abs_diff(at) <= if archive { 30 } else { 4 })
            .map_or_else(
                || "Нет замера".to_owned(),
                |p| {
                    format!(
                        "{} · {}",
                        screen::time(p.0),
                        unit(p.1, !archive || d.get_graph_mode() == 1)
                    )
                },
            );
        if archive {
            d.set_graph_caption(result.into())
        } else {
            d.set_plot_caption(result.into())
        }
    }
    fn unfreeze(&mut self) {
        self.frozen = None;
        self.ui.global::<D>().set_frozen(false)
    }
    pub fn commands(&mut self) {
        screen::commands(&self.ui.global::<D>(), &self.snapshot, &self.index, false);
        if self.ready && !self.index.current(&self.snapshot) {
            self.request(Command::Status);
        }
    }
    pub fn dismiss(&mut self) {
        let d = self.ui.global::<D>();
        d.set_palette(false);
        d.set_dialog("".into());
        d.set_commands(Default::default());
        self.exclusion_edit = None;
        self.geneva_edit = None;
        self.dialog.clear()
    }
    pub fn apply(&mut self) {
        match self.dialog.as_str() {
            "stop" => self.request(Command::Stop),
            "clear" => self.request(Command::Clear),
            "exclusions-reload" => self.reload_exclusions(),
            "geneva-reload" => self.reload_geneva(),
            "geneva-save" => {
                if let Some(command) = self.geneva_edit.take() {
                    self.request(command);
                }
            }
            "exclusions-save" => {
                if let Some(edit) = self.exclusion_edit.take() {
                    self.request(Command::Exclusions(edit));
                }
            }
            "purge" => {
                self.resources.history.clear();
                self.save("history.json", &self.resources.history);
                self.needs_graph = true;
                self.render()
            }
            _ => (),
        }
        self.dismiss();
    }
    pub fn filter_targets(&self) {
        let d = self.ui.global::<D>();
        d.set_covered_open(
            !d.get_box_query().trim().is_empty()
                || !d.get_box_protocol().is_empty()
                || !d.get_plan_filter().is_empty(),
        );
        screen::filter_targets(&d, &self.index);
    }
    fn back_to_catalog(&mut self) {
        self.close_box();
        self.render();
    }
    fn close_box(&self) {
        let d = self.ui.global::<D>();
        d.set_target_scroll(0.);
        d.set_inspector("".into());
        d.set_box_query("".into());
        d.set_box_protocol("".into());
        d.set_plan_filter("".into());
        d.set_exact_target("".into());
        d.set_proof_key("".into());
        d.set_plan_key("".into());
        d.set_targets(Default::default());
        d.set_all_targets(Default::default());
        d.set_target_lines(Default::default());
        d.set_covered_open(false);
        d.set_has_covered(false);
        d.set_plans(Default::default());
    }
    pub fn key(&mut self, key: KeyCode, ctrl: bool) -> bool {
        let d = self.ui.global::<D>();
        match key {
            KeyCode::Escape
                if !d.get_palette()
                    && d.get_dialog().is_empty()
                    && !d.get_inspector().is_empty() =>
            {
                self.back_to_catalog()
            }
            KeyCode::Escape
                if d.get_page() == 1
                    && !d.get_palette()
                    && d.get_dialog().is_empty()
                    && self.live.collapse() =>
            {
                self.render()
            }
            KeyCode::Escape => self.dismiss(),
            KeyCode::KeyK if ctrl && d.get_dialog().is_empty() => self.action("palette"),
            KeyCode::ArrowDown | KeyCode::ArrowUp if d.get_palette() => {
                let n = d.get_commands().row_count() as i32;
                if n > 0 {
                    let choice = (d.get_choice() + if key == KeyCode::ArrowDown { 1 } else { -1 })
                        .rem_euclid(n);
                    screen::choose_command(&d, choice as usize);
                }
            }
            KeyCode::Slash
                if !d.get_palette()
                    && d.get_dialog().is_empty()
                    && !(d.get_page() == 2 && d.get_exclusions_open())
                    && matches!(d.get_page(), 1 | 2 | 8) =>
            {
                d.set_focus_query(!d.get_focus_query())
            }
            KeyCode::F5 => self.request(Command::Status),
            _ => return false,
        }
        true
    }

    pub(super) fn worker_reply(
        &mut self,
        id: u64,
        result: io::Result<(engine::Workers, engine::ProxyDomains)>,
    ) {
        let d = self.ui.global::<D>();
        if self.worker_request != Some(id) || !d.get_worker_edit() || d.get_page() != 3 {
            return;
        }
        self.worker_request = None;
        match result {
            Ok((workers, proxy)) => {
                d.set_proxy_hosts(proxy.hosts().join(", ").into());
                d.set_proxy_mode(match proxy.mode() {
                    "own" => 1,
                    "public" => 2,
                    _ => 0,
                });
                d.set_worker_hosts(workers.hosts().join(", ").into());
                d.set_worker_ready(true);
            }
            Err(_) => {
                d.set_worker_error("Список недоступен. Закройте и снова откройте настройки.".into())
            }
        }
    }

    fn exclusion_message(&self, message: &str, error: bool) {
        let d = self.ui.global::<D>();
        d.set_exclusions_message(message.into());
        d.set_exclusions_invalid(error);
    }

    fn receive_exclusions(&mut self, op: &Command) {
        let d = self.ui.global::<D>();
        let list = self.snapshot.exclusions.as_ref();
        d.set_exclusions_available(list.is_some());
        if d.get_exclusions_loading() {
            d.set_exclusions_loading(false);
            d.set_exclusions_dirty(false);
            self.exclusion_base = None;
        }
        let Some(list) = list else { return };
        let saved = matches!(op, Command::Exclusions(_));
        if saved && !self.snapshot.exclusion_error.is_empty() {
            let error = self.snapshot.exclusion_error.clone();
            self.exclusion_message(&error, true);
            self.toast(error);
            return;
        }
        if !saved && d.get_exclusions_dirty() {
            if self.exclusion_base.as_deref() != Some(list.text()) {
                self.exclusion_message(
                    "Список уже изменён. Скопируйте свои правки и перечитайте список.",
                    true,
                );
            }
            return;
        }
        if saved
            || (d.get_exclusions_open() || self.exclusion_base.is_some())
                && self.exclusion_base.as_deref() != Some(list.text())
        {
            self.exclusion_base = Some(list.text().to_owned());
            d.set_exclusions_text(list.text().replace("\r\n", "\n").into());
            d.set_exclusions_dirty(false);
            self.exclusion_message("", false);
        }
        if saved {
            if matches!(
                op,
                Command::Exclusions(
                    engine::ExclusionEdit::Add(_) | engine::ExclusionEdit::AddDomain(_)
                )
            ) {
                self.close_box();
            }
            if self.snapshot.error.is_empty() {
                self.exclusion_message("Исключения применены", false);
                self.toast("Исключения применены");
            } else {
                self.exclusion_message(&self.snapshot.error, true);
                self.toast(self.snapshot.error.clone());
            }
        }
    }

    fn reload_exclusions(&mut self) {
        let d = self.ui.global::<D>();
        if self.pending != 0 || self.waiting {
            self.toast("Дождитесь обновления каталога");
            return;
        }
        d.set_exclusions_loading(true);
        self.exclusion_message("Перечитываем список…", false);
        self.request(Command::Status);
    }

    fn edit_exclusions(&mut self, cmd: &str, arg: &str) {
        let d = self.ui.global::<D>();
        if !self.ready
            || self.pending != 0
            || d.get_exclusions_loading()
            || d.get_file_pending()
            || self.snapshot.exclusions.is_none()
        {
            return;
        }
        let note_ip;
        let (title, note, button) = match cmd {
            "exclusions" => {
                d.set_exclusions_open(!d.get_exclusions_open());
                self.receive_exclusions(&Command::Status);
                return;
            }
            "exclusions-import" | "exclusions-export" => {
                exclusion_files::start(&self.ui, cmd == "exclusions-export");
                return;
            }
            "exclusions-add" => {
                let draft = engine::Exclusions::parse(d.get_exclusions_text().to_string())
                    .and_then(|list| list.append(&d.get_rule_address(), &d.get_rule_comment()));
                match draft {
                    Err(e) => self.exclusion_message(&e.to_string(), true),
                    Ok(next) => {
                        d.set_exclusions_text(next.text().into());
                        d.set_exclusions_dirty(true);
                        d.set_rule_address("".into());
                        d.set_rule_comment("".into());
                        self.exclusion_message("Правило добавлено. Нажмите «Сохранить».", false);
                    }
                }
                return;
            }
            "exclusions-reload" if d.get_exclusions_dirty() => (
                "Перечитать список?".to_owned(),
                "Несохранённые правки будут потеряны.",
                "Перечитать",
            ),
            "exclusions-reload" => {
                self.reload_exclusions();
                return;
            }
            "exclusions-save" => {
                let Some(previous) = self.exclusion_base.clone() else {
                    return;
                };
                let list = d.get_exclusions_text().to_string();
                if let Err(e) = engine::Exclusions::parse(list.clone()) {
                    self.exclusion_message(&e.to_string(), true);
                    return;
                }
                self.exclusion_edit = Some(engine::ExclusionEdit::Replace { previous, list });
                (
                    "Применить исключения?".to_owned(),
                    "R2W удалит привязки и опыт для указанных доменов, их поддоменов и адресов во всех сетях. Активная обработка перезапустится.",
                    "Применить",
                )
            }
            "exclude" | "exclude-domain" => {
                if d.get_exclusions_dirty() {
                    self.back_to_catalog();
                    let d = self.ui.global::<D>();
                    d.set_exclusions_open(true);
                    self.exclusion_message(
                        "Сначала сохраните правки или перечитайте список.",
                        true,
                    );
                    return;
                }
                if cmd == "exclude-domain" {
                    if !engine::Exclusions::valid_domain(arg)
                        || !self.snapshot.catalog.iter().any(|b| b.target.host == arg)
                    {
                        self.toast("Привязка изменилась. Обновите каталог.");
                        return;
                    }
                    self.exclusion_edit = Some(engine::ExclusionEdit::AddDomain(arg.to_owned()));
                    note_ip = format!(
                        "Домен {arg} и его поддомены\n\nR2W удалит их привязки и опыт во всех сетях. Другие сайты на этом IP сохранят свои планы. Обработка перезапустится."
                    );
                    (
                        "Не трогать этот домен?".to_owned(),
                        note_ip.as_str(),
                        "Не трогать",
                    )
                } else {
                    let Ok(ip) = arg.parse::<std::net::IpAddr>() else {
                        return;
                    };
                    if !self
                        .snapshot
                        .catalog
                        .iter()
                        .any(|b| b.target.endpoint.ip() == ip)
                    {
                        self.toast("Привязка изменилась. Обновите каталог.");
                        return;
                    }
                    self.exclusion_edit = Some(engine::ExclusionEdit::Add(ip));
                    note_ip = format!(
                        "Адрес {ip}\n\nR2W пропустит соединения с этим IP на любых портах и удалит его привязки и опыт для всех доменов. Активная обработка перезапустится."
                    );
                    (
                        "Не трогать этот IP?".to_owned(),
                        note_ip.as_str(),
                        "Не трогать",
                    )
                }
            }
            _ => return,
        };
        self.dialog = if cmd == "exclusions-reload" {
            cmd
        } else {
            "exclusions-save"
        }
        .to_owned();
        d.set_dialog(title.into());
        d.set_dialog_note(note.into());
        d.set_confirm(button.into());
    }

    pub fn action(&mut self, id: &str) {
        let d = self.ui.global::<D>();
        let s = &self.snapshot;
        let (cmd, arg) = id.split_once(':').unwrap_or((id, ""));
        match cmd {
            "page" => {
                if let Ok(page) = arg.parse() {
                    self.navigate(page)
                }
            }
            "tab" => {
                if let Ok(tab) = arg.parse::<i32>() {
                    if d.get_page() != 2 {
                        self.navigate(2)
                    }
                    self.ui.global::<D>().set_program_scope("".into());
                    self.ui.global::<D>().set_filter(tab);
                    self.render()
                }
            }
            "exclusions" | "exclusions-save" | "exclusions-reload" | "exclusions-add"
            | "exclusions-import" | "exclusions-export" | "exclude" | "exclude-domain" => {
                self.edit_exclusions(cmd, arg)
            }
            "geneva" | "geneva-check" | "geneva-save" | "geneva-remove" | "geneva-reload"
            | "geneva-import" => self.edit_geneva(cmd),
            "back" => self.back_to_catalog(),
            "origin" => {
                let Some((key, id)) = arg.split_once(':') else {
                    return;
                };
                if !s
                    .boxes
                    .iter()
                    .any(|b| b.plans.iter().any(|p| p.id == id) && catalog::box_key(b) == key)
                {
                    self.toast("План этой коробки изменился. Обновите каталог.");
                    return;
                }
                self.navigate(2);
                self.action(&format!("plan:{arg}"));
            }
            "program" => {
                let Some((scope, plan)) = arg.split_once(':') else {
                    return;
                };
                self.navigate(2);
                let d = self.ui.global::<D>();
                d.set_program_scope(scope.into());
                d.set_query(plan.into());
                d.set_filter(4);
                self.render();
            }
            "covered" => screen::toggle_covered(&d),
            "box" | "plan" | "history-plan" => {
                self.close_box();
                let (key, plan) = arg.split_once(':').unwrap_or((arg, ""));
                d.set_plan_key(plan.into());
                // Совпадение с номером коробки или ID любого её плана открывает
                // все цели коробки, как в boxMatches и renderBoxes панели R2O.
                let query = d.get_query().trim().to_lowercase();
                let whole_box = self.index.whole_box_match(&self.snapshot, key, &query);
                // В истории искали в том числе прежний ID. В самой коробке
                // его уже нет, поэтому открываем все цели действующего плана.
                if cmd == "history-plan" {
                    d.set_plan_filter(plan.into());
                } else if !whole_box {
                    d.set_box_query(d.get_query());
                }
                d.set_covered_open(
                    cmd != "history-plan"
                        && (!query.is_empty() || d.get_protocol() != screen::PROTOCOLS[0]),
                );
                if cmd != "history-plan" && d.get_protocol() != screen::PROTOCOLS[0] {
                    d.set_box_protocol(d.get_protocol());
                }
                d.set_inspector(key.into());
                self.render()
            }
            "focus" => {
                if d.get_page() != 2 {
                    self.navigate(2);
                } else {
                    self.dismiss();
                }
                self.close_box();
                let Some((i, entry)) = self
                    .index
                    .search
                    .iter()
                    .enumerate()
                    .find(|(_, entry)| entry.identity == arg)
                else {
                    self.toast("Привязка изменилась. Выберите цель заново.");
                    return;
                };
                let t = &self.snapshot.catalog[i].target;
                let d = self.ui.global::<D>();
                d.set_inspector(entry.group.as_str().into());
                d.set_plan_key(entry.plan_id.as_str().into());
                d.set_box_query(format!("{} {}", t.host, t.endpoint).into());
                d.set_exact_target(arg.into());
                d.set_proof_key(format!("binding:{arg}").into());
                self.render()
            }
            "lookup" | "matches" => {
                // В старом снимке нет сети и профиля. У нового замера без
                // подтверждения не приписываем успех совпавшей по имени цели.
                let mut entries = s
                    .catalog
                    .iter()
                    .enumerate()
                    .filter(|(_, b)| format!("{} {}", b.target.host, b.target.endpoint) == arg);
                let single = entries
                    .next()
                    .filter(|_| cmd == "lookup" && entries.next().is_none())
                    .map(|(i, _)| self.index.search[i].identity.clone());
                if let Some(identity) = single {
                    self.action(&format!("focus:{identity}"));
                } else {
                    self.navigate(2);
                    let d = self.ui.global::<D>();
                    d.set_query(arg.into());
                    d.set_filter(6);
                    self.render();
                }
            }
            "record" => {
                if let Some((key, query)) = arg.split_once(':') {
                    self.open.insert(format!("history:{key}"));
                    d.set_filter(5);
                    d.set_query(query.into());
                    self.render()
                }
            }
            "live-prev" | "live-next" if d.get_page() == 1 => {
                self.live.turn(&d, cmd == "live-next");
                self.render()
            }
            "fold" if d.get_page() == 1 && arg.starts_with("event:") => {
                self.live.inspect(id);
                self.render()
            }
            "fold" => {
                if !self.open.remove(arg) {
                    self.open.insert(arg.to_owned());
                }
                self.render()
            }
            "copy-plan" => {
                if let Some(p) = d.get_plans().iter().find(|p| p.id == arg) {
                    self.copy(p.source.to_string());
                }
            }
            "binding" => {
                if let Some(i) = self.index.search.iter().position(|r| r.identity == arg) {
                    let b = &s.catalog[i];
                    self.copy(format!(
                        "{} · {} · {:?} · {} мс · {}",
                        b.target.host,
                        b.target.endpoint,
                        b.recipe,
                        b.ms,
                        b.recipe.description()
                    ))
                }
            }
            "toggle" => self.request(if s.enabled || s.desired {
                Command::Disable
            } else {
                Command::Enable
            }),
            "telegram" => self.request(if s.telegram {
                Command::TelegramOff
            } else {
                Command::TelegramOn
            }),
            "meta" => self.request(if s.meta_enabled {
                Command::MetaOff
            } else {
                Command::MetaOn
            }),
            "cf" => self.request(Command::TelegramCf(!s.telegram_cf)),
            "tcp-reserve" => self.request(Command::TelegramNoTcp(!s.telegram_no_tcp)),
            "workers" => {
                // Номер запроса уникален и после пересоздания окна из трея.
                static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
                self.worker_request = None;
                d.set_worker_ready(false);
                d.set_worker_error("".into());
                d.set_worker_hosts("".into());
                d.set_proxy_hosts("".into());
                d.set_proxy_error("".into());
                d.set_proxy_mode(0);
                d.set_worker_edit(!d.get_worker_edit());
                if d.get_worker_edit() {
                    let id = NEXT.fetch_add(1, Ordering::Relaxed);
                    self.worker_request = Some(id);
                    if self.tx.send(Job::LoadWorkers(id)).is_err() {
                        self.worker_reply(id, Err(io::ErrorKind::NotConnected.into()));
                    }
                }
                self.render()
            }
            "workers-save"
                if !d.get_busy()
                    && d.get_ready()
                    && d.get_worker_edit()
                    && d.get_worker_ready() =>
            {
                match engine::Workers::parse(d.get_worker_hosts().as_str()) {
                    Ok(hosts) => {
                        let mode = match d.get_proxy_mode() {
                            1 => "own",
                            2 => "public",
                            _ => "mixed",
                        };
                        match engine::ProxyDomains::parse(mode, &d.get_proxy_hosts()) {
                            Ok(proxy) => self.request(Command::TelegramRoutes(hosts, proxy)),
                            Err(reason) => d.set_proxy_error(reason.into()),
                        }
                    }
                    Err(reason) => {
                        let input = d.get_worker_hosts();
                        let (start, end) = invalid_worker_range(input.as_str());
                        d.set_worker_start(start);
                        d.set_worker_end(end);
                        d.set_worker_error(reason.into());
                        d.set_worker_focus(!d.get_worker_focus());
                    }
                }
            }
            "product" => {
                if let Some(i) = arg.parse::<u8>().ok().filter(|i| *i < 7) {
                    self.request(Command::MetaProduct(i, s.meta_disabled & (1 << i) != 0))
                }
            }
            "probe" => self.request(Command::Probe),
            "check" => self.request(Command::MetaCheck),
            "dc" => self.request(Command::TelegramCheck),
            "refresh" => self.request(Command::Status),
            "upgrade" if !d.get_update_busy() => update_now(None),
            "install-update"
                if !PORTABLE && !d.get_update_busy() && !d.get_update_version().is_empty() =>
            {
                update_now(Some((
                    d.get_update_version().to_string(),
                    d.get_update_hash().to_string(),
                )));
            }
            "export" if self.ready => {
                let current = self.index.current(s);
                let refresh = !current
                    || self.brief
                    || diagnostics::now_ms().abs_diff(self.received_at_ms) > 2_000
                    || s.enabled && s.telegram && s.telegram_activity.runtime.is_none();
                let result = start_export(
                    &self.tx,
                    || {
                        diagnostics::Report::capture(
                            s,
                            self.received_at_ms,
                            current,
                            &self.resources.recent,
                            self.prefs.collect.then_some(&self.resources.history),
                        )
                    },
                    refresh,
                );
                match result {
                    Ok(message) => self.toast(message),
                    Err(e) => self.toast(e.to_string()),
                }
            }
            "palette" if d.get_dialog().is_empty() => {
                self.dismiss();
                let d = self.ui.global::<D>();
                d.set_search("".into());
                d.set_palette(true);
                self.commands();
            }
            "select" => {
                if let Some(item) = d.get_commands().row_data(d.get_choice() as usize) {
                    self.action(item.id.as_str())
                }
            }
            "copy" => self.copy(self.copy_text()),
            "proxy" => self.copy("tg://socks?server=127.0.0.1&port=11443"),
            "source" => self.copy(screen::SOURCE),
            "release-list" => self.copy(format!("{}/releases", screen::SOURCE)),
            "licenses" => self.copy(
                [
                    include_str!("../../THIRD_PARTY_NOTICES.md"),
                    include_str!("../../LICENSE"),
                    include_str!("../../docs/slint-GPL-3.0-only.txt"),
                    include_str!("../slint/assets/OFL-manrope.txt"),
                    include_str!("../slint/assets/OFL-plexmono.txt"),
                    include_str!("../slint/assets/OFL-unbounded.txt"),
                ]
                .join("\n\n"),
            ),
            "releases" => self.copy(format!(
                "{}/releases/latest/download/R2W.exe",
                screen::SOURCE
            )),
            "freeze" => {
                if d.get_frozen() {
                    self.unfreeze();
                    self.request(Command::Monitor)
                } else {
                    self.frozen = Some(Snapshot {
                        stats: s.stats.clone(),
                        activity: s.activity.clone(),
                        path_checks: s.path_checks.clone(),
                        outcomes: s.outcomes.clone(),
                        ..Default::default()
                    });
                    d.set_frozen(true)
                }
                self.render()
            }
            "protocol" => {
                let table = screen::PROTOCOLS;
                let i = table
                    .iter()
                    .position(|v| d.get_protocol() == *v)
                    .unwrap_or(0);
                d.set_protocol(table[(i + 1) % table.len()].into());
                self.render()
            }
            "tg-details" => {
                d.set_tg_details(!d.get_tg_details());
                self.render()
            }
            "tg-pause" if d.get_motion() && d.get_page() == 3 => {
                d.set_telegram_paused(!d.get_telegram_paused());
                self.frame();
            }
            "tg-frame" => self.frame(),
            "routes" => {
                d.set_telegram_hover(false);
                d.set_telegram_focus(-1);
                self.frame();
                self.render()
            }
            "clear" | "stop" | "purge" => {
                let (title, note, button) = match cmd {
                    "clear" => (
                        "Сбросить каталог?",
                        "Будут удалены все привязки и опыт Discovery. Настройки сохранятся.",
                        "Сбросить",
                    ),
                    "purge" => (
                        "Стереть историю?",
                        "Измерения CPU и памяти будут удалены с этого компьютера.",
                        "Стереть",
                    ),
                    _ => (
                        "Завершить R2W?",
                        "Обработка соединений остановится. Движок сохранит каталог и завершит работу.",
                        "Завершить",
                    ),
                };
                self.dialog = cmd.to_owned();
                d.set_dialog(title.into());
                d.set_dialog_note(note.into());
                d.set_confirm(button.into());
            }
            "updates" | "autostart" | "minimize" => {
                match setting(cmd, None).and_then(|v| setting(cmd, Some(!v))) {
                    Ok(_) => self.render(),
                    Err(e) => self.toast(e.to_string()),
                }
            }
            "wave" if d.get_motion() && d.get_page() == 0 => {
                d.set_wave_paused(!d.get_wave_paused());
                self.frame();
            }
            "light" | "motion" | "compact" | "collect" => {
                match cmd {
                    "light" => {
                        self.prefs.light = !self.prefs.light;
                        d.set_light(self.prefs.light)
                    }
                    "motion" => {
                        self.prefs.still = !self.prefs.still;
                        d.set_motion(!self.prefs.still)
                    }
                    "compact" => {
                        self.prefs.compact = !self.prefs.compact;
                        d.set_compact(self.prefs.compact)
                    }
                    _ => {
                        self.prefs.collect = !self.prefs.collect;
                        d.set_collecting(self.prefs.collect)
                    }
                }
                self.save("panel.json", &self.prefs);
                self.needs_graph = true;
                self.frame();
                self.render()
            }
            "fold-resources" => {
                self.prefs.cpu_folded = d.get_cpu_folded();
                self.prefs.ram_folded = d.get_ram_folded();
                self.prefs.cpu_mobile_folded = d.get_cpu_mobile_folded();
                self.prefs.ram_mobile_open = !d.get_ram_mobile_folded();
                self.save("panel.json", &self.prefs);
            }
            "cpu" | "graph" => {
                self.needs_graph = true;
                self.graphs()
            }
            _ => (),
        }
    }
}
