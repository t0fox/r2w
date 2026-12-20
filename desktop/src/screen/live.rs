//! Порядок и перелистывание поисков из R2O e34cb8a, panel.js:livePage/renderLivePage.
//! Полный список хранит текущие показания для поиска и копирования, а Slint
//! отрисовывает до шести подключений и подробности одного выбранного.
use super::*;
use crate::LiveLine;
use std::{collections::HashMap, ops::Range};

struct Entry {
    key: String,
    line: LiveLine,
    details: Range<usize>,
    group: usize,
}

const PAGE: usize = 6;
type Filters = (usize, i32, SharedString, SharedString);

#[derive(Default)]
pub struct LiveState {
    filters: Option<Filters>,
    order: Vec<String>,
    page: usize,
    selected: String,
    last: Vec<LiveLine>,
    last_group: usize,
}

fn clock(ms: u64) -> SharedString {
    let secs = ms / 1000;
    match secs {
        0..3600 => format!("{}:{:02}", secs / 60, secs % 60),
        _ => format!("{}:{:02}:{:02}", secs / 3600, secs / 60 % 60, secs % 60),
    }
    .into()
}

impl LiveState {
    pub fn reset(&mut self, d: &D) {
        *self = Self::default();
        d.set_live_lines(Default::default());
    }

    fn rewind(&mut self, d: &D) {
        self.collapse();
        d.set_live_revision(d.get_live_revision().wrapping_add(1));
    }

    pub fn turn(&mut self, d: &D, next: bool) {
        if next && !d.get_live_last() {
            self.page += 1;
        } else if !next && self.page > 0 {
            self.page -= 1;
        } else {
            return;
        }
        self.rewind(d);
    }

    pub fn inspect(&mut self, id: &str) {
        let open = self.selected != id;
        self.collapse();
        if open {
            self.selected.push_str(id);
        }
    }

    pub fn collapse(&mut self) -> bool {
        let open = !self.selected.is_empty();
        self.selected.clear();
        self.last.clear();
        open
    }

    // Не сортируем по времени замера. Изменение ACK, задержки или состояния
    // не должно переставлять строку под указателем при новом опросе службы.
    fn show(&mut self, d: &D, rows: &mut Vec<Item>, entries: Vec<Entry>, counts: &mut [usize; 4]) {
        let mut pool = HashMap::with_capacity(entries.len());
        let mut keys = Vec::with_capacity(entries.len());
        for Entry {
            mut key,
            line,
            details,
            group,
        } in entries
        {
            if pool.contains_key(&key) {
                key.push_str(&format!("#{}", keys.len()));
            }
            keys.push(key.clone());
            pool.insert(key, (line, details, group));
        }
        if !self.selected.is_empty() {
            if let Some((line, details, group)) = pool.get(&self.selected) {
                self.last_group = *group;
                self.last.clear();
                self.last.push(line.clone());
                self.last
                    .extend(rows[details.clone()].iter().cloned().map(|data| LiveLine {
                        data,
                        ..Default::default()
                    }));
            } else if let Some(line) = self.last.first_mut() {
                line.phase = "Из прошлого снимка".into();
                line.data.tone = 0;
                counts[self.last_group] += 1;
                rows.push(head(&line.phase, ""));
                rows.extend(self.last.iter().map(|line| line.data.clone()));
            } else {
                self.collapse();
            }
        }
        self.order
            .retain(|k| pool.contains_key(k) || self.selected == *k);
        let known: BTreeSet<_> = self.order.iter().map(String::as_str).collect();
        let added = keys
            .into_iter()
            .filter(|key| !known.contains(key.as_str()))
            .collect::<Vec<_>>();
        self.order.extend(added);
        let total = self.order.len();
        let last = total.saturating_sub(1) / PAGE;
        self.page = self
            .order
            .iter()
            .position(|k| *k == self.selected)
            .map_or(self.page.min(last), |i| i / PAGE);
        let start = self.page * PAGE;
        let end = (start + PAGE).min(total);
        let mut lines = Vec::with_capacity(PAGE + self.last.len());
        let mut open_index = -1;
        for key in &self.order[start..end] {
            if self.selected == *key {
                open_index = lines.len() as i32;
                lines.extend(self.last.iter().cloned());
            } else if let Some((item, _, _)) = pool.remove(key) {
                lines.push(item);
            }
        }
        sync(d.get_live_lines(), lines, |m| d.set_live_lines(m));
        d.set_live_open_index(open_index);
        d.set_live_first(self.page == 0);
        d.set_live_last(self.page == last);
        d.set_live_range(if total == 0 {
            "0 из 0".into()
        } else if start + 1 == end {
            format!("{end} из {total}").into()
        } else {
            format!("{}–{end} из {total}", start + 1).into()
        });
    }

    pub fn rows(&mut self, d: &D, s: &Snapshot) -> Vec<Item> {
        let m = &s.stats;
        let q = d.get_query().trim().to_lowercase();
        let protocol = d.get_protocol();
        let filter = d.get_filter();
        let scope = d.get_live_stage() as usize;
        let filters = (scope, filter, protocol.clone(), d.get_query());
        if self.filters.as_ref() != Some(&filters) {
            self.filters = Some(filters);
            self.order.clear();
            self.page = 0;
            self.rewind(d);
        }
        let mut entries = Vec::new();
        let mut occurrences: HashMap<String, usize> = HashMap::new();
        let mut counts = [0usize; 4];
        let mut rows = Vec::new();
        if filter == 4 {
            rows.push(head("Синтез TLS", format!("Применено {}", m.synthesized)));
        } else if filter != 3 {
            rows.push(head(
                "Ранжирование",
                format!(
                    "{} · резерв {} · проверки {} · успешные {}",
                    m.ranked, m.fallbacks, m.started, m.probe_ok
                ),
            ));
        }
        if matches!(filter, 0 | 3) {
            let start = rows.len();
            for c in &s.path_checks {
                let t = &c.target;
                let (kind, name) = if t.transport == 17 {
                    ("QUIC", "HTTP/3")
                } else {
                    ("TLS", "RAW · TLS")
                };
                if protocol != PROTOCOLS[0] && protocol != kind {
                    continue;
                }
                let (state, tone) = match (c.cancelled, c.elapsed_ms, c.promoted) {
                    (true, _, _) => ("Отменена".to_owned(), 0),
                    (_, Some(elapsed), _) => (format!("Выполняется · {elapsed} мс"), 1),
                    (_, None, true) => (format!("Повышен приоритет · {} мс", c.wait_ms), 2),
                    (_, None, false) => (format!("В очереди · {} мс", c.wait_ms), 2),
                };
                let mut note = format!("{name} · {} · интерфейс {}", t.endpoint, t.interface);
                if t.transport != 17 {
                    note.push_str(&format!(" · профиль {}", t.profile));
                }
                if c.elapsed_ms.is_some() {
                    note.push_str(&format!(" · ожидание {} мс", c.wait_ms));
                }
                if !q.is_empty()
                    && !format!("{} {} {state} {note} {kind}", t.host, t.network)
                        .to_lowercase()
                        .contains(&q)
                {
                    continue;
                }
                let group = if c.cancelled {
                    3
                } else if c.elapsed_ms.is_some() {
                    1
                } else {
                    2
                };
                counts[group] += 1;
                if scope != 0 && scope != group {
                    continue;
                }
                let item = link(
                    row(&t.host, &state, note, tone),
                    format!("matches:{} {}", t.host, t.endpoint),
                );
                let key = format!(
                    "check:{}:{}:{}:{}:{}",
                    t.interface, t.profile, t.transport, t.endpoint, t.host
                );
                let line = LiveLine {
                    check: true,
                    address: item.note.clone(),
                    phase: item.value.clone(),
                    elapsed: clock(c.elapsed_ms.unwrap_or(c.wait_ms)),
                    data: Item {
                        step: if c.cancelled {
                            4
                        } else if c.elapsed_ms.is_some() {
                            1
                        } else {
                            0
                        },
                        ..item.clone()
                    },
                };
                entries.push(Entry {
                    key,
                    line,
                    details: 0..0,
                    group,
                });
                rows.push(item);
            }
            if rows.len() > start || filter == 3 {
                rows.insert(
                    start,
                    head(
                        "Проверки соединения",
                        format!(
                            "В работе {} · в очереди {} · лимит {}",
                            counts[1], counts[2], m.check_limit
                        ),
                    ),
                );
            }
        }
        d.set_live_info(
            rows.iter()
                .filter(|r| r.header)
                .map(|r| format!("{} {}", r.label, r.value))
                .collect::<Vec<_>>()
                .join("   ·   ")
                .into(),
        );
        for (group, title, set) in [
            (1, "Активные поиски", &s.activity),
            (3, "Последние результаты", &s.outcomes),
        ] {
            if filter == 3 {
                break;
            }
            let found = set
                .iter()
                .filter(|r| {
                    (protocol == PROTOCOLS[0] || protocol == proto(r.shape, r.transport))
                        && match filter {
                            1 => !r.warm,
                            2 => r.warm,
                            4 => r.recipe.is_synthesized(),
                            _ => true,
                        }
                })
                .filter(|r| flow_matches(r, &q))
                .collect::<Vec<_>>();
            counts[group] += found.len();
            if scope != 0 && scope != group {
                continue;
            }
            if !found.is_empty() || scope == 0 {
                rows.push(head(title, found.len()));
            }
            for r in found {
                let mut item = flow_row(r);
                // Observation.at — время снимка. Номер потока и попытки
                // сохраняются от первого ожидания до итогового события.
                let mut key = format!(
                    "fold:event:{}:{}:{}:{}:{}",
                    r.id, r.attempt, r.transport, r.endpoint, r.host
                );
                let occurrence = occurrences.entry(key.clone()).or_default();
                if *occurrence > 0 {
                    key.push_str(&format!("#{}", *occurrence));
                }
                *occurrence += 1;
                let expanded = self.selected == key;
                item.id = key.clone().into();
                item.opened = expanded;
                let line = LiveLine {
                    data: Item {
                        step: if group == 3 { 4 } else { item.step },
                        tone: if group == 1 { 1 } else { item.tone },
                        ..item.clone()
                    },
                    elapsed: clock(r.ms),
                    phase: if r.stage == "pending" && r.acked {
                        stage("ACK")
                    } else {
                        stage(&r.stage)
                    }
                    .into(),
                    address: format!("{} · {}", proto(r.shape, r.transport), r.endpoint).into(),
                    check: false,
                };
                rows.push(item);
                let start = rows.len();
                if expanded {
                    rows.push(Item {
                        depth: 1,
                        ..row(
                            "Попытка",
                            r.attempt,
                            format!(
                                "Соединение {} · {} · {} · {} мс · {}",
                                r.id,
                                r.endpoint,
                                time(r.at),
                                r.ms,
                                source_name(r)
                            ),
                            1,
                        )
                    });
                    rows.push(Item {
                    depth: 1,
                    ..if r.stage == "quic-denied" {
                        row("Решение", "Перейти на TCP", "У видеосервера нет подтверждённого плана QUIC. Результат TCP проверяется отдельно.", 5)
                    } else if r.recipe.is_synthesized() {
                        row("План", plan(r.recipe), r.recipe.description().replace('\n', " · "), 2)
                    } else { row("План", plan(r.recipe), explanation(r.recipe), 2) }
                });
                    if let Some(x) = &r.execution {
                        rows.push(Item {
                            depth: 1,
                            ..row(
                                "Источник",
                                source_name(r),
                                format!(
                                    "{} · интерфейс {} · профиль {} · {} · {}",
                                    x.network,
                                    x.interface,
                                    x.profile,
                                    if r.endpoint.is_ipv4() { "IPv4" } else { "IPv6" },
                                    if x.prefix {
                                        "Префикс"
                                    } else {
                                        "Целиком"
                                    }
                                ),
                                1,
                            )
                        });
                        if let Some(p) = &x.picked {
                            rows.push(Item {
                                depth: 1,
                                ..link(
                                    row(
                                        if p.box_id.is_empty() {
                                            "Владельцы плана".into()
                                        } else {
                                            format!("Выбран план · {}", p.box_id)
                                        },
                                        "Открыть →",
                                        &p.plan_id,
                                        1,
                                    ),
                                    catalog::origin_link(x, p),
                                )
                            });
                        }
                    }
                    let action = catalog::outcome_link(r);
                    let note = if let Some(p) = r.execution.as_ref().and_then(|x| x.saved.as_ref())
                    {
                        format!("Подтверждение · {} · {}", p.box_id, p.plan_id)
                    } else if action.starts_with("focus:") {
                        "Открыть исходную привязку".into()
                    } else if action.starts_with("origin:") || action.starts_with("program:") {
                        "Открыть предложенный план".into()
                    } else {
                        "Открыть привязки цели в каталоге".into()
                    };
                    rows.push(Item {
                        depth: 1,
                        ..link(
                            row(
                                if r.transport == 17 {
                                    "UDP"
                                } else if r.acked {
                                    "Получен ACK"
                                } else {
                                    "Нет ACK"
                                },
                                stage(&r.stage),
                                note,
                                5,
                            ),
                            action,
                        )
                    });
                }
                entries.push(Entry {
                    key,
                    line,
                    details: start..rows.len(),
                    group,
                });
            }
        }
        self.show(d, &mut rows, entries, &mut counts);
        counts[0] = counts[1..].iter().sum();
        let tabs = ["Все", "В работе", "Очередь", "Итоги"]
            .into_iter()
            .zip(counts)
            .map(|(name, n)| SharedString::from(format!("{name}  {n}")))
            .collect();
        sync(d.get_live_tabs(), tabs, |v| d.set_live_tabs(v));
        if counts.get(scope) == Some(&0) {
            rows.push(row(
                "Нет записей",
                "",
                "Измените фильтр или дождитесь новых событий.",
                0,
            ));
        }
        d.set_details(
            if d.get_frozen() {
                "Показ приостановлен"
            } else {
                "В реальном времени"
            }
            .into(),
        );
        d.set_location(
            format!(
                "Последний замер {}     ·     Новый {}     ·     Из каталога {}",
                ms(m.last_ms),
                ms(m.cold_ms),
                ms(m.warm_ms)
            )
            .into(),
        );
        rows
    }
}
