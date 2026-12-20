//! Представление данных IPC. Результаты замеров и активность приложений учитываются раздельно.
use crate::{D, Item, Metric, PORTABLE, catalog, setting};
use engine::{Observation, Recipe, Snapshot, Target, now};
use slint::{Model, ModelRc, SharedString, VecModel};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Display;
use std::rc::Rc;
mod boxes;
mod families;
pub(crate) mod telegram;
pub use boxes::{boxes, filter_targets, inspector, toggle_covered};
pub const TITLES: [&str; 10] = [
    "Обзор",
    "Живые поиски",
    "Обходы",
    "Telegram",
    "Discord Voice",
    "Meta Protector",
    "Обновления",
    "Система",
    "Журнал",
    "Настройки",
];
pub const PRODUCTS: [&str; 7] = [
    "Facebook",
    "Instagram",
    "WhatsApp",
    "Messenger",
    "Threads",
    "Quest",
    "FB CDN",
];
pub const PROTOCOLS: [&str; 5] = ["Все протоколы", "TLS", "HTTP", "QUIC", "Голос"];
pub const SOURCE: &str = "https://github.com/t0fox/r2w";
pub fn model<T: Clone + 'static>(items: Vec<T>) -> ModelRc<T> {
    Rc::new(VecModel::from(items)).into()
}
pub fn sync<T: Clone + PartialEq + 'static>(
    current: ModelRc<T>,
    items: Vec<T>,
    set: impl FnOnce(ModelRc<T>),
) {
    if let Some(v) = current.as_any().downcast_ref::<VecModel<T>>() {
        if v.row_count() != items.len() {
            v.set_vec(items);
            return;
        }
        for (i, row) in items.into_iter().enumerate() {
            if v.row_data(i).as_ref() != Some(&row) {
                v.set_row_data(i, row)
            }
        }
    } else {
        set(model(items))
    }
}
pub fn strings(names: &[&str]) -> ModelRc<SharedString> {
    model(names.iter().map(|x| (*x).into()).collect())
}
pub fn row(a: impl Display, b: impl Display, n: impl Display, tone: i32) -> Item {
    Item {
        label: a.to_string().into(),
        value: b.to_string().into(),
        note: n.to_string().into(),
        tone,
        ..Default::default()
    }
}
pub fn link(mut item: Item, id: impl Display) -> Item {
    item.id = id.to_string().into();
    item
}
fn toggle(id: &str, title: &str, note: impl Display, on: bool, disabled: bool) -> Item {
    Item {
        toggle: true,
        checked: on,
        disabled,
        ..link(row(title, "", note, 1), id)
    }
}
fn head(a: &str, b: impl Display) -> Item {
    Item {
        header: true,
        ..row(a, b, "", 1)
    }
}
fn metric(label: &str, value: impl Display, tone: i32, id: &str) -> Metric {
    Metric {
        label: label.into(),
        value: value.to_string().into(),
        tone,
        id: id.into(),
    }
}
fn ms(v: Option<u64>) -> String {
    v.map_or_else(|| "—".into(), |x| format!("{x} мс"))
}
pub fn unit(v: Option<f64>, cpu: bool) -> String {
    v.map_or_else(
        || "—".into(),
        |v| {
            if cpu {
                format!("{v:.1}%")
            } else {
                format!("{v:.1} МиБ")
            }
        },
    )
}
pub(super) fn traffic(n: u64) -> String {
    if n < 1024 {
        format!("{n} Б")
    } else if n < 1048576 {
        format!("{:.1} КиБ", n as f64 / 1024.)
    } else {
        format!("{:.1} МиБ", n as f64 / 1048576.)
    }
}
pub fn time(at: u64) -> String {
    use windows_sys::Win32::{
        Foundation::FILETIME,
        System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime},
    };
    let ticks = at.saturating_add(11644473600).saturating_mul(10000000);
    let stamp = FILETIME {
        dwHighDateTime: (ticks >> 32) as u32,
        dwLowDateTime: ticks as u32,
    };
    let mut utc = Default::default();
    let mut local = Default::default();
    if at != 0
        && unsafe {
            FileTimeToSystemTime(&stamp, &mut utc) != 0
                && SystemTimeToTzSpecificLocalTime(std::ptr::null(), &utc, &mut local) != 0
        }
    {
        format!(
            "{:02}.{:02} {:02}:{:02}:{:02}",
            local.wDay, local.wMonth, local.wHour, local.wMinute, local.wSecond
        )
    } else {
        "—".into()
    }
}
fn proto(shape: u8, transport: u8) -> &'static str {
    match (shape, transport) {
        (5, _) => "Голос",
        (_, 17) => "QUIC",
        (7, _) => "HTTP",
        _ => "TLS",
    }
}
fn explanation(recipe: Recipe) -> &'static str {
    match recipe {
        Recipe::Direct => "Прямое соединение",
        Recipe::Middle => "Разделение по середине SNI",
        Recipe::Reverse => "Обратный порядок сегментов",
        Recipe::Header => "Разделение заголовка",
        Recipe::Synthesized(_) => "Синтез порядка сегментов TLS",
        Recipe::Geneva => "Собственная стратегия Geneva",
        Recipe::QuicSplit => "Разделение QUIC",
        Recipe::VoiceBinding => "STUN перед IP Discovery",
    }
}
fn plan(recipe: Recipe) -> String {
    match recipe {
        Recipe::Synthesized(_) => format!("Синтез TLS · вариант {}", recipe.index()),
        _ => format!("{recipe:?}"),
    }
}
fn target(t: &Target) -> String {
    format!(
        "{} · {} · {} · интерфейс {} · профиль {} · {}",
        proto(t.shape, t.transport),
        t.endpoint,
        if t.endpoint.is_ipv4() { "IPv4" } else { "IPv6" },
        t.interface,
        t.profile,
        if t.prefix {
            "Префикс"
        } else {
            "Целиком"
        }
    )
}
fn stage(s: &str) -> &str {
    match s {
        "quic-denied" => "Переход на TCP",
        "closed" => "Соединение закрыто",
        "cancelled" => "Клиент прервал запрос",
        "invalid" => "Неверный ответ",
        "incomplete" => "Не удалось собрать ответ целиком",
        "http_error" => "HTTP вне 200–399",
        "reset" => "Сброс TCP",
        "alert" => "Отказ TLS",
        "pending" => "Ожидание ответа",
        "ACK" => "Получен ACK",
        "protocol" => "Ответ протокола",
        "application" => "Полный HTTP",
        "timeout" => "Тайм-аут",
        "ok" => "Ответ получен",
        "unavailable" => "Недоступен",
        _ => s,
    }
}
fn source_name(r: &Observation) -> &'static str {
    use engine::PlanSource::*;
    match r.execution.as_ref().map(|x| x.source) {
        Some(Exact) => "Точная привязка",
        Some(Group) => "Группа доменов",
        Some(Sibling) => "Родственное имя",
        Some(Saved) => "План из коробки",
        Some(DirectCheck) if r.transport == 17 => "Проверка HTTP/3",
        Some(DirectCheck) => "Прямая проверка",
        Some(Probe) => "Проверка RAW",
        Some(Synthesized) => "Синтез",
        Some(FirstSyn) => "Первый SYN",
        Some(Geneva) => "Правило для домена",
        Some(Standard) => "Штатный подбор",
        None if r.warm => "Каталог",
        None => "Новый",
    }
}

fn flow_matches(r: &Observation, q: &str) -> bool {
    if q.is_empty() {
        return true;
    }
    if let Some(x) = &r.execution {
        if x.network.to_lowercase().contains(q)
            || format!("интерфейс {} профиль {}", x.interface, x.profile).contains(q)
            || x.picked
                .iter()
                .chain(&x.saved)
                .any(|p| p.box_id.contains(q) || p.plan_id.contains(q))
        {
            return true;
        }
    }
    let item = flow_row(r);
    format!(
        "{} {} {} {} {}",
        item.label,
        item.note,
        item.value,
        if r.stage == "quic-denied" {
            "Локальное решение"
        } else {
            explanation(r.recipe)
        },
        if r.stage == "quic-denied" {
            "QUIC"
        } else if r.warm {
            "Каталог"
        } else {
            "Новый"
        }
    )
    .to_lowercase()
    .contains(q)
}

fn flow(r: &Observation) -> Item {
    link(flow_row(r), catalog::outcome_link(r))
}
fn flow_row(r: &Observation) -> Item {
    if r.stage == "quic-denied" {
        return row(
            &r.host,
            stage(&r.stage),
            format!("{} · {} · QUIC отклонён локально", time(r.at), r.endpoint),
            5,
        );
    }
    let (step, tone) = match r.stage.as_str() {
        "pending" => (if r.acked { 2 } else { 1 }, 1),
        "ACK" => (2, 2),
        "protocol" => (3, 3),
        "application" => (4, 3),
        "http_error" | "cancelled" | "incomplete" => (4, 2),
        _ => (4, 4),
    };
    let note = format!(
        "{} · {} · {} · {} · {} · попытка {} · {}",
        time(r.at),
        r.endpoint,
        proto(r.shape, r.transport),
        plan(r.recipe),
        source_name(r),
        r.attempt,
        if r.acked { "ACK" } else { "—" }
    );
    Item {
        step,
        ..row(
            &r.host,
            format!("{} · {} мс", stage(&r.stage), r.ms),
            note,
            tone,
        )
    }
}
fn voice(s: &Snapshot) -> &'static str {
    if !s.enabled {
        return "Обработка выключена";
    }
    let m = &s.stats;
    if m.voice_stage == 0 {
        [
            "Ожидание RTC",
            "Запрос TLS",
            "Ответ TLS",
            "Сброс TCP",
            "Отказ TLS",
            "Тайм-аут TLS",
            "Сервер закрыл TCP",
            "Клиент прервал запрос",
            "Неполный ответ TLS",
        ]
        .get(m.rtc_stage as usize)
    } else {
        [
            "Ожидание RTC",
            "Запрос отправлен",
            "UDP подключён",
            "Обмен RTP",
            "Нет ответа",
            "RTP не подтверждён",
            "Нет активности",
            "Ошибка отправки",
        ]
        .get(m.voice_stage as usize)
    }
    .copied()
    .unwrap_or("Нет данных")
}
fn proxy(s: &Snapshot) -> &str {
    if !s.telegram_status.starts_with("SOCKS5 ·") {
        return if !s.telegram {
            "Прокси выключен"
        } else if s.telegram_status.is_empty() {
            "Ожидание запуска обработки"
        } else {
            &s.telegram_status
        };
    }
    if s.enabled && s.telegram_activity.confirmed > 0 {
        "Получен ответ MTProto"
    } else if s.telegram_activity.active > 0 {
        "Ожидание ответа MTProto"
    } else if s
        .telegram_activity
        .runtime
        .as_ref()
        .is_some_and(|r| r.active_connections > 0)
    {
        "Подключение к Telegram"
    } else {
        "Нет активных сеансов"
    }
}
pub fn top(d: &D, s: &Snapshot, ready: bool, busy: bool) {
    let (headline, emphasis) = if !ready {
        ("Нет связи", "с движком")
    } else if PORTABLE && !s.running {
        ("Готово", "к запуску")
    } else if !s.running {
        ("Служба", "остановлена")
    } else if !s.enabled && s.desired {
        ("Ошибка", "запуска")
    } else if !s.enabled {
        ("Обработка", "выключена")
    } else if s.network.is_empty() {
        ("Ожидание", "сети")
    } else if s.stats.active > 0 {
        ("Идёт", "подбор планов")
    } else {
        ("Обработка", "включена")
    };
    let title = SharedString::from(format!("{headline} {emphasis}"));
    d.set_title(title.clone());
    d.set_status(title);
    d.set_headline(headline.into());
    d.set_emphasis(emphasis.into());
    d.set_failed(!ready || s.running && s.desired && !s.enabled);
    // Быстрый ответ IPC не содержит сам каталог. Используем доступные
    // данные последнего снимка, не запрашивая таблицу при каждом опросе.
    let mut badges = vec![SharedString::default(); 4];
    if ready {
        if s.enabled && s.stats.active > 0 {
            badges[0] = s.stats.active.to_string().into();
        }
        let learned = s.stats.domain_groups.saturating_add(s.boxes.len());
        if learned > 0 {
            badges[2] = learned.to_string().into();
        }
        badges[3] = if !s.telegram {
            "выкл"
        } else if !s.enabled || !s.telegram_status.starts_with("SOCKS5 ·") {
            "—"
        } else if s.telegram_activity.confirmed > 0 {
            "вкл"
        } else if s.telegram_activity.active > 0 {
            "…"
        } else {
            "лок."
        }
        .into();
    }
    sync(d.get_badges(), badges, |model| d.set_badges(model));
    d.set_subtitle(
        if !s.error.is_empty() {
            s.error.as_str()
        } else if s.enabled {
            "Discovery наблюдает за соединениями клиентов."
        } else if PORTABLE {
            "Включите обработку для запуска движка."
        } else {
            "Запустите обработку в службе Windows."
        }
        .into(),
    );
    d.set_ready(ready);
    d.set_busy(busy);
    d.set_enabled(s.enabled);
    d.set_stale(!ready);
    d.set_toggle(
        if busy {
            "Подождите…"
        } else if s.enabled || s.desired {
            "Отключить"
        } else {
            "Включить"
        }
        .into(),
    );
    d.set_telegram(s.telegram);
    d.set_cf(s.telegram_cf);
    d.set_meta(s.meta_enabled);
    d.set_processing(if d.get_page() == 3 {
        s.dc_checks.iter().any(|c| c.stage == "pending")
    } else {
        s.protection.iter().any(|p| p.checking)
    });
}
pub fn counts(d: &D, s: &Snapshot) {
    let m = &s.stats;
    let items = [
        ("Поиски", m.active as u64, 1, "page:1"),
        ("Замеры", m.applied, 2, "page:1"),
        (
            "В очереди",
            m.pending_checks.saturating_sub(m.running_checks) as u64,
            5,
            "page:1",
        ),
        ("Подтверждения", m.protocol, 1, "page:2"),
        ("Зонды", m.started, 5, "page:7"),
        ("План не подошёл", m.strikes, 2, "page:7"),
    ];
    sync(
        d.get_counts(),
        items
            .map(|(l, v, c, id)| {
                metric(
                    l,
                    if d.get_ready() {
                        v.to_string()
                    } else {
                        "—".into()
                    },
                    c,
                    id,
                )
            })
            .into(),
        |m| d.set_counts(m),
    )
}
pub fn overview(d: &D, s: &Snapshot) {
    let mut items: Vec<_> = s
        .activity
        .iter()
        .chain(&s.outcomes)
        .take(4)
        .map(flow)
        .collect();
    if items.is_empty() {
        items.push(row(
            "Нет активных поисков",
            "",
            "Новые замеры появятся здесь",
            0,
        ))
    }
    sync(d.get_latest(), items, |m| d.set_latest(m));
    let ok = s.protection.iter().map(|p| p.verified).sum::<usize>();
    sync(
        d.get_services(),
        vec![
            link(
                row(
                    "Telegram",
                    proxy(s),
                    "",
                    if s.telegram_activity.confirmed > 0 {
                        3
                    } else {
                        0
                    },
                ),
                "page:3",
            ),
            link(
                row(
                    "Discord Voice",
                    voice(s),
                    "",
                    if s.stats.voice_stage == 3 { 3 } else { 0 },
                ),
                "page:4",
            ),
            link(
                row(
                    "Meta",
                    if s.meta_enabled {
                        format!("Проверено {ok}")
                    } else {
                        "Выключено".into()
                    },
                    "",
                    if ok > 0 { 3 } else { 0 },
                ),
                "page:5",
            ),
        ],
        |m| d.set_services(m),
    );
}
pub fn filters(page: i32) -> &'static [&'static str] {
    match page {
        1 => &["Все замеры", "Новые", "Из каталога", "Проверки", "Синтез"],
        2 => &[
            "Все",
            "Семейства",
            "Коробки",
            "Опыт Discovery",
            "Планы",
            "История",
            "Привязки",
        ],
        8 => &[
            "Все события",
            "Служба",
            "Протокол",
            "HTTP",
            "Сбросы TCP",
            "Тайм-ауты",
        ],
        _ => &[],
    }
}
pub fn live(d: &D, s: &Snapshot, open: &BTreeSet<String>) -> Vec<Item> {
    let m = &s.stats;
    let q = d.get_query().trim().to_lowercase();
    let protocol = d.get_protocol();
    let filter = d.get_filter();
    let scope = d.get_live_stage() as usize;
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
            rows.push(link(
                row(&t.host, state, note, tone),
                format!("matches:{} {}", t.host, t.endpoint),
            ));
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
            let key = format!("event:{title}:{}:{}:{}", r.id, r.at, r.attempt);
            item.id = format!("fold:{key}").into();
            let expanded = open.contains(&key);
            item.label = format!("{}   {}", if expanded { "−" } else { "+" }, item.label).into();
            rows.push(item);
            if expanded {
                rows.push(Item {
                    depth: 1,
                    ..row(
                        "Попытка",
                        r.attempt,
                        format!("Соединение {} · {} · {}", r.id, r.endpoint, time(r.at)),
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
                let note = if let Some(p) = r.execution.as_ref().and_then(|x| x.saved.as_ref()) {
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
        }
    }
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
pub struct Indexed {
    pub family: String,
    pub scope: String,
    pub group: String,
    pub number: usize,
    pub identity: String,
    pub protocol: &'static str,
    pub text: String,
    pub plan_id: String,
    pub successes: Option<u32>,
}
#[derive(Default)]
pub struct Index {
    pub revision: String,
    network: String,
    pub search: Vec<Indexed>,
    groups: Vec<String>,
    records: BTreeMap<String, usize>,
    totals: [usize; 4],
    variants: Vec<families::Variant>,
    pub history: Vec<Observation>,
}
impl Index {
    pub fn new(s: &Snapshot) -> Self {
        let families: BTreeSet<_> = s.domain_state.groups.iter().map(|g| &g.suffix).collect();
        let mut groups = BTreeMap::<String, (bool, std::cmp::Reverse<u64>)>::new();
        let mut plans = BTreeSet::new();
        let mut records = BTreeMap::new();
        for (i, owner) in s.boxes.iter().enumerate() {
            let key = catalog::box_key(owner);
            groups.insert(
                key.clone(),
                (owner.network != s.network, std::cmp::Reverse(owner.updated)),
            );
            for plan in &owner.plans {
                plans.insert((key.clone(), plan.id.clone()));
            }
            records.insert(key, i);
        }
        let mut search = Vec::with_capacity(s.catalog.len());
        for (b, (group, plan_id)) in s.catalog.iter().zip(catalog::membership(&s.catalog)) {
            let t = &b.target;
            let name = engine::registrable_domain(&t.host).unwrap_or_else(|| t.host.clone());
            let scope = catalog::context(t);
            let order = (t.network != s.network, std::cmp::Reverse(b.at));
            groups
                .entry(group.clone())
                .and_modify(|v| *v = (*v).min(order))
                .or_insert(order);
            plans.insert((group.clone(), plan_id.clone()));
            let text = format!(
                "{name} {scope} {group} {plan_id} {} {} {} {:?} {} {} {}{}{}",
                t.host,
                t.endpoint,
                target(t),
                b.recipe,
                explanation(b.recipe),
                boxes::shape(t),
                boxes::evidence(b).0,
                if b.report.provisional() {
                    " предварительная"
                } else {
                    ""
                },
                if b.report.recheck_since.is_some() {
                    " перепроверяется"
                } else {
                    ""
                }
            )
            .to_lowercase();
            // Счётчик привязки переживает смену программы. Опыт нужен лишь
            // для старого каталога без собственного счётчика.
            let successes = (b.report.confirmations > 0)
                .then_some(b.report.confirmations)
                .or_else(|| {
                    s.experience
                        .iter()
                        .chain(&s.prior_plans)
                        .find_map(|r| r.binding_successes(b, &plan_id))
                });
            search.push(Indexed {
                family: name,
                number: 0,
                identity: catalog::row_id(b, &group, &plan_id),
                protocol: proto(t.shape, t.transport),
                scope,
                group,
                text,
                plan_id,
                successes,
            });
        }
        let mut groups: Vec<_> = groups.into_iter().collect();
        groups.sort_by_key(|(_, order)| *order);
        let groups: Vec<_> = groups.into_iter().map(|(key, _)| key).collect();
        let numbers: BTreeMap<_, _> = groups.iter().enumerate().map(|(i, k)| (k, i + 1)).collect();
        for r in &mut search {
            r.number = numbers[&r.group];
            r.text.push_str(&format!(" коробка {}", r.number));
        }
        Self {
            revision: s.catalog_revision.clone(),
            network: s.network.clone(),
            history: s.outcomes.clone(),
            search,
            variants: families::build(s, &groups, &records),
            totals: [families.len(), groups.len(), plans.len(), s.catalog.len()],
            groups,
            records,
        }
    }
    // На другой сети меняются порядок коробок и доступность семейств,
    // даже если записи на диске остались прежними.
    pub fn current(&self, s: &Snapshot) -> bool {
        self.revision == s.catalog_revision && self.network == s.network
    }
    fn box_matches(&self, s: &Snapshot, number: usize, query: &str) -> bool {
        let key = &self.groups[number];
        query.is_empty()
            || key.contains(query)
            || format!("коробка {}", number + 1).contains(query)
            || self
                .records
                .get(key)
                .is_some_and(|&i| s.boxes[i].plans.iter().any(|p| p.id.contains(query)))
    }
    pub fn whole_box_match(&self, s: &Snapshot, key: &str, query: &str) -> bool {
        query.is_empty()
            || self
                .groups
                .iter()
                .position(|k| k == key)
                .is_some_and(|i| self.box_matches(s, i, query))
    }
    pub fn summary(&self, d: &D) {
        let labels = ["Семейства", "Коробки", "Планы", "Привязки к целям"];
        sync(
            d.get_summary(),
            labels
                .iter()
                .enumerate()
                .map(|(i, l)| {
                    metric(
                        l,
                        self.totals[i],
                        [1, 2, 5, 3][i],
                        ["tab:1", "tab:2", "tab:4", "tab:6"][i],
                    )
                })
                .collect(),
            |m| d.set_summary(m),
        )
    }
}
fn bindings(rows: &mut Vec<Item>, s: &Snapshot, index: &Index, ids: &[usize], depth: i32) {
    for &i in ids {
        let b = &s.catalog[i];
        let t = &b.target;
        let (how, tone) = boxes::evidence(b);
        let entry = &index.search[i];
        rows.push(Item {
            depth,
            ..link(
                row(
                    &t.host,
                    format!("{how} · {} мс", b.ms),
                    format!(
                        "Коробка {} · {} · {} · {}{}",
                        entry.number,
                        explanation(b.recipe),
                        t.endpoint,
                        time(b.at),
                        if b.report.recheck_since.is_some() {
                            " · перепроверяется"
                        } else {
                            ""
                        }
                    ),
                    tone,
                ),
                format!("focus:{}", entry.identity),
            )
        });
    }
}
pub fn logs(d: &D, s: &Snapshot) -> Vec<Item> {
    let k = ["", "system", "protocol", "application", "reset", "timeout"]
        .get(d.get_filter() as usize)
        .copied()
        .unwrap_or("");
    let q = d.get_query().trim().to_lowercase();
    let mut all = Vec::new();
    for line in &s.log {
        let (at, l) = line.split_once(' ').unwrap_or(("", line));
        let at = at.parse().unwrap_or(0);
        if (k.is_empty() || k == "system") && l.to_lowercase().contains(&q) {
            all.push((at, row(l, time(at), "", 5)))
        }
    }
    for r in &s.outcomes {
        if (k.is_empty() || k == r.stage || k == "application" && r.stage == "http_error")
            && flow_matches(r, &q)
        {
            all.push((r.at, flow(r)))
        }
    }
    all.sort_by_key(|(at, _)| std::cmp::Reverse(*at));
    all.into_iter().map(|(_, r)| r).collect()
}
pub fn services(d: &D, s: &Snapshot, page: i32) -> Vec<Item> {
    let m = &s.stats;
    let a = &s.telegram_activity;
    let blocked = !d.get_ready() || d.get_busy();
    let mut rows = Vec::new();
    let counters = if page == 3 {
        d.set_tg(proxy(s).into());
        d.set_tg_note(s.telegram_status.as_str().into());
        d.set_no_tcp(s.telegram_no_tcp);
        let workers = s.telegram_workers.hosts().len();
        let fallback = if s.telegram_no_tcp {
            "Прямой TCP выключен."
        } else {
            "Прямой TCP только при отказе."
        };
        let primary = if !s.telegram_cf {
            "Cloudflare выключен. Основной маршрут — прямой WSS."
        } else if s.telegram_proxy.is_empty() && workers == 0 {
            "Нет доменов CFProxy и CFWorker. Добавьте свои или разрешите публичные."
        } else if s.telegram_proxy.is_empty() {
            "Только CFWorker. Домены CFProxy не заданы."
        } else if workers == 0 {
            "CFProxy. Для медиа DC1–DC5 сначала HTTP/2."
        } else {
            "CFWorker, затем HTTP/2 для медиа DC1–DC5 и CFProxy."
        };
        d.set_progress_label(format!("{primary} {fallback}").into());
        let route = |name: &str, n: usize, enabled: bool, idle: &str, tone: i32| {
            let (attempts, replies) = telegram::route_stats(a, name);
            let text = if n > 0 {
                format!("Активно · {n}")
            } else if attempts > 0 {
                format!("Подключение · {attempts}")
            } else if enabled {
                idle.to_owned()
            } else {
                "Выключен".into()
            };
            row(
                name,
                text,
                if replies > 0 {
                    format!("Ответов за запуск · {replies}")
                } else {
                    String::new()
                },
                if n > 0 {
                    3
                } else if attempts > 0 {
                    2
                } else if enabled {
                    tone
                } else {
                    0
                },
            )
        };
        let routes = vec![
            route(
                "CFWorker",
                a.cf_worker,
                s.telegram_cf,
                if workers > 0 {
                    "Основной"
                } else {
                    "Не настроен"
                },
                1,
            ),
            route(
                "HTTP/2",
                a.cf_h2,
                s.telegram_cf && !s.telegram_proxy.is_empty(),
                "Медиа DC1–DC5",
                1,
            ),
            route(
                "CFProxy",
                a.cf_proxy,
                s.telegram_cf && !s.telegram_proxy.is_empty(),
                if !s.telegram_proxy.uses_public() {
                    "Только свои"
                } else if !s.telegram_proxy.uses_own() {
                    "Публичные"
                } else if workers > 0 {
                    "После Worker"
                } else {
                    "Основной"
                },
                1,
            ),
            route("Прямой WSS", a.direct_wss, !s.telegram_cf, "Основной", 5),
            route("Прямой TCP", a.tcp, !s.telegram_no_tcp, "Крайний случай", 2),
        ];
        if !d.get_diagram() {
            rows.extend(routes.iter().cloned())
        }
        sync(d.get_routes(), routes, |m| d.set_routes(m));
        telegram::diagram(d, s);
        let dc: Vec<_> = engine::TELEGRAM_DCS
            .into_iter()
            .map(|id| {
                let list = s
                    .dc_checks
                    .iter()
                    .filter(|c| c.dc == id)
                    .collect::<Vec<_>>();
                let ok = list.iter().filter(|c| c.stage == "ok").count();
                let live = a.runtime.as_ref().map_or(0, |t| {
                    t.active_sessions
                        .iter()
                        .filter(|s| s.dc == u32::from(id))
                        .count()
                });
                row(
                    format!("DC{id}"),
                    if live > 0 {
                        format!("Сеансы {live}")
                    } else if list.iter().any(|c| c.stage == "pending") {
                        "Проверка…".into()
                    } else if list.is_empty() && id == 203 {
                        format!("Сеансы {}", a.dc203)
                    } else if list.is_empty() {
                        "Нет проверки".into()
                    } else {
                        format!("Ответы {ok}/{}", list.len())
                    },
                    "",
                    if live > 0 || !list.is_empty() && ok == list.len() {
                        3
                    } else if ok > 0 {
                        2
                    } else {
                        0
                    },
                )
            })
            .collect();

        if !d.get_diagram() {
            rows.push(head("Дата-центры", "Сеансы и проверки"));
            rows.extend(dc.iter().cloned());
        }
        sync(d.get_dc(), dc, |m| d.set_dc(m));
        telegram::details(&mut rows, a, d.get_tg_details());
        if s.telegram_status.starts_with("SOCKS5 ·") {
            rows.push(link(
                row(
                    "Настроить Telegram",
                    "Скопировать ссылку",
                    &s.telegram_status,
                    1,
                ),
                "proxy",
            ))
        }
        rows.push(head("Активность прокси", format!("Сеансы {}", a.active)));
        rows.push(row(
            "Неудачные попытки подключения",
            a.dial_failures,
            if a.last_dial_error.is_empty() {
                "Другой адрес может ответить в том же сеансе."
            } else {
                &a.last_dial_error
            },
            2,
        ));
        rows.push(row(
            "Отправлено и получено",
            format!("{}  /  {}", traffic(a.sent), traffic(a.received)),
            format!(
                "Зависания {} · Ошибки {} · {}",
                a.stalls, a.failures, a.last_error
            ),
            1,
        ));
        rows.push(head("Проверка DC1–DC5 и DC203", "Сообщения и медиа"));
        for c in &s.dc_checks {
            rows.push(row(
                format!(
                    "DC{} · {}",
                    c.dc,
                    if c.media {
                        "Медиа"
                    } else {
                        "Сообщения"
                    }
                ),
                if c.stage == "pending" {
                    "Проверка…".into()
                } else if c.via.is_empty() {
                    format!("{} · {} мс", stage(&c.stage), c.ms)
                } else {
                    format!("{} · {} · {} мс", c.via, stage(&c.stage), c.ms)
                },
                "",
                if c.stage == "ok" { 3 } else { 2 },
            ))
        }
        telegram::counters(d, a)
    } else if page == 4 {
        d.set_voice(voice(s).into());
        d.set_voice_note(
            "Двусторонний RTP показывает обмен пакетами. Звук и видео проверяются в клиенте."
                .into(),
        );
        rows.push(head("Установка соединения", ms(m.voice_ms)));
        for (i, (label, value)) in [
            (
                "RTC · TLS",
                format!(
                    "запросы {} · ответы {} · порт {}",
                    m.rtc_hello,
                    m.rtc_reply,
                    m.rtc_port.map_or_else(|| "—".into(), |x| x.to_string())
                ),
            ),
            (
                "IP Discovery",
                format!(
                    "запросы {} · повторы {} · ответы {}",
                    m.voice_requests, m.voice_retries, m.voice_replies
                ),
            ),
            (
                "STUN",
                format!("пакеты {} · тайм-ауты {}", m.voice_stun, m.voice_timeouts),
            ),
            (
                "RTP",
                format!("входящие {} · исходящие {}", m.voice_in, m.voice_out),
            ),
        ]
        .into_iter()
        .enumerate()
        {
            rows.push(row(format!("0{}    {label}", i + 1), value, "", 1))
        }
        rows.push(row(
            "Обмен RTP в обоих направлениях",
            m.voice,
            format!("Недавние соединения {}", m.voice_recent),
            3,
        ));
        vec![
            metric("Запросы", m.voice_requests, 1, ""),
            metric("Ответы", m.voice_replies, 3, ""),
            metric("Повторы", m.voice_retries, 2, ""),
            metric("Входящие", m.voice_in, 1, ""),
            metric("Исходящие", m.voice_out, 5, ""),
            metric("Тайм-ауты", m.voice_timeouts, 4, ""),
        ]
    } else {
        d.set_meta_label(
            if s.meta_enabled {
                "Meta Protector включён"
            } else {
                "Meta Protector выключен"
            }
            .into(),
        );
        let (mut seen, mut ok, mut fail) = (0, 0, 0);
        for (i, label) in PRODUCTS.iter().enumerate() {
            let note = if let Some(p) = s.protection.get(i) {
                seen += p.seen;
                ok += p.verified;
                fail += p.failed;
                format!(
                    "Адреса {} · Проверено {} · Ошибки {} · HTTP {} · Ошибки HTTP {}{}",
                    p.seen,
                    p.verified,
                    p.failed,
                    p.http_replies,
                    p.http_errors,
                    if p.checking {
                        " · Проверяем…"
                    } else {
                        ""
                    }
                )
            } else {
                "Нет данных по адресам".to_owned()
            };
            let mut item = toggle(
                &format!("product:{i}"),
                label,
                note,
                s.meta_disabled & (1 << i) == 0,
                blocked,
            );
            item.mark = i as i32;
            rows.push(item);
        }
        vec![
            metric("Адреса", seen, 1, ""),
            metric("Проверено", ok, 3, ""),
            metric("Ошибки", fail, 4, ""),
            metric("Ответы", m.meta, 5, ""),
            metric("Исправлено", m.meta_repaired, 2, ""),
        ]
    };
    sync(d.get_counters(), counters, |m| d.set_counters(m));
    rows
}
pub fn system(d: &D, s: &Snapshot, page: i32, folded: &BTreeSet<String>) -> Vec<Item> {
    let mut rows = vec![];
    if page == 9 {
        rows.extend([
            head("Интерфейс", "Rust + Slint"),
            toggle(
                "light",
                "Светлая тема",
                "Палитра панели и графиков",
                d.get_light(),
                false,
            ),
            toggle(
                "motion",
                "Анимации",
                "Переходы между разделами, волна Discovery и маршруты",
                d.get_motion(),
                false,
            ),
            toggle(
                "compact",
                "Компактное меню",
                "Оставить в боковом меню только значки",
                d.get_compact(),
                false,
            ),
            head("Windows", ""),
            toggle(
                "minimize",
                "Сворачивать в трей",
                "При закрытии окна R2W остаётся в области уведомлений",
                setting("minimize", None).unwrap_or(true),
                false,
            ),
        ]);
        if !PORTABLE {
            rows.push(toggle(
                "autostart",
                "Автозапуск",
                "Открывать в трее при входе в Windows",
                setting("autostart", None).unwrap_or_default(),
                false,
            ))
        }
        rows.push(head(
            "Управление",
            if PORTABLE {
                "Portable"
            } else {
                "Служба Windows"
            },
        ));
        rows.push(link(
            row(
                "Сбросить каталог и опыт",
                "Сбросить…",
                "Сохранённые привязки и результаты обучения будут удалены",
                4,
            ),
            "clear",
        ));
        rows.push(link(
            row(
                if PORTABLE {
                    "Отключить и выйти"
                } else {
                    "Остановить службу и выйти"
                },
                "Завершить…",
                "Дождаться сохранения каталога и закрытия движка",
                4,
            ),
            "stop",
        ));
    } else if page == 6 {
        rows.push(head("Установленные компоненты", "Windows 11 x64"));
        rows.push(row(
            "Движок",
            if s.version.is_empty() {
                "Нет связи"
            } else {
                &s.version
            },
            "Windows 11 x64  ·  WinDivert",
            1,
        ));
        if PORTABLE {
            rows.push(link(
                row(
                    "Обновление portable",
                    "Скопировать адрес",
                    "Закройте приложение и замените R2W.exe. Сохраните папку R2W.data.",
                    1,
                ),
                "releases",
            ));
        } else {
            rows.push(toggle(
                "updates",
                "Автоматическая проверка",
                "Подписанный канал обновлений · один раз в сутки",
                setting("updates", None).unwrap_or_default(),
                false,
            ));
        }
        rows.push(link(
            row(
                "Все выпуски",
                "Скопировать адрес",
                "Версии, установщики и исходный код на GitHub",
                1,
            ),
            "release-list",
        ));
        rows.push(head("Об этом приложении", "AGPL-3.0-only"));
        rows.push(link(
            row("Исходный код", "Скопировать адрес", SOURCE, 1),
            "source",
        ));
        rows.push(link(
            row(
                "Лицензии и авторы",
                "Скопировать",
                "R2W, Slint, шрифты и заимствованные компоненты",
                1,
            ),
            "licenses",
        ));
    } else {
        let m = &s.stats;
        let t = &m.client_tls;
        let section = |rows: &mut Vec<Item>, key: &str, title: &str, value: SharedString| {
            let key = format!("system:{key}");
            let show = !folded.contains(&key);
            let mark = if show { "−" } else { "+" };
            rows.push(link(
                head(&format!("{mark}   {title}"), value),
                format!("fold:{key}"),
            ));
            show
        };
        if section(&mut rows, "status", "Состояние", d.get_status()) {
            rows.push(row(
                "Движок",
                &s.version,
                &s.error,
                if s.error.is_empty() { 3 } else { 4 },
            ));
            rows.push(row("Сеть", &s.network, &s.probe, 1));
            rows.push(row(
                "Последнее подключение",
                ms(m.last_ms),
                format!("Первое {} · Из каталога {}", ms(m.cold_ms), ms(m.warm_ms)),
                2,
            ));
        }
        if section(
            &mut rows,
            "resources",
            "Нагрузка процессов Windows",
            d.get_ram(),
        ) {
            rows.push(row("Движок", d.get_ram_engine(), d.get_cpu_engine(), 1));
            rows.push(row("Панель", d.get_ram_gui(), d.get_cpu_gui(), 2));
        }
        if section(
            &mut rows,
            "syn",
            "Первый SYN",
            format!("Временных планов {}", m.syn_started).into(),
        ) {
            rows.push(row(
                "Получен SYN-ACK",
                m.syn_checked,
                "План назначается при первом SYN, до получения ClientHello.",
                1,
            ));
            rows.push(row(
                "Отправлена вся серия  /  получен ServerHello",
                format!("{}  /  {}", m.syn_applied, m.syn_verified),
                "Ответ TLS учитывается отдельно от отправки сегментов.",
                1,
            ));
            rows.push(row(
                "Истёк срок  /  не хватило слотов",
                format!("{}  /  {}", m.syn_expired, m.syn_deferred),
                "",
                if m.syn_deferred > 0 { 2 } else { 0 },
            ));
        }
        let queue = crate::diagnostics::ProbeQueue::from_snapshot(s);
        let progress = |p: &crate::diagnostics::Progress| {
            format!("В работе {} · в очереди {}", p.running, p.waiting).into()
        };
        if section(&mut rows, "raw", "RAW · TLS", progress(&queue.raw_tls)) {
            for (title, first, second) in [
                ("Запущено  /  получен SYN-ACK", m.raw_started, m.raw_syn_ack),
                ("Отправлено  /  получен ACK", m.raw_sent, m.raw_ack),
                ("Ответ TLS  /  проверено", m.raw_tls, m.raw_verified),
            ] {
                rows.push(row(title, format!("{first}  /  {second}"), "", 1));
            }
            rows.push(row(
                "Локальные ошибки",
                m.raw_local,
                "Для подтверждения нужны исполнение плана и корректный ответ TLS.",
                if m.raw_local > 0 { 2 } else { 0 },
            ));
        }
        if section(&mut rows, "http3", "HTTP/3", progress(&queue.http3)) {
            for (title, first, second) in [
                (
                    "Проверки · начато  /  с полным ответом",
                    m.h3_started,
                    m.h3_completed,
                ),
                ("Успешные 2xx–3xx  /  ошибки HTTP", m.h3_ok, m.h3_http_error),
                ("Тайм-ауты  /  сбои", m.h3_timeout, m.h3_failed),
            ] {
                rows.push(row(title, format!("{first}  /  {second}"), "", 1));
            }
            let status = |code: Option<u16>| code.map_or_else(|| "—".to_owned(), |v| v.to_string());
            rows.push(row(
                "Первый код последней проверки",
                status(m.h3_first_status),
                "После первого ответа следующие запросы серии могут завершиться ошибкой.",
                1,
            ));
            rows.push(row(
                "Код последнего полного ответа",
                status(m.h3_last_status),
                format!(
                    "Суммарный объём тел полных ответов · {}",
                    traffic(m.h3_bytes)
                ),
                if m.h3_last_status.is_some_and(|v| v >= 400) {
                    2
                } else {
                    1
                },
            ));
            rows.push(row(
                "Неполные ответы с прогрессом",
                m.h3_progress,
                "После 50 датаграмм данные продолжили поступать. Тело ответа получено частично.",
                1,
            ));
            rows.push(row(
                "Последний код при частичной передаче",
                status(m.h3_progress_status),
                format!(
                    "Суммарный объём частично полученных тел · {}",
                    traffic(m.h3_partial_bytes)
                ),
                1,
            ));
            rows.push(row(
                "Неопределённый результат",
                m.h3_unknown,
                format!(
                    "В том числе DNS {} · лимит {} · локальные ошибки {}",
                    m.h3_dns, m.h3_limit, m.h3_local
                ),
                if m.h3_unknown > 0 { 2 } else { 0 },
            ));
            rows.push(row(
                "Проверки с повторными GET",
                m.h3_series,
                "Два и более запроса в одной серии учитываются как одна проверка.",
                1,
            ));
            rows.push(row(
                "Отправлено GET  /  полных ответов",
                format!("{}  /  {}", m.h3_requests, m.h3_responses),
                "Учтены и одиночные запросы, и все запросы в сериях.",
                1,
            ));
            rows.push(row(
                "Датаграммы в обе стороны",
                m.h3_datagrams,
                format!(
                    "Проверки с ростом объёма данных после 50 датаграмм · {}",
                    m.h3_budget_passed
                ),
                1,
            ));
            rows.push(row(
                "Байты HTTP/3 с заголовками и кадрами",
                traffic(m.h3_app_bytes),
                format!(
                    "Тела ответов с учётом повторных запросов · {}",
                    traffic(m.h3_series_bytes)
                ),
                1,
            ));
        }
        let geneva = match s.geneva.as_deref() {
            Some("") => "Нет правил",
            Some(_) if !s.enabled => "Обработка выключена",
            Some(_) => "Правила загружены",
            None => "—",
        };
        if section(&mut rows, "geneva", "Geneva", geneva.into()) {
            rows.push(row(
                "Применено  /  пропущено",
                format!("{}  /  {}", m.geneva_applied, m.geneva_skipped),
                "Собственная стратегия действует только для указанного имени.",
                1,
            ));
            rows.push(row("Ответы сервера после Geneva", m.geneva_replies, "", 1));
        }
        let video = crate::diagnostics::Video::from_snapshot(s);
        if section(
            &mut rows,
            "video",
            "Видеосерверы Google",
            format!("В работе {} · итогов {}", video.active, video.outcomes).into(),
        ) {
            rows.push(row(
                "QUIC отклонён локально",
                video.quic_denied,
                "Клиент может повторить запрос по TCP",
                5,
            ));
            rows.push(row(
                "Ответы TLS",
                video.tls_replies,
                "Ответ на рукопожатие ещё не подтверждает воспроизведение",
                1,
            ));
            rows.push(row(
                "Тайм-ауты",
                video.timeouts,
                "Только последние результаты по распознанным именам",
                if video.timeouts > 0 { 4 } else { 1 },
            ));
        }
        if section(
            &mut rows,
            "discovery",
            "Статистика Discovery",
            format!("Слоты {} / {}", m.active, s.capacity).into(),
        ) {
            for (label, a, b) in [
                ("Пакеты  /  локальные ошибки", m.packets, m.local_errors),
                ("Применено  /  из каталога", m.applied, m.cached),
                ("ACK  /  подключено", m.ack, m.connected),
                ("Протокол  /  приложение", m.protocol, m.application),
                ("Тайм-ауты  /  повторы", m.timeouts, m.retries),
                ("Ранжирование  /  резерв", m.ranked, m.fallbacks),
                ("Родственные имена  /  штрафы", m.family_trials, m.strikes),
                (
                    "Планы коробок  /  ответы сервера",
                    m.own_trials,
                    m.own_replies,
                ),
                (
                    "Группы доменов  /  наблюдения",
                    m.domain_groups as u64,
                    m.domain_observations as u64,
                ),
                (
                    "Планы групп  /  ответы сервера",
                    m.group_trials,
                    m.group_replies,
                ),
                ("Сборка  /  ранние ответы", m.reassembled, m.early),
                (
                    "Запущено  /  в очереди",
                    m.started,
                    m.pending_checks.saturating_sub(m.running_checks) as u64,
                ),
                (
                    "В работе  /  лимит проверок",
                    m.running_checks as u64,
                    m.check_limit as u64,
                ),
                ("Истекло  /  отменено", m.expired_checks, m.cancelled_checks),
                (
                    "Переполнение  /  без результата",
                    m.dropped_checks,
                    m.probe_unknown,
                ),
                ("Успешные  /  отклонённые пробы", m.probe_ok, m.probe_fail),
            ] {
                rows.push(row(label, format!("{a}  /  {b}"), "", 1))
            }
            rows.push(row("Записи опыта", m.learned, "", 1));
            rows.push(row(
                "Применения синтезированных планов",
                m.synthesized,
                "Учтены фактические применения к ClientHello клиента.",
                1,
            ));
            if m.groups_disabled {
                rows.push(row(
                    "Группы доменов",
                    "Отключены",
                    "Каталог не смог сохранить новое исключение для имени",
                    4,
                ));
            } else if m.groups_frozen {
                rows.push(row(
                    "Группы доменов",
                    "Достигнут предел",
                    "Новые имена временно не участвуют в обучении групп",
                    5,
                ));
            }
        }
        if section(
            &mut rows,
            "tls",
            "TLS клиента",
            t.last.as_deref().unwrap_or("—").into(),
        ) {
            for (label, v) in [
                ("Только применение", t.applied_only),
                ("Повторная проверка", t.recheck),
                ("Подтверждения транспорта", t.transport_ack),
                ("ServerHello", t.server_hello),
                ("Зашифрованные записи", t.encrypted_record),
                ("Оповещения TLS", m.tls_alerts),
                ("Отказы удалённой стороны", t.explicit_peer_alert),
                ("Приоритеты приостановлены", t.suppressed_preferences),
                ("Восстановлено", t.recovered),
            ] {
                rows.push(row(label, v, "", 5))
            }
        }
        rows.push(link(
            row(
                "Журнал",
                "Открыть",
                "События системы и результаты соединений",
                1,
            ),
            "page:8",
        ));
    }
    rows
}
pub fn commands(d: &D, s: &Snapshot, index: &Index, keep_choice: bool) {
    let q = d.get_search().trim().to_lowercase();
    let mut items: Vec<_> = TITLES
        .iter()
        .enumerate()
        .filter(|(_, name)| name.to_lowercase().contains(&q))
        .map(|(i, name)| link(row(name, "Перейти", "", 1), format!("page:{i}")))
        .collect();
    if !q.is_empty() {
        for (b, entry) in s
            .catalog
            .iter()
            .zip(&index.search)
            .filter(|(_, entry)| entry.text.contains(&q))
            .take(50)
        {
            items.push(link(
                row(
                    &b.target.host,
                    explanation(b.recipe),
                    format!(
                        "Коробка {} · {} · {} · {}",
                        entry.number,
                        b.target.endpoint,
                        boxes::shape(&b.target),
                        entry.scope
                    ),
                    2,
                ),
                format!("focus:{}", entry.identity),
            ));
        }
    }
    let old = d.get_commands();
    let pos = keep_choice
        .then(|| old.row_data(d.get_choice() as usize))
        .flatten()
        .and_then(|row| items.iter().position(|r| r.id == row.id))
        .unwrap_or_default();
    sync(old, items, |m| d.set_commands(m));
    choose_command(d, pos);
}
pub fn choose_command(d: &D, pos: usize) {
    let height = |r: Item| if r.note.is_empty() { 44 } else { 67 };
    let rows = d.get_commands();
    d.set_choice_top(rows.iter().take(pos).map(height).sum());
    d.set_choice_height(rows.row_data(pos).map_or(0, height));
    d.set_choice(pos as i32);
}
