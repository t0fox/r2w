//! Представление данных IPC. Результаты замеров и активность приложений учитываются раздельно.
use crate::{D, Item, Metric, PORTABLE, catalog, setting};
use engine::{Evidence, Observation, Recipe, Snapshot, Target, now};
use slint::{Model, ModelRc, SharedString, VecModel};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Display;
use std::rc::Rc;
pub const TITLES: [&str; 10] = [
    "Обзор",
    "Живые поиски",
    "Обходы",
    "Telegram",
    "Discord Voice",
    "Meta Protector",
    "Обновления",
    "Диагностика",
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
fn traffic(n: u64) -> String {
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
        Recipe::QuicSplit => "Разделение QUIC",
        Recipe::VoiceBinding => "STUN перед IP Discovery",
    }
}
fn plan(recipe: Recipe) -> String {
    format!("{recipe:?}")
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
        "closed" => "Соединение закрыто",
        "cancelled" => "Клиент прервал запрос",
        "invalid" => "Неверный ответ",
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
fn flow(r: &Observation) -> Item {
    let (step, tone) = match r.stage.as_str() {
        "pending" => (if r.acked { 2 } else { 1 }, 1),
        "ACK" => (2, 2),
        "protocol" => (3, 3),
        "application" => (4, 3),
        _ => (4, 4),
    };
    let note = format!(
        "{} · {} · {} · {:?} · {} · попытка {} · {}",
        time(r.at),
        r.endpoint,
        proto(r.shape, r.transport),
        r.recipe,
        if r.warm {
            "Каталог"
        } else {
            "Новый"
        },
        r.attempt,
        if r.acked { "ACK" } else { "—" }
    );
    Item {
        step,
        ..link(
            row(
                &r.host,
                format!("{} · {} мс", stage(&r.stage), r.ms),
                note,
                tone,
            ),
            format!("lookup:{}", r.host),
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
    } else {
        "Нет подтверждённых сеансов"
    }
}
pub fn top(d: &D, s: &Snapshot, ready: bool, busy: bool) {
    let title = if !ready {
        "Нет связи с движком"
    } else if PORTABLE && !s.running {
        "Готово к запуску"
    } else if !s.running {
        "Служба остановлена"
    } else if !s.enabled && s.desired {
        "Ошибка запуска"
    } else if !s.enabled {
        "Обработка выключена"
    } else if s.network.is_empty() {
        "Ожидание сети"
    } else if s.stats.active > 0 {
        "Идёт подбор планов"
    } else {
        "Обработка включена"
    };
    d.set_title(title.into());
    d.set_status(title.into());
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
        ("В очереди", m.pending_checks as u64, 5, "page:1"),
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
        1 => &["Все замеры", "Новые", "Из каталога"],
        2 => &[
            "Все",
            "Семейства",
            "Коробки",
            "Опыт Discovery",
            "Планы",
            "История",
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
    let mut rows = vec![head(
        "Ранжирование",
        format!(
            "{} · резерв {} · проверки {} · успешные {}",
            m.ranked, m.fallbacks, m.started, m.probe_ok
        ),
    )];
    for (title, set) in [
        ("Активные поиски", &s.activity),
        ("Последние результаты", &s.outcomes),
    ] {
        let found = set
            .iter()
            .filter(|r| {
                (d.get_filter() == 0 || (d.get_filter() == 2) == r.warm)
                    && (protocol == PROTOCOLS[0] || protocol == proto(r.shape, r.transport))
            })
            .map(|r| (r, flow(r)))
            .filter(|(_, r)| {
                format!("{} {} {}", r.label, r.note, r.value)
                    .to_lowercase()
                    .contains(&q)
            })
            .collect::<Vec<_>>();
        rows.push(head(title, found.len()));
        for (r, mut item) in found {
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
                    ..row("План", plan(r.recipe), explanation(r.recipe), 2)
                });
                rows.push(Item {
                    depth: 1,
                    ..link(
                        row(
                            if r.acked {
                                "Получен ACK"
                            } else {
                                "Нет ACK"
                            },
                            stage(&r.stage),
                            "Открыть привязки цели в каталоге",
                            5,
                        ),
                        format!("lookup:{}", r.host),
                    )
                });
            }
        }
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
#[derive(Default)]
pub struct Index {
    pub revision: String,
    pub search: Vec<(String, String, String)>,
    totals: [usize; 4],
    pub history: Vec<Observation>,
}
impl Index {
    pub fn new(s: &Snapshot) -> Self {
        let mut families = BTreeSet::new();
        let mut boxes = BTreeSet::new();
        let mut plans = BTreeSet::new();
        let mut search = Vec::with_capacity(s.catalog.len());
        for b in &s.catalog {
            let t = &b.target;
            let name = engine::registrable_domain(&t.host).unwrap_or_else(|| t.host.clone());
            let key = catalog::context(t);
            families.insert(name.clone());
            boxes.insert(key.clone());
            plans.insert((key.clone(), plan(b.recipe)));
            let text = format!(
                "{name} {key} {} {} {:?} {}",
                t.host,
                target(t),
                b.recipe,
                explanation(b.recipe)
            )
            .to_lowercase();
            search.push((name, key, text));
        }
        Self {
            revision: s.catalog_revision.clone(),
            history: s.outcomes.clone(),
            search,
            totals: [families.len(), boxes.len(), plans.len(), s.catalog.len()],
        }
    }
    pub fn summary(&self, d: &D) {
        let labels = ["Семейства", "Коробки", "Планы", "Привязки к целям"];
        sync(
            d.get_summary(),
            labels
                .iter()
                .enumerate()
                .map(|(i, l)| metric(l, self.totals[i], [1, 2, 5, 3][i], "page:2"))
                .collect(),
            |m| d.set_summary(m),
        )
    }
}
fn fold(
    rows: &mut Vec<Item>,
    open: &BTreeSet<String>,
    key: String,
    label: &str,
    value: String,
    note: String,
    depth: i32,
) -> bool {
    let opened = open.contains(&key);
    let prefix = if opened { "−" } else { "+" };
    rows.push(Item {
        depth,
        opened,
        ..link(
            row(
                format!("{prefix}   {label}"),
                value,
                note,
                if opened { 1 } else { 2 },
            ),
            format!("fold:{key}"),
        )
    });
    opened
}
fn bindings(rows: &mut Vec<Item>, s: &Snapshot, ids: &[usize], depth: i32) {
    for &i in ids {
        let b = &s.catalog[i];
        let t = &b.target;
        let how = if t.shape == 5 {
            "Двусторонний RTP"
        } else if matches!(b.evidence, Evidence::Application) {
            "Полный HTTP"
        } else {
            "Ответ протокола"
        };
        rows.push(Item {
            depth,
            ..link(
                row(
                    &t.host,
                    format!("{how} · {} мс", b.ms),
                    format!("{:?} · {} · {}", b.recipe, target(t), time(b.at)),
                    3,
                ),
                format!("binding:{i}"),
            )
        });
    }
}
pub fn boxes(d: &D, s: &Snapshot, index: &Index, open: &BTreeSet<String>) -> Vec<Item> {
    let query = d.get_query().trim().to_lowercase();
    let protocol = d.get_protocol();
    let matches = |t: &Target, text: &str| {
        (!d.get_network() || t.network.is_empty() || t.network == s.network)
            && (protocol == PROTOCOLS[0] || protocol == proto(t.shape, t.transport))
            && text.contains(&query)
    };
    let mut families = BTreeMap::<&str, Vec<usize>>::new();
    let mut boxes = BTreeMap::<&str, BTreeMap<String, Vec<usize>>>::new();
    let mut n = 0;
    for (i, (b, (family, key, text))) in s.catalog.iter().zip(&index.search).enumerate() {
        if !matches(&b.target, text) {
            continue;
        }
        n += 1;
        families.entry(family).or_default().push(i);
        boxes
            .entry(key)
            .or_default()
            .entry(plan(b.recipe))
            .or_default()
            .push(i);
    }
    d.set_details(format!("Показано {n} из {}", s.catalog.len()).into());
    d.set_location(
        format!(
            "Семейства {}    ·    Коробки {}    ·    Привязки {n}    ·    Опыт {}",
            families.len(),
            boxes.len(),
            s.experience.len()
        )
        .into(),
    );
    let mut rows = vec![];
    let tab = d.get_filter();
    if tab == 0 || tab == 1 {
        rows.push(head("Семейства доменов", families.len()));
        if families.is_empty() {
            rows.push(row(
                "Нет подтверждённых доменов",
                "",
                "Здесь появятся семейства, цели и исключения.",
                0,
            ))
        }
        for (domain, ids) in families {
            let variants = ids
                .iter()
                .map(|i| plan(s.catalog[*i].recipe))
                .collect::<BTreeSet<_>>();
            if fold(
                &mut rows,
                open,
                format!("domain:{domain}"),
                domain,
                format!("Целей {}", ids.len()),
                variants.into_iter().collect::<Vec<_>>().join("  ·  "),
                0,
            ) {
                bindings(&mut rows, s, &ids, 1);
            }
        }
    }
    if tab == 0 || tab == 2 {
        rows.push(head("Коробки", boxes.len()));
        if boxes.is_empty() {
            rows.push(row(
                "Нет коробок",
                "",
                "Здесь появятся признаки соединения, планы и привязанные цели.",
                0,
            ))
        }
        for (&key, plans) in &boxes {
            let t = &s.catalog[plans.values().next().unwrap()[0]].target;
            let note = format!(
                "{} · {} · порт {} · интерфейс {} · профиль {} · backend {} · {}",
                proto(t.shape, t.transport),
                if t.endpoint.is_ipv4() { "IPv4" } else { "IPv6" },
                t.endpoint.port(),
                t.interface,
                t.profile,
                t.backend,
                if t.network == s.network {
                    "Текущая сеть"
                } else {
                    "Другая сеть"
                }
            );
            if !fold(
                &mut rows,
                open,
                key.to_owned(),
                key,
                format!("Планы {}", plans.len()),
                note,
                0,
            ) {
                continue;
            }
            for (p, ids) in plans {
                let b = &s.catalog[ids[0]];
                let recipe = b.recipe.description();
                if fold(
                    &mut rows,
                    open,
                    format!("{key}:{p}"),
                    &p,
                    format!("Привязки {}", ids.len()),
                    explanation(b.recipe).to_owned(),
                    1,
                ) {
                    for l in recipe.lines() {
                        rows.push(Item {
                            depth: 2,
                            ..row(l, "", "", 5)
                        })
                    }
                    bindings(&mut rows, s, ids, 2);
                }
            }
        }
    }
    if tab == 0 || tab == 3 {
        let mut items = Vec::new();
        for r in &s.experience {
            let t = &r.target;
            if !matches(
                t,
                &format!(
                    "{} {} {:?} {}",
                    t.host,
                    target(t),
                    r.recipe,
                    catalog::context(t)
                )
                .to_lowercase(),
            ) {
                continue;
            }
            let age = now().saturating_sub(r.rejected_at);
            let held = r.rejected_at > 0 && age <= 600;
            let text = if held {
                format!("Отказ TLS · {} мин", (600 - age).div_ceil(60))
            } else {
                format!("{} подтв. · {} мс", r.successes, r.average_ms)
            };
            let note = format!(
                "{:?} · {} · пробы {} · {} · {}",
                r.recipe,
                t.endpoint,
                r.average_probes,
                if r.application {
                    "HTTP"
                } else {
                    "Протокол"
                },
                time(r.success_at)
            );
            items.push(link(
                row(&t.host, text, note, if held { 4 } else { 1 }),
                format!("lookup:{}", t.host),
            ));
        }
        rows.push(head("Опыт Discovery", items.len()));
        rows.extend(items);
    }
    if tab == 5 {
        let items: Vec<_> = index
            .history
            .iter()
            .filter(|r| {
                (protocol == PROTOCOLS[0] || protocol == proto(r.shape, r.transport))
                    && format!(
                        "{} {} {:?} {}",
                        r.host,
                        r.endpoint,
                        r.recipe,
                        stage(&r.stage)
                    )
                    .to_lowercase()
                    .contains(&query)
            })
            .map(flow)
            .collect();
        rows.push(head("История замеров", items.len()));
        rows.extend(items);
    }
    if tab == 4 {
        rows.push(head("Планы в коробках", boxes.len()));
        for (key, plans) in &boxes {
            for (p, ids) in plans {
                let b = &s.catalog[ids[0]];
                rows.push(link(
                    row(
                        p,
                        format!("Привязки {}", ids.len()),
                        format!("{key} · {}", explanation(b.recipe)),
                        2,
                    ),
                    format!("plan:{key}:{p}"),
                ));
            }
        }
        rows.push(head("Доступные операции", "WinDivert"));
        for recipe in Recipe::available() {
            let spec = recipe.description();
            if !format!("{recipe:?} {spec}").to_lowercase().contains(&query) {
                continue;
            }
            rows.push(head(&plan(recipe), "WinDivert"));
            rows.extend(spec.lines().map(|l| row(l, "", "", 1)));
        }
    }
    rows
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
        if k.is_empty() || k == r.stage {
            let item = flow(r);
            if format!("{} {} {}", item.label, item.value, item.note)
                .to_lowercase()
                .contains(&q)
            {
                all.push((r.at, item))
            }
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
        d.set_progress_label(
            if !a.last_error.is_empty() {
                a.last_error.as_str()
            } else {
                "Проверка DC не подтверждает доставку сообщений или медиа."
            }
            .into(),
        );
        let routes = vec![
            row("Прямой WSS", "Автоматический выбор", "", 1),
            row(
                "Cloudflare",
                if s.telegram_cf {
                    "Резерв разрешён"
                } else {
                    "Выключен"
                },
                "",
                2,
            ),
            row("Прямой TCP", format!("Сеансы {}", a.tcp), "", 5),
        ];
        if !d.get_diagram() {
            rows.extend(routes.iter().cloned())
        }
        sync(d.get_routes(), routes, |m| d.set_routes(m));
        let dc = (1..=5)
            .map(|id| {
                let list = s
                    .dc_checks
                    .iter()
                    .filter(|c| c.dc == id)
                    .collect::<Vec<_>>();
                let ok = list.iter().filter(|c| c.stage == "ok").count();
                row(
                    format!("DC{id}"),
                    if list.is_empty() {
                        "Нет проверки".into()
                    } else {
                        format!("Ответы {ok}/{}", list.len())
                    },
                    "",
                    if ok > 0 { 3 } else { 0 },
                )
            })
            .collect();
        sync(d.get_dc(), dc, |m| d.set_dc(m));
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
        rows.push(head("Активность прокси", format!("TCP {}", a.tcp)));
        rows.push(row(
            "Отправлено и получено",
            format!("{}  /  {}", traffic(a.sent), traffic(a.received)),
            format!(
                "Зависания {} · Ошибки {} · {}",
                a.stalls, a.failures, a.last_error
            ),
            1,
        ));
        rows.push(head("Проверка DC1–DC5", "Сообщения и медиа"));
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
                format!("{} · {} мс", stage(&c.stage), c.ms),
                "",
                if c.stage == "ok" { 3 } else { 2 },
            ))
        }
        vec![
            metric("Сессии", a.active, 1, ""),
            metric("MTProto", a.confirmed, 3, ""),
            metric("Медиа", a.media, 5, ""),
            metric("Ошибки", a.failures, 2, ""),
            metric("Передано", traffic(a.sent), 1, ""),
            metric("Получено", traffic(a.received), 1, ""),
        ]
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
pub fn system(d: &D, s: &Snapshot, page: i32) -> Vec<Item> {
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
        rows.push(head("Версия R2W", d.get_version()));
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
            rows.push(link(
                row("Проверить обновления", "Проверить", d.get_update(), 1),
                "upgrade",
            ));
        }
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
        rows.push(head("Состояние", d.get_status()));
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
        rows.push(head("Нагрузка процессов Windows", d.get_ram()));
        rows.push(row("Движок", d.get_ram_engine(), d.get_cpu_engine(), 1));
        rows.push(row("Панель", d.get_ram_gui(), d.get_cpu_gui(), 2));
        rows.push(head(
            "Статистика Discovery",
            format!("Слоты {} / {}", m.active, s.capacity),
        ));
        for (label, a, b) in [
            ("Пакеты  /  локальные ошибки", m.packets, m.local_errors),
            ("Применено  /  из каталога", m.applied, m.cached),
            ("ACK  /  подключено", m.ack, m.connected),
            ("Протокол  /  приложение", m.protocol, m.application),
            ("Тайм-ауты  /  повторы", m.timeouts, m.retries),
            ("Ранжирование  /  резерв", m.ranked, m.fallbacks),
            ("Семейства  /  штрафы", m.family_trials, m.strikes),
            ("Сборка  /  ранние ответы", m.reassembled, m.early),
            ("Запущено  /  в очереди", m.started, m.pending_checks as u64),
            ("Успешные  /  отклонённые пробы", m.probe_ok, m.probe_fail),
            ("Неопределённые  /  опыт", m.probe_unknown, m.learned as u64),
        ] {
            rows.push(row(label, format!("{a}  /  {b}"), "", 1))
        }
        rows.push(head("TLS клиента", t.last.as_deref().unwrap_or("—")));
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
pub fn commands(d: &D, s: &Snapshot, index: &Index) {
    let q = d.get_search().trim().to_lowercase();
    let mut items: Vec<_> = TITLES
        .iter()
        .enumerate()
        .filter(|(_, name)| name.to_lowercase().contains(&q))
        .map(|(i, name)| link(row(name, "Перейти", "", 1), format!("page:{i}")))
        .collect();
    if !q.is_empty() {
        for (b, (_, key, text)) in s
            .catalog
            .iter()
            .zip(&index.search)
            .filter(|(_, (_, _, text))| text.contains(&q))
            .take(50)
        {
            let _ = text;
            items.push(link(
                row(
                    &b.target.host,
                    plan(b.recipe),
                    format!("{key} · {}", b.target.endpoint),
                    2,
                ),
                format!("lookup:{}", b.target.host),
            ));
        }
    }
    d.set_choice(0);
    d.set_commands(model(items));
}
