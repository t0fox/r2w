//! Карточки коробок и опыт Discovery по снимку службы Windows.
//! Секция опыта соответствует experiencePlansNode, experienceHistoryNode и
//! experienceBindingsNode панели R2O af00613 с отдельными областями Windows.
use super::*;
use crate::{BoxInfo, PlanInfo, Proof};
use engine::{
    Binding, Entry, Evidence,
    boxes::{HistoryIndex, HistoryMatch},
};
use std::cmp::Reverse;
mod experience;
mod summary;

pub(super) fn shape(t: &Target) -> String {
    shape_parts(t.shape, t.transport, u16::from(t.profile))
}
pub(super) fn shape_parts(shape: u8, transport: u8, profile: u16) -> String {
    let name = match shape {
        1 | 8 | 11 => "TLS 1.3",
        2 | 9 | 12 => "TLS 1.2",
        6 | 10 | 13 => "TLS 1.3 + ECH",
        3 => "QUIC",
        5 => "Голос",
        7 => "HTTP",
        254 => "TLS 1.3 GREASE",
        _ if transport == 17 => "UDP",
        _ => "TCP",
    };
    let suffix = match (shape, profile) {
        (8..=10, _) | (1 | 2 | 6, 1) => " без TCP-меток",
        (11..=13, _) | (1 | 2 | 6, 2) => " с TCP-метками",
        _ => "",
    };
    format!("{name}{suffix}")
}
pub(super) fn evidence(b: &Binding) -> (&'static str, i32) {
    match b.evidence {
        Evidence::Application if b.target.shape == 5 => ("RTP в обе стороны", 3),
        Evidence::Application => ("обмен прошёл", 3),
        Evidence::Protocol => ("сервер ответил", 2),
    }
}
fn how(r: Recipe) -> &'static str {
    match r {
        Recipe::Direct => "Движок оставляет запрос без изменений и наблюдает за ответом сервера.",
        Recipe::Header => {
            "Движок отделяет первый байт заголовка TLS от остальной части запроса. Обе части отправляются в исходном порядке."
        }
        Recipe::Middle => {
            "Имя сервера в приветствии TLS разделено между двумя сегментами. Сервер получает части в исходном порядке."
        }
        Recipe::Reverse => {
            "Граница сегментов проходит после первой буквы имени сервера. Сначала отправляется вторая часть. TCP восстанавливает исходное сообщение."
        }
        Recipe::Synthesized(_) => {
            "Движок вычисляет границы сегментов по имени из ClientHello и выбирает порядок их отправки. Данные и номера байтов сохраняются."
        }
        Recipe::Geneva => {
            "Движок применяет правило Geneva при точном совпадении имени. Для поддоменов нужны отдельные правила."
        }
        Recipe::QuicSplit => {
            "Начальное сообщение QUIC делится на части. Сервер собирает из них исходное приветствие."
        }
        Recipe::VoiceBinding => {
            "Перед запросом IP Discovery клиент отправляет STUN Binding. Подтверждение требует обмена RTP в обе стороны."
        }
    }
}
pub(super) fn count(n: usize, names: [&str; 3]) -> String {
    let i = match (n % 100, n % 10) {
        (11..=14, _) => 2,
        (_, 1) => 0,
        (_, 2..=4) => 1,
        _ => 2,
    };
    format!("{n} {}", names[i])
}
fn targets(n: usize) -> String {
    count(n, ["цель", "цели", "целей"])
}
pub(super) fn ago(now: u64, at: u64) -> String {
    if at == 0 || at > now {
        return "—".into();
    }
    let age = now - at;
    match age {
        0..=44 => "только что".into(),
        45..=59 => format!("{age} с назад"),
        60..=3599 => format!("{} мин назад", age / 60),
        3600..=86399 => format!("{} ч назад", age / 3600),
        _ => format!("{} дн. назад", age / 86400),
    }
}
type Plans<'a> = BTreeMap<&'a str, Vec<usize>>;
fn signal_description(s: &engine::boxes::Signal) -> (String, String) {
    let kb = s.volume;
    let (title, mut text) = match s.kind.as_str() {
        "rst" => (
            "Сброс TCP · RST".to_owned(),
            format!(
                "Серверное соединение сброшено. TTL {}, ToS 0x{:02x}, IP ID {}.",
                s.ttl, s.tos, s.ipid
            ),
        ),
        "silent" => (
            "Нет ответа на ClientHello".to_owned(),
            "До истечения срока ожидания сервер не прислал данных в ответ на ClientHello."
                .to_owned(),
        ),
        "repeat" => (
            "Повтор ClientHello".to_owned(),
            "Клиент повторил ClientHello, пока ждал ответ сервера.".to_owned(),
        ),
        "volume" => (
            format!("Отправка · {kb} КБ"),
            format!("Передача остановилась после отправки примерно {kb} КБ."),
        ),
        "rx-volume" => (
            format!("Ответ · {kb} КБ"),
            format!("Ответ HTTP оборвался примерно на {kb} КБ."),
        ),
        "rx-volume-wire" => (
            format!("Поток TLS · {kb} КБ"),
            format!("Поток TLS оборвался примерно на {kb} КБ."),
        ),
        _ => (s.kind.clone(), s.kind.clone()),
    };
    if s.ttl_delta != 0 {
        text.push_str(&format!(" Разница TTL с SYN-ACK {:+}.", s.ttl_delta));
    }
    if s.packets > 0 {
        text.push_str(&format!(" Пакетов до обрыва {}.", s.packets));
    }
    if s.seen > 0 {
        text.push_str(&format!(" ×{}", s.seen));
    }
    (title, text)
}

fn describe(
    s: &Snapshot,
    index: &Index,
    key: &str,
    number: usize,
    plans: &Plans<'_>,
    now: u64,
) -> BoxInfo {
    let mut tags = BTreeSet::new();
    let mut oldest = u64::MAX;
    let mut latest = 0;
    let mut total = 0;
    let mut exchange = 0;
    let mut held = 0;
    let mut rechecks = 0;
    let mut observed = None;
    let first = plans
        .values()
        .flatten()
        .next()
        .map(|&i| &s.catalog[i].target);
    let record = index.records.get(key).map(|&i| &s.boxes[i]);
    let (network, interface) = record
        .map(|r| (r.network.as_str(), r.interface))
        .or_else(|| first.map(|t| (t.network.as_str(), t.interface)))
        .unwrap_or_default();
    for &i in plans.values().flatten() {
        let b = &s.catalog[i];
        if b.at != 0 {
            oldest = oldest.min(if b.report.first > 0 {
                b.report.first
            } else {
                b.at
            })
        }
        latest = latest.max(b.at);
        if observed.is_none() {
            observed = b.report.signal;
        }
        rechecks += usize::from(b.report.recheck_since.is_some());
        held += usize::from(
            s.experience
                .iter()
                .any(|e| e.target == b.target && e.recipe == b.recipe && e.suspended(now)),
        );
        exchange += usize::from(b.evidence == Evidence::Application);
        tags.insert(shape(&b.target));
        if b.target.endpoint.is_ipv6() {
            tags.insert("IPv6".into());
        }
        total += 1;
    }
    if let Some(record) = record {
        if record.created != 0 {
            oldest = record.created;
        }
        latest = latest.max(record.updated);
    }
    let place = if network.is_empty() || s.network.is_empty() {
        "Сохранённая сеть"
    } else if network == s.network {
        "Текущая сеть"
    } else {
        "Другая сеть"
    };
    let count_text = targets(total);
    let plans_text = count(plans.len(), ["план", "плана", "планов"]);
    let dates = if latest == 0 {
        "Дата подтверждения неизвестна".to_owned()
    } else if oldest == latest {
        format!("Подтверждено {}", time(latest))
    } else {
        format!("Найдена {} · обновлена {}", time(oldest), time(latest))
    };
    let code = catalog::code(key);
    let mut fp = engine::boxes::Fingerprint::default();
    if let Some(record) = record {
        fp.clone_from(&record.fingerprint);
    } else if let Some(signal) = observed {
        fp = engine::boxes::Fingerprint::from(signal);
    }
    let (signal,behavior) = match code {
        catalog::VOICE => ("Голосовые каналы · UDP".to_owned(),format!("Подтверждён двусторонний RTP у {exchange} из {total}. Адрес и UDP-порт проверяются для каждого канала.")),
        catalog::GENERIC => ("Общая коробка · поведение соединения не измерено".to_owned(),format!("Общая коробка. {count_text}, {plans_text}. Единое поведение соединения не измерено. Обмен подтверждён у {exchange} из {total}. Выберите план, чтобы посмотреть связанные с ним цели.")),
        _ if !fp.signals.is_empty() => {
            let labels=fp.signals.iter().map(signal_description).collect::<Vec<_>>();
            let short=if labels.len()>1 {format!("{} · ещё {}",labels[0].0,labels.len()-1)} else {labels[0].0.clone()};
            let details=labels.into_iter().map(|(_,text)|text).collect::<Vec<_>>().join("\n");
            (short,details)
        }
        _ if first.is_some_and(|t| t.shape==3) => (format!("QUIC · {}",if first.is_some_and(|t| t.endpoint.is_ipv6()){"IPv6"}else{"IPv4"}), "Привязки QUIC с одним планом и семейством адресов. Ответ сервера не подтверждает загрузку страницы.".to_owned()),
        _ => ("Нет измерений".to_owned(), "В каталоге нет примет этой коробки.".to_owned()),
    };
    if !s.network.is_empty() && network != s.network {
        tags.insert(place.to_string());
    }
    if held > 0 {
        tags.insert(format!("На паузе · {held}"));
    }
    let recheck_label = if rechecks > 0 {
        format!("Перепроверяется · {rechecks}")
    } else {
        String::new()
    };
    // В узком окне видно только две метки. Состояние проверки
    // остаётся на виду при любом числе протоколов в коробке.
    let labels = (!recheck_label.is_empty())
        .then(|| recheck_label.clone())
        .into_iter()
        .chain(tags)
        .map(Into::into)
        .collect();
    BoxInfo {
        id: key.into(),
        title: format!("Коробка {number}").into(),
        code: code.into(),
        signal: signal.into(),
        behavior: behavior.into(),
        count: count_text.into(),
        plans: plans_text.into(),
        when: ago(now, latest).into(),
        dates: format!("{place} · интерфейс {interface}\n{dates}").into(),
        tags: model(labels),
        recheck_label: recheck_label.into(),
    }
}
fn plan_rows(
    s: &Snapshot,
    owner: Option<&engine::boxes::BoxRecord>,
    index: &Index,
    plans: &Plans<'_>,
    now: u64,
) -> Vec<PlanInfo> {
    let mut left = Vec::new();
    let history = summary::history(s, owner, now);
    for (&id, group) in plans {
        let saved = owner.and_then(|r| r.plans.iter().find(|p| p.id == id));
        let (recipe, protocol) = if let Some(p) = saved {
            (p.recipe, proto(p.shape, p.transport()))
        } else if let Some(&i) = group.first() {
            let b = &s.catalog[i];
            (b.recipe, proto(b.target.shape, b.target.transport))
        } else {
            continue;
        };
        let mut known = 0;
        let mut successes = 0;
        let mut confirmed = 0;
        for &i in group {
            let item = &index.search[i];
            if let Some(n) = item.successes {
                known += 1;
                successes += n as usize;
            }
            if s.catalog[i].at != 0 {
                confirmed += 1
            }
        }
        let wins = if let Some(plan) = saved {
            successes = plan.successes as usize;
            let text = count(successes, ["успех", "успеха", "успехов"]);
            if plan.estimated {
                format!("≥ {text}")
            } else {
                text
            }
        } else if known == 0 {
            targets(group.len())
        } else {
            let text = count(successes, ["успех", "успеха", "успехов"]);
            if known == group.len() {
                text
            } else {
                format!("≥ {text}")
            }
        };
        let info = PlanInfo {
            id: id.into(),
            protocol: protocol.into(),
            title: explanation(recipe).into(),
            wins: wins.into(),
            explanation: how(recipe).into(),
            proof: format!("Цели с подтверждением · {confirmed}").into(),
            facts: summary::facts(s, recipe, group, history.get(id)).into(),
            source: group
                .iter()
                .map(|&i| &s.catalog[i])
                .find(|b| b.recipe == recipe)
                .map_or_else(
                    || catalog::display_recipe(recipe, id),
                    |b| engine::boxes::display_plan(b, id),
                )
                .into(),
        };
        left.push((Reverse(successes), Reverse(group.len()), info))
    }
    left.sort_by_key(|(wins, n, _)| (*wins, *n));
    left.into_iter().map(|(_, _, p)| p).collect()
}

fn details(d: &D, s: &Snapshot, index: &Index, plans: &Plans<'_>, now: u64) {
    let owner = index
        .records
        .get(d.get_inspector().as_str())
        .map(|&i| &s.boxes[i]);
    if !plans.contains_key(d.get_plan_key().as_str()) {
        d.set_plan_key("".into())
    }
    if !d.get_plan_filter().is_empty() && !plans.contains_key(d.get_plan_filter().as_str()) {
        d.set_plan_filter("".into());
    }
    sync(d.get_plans(), plan_rows(s, owner, index, plans, now), |m| {
        d.set_plans(m)
    });
    let mut ids = plans.values().flatten().copied().collect::<Vec<_>>();
    ids.sort_by_key(|&i| Reverse(s.catalog[i].at));
    let mut right: Vec<_> = ids
        .into_iter()
        .map(|i| {
            let b = &s.catalog[i];
            let t = &b.target;
            let x = &index.search[i];
            let (level, tone) = evidence(b);
            Proof {
                index: i as i32,
                can_exclude_domain: engine::Exclusions::valid_domain(&t.host),
                family: families::covered_by(s, index, b, now)
                    .unwrap_or_default()
                    .into(),
                divider: Default::default(),
                rechecking: b.report.recheck_since.is_some(),
                address: t.host.parse::<std::net::IpAddr>().is_ok(),
                id: format!("binding:{}", x.identity).into(),
                ip: t.endpoint.ip().to_string().into(),
                plan: x.plan_id.as_str().into(),
                host: if t.host == "@discord-voice" {
                    "Голос Discord"
                } else {
                    t.host.as_str()
                }
                .into(),
                protocol: format!(
                    "{} · {}",
                    shape(t),
                    if t.endpoint.is_ipv6() { "IPv6" } else { "IPv4" }
                )
                .into(),
                evidence: level.into(),
                tone,
                wins: x
                    .successes
                    .map_or_else(|| "—".into(), |n| n.to_string().into()),
                when: ago(now, b.at).into(),
                note: format!(
                    "{} · {} · {} мс · {}",
                    explanation(b.recipe),
                    t.endpoint,
                    b.ms,
                    time(b.at)
                )
                .into(),
                details: format!(
                    "{} · профиль {} · {} · {}{}{}",
                    x.scope,
                    t.profile,
                    if t.prefix {
                        "Префикс"
                    } else {
                        "Целиком"
                    },
                    if b.report.confirmations > 0 {
                        "Подтверждения привязки"
                    } else if x.successes.is_some() {
                        "Данные опыта"
                    } else {
                        "Нет счётчика в истории"
                    },
                    if b.report.provisional() {
                        "\nПредварительная привязка. Нужен ещё один ответ сервера."
                    } else {
                        ""
                    },
                    b.report
                        .recheck_since
                        .map(|at| format!("\nПерепроверяется с {}", time(at)))
                        .unwrap_or_default()
                )
                .into(),
            }
        })
        .collect();
    // При открытии, как в R2O, новые подтверждения идут первыми. Пока
    // читают подробности или прокрутили таблицу, не переставляем строки
    // под курсором. Новые цели дописываем в порядке подтверждений.
    if !d.get_proof_key().is_empty() || d.get_target_scroll() < 0. {
        let positions: std::collections::HashMap<_, _> = d
            .get_all_targets()
            .iter()
            .enumerate()
            .map(|(i, r)| (r.id, i))
            .collect();
        if !positions.is_empty() {
            right.sort_by_cached_key(|r| positions.get(&r.id).copied().unwrap_or(usize::MAX));
        }
    }
    d.set_has_covered(right.iter().any(|r| !r.family.is_empty()));
    d.set_all_targets(model(right));
    filter_targets(d, index);
}

#[test]
fn synthesized_plan_shows_the_scope_of_a_matching_binding() {
    let recipe = Recipe::available().find(|r| r.is_synthesized()).unwrap();
    let id = "c".repeat(32);
    let s = Snapshot {
        catalog: vec![Binding {
            target: Target {
                host: "node.example.org".into(),
                endpoint: "192.0.2.1:443".parse().unwrap(),
                network: "lan".into(),
                interface: 7,
                backend: 1,
                transport: 6,
                prefix: false,
                profile: 1,
                shape: 1,
            },
            recipe,
            ms: 14,
            at: 1,
            evidence: Evidence::Protocol,
            report: engine::BindingReport {
                box_id: "box-00000001".into(),
                plan_id: id.clone(),
                ..Default::default()
            },
        }],
        ..Default::default()
    };
    let plans = [(id.as_str(), vec![0])].into();
    let list = plan_rows(&s, None, &Index::new(&s), &plans, 22);
    assert!(
        list[0]
            .source
            .contains("scope 192.0.2.1:443 node.example.org")
    );
    assert!(list[0].source.contains(&format!("id {id}")));
    assert!(list[0].facts.contains("синтез TLS"));
}

#[test]
fn surviving_plans_have_their_own_totals_and_no_synthetic_targets() {
    let owner = engine::boxes::BoxRecord {
        id: "box-00000001".into(),
        network: "lan".into(),
        interface: 3,
        backend: 1,
        fingerprint: engine::BoxSignal::Silent.into(),
        plans: vec![
            engine::boxes::SavedPlan {
                id: "a".repeat(32),
                recipe: Recipe::Middle,
                shape: 1,
                added: 2,
                successes: 73,
                estimated: false,
            },
            engine::boxes::SavedPlan {
                id: "b".repeat(32),
                recipe: Recipe::Header,
                shape: 2,
                added: 3,
                successes: 82,
                estimated: true,
            },
        ],
        ..Default::default()
    };
    let s = Snapshot {
        boxes: vec![owner],
        ..Default::default()
    };
    let index = Index::new(&s);
    assert_eq!(index.totals, [0, 1, 2, 0]);
    let owner = &s.boxes[0];
    let plans = owner
        .plans
        .iter()
        .map(|p| (p.id.as_str(), Vec::new()))
        .collect();
    let card = describe(&s, &index, &index.groups[0], 1, &plans, 22);
    assert_eq!(card.count, "0 целей");
    assert_eq!(card.plans, "2 плана");
    let list = plan_rows(&s, Some(owner), &index, &plans, 22);
    assert_eq!(list[0].wins, "≥ 82 успеха");
    assert_eq!(list[1].wins, "73 успеха");
    assert!(list[1].source.contains("sni_middle"));
    assert!(list[1].proof.ends_with('0'));
}

// При вводе в поиск по коробке фильтруем готовую таблицу без повторной
// сборки планов, скрытого списка семейств и истории Discovery.
pub fn filter_targets(d: &D, index: &Index) {
    use slint::ModelExt;
    let q = d.get_box_query().trim().to_lowercase();
    let all = d.get_all_targets();
    let total = all.row_count();
    let exact = d.get_exact_target();
    let protocol = d.get_box_protocol();
    let plan = d.get_plan_filter();
    let rows = if !exact.is_empty() {
        let key = format!("binding:{exact}");
        ModelRc::new(all.filter(move |r| r.id == key.as_str()))
    } else if q.is_empty() && protocol.is_empty() && plan.is_empty() {
        all
    } else {
        let visible: Vec<_> = index
            .search
            .iter()
            .map(|x| {
                (protocol.is_empty() || protocol == x.protocol)
                    && (plan.is_empty() || plan == x.plan_id.as_str())
                    && x.text.contains(&q)
            })
            .collect();
        ModelRc::new(all.filter(move |r| visible.get(r.index as usize) == Some(&true)))
    };
    // После обновления списка оставляем раскрытой только ту же привязку.
    let selected = d.get_proof_key();
    if !selected.is_empty() && !rows.iter().any(|r| r.id == selected) {
        d.set_proof_key("".into());
    }
    d.set_target_count(
        if total == rows.row_count() {
            targets(total)
        } else {
            format!("Найдено {} из {total}", rows.row_count())
        }
        .into(),
    );
    d.set_targets(rows);
    target_lines(d, false);
}

// При замене модели ListView заново оценивает высоту всех строк по нескольким
// видимым. Из-за раскрытых подробностей это сдвигает таблицу при каждом
// подтверждении. Сохраняем модель и передаём Slint изменения по строкам.
struct TargetList {
    rows: std::cell::RefCell<ModelRc<Proof>>,
    notify: slint::ModelNotify,
}

impl Model for TargetList {
    type Data = Proof;
    fn row_count(&self) -> usize {
        self.rows.borrow().row_count()
    }
    fn row_data(&self, index: usize) -> Option<Proof> {
        self.rows.borrow().row_data(index)
    }
    fn model_tracker(&self) -> &dyn slint::ModelTracker {
        &self.notify
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

fn update_lines(d: &D, rows: ModelRc<Proof>) {
    let current = d.get_target_lines();
    let Some(list) = current.as_any().downcast_ref::<TargetList>() else {
        d.set_target_lines(ModelRc::new(TargetList {
            rows: std::cell::RefCell::new(rows),
            notify: Default::default(),
        }));
        return;
    };
    let next = rows.row_count();
    let previous = list.rows.replace(rows);
    let old = previous.row_count();
    if next > old {
        list.notify.row_added(old, next - old);
    } else if next < old {
        list.notify.row_removed(next, old - next);
    }
    for i in 0..old.min(next) {
        if previous.row_data(i) != list.row_data(i) {
            list.notify.row_changed(i);
        }
    }
}

// Итоги поиска и ссылки из истории работают с исходными привязками.
// Строка раскрытия существует только в модели для отрисовки.
fn target_lines(d: &D, closing: bool) {
    let rows = d.get_targets();
    if !d.get_has_covered() || !d.get_exact_target().is_empty() {
        update_lines(d, rows);
        return;
    }
    use slint::ModelExt;
    let selected = d.get_proof_key();
    let mut plain = Vec::with_capacity(rows.row_count() + 1);
    let mut covered = Vec::new();
    for (i, row) in rows.iter().enumerate() {
        if row.family.is_empty() {
            plain.push(Some(i));
        } else {
            // При новом снимке выбранная цель могла перейти из основной
            // таблицы в семейство. Снимаем выделение лишь при явном сворачивании.
            if row.id == selected {
                if closing {
                    d.set_proof_key("".into());
                } else {
                    d.set_covered_open(true);
                }
            }
            covered.push(Some(i));
        }
    }
    if covered.is_empty() {
        update_lines(d, rows);
        return;
    }
    let lead = if plain.is_empty() { "" } else { "Ещё " };
    let title = format!("{lead}{} в семействах", targets(covered.len()));
    let divider = Proof {
        index: -1,
        divider: title.into(),
        ..Default::default()
    };
    plain.push(None);
    if d.get_covered_open() {
        plain.extend(covered);
    }
    // Храним только порядок строк. Вторая копия полной таблицы не нужна.
    update_lines(
        d,
        ModelRc::new(VecModel::from(plain).map(move |pos| match pos {
            Some(i) => rows.row_data(i).unwrap_or_default(),
            None => divider.clone(),
        })),
    );
}

pub fn toggle_covered(d: &D) {
    let closing = d.get_covered_open();
    d.set_covered_open(!closing);
    target_lines(d, closing);
}

// Старую запись без владельца связываем лишь с однозначной привязкой.
fn latest_row<'a>(s: &Snapshot, index: &'a Index, entry: &Entry) -> Option<&'a str> {
    let mut matching = s.catalog.iter().enumerate().filter(|(_, b)| {
        b.recipe == entry.recipe
            && b.target == entry.target
            && entry
                .owner
                .as_ref()
                .is_none_or(|p| b.report.box_id == p.box_id && b.report.plan_id == p.plan_id)
    });
    let (i, _) = matching.next()?;
    if matching.next().is_some() {
        return None;
    }
    Some(&index.search.get(i)?.identity)
}

fn experience_text(entry: &Entry) -> String {
    let t = &entry.target;
    format!(
        "{} {} {} {:?} {} {} {} {} {} {} {}",
        t.host,
        t.endpoint,
        target(t),
        entry.recipe,
        catalog::context(t),
        catalog::group(t),
        shape(t),
        explanation(entry.recipe),
        entry.owner.as_ref().map_or("", |p| &p.box_id),
        entry.owner.as_ref().map_or("", |p| &p.plan_id),
        entry.merged_from
    )
    .to_lowercase()
}

fn outcome(entry: &Entry, now: u64) -> &'static str {
    if entry.rejected_at > entry.success_at {
        "Есть отказ"
    } else if entry.successes == 0 {
        "Нет подтверждения"
    } else if entry.fresh(now) {
        "Подтверждён"
    } else {
        "Срок истёк"
    }
}

fn history_label(index: &HistoryIndex, entry: &Entry, now: u64) -> &'static str {
    match index.resolve(entry) {
        HistoryMatch::Missing => "План удалён или не найден",
        HistoryMatch::Changed => "Программа изменилась",
        HistoryMatch::Ambiguous => "Несколько подходящих планов",
        HistoryMatch::Unknown => "Владелец не записан",
        HistoryMatch::Exact | HistoryMatch::Merged(_) => outcome(entry, now),
    }
}

fn history(
    rows: &mut Vec<Item>,
    s: &Snapshot,
    index: &Index,
    open: &BTreeSet<String>,
    query: &str,
    protocol: &str,
    network: bool,
    now: u64,
) -> (usize, usize) {
    let plans = HistoryIndex::new(&s.boxes);
    let linked = experience::linked_plans(s, index, query, protocol, network);
    let mut entries: Vec<_> = s
        .plan_history()
        .filter(|r| {
            let t = &r.target;
            if network && (s.network.is_empty() || t.network != s.network)
                || protocol != PROTOCOLS[0] && protocol != proto(t.shape, t.transport)
            {
                return false;
            }
            let label = history_label(&plans, r, now);
            query.is_empty()
                || experience_text(r).contains(query)
                || label.to_lowercase().contains(query)
                || experience::history_status(r, label)
                    .0
                    .to_lowercase()
                    .contains(query)
                || summary::model_labels(r.recipe)
                    .0
                    .to_lowercase()
                    .contains(query)
                || experience::matches_owner(r, &plans, &linked)
        })
        .collect();
    entries.sort_by_key(|r| Reverse(r.success_at.max(r.rejected_at)));
    let saved = entries.len();
    rows.push(head("История подтверждений и отказов", saved));
    if saved == 0 {
        rows.push(row(
            if s.plan_history().next().is_none() {
                "История результатов пока пуста"
            } else {
                "Нет записей по запросу"
            },
            "",
            "",
            0,
        ));
    }
    for r in entries {
        let t = &r.target;
        let identity = catalog::history_id(r);
        let held = r.suspended(now);
        let label = history_label(&plans, r, now);
        let key = format!("history:{identity}");
        let (ms, probes, sample) = match r.plan_cost() {
            Some((ms, probes)) => (ms, probes, "по плану"),
            None => (r.average_ms, r.average_probes, "по рецепту"),
        };
        let owner = r
            .owner
            .as_ref()
            .filter(|_| r.plan_successes > 0 && r.plan_successes <= r.successes);
        let wins = if let Some(p) = owner {
            let code = p
                .plan_id
                .get(p.plan_id.len().saturating_sub(6)..)
                .unwrap_or_default();
            format!(
                "{} · …{code} · {} по плану",
                p.box_id,
                count(r.plan_successes as usize, ["успех", "успеха", "успехов"])
            )
        } else {
            format!(
                "{} по рецепту",
                count(r.successes as usize, ["успех", "успеха", "успехов"])
            )
        };
        let opened = open.contains(&key);
        let (status, tone) = experience::history_status(r, label);
        let own = owner.is_some();
        rows.push(Item {
            opened,
            experience_title: t.host.as_str().into(),
            experience_subtitle: format!("{ms} мс {sample} · {}", explanation(r.recipe)).into(),
            by_recipe: !own,
            experience_primary: if own { r.plan_successes } else { r.successes }
                .to_string()
                .into(),
            experience_secondary: ago(now, r.success_at).into(),
            experience_status: status.into(),
            ..link(
                row(
                    &t.host,
                    format!("{label} · {ms} мс {sample}"),
                    format!(
                        "{} · {} · {} · {}",
                        explanation(r.recipe),
                        shape(t),
                        wins,
                        time(r.success_at)
                    ),
                    tone,
                ),
                format!("fold:{key}"),
            )
        });
        if opened {
            rows.push(Item {
                depth: 1,
                ..row(
                    "Состояние",
                    label,
                    format!("{} · {ms} мс {sample}", explanation(r.recipe)),
                    tone,
                )
            });
            if let Some(p) = &r.owner {
                rows.push(Item {
                    depth: 1,
                    ..row(
                        if r.merged_from.is_empty() {
                            "План при подтверждении"
                        } else {
                            "План после объединения"
                        },
                        count(r.plan_successes as usize, ["успех", "успеха", "успехов"]),
                        format!(
                            "{} · {} · всего по рецепту на тот момент {}",
                            p.box_id, p.plan_id, r.successes
                        ),
                        1,
                    )
                });
            }
            if !r.merged_from.is_empty() {
                rows.push(Item {
                    depth: 1,
                    ..row("Прежний ID плана", "", &r.merged_from, 0)
                });
            }
            if let Some(p) = &r.owner
                && plans.resolve(r) == HistoryMatch::Exact
            {
                let key = format!("{}/{}", catalog::group(t), p.box_id);
                let bindings = index
                    .search
                    .iter()
                    .filter(|b| b.group == key && b.plan_id == p.plan_id)
                    .count();
                rows.push(Item {
                    depth: 1,
                    ..link(
                        row("Открыть коробку", targets(bindings), &p.box_id, 1),
                        format!("history-plan:{key}:{}", p.plan_id),
                    )
                });
            }
            rows.push(Item {
                depth: 1,
                ..row(
                    "Последнее подтверждение",
                    time(r.success_at),
                    format!(
                        "{} · {} · среднее число проб {sample} {}",
                        t.endpoint,
                        if r.application && t.shape == 5 {
                            "RTP в обе стороны"
                        } else if r.application {
                            "Полный HTTP"
                        } else {
                            "Ответ протокола"
                        },
                        probes
                    ),
                    3,
                )
            });
            let (family, model) = summary::model_labels(r.recipe);
            rows.push(Item {
                depth: 1,
                ..row("Семейство", family, model, 0)
            });
            rows.push(Item {
                depth: 1,
                ..row(
                    "Область",
                    shape(t),
                    format!(
                        "{} · интерфейс {} · {} · порт {}",
                        t.network,
                        t.interface,
                        if t.endpoint.is_ipv6() { "IPv6" } else { "IPv4" },
                        t.endpoint.port()
                    ),
                    0,
                )
            });
            if r.rejected_at != 0 {
                rows.push(Item {
                    depth: 1,
                    ..row(
                        "Последний отказ",
                        time(r.rejected_at),
                        if r.success_at >= r.rejected_at {
                            "После отказа получено подтверждение"
                        } else if held {
                            "Приоритет плана временно приостановлен"
                        } else {
                            "Срок приостановки истёк"
                        },
                        if held && r.rejected_at > r.success_at {
                            4
                        } else {
                            0
                        },
                    )
                })
            }
            let item = if let Some(id) = latest_row(s, index, r) {
                link(
                    row(explanation(r.recipe), "Открыть привязку", target(t), 1),
                    format!("focus:{id}"),
                )
            } else {
                row(explanation(r.recipe), "Привязка не сохранена", target(t), 0)
            };
            rows.push(Item { depth: 1, ..item });
        }
    }
    let items: Vec<_> = index
        .history
        .iter()
        .filter(|r| {
            (!network
                || !s.network.is_empty()
                    && r.execution.as_ref().is_some_and(|x| x.network == s.network))
                && (protocol == PROTOCOLS[0] || protocol == proto(r.shape, r.transport))
                && flow_matches(r, query)
        })
        .map(flow)
        .collect();
    let recent = items.len();
    rows.push(head("Последние замеры", recent));
    rows.extend(items);
    (saved, recent)
}

// Независимый указатель по зонам включает также старые каталоги без наблюдений.
fn zone(
    rows: &mut Vec<Item>,
    s: &Snapshot,
    index: &Index,
    domain: &str,
    ids: &[usize],
    open: &BTreeSet<String>,
) {
    let mut variants = BTreeMap::<_, Vec<usize>>::new();
    let mut names = BTreeSet::new();
    let mut forms = BTreeSet::new();
    for &i in ids {
        let x = &index.search[i];
        let t = &s.catalog[i].target;
        names.insert(&t.host);
        forms.insert(shape(t));
        variants
            .entry((x.number, &x.scope, &x.plan_id))
            .or_default()
            .push(i);
    }
    let key = format!("domain:{domain}");
    let opened = open.contains(&key);
    let summary = format!(
        "{} · {}",
        count(variants.len(), ["вариант", "варианта", "вариантов"]),
        forms.into_iter().collect::<Vec<_>>().join("  ·  ")
    );
    let title = if names.iter().any(|name| name.as_str() != domain) {
        format!("*.{domain}")
    } else {
        domain.to_owned()
    };
    let total = if domain.parse::<std::net::IpAddr>().is_ok() {
        targets(ids.len())
    } else {
        count(names.len(), ["домен", "домена", "доменов"])
    };
    rows.push(Item {
        family_row: true,
        opened,
        ..link(row(title, total, summary, 1), format!("fold:{key}"))
    });
    if !opened {
        return;
    }
    for (n, ((number, _, plan), mut entries)) in variants.into_iter().enumerate() {
        entries.sort_by_key(|&i| Reverse(s.catalog[i].at));
        let b = &s.catalog[entries[0]];
        let t = &b.target;
        let x = &index.search[entries[0]];
        let note = format!(
            "{} · {} · порт {} · интерфейс {} · {}",
            shape(t),
            if t.endpoint.is_ipv6() { "IPv6" } else { "IPv4" },
            t.endpoint.port(),
            t.interface,
            targets(entries.len())
        );
        rows.push(Item {
            depth: 1,
            ..link(
                row(
                    format!("Вариант {} · {}", n + 1, explanation(b.recipe)),
                    format!("Коробка {number}  →"),
                    note,
                    1,
                ),
                format!("plan:{}:{plan}", x.group),
            )
        });
        bindings(rows, s, index, &entries, 2);
    }
}
// Пока открыта одна коробка, не строим заново скрытые карточки, историю
// и список семейств. После возврата общий список получит свежий снимок.
pub fn inspector(d: &D, s: &Snapshot, index: &Index) -> bool {
    let key = d.get_inspector();
    let Some(number) = index.groups.iter().position(|k| k == key.as_str()) else {
        return false;
    };
    let mut plans = Plans::new();
    if let Some(&i) = index.records.get(key.as_str()) {
        for p in &s.boxes[i].plans {
            plans.entry(&p.id).or_default();
        }
    }
    for (i, entry) in index.search.iter().enumerate() {
        if entry.group == key.as_str() {
            plans.entry(&entry.plan_id).or_default().push(i);
        }
    }
    let now = now();
    d.set_box_info(describe(s, index, &key, number + 1, &plans, now));
    details(d, s, index, &plans, now);
    true
}

pub fn boxes(d: &D, s: &Snapshot, index: &Index, open: &BTreeSet<String>) -> Vec<Item> {
    let query = d.get_query().trim().to_lowercase();
    let protocol = d.get_protocol();
    let network = d.get_network();
    d.set_catalog_history_total(s.plan_history().count().to_string().into());
    let matches = |t: &Target, text: &str| {
        (!network || !s.network.is_empty() && t.network == s.network)
            && (protocol == PROTOCOLS[0] || protocol == proto(t.shape, t.transport))
            && text.contains(&query)
    };
    // Фильтр истории ищет также прежние ID. Подсчёт активных привязок
    // здесь давал ноль даже при наличии результатов поиска.
    if d.get_filter() == 5 {
        let mut rows = Vec::new();
        let stats = &s.stats;
        if query.is_empty()
            && protocol == PROTOCOLS[0]
            && !network
            && (s.plan_history().next().is_some()
                || stats.ranked != 0
                || stats.cached != 0
                || stats.own_trials != 0
                || stats.group_trials != 0)
        {
            let counters = vec![
                metric("Изменён первый план", stats.ranked, 1, ""),
                metric("Точные привязки", stats.cached, 1, ""),
                metric("Пробы из коробок", stats.own_trials, 1, ""),
                metric("По группе доменов", stats.group_trials, 1, ""),
            ];
            sync(d.get_session_counts(), counters, |m| {
                d.set_session_counts(m)
            });
            rows.push(Item {
                session_row: true,
                ..Default::default()
            });
        }
        let (saved, recent) = history(&mut rows, s, index, open, &query, &protocol, network, now());
        d.set_details(format!("История · {saved} из {}", s.plan_history().count()).into());
        d.set_location(
            format!("Подтверждения и отказы {saved}    ·    Последние замеры {recent}").into(),
        );
        return rows;
    }
    let mut zones = BTreeMap::<&str, Vec<usize>>::new();
    let families = families::matching(s, index, &query, protocol.as_str(), network);
    let mut boxes = BTreeMap::<&str, Plans>::new();
    let mut complete = BTreeMap::<&str, Plans>::new();
    let tab = d.get_filter();
    let scope = d.get_program_scope();
    let scoped = tab == 4 && !scope.is_empty();
    let in_scope = |key: &str| {
        !scoped
            || key
                .split_once('/')
                .is_some_and(|(s, _)| s == scope.as_str())
    };
    let filtered = !query.is_empty() || protocol != PROTOCOLS[0] || network;
    let mut matched = BTreeSet::new();
    for (number, key) in index.groups.iter().enumerate() {
        let Some(&i) = index.records.get(key) else {
            continue;
        };
        if !in_scope(key) {
            continue;
        }
        let owner = &s.boxes[i];
        let search_plan = matches!(tab, 4 | 6)
            && !query.is_empty()
            && !key.contains(&query)
            && !format!("коробка {}", number + 1).contains(&query);
        let found = index.box_matches(s, number, &query)
            && (!network || !s.network.is_empty() && owner.network == s.network);
        if found && !query.is_empty() && !search_plan {
            matched.insert(key.as_str());
        }
        // План остаётся в исходной коробке и после переноса последней цели.
        // Пустой список привязок не должен создавать фиктивную строку в таблице.
        if filtered && (tab == 0 || tab == 2) {
            let all = complete.entry(key).or_default();
            for plan in &owner.plans {
                all.entry(&plan.id).or_default();
            }
        }
        if found {
            if protocol == PROTOCOLS[0] {
                boxes.entry(key).or_default();
            }
            for plan in &owner.plans {
                if scoped && plan.id != query {
                    continue;
                }
                if search_plan && !plan.id.contains(&query) {
                    continue;
                }
                if protocol == PROTOCOLS[0] || protocol == proto(plan.shape, plan.transport()) {
                    boxes.entry(key).or_default().entry(&plan.id).or_default();
                }
            }
        }
    }
    let mut n = 0;
    for (i, (b, item)) in s.catalog.iter().zip(&index.search).enumerate() {
        // Фильтры меняют список найденных целей. В шапке коробки и у планов
        // сохраняются общие числа, как в renderBoxes панели R2O.
        if filtered && (tab == 0 || tab == 2) {
            complete
                .entry(&item.group)
                .or_default()
                .entry(&item.plan_id)
                .or_default()
                .push(i);
        }
        if scoped && (!in_scope(&item.group) || item.plan_id != query) {
            continue;
        }
        if !matches(&b.target, &item.text)
            && !(matched.contains(item.group.as_str())
                && (protocol == PROTOCOLS[0] || protocol == item.protocol))
        {
            continue;
        }
        n += 1;
        if tab == 1 {
            zones.entry(&item.family).or_default().push(i);
        }
        boxes
            .entry(&item.group)
            .or_default()
            .entry(&item.plan_id)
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
    let mut rows = Vec::new();
    let now = now();
    if tab == 0 || tab == 1 {
        rows.push(head("Семейства доменов", families.len()));
        if families.is_empty() {
            rows.push(row(
                if filtered {
                    "Нет подходящих семейств"
                } else {
                    "Нет рекомендаций по семействам"
                },
                "",
                "Движок объединяет наблюдения для совместимых планов и сетей.",
                0,
            ))
        }
        for (suffix, ids) in families {
            families::render(&mut rows, s, index, suffix, &ids, open, now);
        }
        if tab == 1 && !zones.is_empty() {
            rows.push(head("Привязки по доменным зонам и адресам", zones.len()));
            for (domain, ids) in zones {
                zone(&mut rows, s, index, domain, &ids, open);
            }
        }
    }
    let groups = if filtered { &complete } else { &boxes };
    if tab == 0 || tab == 2 {
        rows.push(head("Коробки", boxes.len()));
        if boxes.is_empty() {
            rows.push(row(
                if s.catalog.is_empty() {
                    "Нет коробок"
                } else {
                    "Коробки и цели не найдены"
                },
                "",
                if s.catalog.is_empty() {
                    "После первого подтверждения здесь появятся планы и цели."
                } else {
                    "Измените запрос или фильтр."
                },
                0,
            ));
        }
        let mut cards = Vec::new();
        for (i, key) in index.groups.iter().enumerate() {
            let Some(plans) = boxes.get(key.as_str()) else {
                continue;
            };
            let all = &groups[key.as_str()];
            let mut card = describe(s, index, key, i + 1, all, now);
            if filtered {
                let found: usize = plans.values().map(Vec::len).sum();
                let total: usize = all.values().map(Vec::len).sum();
                card.signal = format!("Найдено {found} из {total}").into();
            }
            rows.push(Item {
                box_row: true,
                mark: cards.len() as i32,
                ..link(
                    row(&card.title, &card.count, &card.signal, 2),
                    format!("box:{key}"),
                )
            });
            cards.push(card);
        }
        d.set_box_list(model(cards));
    }
    if tab == 0 || tab == 3 {
        if tab == 3 && !filtered {
            experience::families(&mut rows, s, index, &boxes, open);
        }
        let mut items = Vec::new();
        for r in &s.experience {
            let t = &r.target;
            if !matches(t, &experience_text(r)) {
                continue;
            }
            let action = if let Some(id) = latest_row(s, index, r) {
                format!("focus:{id}")
            } else {
                let key = catalog::history_id(r);
                format!("record:{key}:{} {}", t.host, t.endpoint)
            };
            let held = r.suspended(now);
            let text = if held {
                "Приоритет приостановлен".to_owned()
            } else {
                format!("{} подтв. · {} мс", r.successes, r.average_ms)
            };
            let note = format!(
                "{} · {} · пробы {} · {}",
                explanation(r.recipe),
                t.endpoint,
                r.average_probes,
                time(r.success_at)
            );
            items.push(link(
                row(&t.host, text, note, if held { 4 } else { 1 }),
                action,
            ));
        }
        if tab == 3 {
            d.set_details(format!("Опыт · {} из {}", items.len(), s.experience.len()).into());
        }
        rows.push(head("Опыт Discovery", items.len()));
        rows.extend(items);
    }
    if tab == 4 || tab == 6 {
        let mut list = Vec::new();
        for (i, key) in index.groups.iter().enumerate() {
            let Some(plans) = boxes.get(key.as_str()) else {
                continue;
            };
            for (&id, ids) in plans {
                let saved = index
                    .records
                    .get(key)
                    .and_then(|&j| s.boxes[j].plans.iter().find(|p| p.id == id));
                if let Some(&j) = ids.first() {
                    let b = &s.catalog[j];
                    let latest = ids
                        .iter()
                        .map(|&j| s.catalog[j].at)
                        .max()
                        .unwrap_or_default();
                    list.push((
                        i + 1,
                        key,
                        id,
                        ids,
                        b.recipe,
                        latest,
                        proto(b.target.shape, b.target.transport),
                        saved,
                    ));
                } else if tab == 4
                    && let Some(p) = saved
                {
                    list.push((
                        i + 1,
                        key,
                        id,
                        ids,
                        p.recipe,
                        p.added,
                        proto(p.shape, p.transport()),
                        saved,
                    ));
                }
            }
        }
        if tab == 6 {
            list.sort_by_key(|x| Reverse(x.5))
        } else {
            d.set_details(format!("Планы · {} из {}", list.len(), index.totals[2]).into());
        }
        rows.push(head(
            if scoped {
                "Владельцы плана в сети подключения"
            } else if tab == 4 {
                "Планы в коробках"
            } else {
                "Привязки по планам"
            },
            list.len(),
        ));
        if list.is_empty() {
            rows.push(row(
                if filtered {
                    "Нет записей по запросу"
                } else if tab == 4 {
                    "Планы пока не сохранены"
                } else {
                    "Привязок к целям пока нет"
                },
                "",
                "",
                0,
            ));
        }
        for (number, key, id, ids, recipe, latest, protocol, saved) in list {
            let date = if ids.is_empty() {
                "добавлен"
            } else {
                "последнее подтверждение"
            };
            let mut note = format!("Коробка {number} · {protocol} · {date} {}", time(latest));
            if let Some(p) = saved {
                note.push_str(if p.estimated { " · ≥ " } else { " · " });
                note.push_str(&count(p.successes as usize, ["успех", "успеха", "успехов"]));
            }
            let short = id.get(id.len().saturating_sub(8)..).unwrap_or(id);
            let subtitle = format!("Коробка {number} · {protocol} · …{short}");
            if tab == 4 {
                let (state, tone) = experience::plan_status(s, ids);
                let wins = saved.map_or_else(
                    || "—".to_owned(),
                    |p| format!("{}{}", if p.estimated { "≥ " } else { "" }, p.successes),
                );
                rows.push(Item {
                    experience_title: explanation(recipe).into(),
                    experience_subtitle: subtitle.into(),
                    experience_primary: ids.len().to_string().into(),
                    experience_secondary: wins.into(),
                    experience_status: state.into(),
                    ..link(
                        row(explanation(recipe), targets(ids.len()), note, tone),
                        format!("plan:{key}:{id}"),
                    )
                });
            } else {
                let identity = format!("targets:{key}:{id}");
                let opened = open.contains(&identity);
                let ech = ids
                    .iter()
                    .filter(|&&i| matches!(s.catalog[i].target.shape, 6 | 10 | 13))
                    .count();
                rows.push(Item {
                    opened,
                    experience_title: explanation(recipe).into(),
                    experience_subtitle: subtitle.into(),
                    experience_primary: ids.len().to_string().into(),
                    experience_secondary: ech.to_string().into(),
                    experience_status: if latest > 0 {
                        ago(now, latest).into()
                    } else {
                        "Нет даты".into()
                    },
                    ..link(
                        row(
                            explanation(recipe),
                            targets(ids.len()),
                            note,
                            if latest > 0 { 5 } else { 0 },
                        ),
                        format!("fold:{identity}"),
                    )
                });
                if !opened {
                    continue;
                }
                rows.push(Item {
                    depth: 1,
                    ..link(
                        row(
                            "Открыть план",
                            format!("Коробка {number}"),
                            format!("{id} · {date} {}", time(latest)),
                            1,
                        ),
                        format!("plan:{key}:{id}"),
                    )
                });
                let mut ordered = ids.clone();
                ordered.sort_by_key(|&j| Reverse(s.catalog[j].at));
                bindings(&mut rows, s, index, &ordered, 1);
            }
        }
        if tab == 4 {
            rows.push(head("Доступные операции", "WinDivert"));
            for recipe in Recipe::available() {
                let spec = recipe.description();
                if !format!("{recipe:?} {spec} {}", explanation(recipe))
                    .to_lowercase()
                    .contains(&query)
                {
                    continue;
                }
                rows.push(head(explanation(recipe), plan(recipe)));
                rows.extend(spec.lines().map(|l| row(l, "", "", 1)));
            }
        }
    }
    rows
}
