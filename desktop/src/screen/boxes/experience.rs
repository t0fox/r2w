//! Вкладки «Опыт Discovery» R2O af00613. Накопленные счётчики движка,
//! последние замеры и сохранённые подтверждения имеют разный срок жизни.
use super::*;

type Owners<'a> = BTreeSet<(&'a str, &'a str)>;

// В R2O по имени цели видна история всего плана. В Windows один ID
// встречается в разных сетях, поэтому ключ включает область и коробку.
pub(super) fn linked_plans<'a>(
    s: &Snapshot,
    index: &'a Index,
    query: &str,
    protocol: &str,
    network: bool,
) -> Owners<'a> {
    let mut result = BTreeSet::new();
    if query.is_empty() {
        return result;
    }
    for (b, x) in s.catalog.iter().zip(&index.search) {
        if (network && (s.network.is_empty() || b.target.network != s.network))
            || (protocol != PROTOCOLS[0] && protocol != x.protocol)
        {
            continue;
        }
        if b.target.host.contains(query)
            || query.starts_with("коробка ") && format!("коробка {}", x.number).contains(query)
        {
            result.insert((x.group.as_str(), x.plan_id.as_str()));
        }
    }
    result
}

pub(super) fn matches_owner(r: &Entry, plans: &HistoryIndex, linked: &Owners) -> bool {
    let Some(owner) = &r.owner else { return false };
    if linked.is_empty() || plans.resolve(r) != HistoryMatch::Exact {
        return false;
    }
    let key = format!("{}/{}", catalog::group(&r.target), owner.box_id);
    linked.contains(&(key.as_str(), owner.plan_id.as_str()))
}

// Как в experienceHistoryNode, последний отказ остаётся виден в сводке
// после снятия временного запрета. Полное состояние показываем при раскрытии.
pub(super) fn history_status(r: &Entry, label: &'static str) -> (&'static str, i32) {
    if r.rejected_at > r.success_at {
        return ("Есть отказ", 2);
    }
    match label {
        "Подтверждён" => (label, 3),
        "План удалён или не найден" => ("Нет плана", 0),
        "Несколько подходящих планов" => ("Несколько планов", 2),
        "Программа изменилась" => ("Изменён", 2),
        "Владелец не записан" => ("Без владельца", 0),
        _ => (label, 0),
    }
}

pub(super) fn plan_status(s: &Snapshot, ids: &[usize]) -> (&'static str, i32) {
    if ids.is_empty() {
        ("Без целей", 0)
    } else if ids
        .iter()
        .any(|&i| s.catalog[i].report.recheck_since.is_some())
    {
        ("Перепроверка", 2)
    } else if ids.iter().all(|&i| s.catalog[i].report.provisional()) {
        ("Предварительно", 2)
    } else {
        ("В каталоге", 3)
    }
}

#[derive(Default, Debug, PartialEq, Eq)]
struct Family<'a> {
    plans: usize,
    bindings: usize,
    history: usize,
    acked: usize,
    outcomes: BTreeMap<&'a str, usize>,
}

fn by_family<'a>(
    s: &Snapshot,
    index: &'a Index,
    groups: &BTreeMap<&str, Plans<'_>>,
) -> BTreeMap<&'static str, Family<'a>> {
    let mut totals = BTreeMap::<_, Family>::new();
    let family = |recipe| summary::model_labels(recipe).0;
    for (&key, plans) in groups {
        let owner = index.records.get(key).map(|&i| &s.boxes[i]);
        for (&id, ids) in plans {
            let Some(recipe) = owner
                .and_then(|b| b.plans.iter().find(|p| p.id == id))
                .map(|p| p.recipe)
                .or_else(|| ids.first().map(|&i| s.catalog[i].recipe))
            else {
                continue;
            };
            let f = totals.entry(family(recipe)).or_default();
            f.plans += 1;
            f.bindings += ids.len();
        }
    }
    for r in s.plan_history() {
        totals.entry(family(r.recipe)).or_default().history += 1;
    }
    for r in &index.history {
        // Локальный переход на TCP не является пробой программы.
        if r.stage == "quic-denied" {
            continue;
        }
        let f = totals.entry(family(r.recipe)).or_default();
        f.acked += usize::from(r.transport == 6 && r.acked);
        *f.outcomes.entry(&r.stage).or_default() += 1;
    }
    totals
}

pub(super) fn families(
    rows: &mut Vec<Item>,
    s: &Snapshot,
    index: &Index,
    groups: &BTreeMap<&str, Plans<'_>>,
    open: &BTreeSet<String>,
) {
    let key = "experience-families";
    let opened = open.contains(key);
    rows.push(Item {
        family_row: true,
        opened,
        ..link(
            row(
                "Статистика по семействам планов",
                if opened {
                    "Свернуть"
                } else {
                    "Развернуть"
                },
                "Каталог, история и последние замеры",
                1,
            ),
            format!("fold:{key}"),
        )
    });
    if !opened {
        return;
    }
    let families = by_family(s, index, groups);
    if families.is_empty() {
        rows.push(row("Пока нет планов и замеров", "", "", 0));
    }
    for (name, f) in families {
        let seen: usize = f.outcomes.values().sum();
        let key = format!("experience-outcomes:{name}");
        let opened = open.contains(&key);
        let counts = format!(
            "Планы {} · привязки {} · история {}",
            f.plans, f.bindings, f.history
        );
        let item = if seen == 0 {
            row(name, counts, "Пока нет замеров для этого семейства", 0)
        } else {
            let action = if opened {
                "Свернуть"
            } else {
                "Показать исходы"
            };
            link(
                row(
                    name,
                    counts,
                    format!("Последние замеры {seen} · с TCP ACK {} · {action}", f.acked),
                    1,
                ),
                format!("fold:{key}"),
            )
        };
        rows.push(Item {
            depth: 1,
            opened,
            ..item
        });
        if opened {
            for (outcome, total) in f.outcomes {
                rows.push(Item {
                    depth: 2,
                    ..row(stage(outcome), total.to_string(), "", 0)
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use engine::boxes::{BoxRecord, SavedPlan};

    fn fixture() -> Snapshot {
        let id = "a".repeat(32);
        let owner = BoxRecord {
            id: "box-00000001".into(),
            network: "lan".into(),
            interface: 7,
            backend: 1,
            plans: vec![SavedPlan {
                id: id.clone(),
                recipe: Recipe::Middle,
                shape: 1,
                added: 2,
                successes: 5,
                estimated: false,
            }],
            ..Default::default()
        };
        let entry: Entry = serde_json::from_value(serde_json::json!({
            "target":{"host":"old.example.org","endpoint":"192.0.2.1:443","network":"lan",
                "interface":7,"backend":1,"transport":6,"shape":1,"profile":2},
            "recipe":"Middle","success_at":50,"successes":11,"application":false,
            "average_ms":10,"average_probes":1,"rejected_at":70,
            "owner":{"box_id":owner.id,"plan_id":id},"plan_successes":4
        }))
        .unwrap();
        let mut b = Binding {
            target: entry.target.clone(),
            recipe: entry.recipe,
            at: 55,
            ms: 10,
            evidence: Evidence::Protocol,
            report: Default::default(),
        };
        b.target.host = "new.example.org".into();
        b.report.box_id = owner.id.clone();
        b.report.plan_id = id;
        Snapshot {
            network: "lan".into(),
            boxes: vec![owner],
            experience: vec![entry],
            catalog: vec![b],
            ..Default::default()
        }
    }

    #[test]
    fn history_search_links_only_the_current_unique_owner() {
        let mut s = fixture();
        let search = |s: &Snapshot, query: &str, protocol: &str| {
            let mut rows = vec![];
            let (n, _) = history(
                &mut rows,
                s,
                &Index::new(s),
                &BTreeSet::new(),
                query,
                protocol,
                false,
                1_000,
            );
            (n, rows)
        };
        let (n, rows) = search(&s, "new.example.org", "TLS");
        assert_eq!(n, 1);
        let row = rows
            .iter()
            .find(|r| r.id.starts_with("fold:history:"))
            .unwrap();
        assert_eq!(row.experience_title, "old.example.org");
        assert_eq!(row.experience_primary, "4");
        // Срок приостановки прошёл, последний отказ всё ещё новее подтверждения.
        assert!(!s.experience[0].suspended(1_000));
        assert_eq!(row.experience_status, "Есть отказ");
        assert_eq!(search(&s, "есть отказ", "TLS").0, 1);
        assert_eq!(search(&s, "подтверждён", "TLS").0, 0);
        assert_eq!(search(&s, "new.example.org", "QUIC").0, 0);
        let mut other = s.boxes[0].clone();
        other.network = "wifi".into();
        s.boxes.push(other);
        s.experience[0].target.network = "wifi".into();
        assert_eq!(search(&s, "new.example.org", "TLS").0, 0);
        s.experience[0].target.network = "lan".into();
        s.boxes[1].network = "lan".into();
        s.boxes[1].id = "box-00000002".into();
        assert_eq!(search(&s, "new.example.org", "TLS").0, 0);
        assert_eq!(search(&s, "old.example.org", "TLS").0, 1);
    }

    #[test]
    fn family_breakdown_separates_saved_history_from_recent_outcomes() {
        let mut s = fixture();
        let entry = &s.experience[0];
        let t = &entry.target;
        let mut older = entry.clone();
        older.recipe = Recipe::Reverse;
        s.prior_plans.push(older);
        for stage in [
            "protocol",
            "application",
            "cancelled",
            "timeout",
            "quic-denied",
        ] {
            s.outcomes.push(Observation {
                execution: None,
                id: 1,
                attempt: 1,
                acked: stage != "timeout",
                at: 90,
                host: t.host.clone(),
                endpoint: t.endpoint,
                transport: t.transport,
                shape: t.shape,
                recipe: Recipe::Header,
                warm: false,
                ms: 20,
                stage: stage.into(),
            });
        }
        let index = Index::new(&s);
        let x = &index.search[0];
        let groups = BTreeMap::from([(
            x.group.as_str(),
            Plans::from([(x.plan_id.as_str(), vec![0])]),
        )]);
        let totals = by_family(&s, &index, &groups);
        assert_eq!(totals.len(), 1);
        assert_eq!(
            totals["измеренный разрез"],
            Family {
                plans: 1,
                bindings: 1,
                history: 2,
                acked: 3,
                outcomes: BTreeMap::from([
                    ("application", 1),
                    ("protocol", 1),
                    ("cancelled", 1),
                    ("timeout", 1)
                ]),
            }
        );
        let mut rows = Vec::new();
        let open = BTreeSet::from([
            "experience-families".to_owned(),
            "experience-outcomes:измеренный разрез".to_owned(),
        ]);
        families(&mut rows, &s, &index, &groups, &open);
        assert!(rows.iter().any(|r| r.note.contains("с TCP ACK 3")));
        assert_eq!(rows.iter().filter(|r| r.depth == 2).count(), 4);
        assert!(rows.iter().any(|r| r.label == "Клиент прервал запрос"));
        assert_eq!(plan_status(&s, &[]), ("Без целей", 0));
        s.catalog[0].report.level = 2;
        assert_eq!(plan_status(&s, &[0]), ("Предварительно", 2));
        s.catalog[0].report.recheck_since = Some(88);
        assert_eq!(plan_status(&s, &[0]), ("Перепроверка", 2));
    }
}
