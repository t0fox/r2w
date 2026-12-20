//! Сводка discoveryPlanSummary из панели R2O 8c91218, AGPL-3.0-only.
//! Совместимость берётся из привязок, повторные успехи — только из истории.
use super::*;
use engine::boxes::BoxRecord;

#[derive(Default)]
pub(super) struct Summary {
    records: usize,
    repeated: usize,
    latest: u64,
    state: &'static str,
    ambiguous: bool,
}

pub(super) fn history<'a>(
    s: &'a Snapshot,
    owner: Option<&'a BoxRecord>,
    now: u64,
) -> BTreeMap<&'a str, Summary> {
    let mut result = BTreeMap::new();
    let Some(owner) = owner else { return result };
    // Учитываем и пустые планы. Фильтры и поиск не делают общий ID уникальным.
    let mut unique = BTreeMap::new();
    for b in &s.boxes {
        if (b.network.as_str(), b.interface, b.backend)
            != (owner.network.as_str(), owner.interface, owner.backend)
        {
            continue;
        }
        for p in &b.plans {
            unique
                .entry(p.id.as_str())
                .and_modify(|v| *v = false)
                .or_insert(true);
        }
    }
    for p in &owner.plans {
        let ambiguous = unique.get(p.id.as_str()) == Some(&false);
        let mut stats = Summary {
            ambiguous,
            ..Default::default()
        };
        if !ambiguous {
            for entry in s.plan_history() {
                let Some(source) = &entry.owner else { continue };
                if source.box_id != owner.id
                    || source.plan_id != p.id
                    || entry.recipe != p.recipe
                    || !owner.in_scope(&entry.target)
                    || entry.plan_successes == 0
                    || entry.plan_successes > entry.successes
                {
                    continue;
                }
                stats.records += 1;
                stats.repeated += usize::from(entry.plan_successes - 1);
                if entry.success_at >= stats.latest {
                    stats.latest = entry.success_at;
                    stats.state = outcome(entry, now);
                }
            }
        }
        result.insert(p.id.as_str(), stats);
    }
    result
}

// Подмножество PlanModel, которое исполняет этот обработчик Windows.
// Состав программы не является подтверждением параметров для новой цели.
pub(super) fn model_labels(recipe: Recipe) -> (&'static str, &'static str) {
    match recipe {
        Recipe::Middle | Recipe::Header | Recipe::Reverse => {
            ("измеренный разрез", "разрез · порядок")
        }
        Recipe::Synthesized(_) => ("синтез TLS", "границы сегментов · порядок"),
        Recipe::Geneva => ("Geneva", "правило для домена"),
        Recipe::QuicSplit => ("QUIC", "QUIC split"),
        Recipe::VoiceBinding => ("голос", ""),
        Recipe::Direct => ("прямое соединение", ""),
    }
}

pub(super) fn facts(
    s: &Snapshot,
    recipe: Recipe,
    ids: &[usize],
    history: Option<&Summary>,
) -> String {
    let mut contexts = BTreeSet::new();
    let mut sources = BTreeSet::new();
    let mut latest = 0;
    let mut ech = 0;
    for &i in ids {
        let b = &s.catalog[i];
        let t = &b.target;
        latest = latest.max(b.at);
        ech += usize::from(matches!(t.shape, 6 | 10 | 13));
        contexts.insert((
            t.endpoint.is_ipv6(),
            t.transport,
            t.shape,
            t.profile,
            t.endpoint.port(),
        ));
        sources.insert(if b.report.confirmations == 0 {
            "Источник не записан"
        } else if t.shape == 5 {
            "Проверка голосового транспорта"
        } else {
            "Клиентское соединение"
        });
    }
    let (family, model) = model_labels(recipe);
    let mut lines = vec![format!("Семейство · {family}")];
    if !model.is_empty() {
        lines.push(format!("Параметры · {model}"));
    }
    lines.push("Совместимость".to_owned());
    if contexts.is_empty() {
        lines.push("Нет активных привязок".into());
    }
    for (v6, transport, shape, profile, port) in contexts {
        let family = if v6 { "IPv6" } else { "IPv4" };
        let proto = if transport == 17 { "UDP" } else { "TCP" };
        let label = shape_parts(shape, transport, profile.into());
        lines.push(format!("{family} · {proto} · {label} · порт {port}"));
    }
    if !sources.is_empty() {
        lines.push(sources.into_iter().collect::<Vec<_>>().join(" · "));
    }
    lines.push(format!("Привязки ECH · {ech}"));
    if let Some(h) = history.filter(|h| h.ambiguous || h.records != 0) {
        if h.ambiguous {
            lines.push("Один ID у нескольких коробок. Общая история не учитывается.".into());
        } else {
            lines.push(format!("Последний исход · {}", h.state));
            lines.push(format!("Записей в истории · {}", h.records));
            lines.push(format!("Повторные успехи · {}", h.repeated));
        }
    } else {
        lines.push("Нет истории с подтверждённым владельцем".into());
    }
    if latest != 0 {
        lines.push(format!("Последнее подтверждение · {}", time(latest)));
    }
    lines.join("\n")
}

#[test]
fn plan_history_respects_owner_program_scope_and_ambiguity() {
    let id = "a".repeat(32);
    let owner = BoxRecord {
        id: "box-00000001".into(),
        network: "lan".into(),
        interface: 7,
        backend: 1,
        plans: vec![engine::boxes::SavedPlan {
            id: id.clone(),
            recipe: Recipe::Middle,
            shape: 1,
            added: 2,
            successes: 5,
            estimated: false,
        }],
        ..Default::default()
    };
    let r: Entry = serde_json::from_value(serde_json::json!({
        "target": {"host":"node.example.org","endpoint":"192.0.2.1:443","network":"lan",
            "interface":7,"backend":1,"transport":6,"shape":1,"profile":2},
        "recipe":"Middle","success_at":50,"successes":11,"application":false,
        "average_ms":10,"average_probes":1,"rejected_at":0,
        "owner":{"box_id":owner.id,"plan_id":id},"plan_successes":4
    }))
    .unwrap();
    let mut s = Snapshot {
        boxes: vec![owner.clone()],
        experience: vec![r.clone()],
        ..Default::default()
    };
    let report = |s: &Snapshot| {
        let rows = history(s, Some(&s.boxes[0]), 100);
        let row = &rows[id.as_str()];
        (row.records, row.repeated, row.ambiguous, row.state)
    };
    assert_eq!(report(&s), (1, 3, false, "Подтверждён"));
    let label =
        |s: &Snapshot, now| history_label(&HistoryIndex::new(&s.boxes), &s.experience[0], now);
    assert_eq!(label(&s, 100), "Подтверждён");
    assert_eq!(label(&s, 800000), "Срок истёк");
    s.experience[0].rejected_at = 49;
    assert_eq!(label(&s, 100), "Подтверждён");
    s.experience[0].rejected_at = 90;
    assert_eq!(label(&s, 100), "Есть отказ");
    assert_eq!(report(&s), (1, 3, false, "Есть отказ"));
    s.boxes.push(BoxRecord {
        id: "box-00000002".into(),
        ..owner
    });
    assert_eq!(report(&s), (0, 0, true, ""));
    assert_eq!(label(&s, 100), "Несколько подходящих планов");
    s.boxes[1].interface = 8;
    assert_eq!(report(&s), (1, 3, false, "Есть отказ"));
    s.experience[0].target.interface = 8;
    assert_eq!(report(&s), (0, 0, false, ""));
    s.experience[0] = r;
    s.boxes[0].plans[0].recipe = Recipe::Header;
    assert_eq!(report(&s), (0, 0, false, ""));
    assert_eq!(label(&s, 100), "Программа изменилась");
    s.boxes.clear();
    assert_eq!(label(&s, 100), "План удалён или не найден");
    s.experience[0].owner = None;
    assert_eq!(label(&s, 100), "Владелец не записан");
}
