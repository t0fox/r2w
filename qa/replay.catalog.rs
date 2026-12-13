// Объявления для неизменённых методов r2o-controller из объекта Git.
// Файлы и служба R2O в этой проверке не используются.
use r2w_engine as win;
use std::collections::{HashMap, HashSet};

struct Plan {
    id: String,
    proto: String,
    text: String,
    enabled: bool,
    added: i64,
    successes: i32,
}
struct Binding {
    kind: String,
    target: String,
    plan_id: String,
    transport: u8,
    family: u8,
    shape: u8,
    port: u16,
    probe_path: String,
    ech_origin: String,
}
#[derive(Default)]
struct BoxRecord {
    plans: Vec<Plan>,
    bindings: Vec<Binding>,
}

struct HistoryKeys {
    plan: u64,
    program: u64,
}

fn compare_history(reference: &BoxRecord, catalog: &win::Catalog, bits: u16, order: usize) {
    use win::boxes::{HistoryIndex, HistoryMatch};
    let index = HistoryIndex::new(&catalog.boxes);
    let mut entry: win::Entry = serde_json::from_value(serde_json::json!({
        "target": catalog.rows[0].target, "recipe": "Middle", "success_at": 101,
        "successes": 11, "average_ms": 14, "average_probes": 1, "rejected_at": 0,
        "application": false, "plan_successes": 4
    }))
    .unwrap();
    // Первые четыре ID могут остаться, исчезнуть или поменять программу.
    // Последний изначально отсутствует в каталоге.
    for recipe in [win::Recipe::Middle, win::Recipe::Header] {
        entry.recipe = recipe;
        let program = program_key(&recipe.text().unwrap());
        for n in 1..=5 {
            let id = format!("{n:032x}");
            let key = HistoryKeys {
                plan: plan_key(&id),
                program,
            };
            // Панель R2O не приписывает опыт неоднозначному ID.
            let expected = history_owner(reference, key)
                .filter(|wanted| reference.plans.iter().filter(|p| p.id == *wanted).count() == 1);
            entry.owner = Some(win::PlanRef {
                box_id: "local".into(),
                plan_id: id.clone(),
            });
            let actual = match index.resolve(&entry) {
                HistoryMatch::Exact => Some(id.as_str()),
                HistoryMatch::Merged(p) => Some(p.id.as_str()),
                _ => None,
            };
            assert_eq!(actual, expected, "{bits} {order} {recipe:?} {id}");
        }
    }
}

fn compare(bits: u16, order: usize) {
    let mut reference = BoxRecord::default();
    let mut catalog = win::Catalog::default();
    let mut owner = win::boxes::BoxRecord {
        id: "local".into(),
        network: "test".into(),
        interface: 7,
        backend: 1,
        ..Default::default()
    };
    let flag = |n: u32| bits & (1u16 << n) != 0;
    for index in 0..4 {
        let n = (index + order) % 4;
        let id = format!("{:032x}", if n == 3 && flag(8) { 2 } else { n + 1 });
        let recipe = match n {
            2 if flag(6) => win::Recipe::Header,
            3 if flag(7) => win::Recipe::Direct,
            _ => win::Recipe::Middle,
        };
        let added = 100 - n as u64;
        let successes = 2 + n as u32;
        let text = recipe
            .text()
            .unwrap_or_default()
            .replace(&"0".repeat(32), &id);
        reference.plans.push(Plan {
            id: id.clone(),
            proto: "tls".into(),
            text,
            enabled: true,
            added: added as i64,
            successes: successes as i32,
        });
        owner.plans.push(win::boxes::SavedPlan {
            id: id.clone(),
            recipe,
            shape: 1,
            added,
            successes,
            estimated: false,
        });
        if n == 3 && flag(9) {
            continue;
        }
        let host = match n {
            1 if !flag(0) => "two.test",
            2 if !flag(1) => "three.test",
            _ => "one.test",
        };
        let port = if n == 1 && flag(2) { 8443 } else { 443 };
        let shape = if n == 1 && flag(3) { 2 } else { 1 };
        let family = if n == 1 && flag(4) { 6 } else { 4 };
        let endpoint = if family == 6 {
            "[2001:db8::1]"
        } else {
            "192.0.2.1"
        };
        // Второй профиль той же цели проверяет отказ от частичного объединения.
        for profile in 1..=if n == 1 && flag(5) { 2 } else { 1 } {
            reference.bindings.push(Binding {
                kind: "name".into(),
                target: host.into(),
                plan_id: id.clone(),
                transport: 6,
                family,
                shape,
                port,
                probe_path: String::new(),
                ech_origin: String::new(),
            });
            catalog.rows.push(win::Binding {
                target: win::Target {
                    network: owner.network.clone(),
                    interface: owner.interface,
                    backend: owner.backend,
                    host: host.into(),
                    endpoint: format!("{endpoint}:{port}").parse().unwrap(),
                    transport: 6,
                    profile,
                    shape,
                    prefix: false,
                },
                recipe,
                at: 101,
                ms: 14,
                evidence: win::Evidence::Protocol,
                report: win::BindingReport {
                    box_id: owner.id.clone(),
                    plan_id: id.clone(),
                    confirmations: successes,
                    first: added,
                    ..Default::default()
                },
            });
        }
    }
    catalog.boxes.push(owner);
    let id = format!("{:032x}", 2);
    let mut referenced = HashSet::new();
    if flag(10) {
        referenced.insert(id.as_str());
        let target = &catalog.rows[0].target;
        let key = win::domain_state::GroupKey::from_target(target).unwrap();
        catalog
            .domain_state
            .learn(win::domain_state::DomainObservation {
                name: "history.example.org".into(),
                plan_id: id.clone(),
                key,
                evidence: 1,
                at: 101,
                source: 3,
                ..Default::default()
            })
            .unwrap();
    }
    reference.fold_plan_aliases(&referenced);
    let removed = catalog.fold_equivalent_plans();
    let plans = &catalog.boxes[0].plans;
    assert_eq!(removed, 4 - reference.plans.len(), "{bits} {order}");
    assert_eq!(plans.len(), reference.plans.len());
    for (actual, expected) in plans.iter().zip(&reference.plans) {
        assert_eq!(actual.id, expected.id, "{bits} {order}");
        assert_eq!(actual.added, expected.added as u64);
        assert_eq!(actual.successes, expected.successes as u32);
    }
    assert_eq!(catalog.rows.len(), reference.bindings.len());
    for (actual, expected) in catalog.rows.iter().zip(&reference.bindings) {
        assert_eq!(actual.report.plan_id, expected.plan_id, "{bits} {order}");
    }
    compare_history(&reference, &catalog, bits, order);
    assert_eq!(catalog.fold_equivalent_plans(), 0, "{bits} {order}");
}

#[test]
fn parity_catalog_aliases() {
    for bits in 0..2048 {
        for order in 0..4 {
            compare(bits, order);
        }
    }
    println!("Объединение планов по эталону R2O: 8192");
    println!("Владельцы записей истории после объединения: 81920");
}
