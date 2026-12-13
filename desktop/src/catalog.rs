//! Группировка подтверждённых привязок для отображения в панели Windows.
pub use engine::boxes::{GENERIC, VOICE, display_recipe};
use engine::{Binding, Target};
#[cfg(test)]
use engine::{BoxSignal, Recipe};
use sha2::{Digest, Sha256};

pub fn code(key: &str) -> &str {
    key.split_once('/').map_or(key, |(_, id)| id)
}

// Старый снимок восстанавливается тем же кодом, что используется при запуске службы.
pub fn membership(rows: &[Binding]) -> Vec<(String, String)> {
    let mut legacy;
    let members = if rows
        .iter()
        .any(|b| b.report.box_id.is_empty() || b.report.plan_id.is_empty())
    {
        legacy = engine::Catalog {
            rows: rows.to_vec(),
            ..Default::default()
        };
        legacy.restore_boxes();
        &legacy.rows
    } else {
        rows
    };
    members
        .iter()
        .map(|b| {
            (
                format!("{}/{}", group(&b.target), b.report.box_id),
                b.report.plan_id.clone(),
            )
        })
        .collect()
}

#[cfg(test)]
fn box_keys(rows: &[Binding]) -> Vec<String> {
    membership(rows).into_iter().map(|(key, _)| key).collect()
}

// Служебный ключ сети не показываем как идентификатор коробки.
pub fn group(t: &Target) -> String {
    scope(&t.network, t.interface, t.backend)
}

pub fn box_key(record: &engine::boxes::BoxRecord) -> String {
    format!(
        "{}/{}",
        scope(&record.network, record.interface, record.backend),
        record.id
    )
}

fn scope(network: &str, interface: u32, backend: u16) -> String {
    let identity = (network, interface, backend);
    format!(
        "B-{:x}",
        Sha256::digest(serde_json::to_vec(&identity).unwrap())
    )[..18]
        .into()
}

// При возврате к плану раскрытая строка остаётся у своего владельца.
// После объединения прежний ID различает независимые серии одной программы.
pub fn history_id(entry: &engine::Entry) -> String {
    let identity = (
        &entry.target,
        entry.recipe,
        &entry.owner,
        &entry.merged_from,
    );
    format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&identity).unwrap())
    )
}

// Даже у одной программы могут остаться подтверждения в разных коробках.
// Кнопки в таблице должны вести к конкретной строке после пересортировки.
pub fn row_id(b: &Binding, group: &str, plan: &str) -> String {
    row_key(&b.target, b.recipe, group, plan)
}

fn row_key(t: &Target, recipe: engine::Recipe, group: &str, plan: &str) -> String {
    format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&(t, recipe, group, plan)).unwrap())
    )
}

pub fn origin_link(x: &engine::Execution, p: &engine::PlanRef) -> String {
    if p.box_id.is_empty() {
        return format!(
            "program:{}:{}",
            scope(&x.network, x.interface, x.backend),
            p.plan_id
        );
    }
    format!(
        "origin:{}/{}:{}",
        scope(&x.network, x.interface, x.backend),
        p.box_id,
        p.plan_id
    )
}

pub fn outcome_link(r: &engine::Observation) -> String {
    let Some(x) = &r.execution else {
        return format!("lookup:{} {}", r.host, r.endpoint);
    };
    // После измерения выбираем фактического владельца подтверждения. До ответа
    // ссылка на привязку допустима только для точного попадания в каталог.
    if let Some(p) = x.saved.as_ref().or_else(|| {
        if x.source == engine::PlanSource::Exact {
            x.picked.as_ref()
        } else {
            None
        }
    }) {
        let t = Target {
            network: x.network.clone(),
            interface: x.interface,
            backend: x.backend,
            profile: x.profile,
            prefix: x.prefix,
            transport: r.transport,
            shape: r.shape,
            endpoint: r.endpoint,
            host: r.host.clone(),
        };
        let key = format!("{}/{}", group(&t), p.box_id);
        return format!("focus:{}", row_key(&t, r.recipe, &key, &p.plan_id));
    }
    if let Some(p) = &x.picked {
        return origin_link(x, p);
    }
    format!("matches:{} {}", r.host, r.endpoint)
}

pub fn context(t: &Target) -> String {
    let identity = (
        &t.network,
        t.interface,
        t.backend,
        t.endpoint.is_ipv6(),
        t.endpoint.port(),
        t.transport,
        t.shape,
        t.profile,
        t.prefix,
    );
    format!(
        "W-{:x}",
        Sha256::digest(serde_json::to_vec(&identity).unwrap())
    )[..18]
        .into()
}
#[cfg(test)]
mod tests {
    use super::*;
    use engine::Evidence;
    #[test]
    fn measured_signals_and_legacy_rows_use_separate_boxes() {
        let legacy: Binding = serde_json::from_value(serde_json::json!({
            "target":{"network":"lan","interface":1,"endpoint":"192.0.2.1:443","host":"a.invalid",
            "transport":6,"shape":1,"profile":1,"backend":1,"prefix":false},
            "recipe":"Middle","at":1,"ms":22,"evidence":"Protocol"
        }))
        .unwrap();
        let mut rows = vec![legacy.clone()];
        for (i, (ttl, tos, ipid)) in [(62, 1, 7), (64, 1, 7), (65, 1, 7), (62, 2, 7), (62, 1, 8)]
            .into_iter()
            .enumerate()
        {
            let mut r = legacy.clone();
            r.target.host = format!("h{i}.invalid");
            r.report.signal = Some(BoxSignal::Rst { ttl, tos, ipid });
            r.at = i as u64 + 2;
            if i == 1 {
                r.recipe = Recipe::Reverse;
            }
            rows.push(r)
        }
        let mut silent = legacy;
        silent.target.host = "silent.invalid".into();
        silent.report.signal = Some(BoxSignal::Silent);
        rows.push(silent.clone());
        silent.target.interface += 1;
        rows.push(silent);
        let keys = box_keys(&rows);
        assert_eq!(code(&keys[0]), GENERIC);
        assert_eq!(keys[1], keys[2]);
        assert_eq!(
            keys.iter().collect::<std::collections::BTreeSet<_>>().len(),
            7
        );
        rows.reverse();
        assert_eq!(box_keys(&rows), keys.into_iter().rev().collect::<Vec<_>>());
    }

    #[test]
    fn one_box_keeps_multiple_plans_without_cross_network_reuse() {
        let first = Binding {
            target: Target {
                network: "lan".into(),
                interface: 1,
                endpoint: "192.0.2.1:443".parse().unwrap(),
                host: "a.invalid".into(),
                transport: 6,
                shape: 1,
                profile: 1,
                backend: 1,
                prefix: false,
            },
            recipe: Recipe::Middle,
            report: Default::default(),
            evidence: Evidence::Protocol,
            ms: 41,
            at: 0,
        };
        let mut next = first.clone();
        next.target.host = "b.invalid".into();
        next.recipe = Recipe::Reverse;
        let mut other = first.clone();
        other.target.network = "wifi".into();
        let k = context(&first.target);
        let data = crate::screen::Index::new(&engine::Snapshot {
            catalog: vec![first, next, other],
            ..Default::default()
        });
        assert_eq!(data.search[0].scope, k);
        assert_eq!(data.search[1].scope, k);
        assert_ne!(data.search[2].scope, k);
        assert!(data.search[0].text.contains("middle"));
        assert!(data.search[1].text.contains("reverse"));
    }

    #[test]
    fn groups_keep_network_but_share_protocols_and_preserve_scope() {
        let t = Target {
            network: "lan".into(),
            interface: 7,
            endpoint: "192.0.2.1:443".parse().unwrap(),
            host: "node.invalid".into(),
            transport: 6,
            shape: 1,
            profile: 1,
            backend: 1,
            prefix: false,
        };
        let mut v6 = t.clone();
        v6.endpoint = "[2001:db8::5]:443".parse().unwrap();
        v6.shape = 6;
        v6.profile = 2;
        assert_eq!(group(&t), group(&v6));
        assert_ne!(context(&t), context(&v6));
        let mut other = t.clone();
        other.interface += 1;
        assert_ne!(group(&t), group(&other));
        other = t.clone();
        other.backend += 1;
        assert_ne!(group(&t), group(&other));
        other = t.clone();
        other.network = "wifi".into();
        assert_ne!(group(&t), group(&other));
        let binding = |target: Target, recipe| Binding {
            target,
            recipe,
            report: Default::default(),
            evidence: Evidence::Protocol,
            ms: 41,
            at: 1,
        };
        let experience = serde_json::from_value(serde_json::json!({
            "target":t, "recipe":"Header","successes":17, "success_at":1,"average_ms":41,
            "average_probes":1,"rejected_at":0,"application":false
        }))
        .unwrap();
        let data = crate::screen::Index::new(&engine::Snapshot {
            catalog: vec![
                binding(t.clone(), Recipe::Header),
                binding(t, Recipe::Reverse),
                binding(v6, Recipe::Header),
                binding(other, Recipe::Header),
            ],
            experience: vec![experience],
            ..Default::default()
        });
        assert_eq!(
            data.search.iter().map(|r| r.successes).collect::<Vec<_>>(),
            [Some(17), None, None, None]
        );
        assert!(data.search[2].text.contains("tls 1.3 + ech с tcp-метками"));
    }
}
