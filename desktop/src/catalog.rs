//! Группировка подтверждённых привязок для отображения в панели Windows.
#[cfg(test)]
use engine::Recipe;
use engine::{Binding, BoxSignal, Target};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

// Модель R2O 7481507, r2o-controller/src/discovery.rs и catalog.rs (AGPL-3.0-only).
// В Windows каждая сеть имеет свой каталог представления. Внутри него действуют
// правила auto-voice, auto-{plan_id} и r2o_box_id_for.
pub const GENERIC: &str = "box-без-приметы";
pub const VOICE: &str = "auto-voice";

pub fn code(key: &str) -> &str {
    key.split_once('/').map_or(key, |(_, id)| id)
}

fn compatible(saved: BoxSignal, current: BoxSignal) -> bool {
    match (saved, current) {
        (BoxSignal::Silent, BoxSignal::Silent) => true,
        (
            BoxSignal::Rst { ttl, tos, ipid },
            BoxSignal::Rst {
                ttl: other,
                tos: other_tos,
                ipid: id,
            },
        ) => ttl.abs_diff(other) <= 2 && tos == other_tos && ipid == id,
        _ => false,
    }
}

fn r2o_box_fnv1a(text: &str) -> u64 {
    text.bytes()
        .fold(1_469_598_103_934_665_603_u64, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(1_099_511_628_211)
        })
}

pub(crate) fn stable_plan_id(family: u8, shape: u8, text: &str) -> String {
    fn hash(seed: u64, bytes: impl IntoIterator<Item = u8>) -> u64 {
        bytes.into_iter().fold(seed, |value, byte| {
            (value ^ u64::from(byte)).wrapping_mul(0x100000001b3)
        })
    }
    let bytes = [family, shape].into_iter().chain(text.bytes());
    let first = hash(0xcbf29ce484222325, bytes.clone());
    let second = hash(0x84222325cbf29ce4, bytes.rev());
    format!("{first:016x}{second:016x}")
}

fn plan_text(b: &Binding) -> (String, String) {
    let source = b.recipe.text().unwrap_or_else(|| b.recipe.description());
    let family = if b.target.endpoint.is_ipv6() { 6 } else { 4 };
    let id = stable_plan_id(family, b.target.shape, &source);
    let text = source.replace("id 00000000000000000000000000000000", &format!("id {id}"));
    (id, text)
}

pub fn display_plan(b: &Binding) -> String {
    let (id, text) = plan_text(b);
    if text.starts_with("r2o-plan ") {
        format!("# {id}\n{}", text.trim())
    } else {
        format!("# {:?}\n{text}", b.recipe)
    }
}

fn measured_box(known: &mut BTreeMap<String, BoxSignal>, signal: BoxSignal, plan: &str) -> String {
    let mut matched = known.iter().filter(|(_, s)| compatible(**s, signal));
    if let Some((id, _)) = matched.next()
        && matched.next().is_none()
    {
        return id.clone();
    }
    let evidence = match signal {
        BoxSignal::Silent => "silent/0/0/0".into(),
        BoxSignal::Rst { ttl, tos, ipid } => format!("rst/{ttl}/{tos}/{ipid}"),
    };
    const SEED: u64 = 1_469_598_103_934_665_603;
    let mut h = (SEED ^ r2o_box_fnv1a(&evidence)).wrapping_mul(0x100000001b3) ^ r2o_box_fnv1a(plan);
    let mut id = format!("box-{:08x}", h as u32);
    for salt in 1..64 {
        if known.get(&id).is_none_or(|&old| compatible(old, signal)) {
            break;
        }
        h = (h ^ salt).wrapping_mul(0x100000001b3);
        id = format!("box-{:08x}", h as u32);
    }
    known.entry(id.clone()).or_insert(signal);
    id
}

pub fn box_keys(rows: &[Binding]) -> Vec<String> {
    let mut known = BTreeMap::new();
    let mut keys = vec![String::new(); rows.len()];
    let mut order: Vec<_> = (0..rows.len()).collect();
    // Порядок снимка меняется после подтверждений. Более ранняя примета
    // остаётся опорной при сравнении TTL. При равных датах важна полная цель.
    order.sort_by_cached_key(|&i| {
        let b = &rows[i];
        (
            if b.report.first == 0 {
                b.at
            } else {
                b.report.first
            },
            binding_id(&b.target, b.recipe),
        )
    });
    for i in order {
        let b = &rows[i];
        let t = &b.target;
        let scope = group(t);
        let id = match (t.transport, t.shape, b.report.signal) {
            (17, 5, _) => VOICE.into(),
            (17, 3, _) => format!("auto-{}", plan_text(b).0),
            (6, _, Some(signal)) => measured_box(
                known.entry(scope.clone()).or_default(),
                signal,
                &plan_text(b).1,
            ),
            _ => GENERIC.into(),
        };
        keys[i] = format!("{scope}/{id}");
    }
    keys
}

// Служебный ключ сети не показываем как идентификатор коробки.
pub fn group(t: &Target) -> String {
    let identity = (&t.network, t.interface, t.backend);
    format!(
        "B-{:x}",
        Sha256::digest(serde_json::to_vec(&identity).unwrap())
    )[..18]
        .into()
}

// Индекс строки меняется при обновлении снимка. Для навигации по открытой
// панели сохраняем идентификатор полной цели вместе с выбранным планом.
pub fn binding_id(t: &Target, recipe: engine::Recipe) -> String {
    format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&(t, recipe)).unwrap())
    )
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
