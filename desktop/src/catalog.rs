//! Представление каталога Windows. Коробка объединяет цели одной сети и интерфейса.
//! Применение того же плана к соседним узлам требует отдельной проверки.
use engine::Target;
#[cfg(test)]
use engine::{Binding, Recipe};
use sha2::{Digest, Sha256};

// Служба не передаёт общую сигнатуру сбоя. Этот ключ нужен только для группировки
// карточек в интерфейсе. Область применения каждой привязки остаётся индивидуальной.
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
