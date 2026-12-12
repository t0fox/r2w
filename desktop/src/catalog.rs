//! Представление каталога Windows. Коробка описывает измеренный контекст.
//! Применение того же плана к соседним узлам требует отдельной проверки.
use engine::Target;
#[cfg(test)]
use engine::{Binding, Recipe};
use sha2::{Digest, Sha256};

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
        assert_eq!(data.search[0].1, k);
        assert_eq!(data.search[1].1, k);
        assert_ne!(data.search[2].1, k);
        assert!(data.search[0].2.contains("middle"));
        assert!(data.search[1].2.contains("reverse"));
    }
}
