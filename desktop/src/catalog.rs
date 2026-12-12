//! Представление каталога Windows. Коробка описывает измеренный контекст.
//! Применение того же плана к соседним узлам требует отдельной проверки.
use engine::{Binding, Recipe, Target};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

fn context(t: &Target) -> String {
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
pub fn view(rows: &[Binding]) -> Value {
    let mut boxes = BTreeMap::<String, BTreeMap<String, Vec<usize>>>::new();
    for (index, row) in rows.iter().enumerate() {
        let plans = boxes.entry(context(&row.target)).or_default();
        plans
            .entry(format!("{:?}", row.recipe))
            .or_default()
            .push(index);
    }
    let plans = Recipe::available()
        .map(|plan| {
            json!({
                "name":plan,"body":plan.description(),
            })
        })
        .collect::<Vec<_>>();
    let domains = rows
        .iter()
        .map(|row| engine::registrable_domain(&row.target.host))
        .collect::<Vec<_>>();
    json!({"boxes":boxes,"plans":plans,"domains":domains})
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
        let data = view(&[first, next, other]);
        assert_eq!(data["boxes"].as_object().unwrap().len(), 2);
        assert_eq!(data["boxes"][&k]["Middle"], json!([0]));
        assert_eq!(data["boxes"][&k]["Reverse"], json!([1]));
        assert!(data["plans"].as_array().unwrap().len() > 1);
    }
}
