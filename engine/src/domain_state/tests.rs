use super::*;
use crate::{Binding, BindingReport, Evidence, boxes::SavedPlan};

fn named(name: &str, endpoint: &str) -> Target {
    Target {
        host: name.into(),
        endpoint: endpoint.parse().unwrap(),
        network: "net-1".into(),
        interface: 7,
        backend: 1,
        prefix: false,
        profile: 1,
        shape: 1,
        transport: 6,
    }
}

fn catalog(endpoint: &str) -> Catalog {
    let mut c = Catalog::default();
    c.save(
        Binding {
            target: named("film.example.org", endpoint),
            recipe: Recipe::Reverse,
            evidence: Evidence::Protocol,
            at: 100,
            ms: 14,
            report: BindingReport::default(),
        },
        1,
    );
    assert!(c.domain_state.confirmed(&c.rows[0]));
    c
}

#[test]
fn target_observation_can_outrank_a_popular_sibling_without_confirming_it() {
    let mut c = catalog("192.0.2.1:443");
    let first = c.rows[0].clone();
    c.save(
        Binding {
            target: named("other.example.org", "192.0.2.2:443"),
            recipe: Recipe::Middle,
            report: Default::default(),
            ..first.clone()
        },
        1,
    );
    c.rows[0].report.confirmations = 20;
    c.domain_state = Default::default();
    let t = named("mirror.example.org", "192.0.2.3:443");
    let pick = |c: &Catalog| {
        c.family_candidate(&t, 105, &mut Default::default())
            .map(|b| b.recipe)
    };
    assert_eq!(pick(&c), Some(Recipe::Middle));
    for shape in [1, 2] {
        let mut c = c.clone();
        let key = GroupKey::from_target(&Target { shape, ..t.clone() }).unwrap();
        c.domain_state
            .learn(DomainObservation {
                name: t.host.clone(),
                plan_id: first.report.plan_id.clone(),
                key: key.clone(),
                evidence: groups::BLOCKED,
                at: 101,
                last_success: 101,
                source: 1,
                ..Default::default()
            })
            .unwrap();
        let mut c: Catalog = serde_json::from_slice(&serde_json::to_vec(&c).unwrap()).unwrap();
        assert!(c.group_candidate(&t, 105).is_none());
        assert_eq!(pick(&c), Some(Recipe::Reverse));
        assert_eq!(c.exact(&t, 105), None);
        assert!(c.sibling_hints(&t, 100).is_empty());
        assert!(c.sibling_hints(&t, 102 + crate::discovery::WEEK).is_empty());
        c.domain_state.disabled = true;
        assert_eq!(pick(&c), Some(Recipe::Middle));
        c.domain_state.disabled = false;
        for variant in [
            GroupKey {
                client_profile: 0,
                ..key.clone()
            },
            GroupKey {
                client_profile: 2,
                ..key.clone()
            },
            GroupKey {
                family: 6,
                ..key.clone()
            },
            GroupKey {
                cluster_id: key.cluster_id.wrapping_add(1),
                ..key.clone()
            },
            GroupKey {
                scope: Scope {
                    interface: 8,
                    ..key.scope.clone()
                },
                ..key.clone()
            },
            GroupKey {
                scope: Scope {
                    port: 8443,
                    ..key.scope.clone()
                },
                ..key.clone()
            },
        ] {
            c.domain_state.observations[0].key = variant;
            assert_eq!(pick(&c), Some(Recipe::Middle));
        }
        c.domain_state.observations[0].key = key;
        c.domain_state.observations[0].evidence |= groups::PLAN_FAILED;
        assert_eq!(pick(&c), Some(Recipe::Middle));
        c.domain_state.observations[0].evidence = groups::BLOCKED;
        c.rows[1].report.box_id = "missing".into();
        assert_eq!(pick(&c), Some(Recipe::Middle));
        c.rows[1].report.box_id.clone_from(&first.report.box_id);
        c.boxes[0].plans.push(SavedPlan {
            id: first.report.plan_id.clone(),
            recipe: Recipe::Middle,
            shape,
            successes: 2,
            estimated: false,
            added: 102,
        });
        assert_eq!(pick(&c), Some(Recipe::Middle));
    }
}

#[test]
fn same_cluster_is_a_hint_but_not_an_exact_binding() {
    for (a, b, other) in [
        ("192.0.2.1:443", "192.0.2.8:443", "192.0.3.1:443"),
        (
            "[2001:db8:0:1::1]:443",
            "[2001:db8:0:1::2]:443",
            "[2001:db8:0:2::1]:443",
        ),
    ] {
        let c = catalog(a);
        let t = named("static.example.org", b);
        assert_eq!(c.exact(&t, 101), None);
        assert_eq!(c.group_candidate(&t, 101).unwrap().0, Recipe::Reverse);
        let variants = [
            named("static.example.org", other),
            named("static.badexample.org", b),
            Target {
                profile: 2,
                ..t.clone()
            },
            Target {
                prefix: true,
                ..t.clone()
            },
            Target {
                backend: 2,
                ..t.clone()
            },
            Target {
                network: "net-2".into(),
                ..t.clone()
            },
            Target {
                interface: 12,
                ..t.clone()
            },
            Target {
                endpoint: std::net::SocketAddr::new(t.endpoint.ip(), 8443),
                ..t.clone()
            },
            Target {
                shape: 2,
                ..t.clone()
            },
            Target {
                shape: 3,
                transport: 17,
                ..t.clone()
            },
        ];
        for v in variants {
            assert_eq!(c.group_candidate(&v, 101), None, "{v:?}");
        }
        assert_eq!(c.rows.len(), 1);
    }
}

#[test]
fn referenced_plan_is_not_folded_or_removed_with_the_last_binding() {
    let mut c = catalog("192.0.2.1:443");
    let id = c.rows[0].report.plan_id.clone();
    let owner = &mut c.boxes[0];
    let other = SavedPlan {
        id: "b".repeat(32),
        ..owner.plans[0].clone()
    };
    owner.plans.insert(0, other);
    c.rows.clear();
    let mut c: Catalog = serde_json::from_slice(&serde_json::to_vec(&c).unwrap()).unwrap();
    c.prune(100 + crate::discovery::WEEK + 1);
    assert_eq!(c.fold_equivalent_plans(), 0);
    assert_eq!(c.boxes.len(), 1);
    assert_eq!(c.boxes[0].plans.len(), 2);
    let t = named("static.example.org", "192.0.2.2:443");
    assert_eq!(c.group_candidate(&t, 101).unwrap().1, id);
    c.domain_state = Default::default();
    c.prune(101);
    assert!(c.boxes.is_empty());
}

#[test]
fn rebuilding_ignores_saved_groups_and_refuses_duplicate_observations() {
    let mut c = catalog("192.0.2.1:443");
    let t = named("mirror.example.org", "192.0.2.2:443");
    assert!(c.domain_state.direct_clear(&t, 105));
    let mut doc = serde_json::to_value(&c).unwrap();
    let state = &mut doc["domain_state"];
    assert!(state.get("groups").is_none());
    state["groups"] = serde_json::json!([{"suffix":"other.org","plan_id":"wrong"}]);
    let restored: Catalog = serde_json::from_value(doc.clone()).unwrap();
    assert_eq!(restored.domain_state, c.domain_state);
    assert!(restored.group_candidate(&t, 106).is_none());
    assert_eq!(restored.sibling_exclusions(&t), u16::MAX);
    assert!(
        restored
            .group_candidate(&named("neighbour.example.org", "192.0.2.2:443"), 106)
            .is_some()
    );
    let obs = doc["domain_state"]["observations"].as_array_mut().unwrap();
    obs.push(obs[0].clone());
    assert!(serde_json::from_value::<Catalog>(doc).is_err());
    let empty: Catalog = serde_json::from_str(r#"{"rows":[]}"#).unwrap();
    assert!(empty.domain_state.empty());
    assert!(
        serde_json::to_value(&empty)
            .unwrap()
            .get("domain_state")
            .is_none()
    );
}

#[test]
fn failed_hint_expires_without_extending_a_neighbour() {
    let mut c = catalog("192.0.2.1:443");
    let t = named("game.example.org", "192.0.2.2:443");
    let id = c.rows[0].report.plan_id.clone();
    assert!(c.domain_state.failed(&t, &id, 104));
    let cutoff = 104 + crate::discovery::WEEK;
    c.prune(cutoff);
    assert!(c.group_candidate(&t, cutoff).is_none());
    c.prune(cutoff + 1);
    assert_eq!(c.domain_state.observations.len(), 1);
    assert_eq!(c.group_candidate(&t, cutoff + 1).unwrap().1, id);
    assert!(c.exact(&t, cutoff + 1).is_none());
}
