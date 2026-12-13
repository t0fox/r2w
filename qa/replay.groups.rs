//! Сравнение выборов, исключений, счётчиков и восстановления групп.
//! Эталонные функции добавляет replay.catalog.py из исходного объекта Git.
#![allow(dead_code)]
use r2w_engine::domain_state as win;

fn common<T: serde::Serialize>(rows: &[T]) -> serde_json::Value {
    let mut value = serde_json::to_value(rows).unwrap();
    for row in value.as_array_mut().unwrap() {
        row.as_object_mut().unwrap().remove("scope");
    }
    value
}

fn verify(left: &catalog::DomainState, right: &win::DomainState) {
    assert_eq!(left.disabled, right.disabled);
    assert_eq!(left.disabled_at, right.disabled_at);
    assert_eq!(left.frozen, right.frozen);
    assert_eq!(common(&left.observations), common(&right.observations));
    assert_eq!(common(&left.groups), common(&right.groups));
    for (a, b) in left.groups.iter().zip(&right.groups) {
        assert_eq!(a.at, b.at);
    }
}

#[test]
fn parity_groups() {
    let mut events = 0;
    for seed in 0..32_u32 {
        let mut left = catalog::DomainState::default();
        let mut right = win::DomainState::default();
        let mut rng = seed + 1;
        for i in 0..128 {
            rng = rng.wrapping_mul(1664525).wrapping_add(1013904223);
            let name = format!("n{}.s{}.example.org", rng % 9, (rng >> 8) % 2);
            let shape = [1, 2, 6, 3, 8, 11][seed as usize % 6];
            let transport = if shape == 3 { 17 } else { 6 };
            let endpoint = if seed % 2 == 0 {
                "192.0.2.9:443"
            } else {
                "[2001:db8:1::7]:443"
            };
            let protocol = if transport == 17 { "quic" } else { "tls" };
            let cluster = catalog::cluster_id_for_endpoint(endpoint, protocol, shape, 1);
            assert_eq!(
                cluster,
                win::cluster_id_for_endpoint(endpoint, protocol, shape, 1)
            );
            let key = catalog::GroupKey {
                shape,
                transport,
                family: if seed % 2 == 0 { 4 } else { 6 },
                client_profile: 1 + ((rng >> 14) % 2) as u16,
                cluster_id: cluster,
                probe_path: if rng % 3 == 0 {
                    "/post".into()
                } else {
                    "/".into()
                },
                ..Default::default()
            };
            let evidence = [1, 1, 1, 1, 2, 4, 5, 8, 33, 1][((rng >> 20) % 10) as usize];
            let event = catalog::DomainObservation {
                name: name.clone(),
                plan_id: format!("{:032x}", (rng >> 12) % 2),
                key: key.clone(),
                evidence,
                at: 100 + i,
                source: ((rng >> 18) % 4) as u8,
                last_success: if evidence == 1 { 100 + i } else { 0 },
                ..Default::default()
            };
            let imported = serde_json::from_value(serde_json::to_value(&event).unwrap()).unwrap();
            let local_key = serde_json::from_value(serde_json::to_value(&key).unwrap()).unwrap();
            assert_eq!(
                groups::learn(&mut left, event).ok(),
                right.learn(imported).ok()
            );
            for host in [name.as_str(), "media.s1.example.org", "notexample.org"] {
                let a = groups::match_domain(&left, host, &key);
                let b = right.match_domain(host, &local_key);
                assert_eq!(
                    a.map(|g| (&g.suffix, &g.plan_id, g.evidence_count)),
                    b.map(|g| (&g.suffix, &g.plan_id, g.evidence_count))
                );
            }
            if i % 16 == 15 {
                verify(&left, &right);
                let decoded = serde_json::from_slice::<win::DomainState>(
                    &serde_json::to_vec(&right).unwrap(),
                );
                let ok = groups::restore(&mut left).is_ok();
                assert_eq!(ok, decoded.is_ok());
                if ok {
                    right = decoded.unwrap();
                }
                verify(&left, &right);
            }
            events += 1;
        }
    }
    println!("Группы доменов по эталону R2O, событий {events}");
}
