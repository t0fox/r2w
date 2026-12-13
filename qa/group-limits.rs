// Скопировать в engine/tests/group_limits.rs. Время в наносекундах.
// Вход и вывод локальные, без драйвера и изменения рабочего каталога.
use r2w_engine::domain_state::{DomainObservation, DomainState, GroupKey};
use std::time::Instant;

fn sample(n: usize, suffixes: usize) -> DomainObservation {
    DomainObservation {
        name: format!("n{n}.zone{}.org", n % suffixes),
        plan_id: format!("{:032x}", n % suffixes),
        key: GroupKey {
            transport: 6,
            family: 4,
            shape: 1,
            client_profile: 1,
            cluster_id: 7,
            ..Default::default()
        },
        evidence: 1,
        source: 3,
        verified_by: 2,
        at: n as i64 + 1,
        last_success: n as i64 + 1,
        ..Default::default()
    }
}

#[test]
fn restore_and_learn_groups() {
    for (count, suffixes) in [(1, 1), (64, 16), (256, 1), (256, 64), (256, 256)] {
        let state = DomainState {
            observations: (0..count).map(|i| sample(i, suffixes)).collect(),
            ..Default::default()
        };
        let serialized = serde_json::to_vec(&state).unwrap();
        let mut read = Vec::new();
        let mut update = Vec::new();
        for n in 0..55 {
            let start = Instant::now();
            let mut s: DomainState = serde_json::from_slice(&serialized).unwrap();
            let ns = start.elapsed().as_nanos();
            assert_eq!(s.groups.len(), suffixes.min(64));
            assert_eq!(s.frozen, suffixes > 64);
            let mut next = sample(0, suffixes);
            next.at = 1000 + n;
            let start = Instant::now();
            assert!(s.learn(next).unwrap());
            let change = start.elapsed().as_nanos();
            assert_eq!(s.observations.len(), count);
            assert_eq!(s.groups.len(), suffixes.min(64));
            if n >= 5 {
                read.push(ns);
                update.push(change);
            }
        }
        read.sort_unstable();
        update.sort_unstable();
        println!(
            "entries={count} suffixes={suffixes} bytes={} read_ns={} p95_ns={} update_ns={} p95_ns={}",
            serialized.len(),
            read[25],
            read[47],
            update[25],
            update[47]
        );
    }
    let full = DomainState {
        observations: (0..257).map(|i| sample(i, 64)).collect(),
        ..Default::default()
    };
    assert!(serde_json::from_slice::<DomainState>(&serde_json::to_vec(&full).unwrap()).is_err());
}
