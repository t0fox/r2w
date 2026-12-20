// Компилируется только во временной копии из replay.sh. Эталонные вычисления
// извлекаются из проверенного объекта Git закреплённой ревизии.
#[cfg(test)]
mod outcomes_replay {
    use super::*;
    use r2o_core::control::SHAPE_MODERN;

    mod reference {
        #[derive(Default)]
        pub(super) struct Entry {
            pub(super) successes: u16,
            pub(super) success_at: u64,
            pub(super) average_ms: u16,
            pub(super) average_probes: u8,
            pub(super) cost_fraction: u8,
        }
        include!("upstream_cost.rs");

        impl Entry {
            pub(super) fn record(&mut self, ms: u16, count: u8, at: u64) {
                self.record_cost(ms, count, at);
                self.success_at = at;
            }
            pub(super) fn rank(&self, at: u64) -> u32 {
                if fresh(self.success_at, at) {
                    evidence_rank(self, at)
                } else {
                    0
                }
            }
        }
    }

    #[test]
    fn parity_persistent_cost_and_ranking() {
        let target = Target::new(
            "network",
            3,
            "192.0.2.1:443".parse().unwrap(),
            b"history.example",
            SHAPE_MODERN,
            1,
        )
        .unwrap();
        let mut cases = 0;
        for seed in 0u64..16 {
            let mut catalog = Catalog::default();
            let mut reference = reference::Entry::default();
            let mut at = 1_000_000;
            for step in 0u64..64 {
                // Обе реализации проверяем на успешных исходах, истечении срока и насыщении.
                // Для R2W после каждого изменения дополнительно проверяем сохранение и чтение через serde.
                at += if step == 32 { 7 * 86400 + 1 } else { step + 1 };
                let ms = match step % 8 {
                    0 => 0,
                    1 => 65535,
                    _ => (seed * 3_319 + step * 93) % 65536,
                };
                let attempt = 1 + (seed * 37 + step * 7) % 255;
                reference.record(ms as u16, attempt as u8, at);
                catalog.save(
                    Binding {
                        target: target.clone(),
                        recipe: Recipe::Middle,
                        report: Default::default(),
                        evidence: Evidence::Protocol,
                        at,
                        ms,
                    },
                    attempt as usize,
                );
                catalog = serde_json::from_slice(&serde_json::to_vec(&catalog).unwrap()).unwrap();
                let row = &catalog.experience[0];
                assert_eq!(row.successes, reference.successes);
                assert_eq!(row.average_ms, reference.average_ms);
                assert_eq!(row.average_probes, reference.average_probes);
                assert_eq!(row.cost_fraction, reference.cost_fraction);
                for age in [
                    -1, 0, 1, 86399, 86400, 259199, 259200, 518400, 604800, 604801,
                ] {
                    let wall = at.checked_add_signed(age).unwrap();
                    assert_eq!(
                        row.score(wall),
                        reference.rank(wall),
                        "seed {seed}, step {step}, age {age}"
                    );
                    cases += 1;
                }
            }
        }
        eprintln!("Restored measurement ranks: {cases}");
    }

    #[test]
    fn parity_owner_cost_after_restart() {
        let target = Target::new(
            "network",
            3,
            "192.0.2.1:443".parse().unwrap(),
            b"history.example",
            SHAPE_MODERN,
            1,
        )
        .unwrap();
        let mut cases = 0;
        for seed in 0u64..16 {
            let mut catalog = Catalog::default();
            let mut owners: [reference::Entry; 4] = std::array::from_fn(|_| Default::default());
            let mut total = reference::Entry::default();
            for step in 0u64..64 {
                let at = 1_000_000 + step;
                let ms = (seed * 3_319 + step * 937) % 65536;
                let probes = 1 + (seed * 37 + step * 7) % 255;
                // Сначала заполняем все четыре серии. Затем меняем и повторяем
                // владельца, в том числе при одинаковом ID в разных коробках.
                let n = (if step < 4 {
                    step
                } else {
                    step + seed + step / 4
                } % 4) as usize;
                let key = format!("box-{}", n / 2);
                let id = format!("{:032x}", 1 + n % 2);
                owners[n].record(ms as u16, probes as u8, at);
                total.record(ms as u16, probes as u8, at);
                catalog.learn_sample(
                    &target,
                    Recipe::Middle,
                    &key,
                    &id,
                    crate::PlanSample {
                        ms,
                        at,
                        attempt: probes as usize,
                        evidence: Evidence::Protocol,
                    },
                );
                catalog = serde_json::from_slice(&serde_json::to_vec(&catalog).unwrap()).unwrap();
                catalog.prune_history(at);
                let active = &catalog.experience[0];
                assert_eq!(active.successes, total.successes);
                assert_eq!(active.average_ms, total.average_ms);
                assert_eq!(active.average_probes, total.average_probes);
                assert_eq!(active.cost_fraction, total.cost_fraction);
                assert_eq!(active.score(at), total.rank(at));
                assert!(active.owns(&key, &id));
                assert_eq!(catalog.prior_plans.len(), step.min(3) as usize);
                let ranking = catalog.plan_scores(&target, at);
                assert_eq!(ranking.len(), if step == 0 { 1 } else { 2 });
                for (i, expected) in owners.iter().enumerate().filter(|(_, o)| o.successes > 0) {
                    let key = format!("box-{}", i / 2);
                    let id = format!("{:032x}", 1 + i % 2);
                    let entry = catalog
                        .experience
                        .iter()
                        .chain(&catalog.prior_plans)
                        .find(|e| e.owns(&key, &id))
                        .unwrap();
                    assert_eq!(entry.plan_successes, expected.successes);
                    assert_eq!(entry.success_at, expected.success_at);
                    assert_eq!(
                        entry.plan_cost(),
                        Some((expected.average_ms, expected.average_probes))
                    );
                    assert_eq!(entry.separate_cost().cost_fraction, expected.cost_fraction);
                    assert_eq!(entry.plan_score(at), expected.rank(at));
                    // Две коробки с той же программой дают одну оценку.
                    // Ranking::for_plan выбирает максимум, а не сумму.
                    assert_eq!(
                        ranking[&(Recipe::Middle, id.as_str())],
                        expected.rank(at).max(owners[i ^ 2].rank(at))
                    );
                    cases += 1;
                }
            }
        }
        assert_eq!(cases, 4000);
        eprintln!("Замеры по отдельным планам после восстановления: {cases}");
    }
}
