//! Пошаговое сравнение с функциями r2o-controller из закреплённой ревизии.
//! Подключается как модуль только во временной копии движка.
use crate::{Binding, BoxSignal, Catalog, Evidence, Recipe, Target, boxes::Fingerprint};
use std::time::{Duration, Instant};

fn check_state(c: &Catalog, original: &reference::Catalog, pos: (u32, u32)) {
    assert_eq!(c.boxes.len(), original.boxes.len(), "{pos:?}");
    assert_eq!(
        c.rows.len(),
        original
            .boxes
            .iter()
            .map(|b| b.bindings.len())
            .sum::<usize>(),
        "{pos:?}"
    );
    for (owner, saved) in c.boxes.iter().zip(&original.boxes) {
        assert_eq!(owner.id, saved.id, "{pos:?}");
        assert_eq!(owner.fingerprint, saved.fingerprint, "{pos:?}");
        assert_eq!(owner.created as i64, saved.created, "{pos:?}");
        assert_eq!(owner.updated as i64, saved.updated, "{pos:?}");
        assert_eq!(owner.plans.len(), saved.plans.len(), "{pos:?}");
        for (plan, expected) in owner.plans.iter().zip(&saved.plans) {
            assert_eq!(plan.id, expected.id, "{pos:?}");
            assert_eq!(plan.successes as i32, expected.successes, "{pos:?}");
            assert_eq!(plan.added as i64, expected.added, "{pos:?}");
        }
        let rows: Vec<_> = c.rows.iter().filter(|b| owner.owns(b)).collect();
        assert_eq!(rows.len(), saved.bindings.len(), "{pos:?}");
        for expected in &saved.bindings {
            let b = rows
                .iter()
                .find(|row| {
                    row.target.host == expected.target
                        && row.target.shape == expected.shape
                        && row.target.profile == expected.tcp_profile
                        && row.target.endpoint.to_string() == expected.endpoint
                })
                .unwrap_or_else(|| panic!("{pos:?}: {expected:?}"));
            assert_eq!(b.report.plan_id, expected.plan_id, "{pos:?}");
            assert_eq!(i32::from(b.report.level), expected.level, "{pos:?}");
            assert_eq!(b.at as i64, expected.confirmed, "{pos:?}");
            assert_eq!(b.report.confirmations as i32, expected.successes, "{pos:?}");
            assert_eq!(
                b.report.recheck_since.map(|s| s as i64),
                expected.recheck_since,
                "{pos:?}"
            );
        }
    }
}

// Подаём двум планировщикам одинаковые оценки, текущую привязку и
// множество уже проверенных рецептов. Сверяем владельца и порядок всей очереди.
fn check_queue(
    c: &Catalog,
    original: &reference::Catalog,
    t: &Target,
    target: &reference::DiscoveryTarget,
    at: u64,
    state: u32,
    bound: Option<&str>,
) -> usize {
    let scores = c.plan_scores(t, at);
    let mut entries = Vec::new();
    let mut tried = Vec::new();
    let mask = ((state >> 11) & 14) as u16;
    for (owner, record) in c.boxes.iter().zip(&original.boxes) {
        for (plan, saved) in owner.plans.iter().zip(&record.plans) {
            if mask & plan.recipe.bit() != 0 {
                tried.push(reference::r2o_fallback::tried_key(&saved.text));
            }
            if let Some(&score) = scores.get(&(plan.recipe, plan.id.as_str())) {
                entries.push((
                    reference::outcomes::plan_key(&saved.id),
                    reference::outcomes::program_key(&saved.text),
                    score,
                ));
            }
        }
    }
    let experience = reference::outcomes::ranking(entries);
    let mut batches = reference::OwnFirstBatches::with_experience(
        original,
        target,
        false,
        bound,
        &tried,
        &[],
        Some(&experience),
    );
    let mut expected = Vec::new();
    loop {
        let batch = batches.next_batch();
        if batch.is_empty() {
            break;
        }
        expected.extend(batch.into_iter().map(|b| (b.box_id, b.plan.id.as_str())));
    }
    let actual = c
        .own_plans(t, at, bound, mask)
        .into_iter()
        .map(|r| (r.owner.id.as_str(), r.plan.id.as_str()))
        .collect::<Vec<_>>();
    assert_eq!(
        actual, expected,
        "цель {t:?}, время {at}, пропуск {mask}, привязка {bound:?}"
    );
    expected.len()
}

#[test]
fn parity_binding_history() {
    binding_history(false);
}

#[test]
fn parity_video_cluster_history() {
    binding_history(true);
}

fn binding_history(video: bool) {
    let start = Instant::now();
    let mut total = 0;
    let mut clears = 0;
    let mut choices = 0;
    let mut offered = 0;
    for series in 0..64_u32 {
        let mut state = series.wrapping_add(1);
        let mut original = reference::Catalog::default();
        let mut c = Catalog::default();
        for step in 0..128 {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            let host = if video {
                // Два узла одного кластера, другой кластер и обычное имя.
                ["r1---sn-abc", "rr2---sn-abc", "rr1---sn-xyz", "other"][(state >> 30) as usize]
                    .to_owned()
                    + ".example.org"
            } else {
                format!("node{}.example.org", state >> 30)
            };
            // Во второй половине несколько подключений подтверждаются в одну секунду.
            let at = 100 + u64::from(if series < 32 { step } else { step / 8 });
            let mono = start + Duration::from_secs(u64::from(step) * 15);
            let recipe =
                [Recipe::Middle, Recipe::Reverse, Recipe::Header][((state >> 16) % 3) as usize];
            let t = Target {
                host: host.clone(),
                endpoint: if (series ^ ((series >> 2) & (state >> 20))) & 2 == 0 {
                    "192.0.2.1:443"
                } else {
                    "[2001:db8::1]:443"
                }
                .parse()
                .unwrap(),
                network: "lan".into(),
                interface: 1,
                backend: 1,
                transport: 6,
                shape: if (series ^ ((series >> 2) & (state >> 5))) & 4 == 0 {
                    1
                } else {
                    2
                },
                profile: (1 + ((state >> 19) & (series & 1))) as u8,
                prefix: false,
            };
            let target = reference::DiscoveryTarget {
                host,
                endpoint: t.endpoint.to_string(),
                family: if t.endpoint.is_ipv6() { 6 } else { 4 },
                tcp_profile: t.profile,
                shape: t.shape,
            };
            if state >> 22 & 7 == 0 {
                let updated = reference::update_direct_clear_bindings(
                    &mut original,
                    &target,
                    at as i64,
                    mono,
                );
                assert_eq!(
                    c.update_direct_clear_bindings(&t, at, mono),
                    updated.marked + updated.removed > 0
                );
                clears += 1;
            } else {
                let signal = match state >> 24 & 7 {
                    0 | 1 => None,
                    2 => Some(BoxSignal::Silent),
                    3 => Some(BoxSignal::Repeat),
                    n => Some(BoxSignal::Rst {
                        ttl: 60 + (n as u8 - 4) * 2,
                        tos: 1,
                        ipid: 5,
                    }),
                };
                let fp = signal.map(Fingerprint::from);
                let text = recipe.text().unwrap();
                // Источник ищется отдельно в каждом каталоге, по точной цели
                // и тексту программы с нормализованным идентификатором.
                let source = original
                    .boxes
                    .iter()
                    .flat_map(|owner| owner.bindings.iter().map(move |b| (owner, b)))
                    .filter(|(owner, b)| {
                        b.target == t.host
                            && b.shape == t.shape
                            && b.family == target.family
                            && b.tcp_profile == t.profile
                            && owner.plans.iter().any(|p| {
                                p.id == b.plan_id && reference::same_plan_program(&p.text, &text)
                            })
                    })
                    .max_by_key(|(_, b)| (b.recheck_since.is_none() && b.level >= 3, b.confirmed))
                    .map(|(owner, _)| owner.id.clone());
                let input = if source.is_some() && fp.is_some() {
                    reference::R2O_INPUT_TRANSFER
                } else {
                    reference::R2O_INPUT_CLIENT
                };
                let expected = reference::save(
                    &mut original,
                    &target,
                    &text,
                    at as i64,
                    input,
                    fp.as_ref(),
                    source.as_deref(),
                    false,
                )
                .unwrap();
                let b = Binding {
                    target: t.clone(),
                    recipe,
                    evidence: Evidence::Protocol,
                    ms: 1,
                    at,
                    report: Default::default(),
                };
                if source.is_some() && fp.is_none() && state & 1 == 0 {
                    c.repeat_success(b, 1);
                } else {
                    c.save_observed(b, 1, &fp.unwrap_or_default());
                }
                assert_eq!(c.rows[0].report.plan_id, expected, "{series}:{step}");
            }
            // В серии нет ссылок на планы от групп доменов.
            original
                .boxes
                .retain(|b| !b.bindings.is_empty() || !b.fingerprint.signals.is_empty());
            check_state(&c, &original, (series, step));
            let exact = reference::own_first_bound_plan_id(&original, &target, t.shape);
            let actual = c.exact_binding(&t, at).map(|row| &row.report.plan_id);
            assert_eq!(actual, exact.as_ref(), "{series}:{step}");
            let bound = if state & 8 == 0 {
                exact.as_deref()
            } else {
                None
            };
            offered += check_queue(&c, &original, &t, &target, at, state, bound);
            choices += 1;
            total += 1;
        }
        // Продолжаем обе истории с одинаковыми списками адресов. Меняем
        // порядок семейств и проверяем повторное применение после очистки.
        let mut config = crate::Config {
            catalog: c,
            ..Default::default()
        };
        let mut lists = [
            if video {
                "r1---sn-abc.example.org"
            } else {
                "198.51.100.0/24"
            },
            "192.0.2.1",
            "2001:db8::/32",
            "::/0\n0.0.0.0/0",
        ];
        if series % 2 == 1 {
            lists.swap(1, 2);
        }
        for (index, list) in lists.into_iter().enumerate() {
            config.exclusions = crate::Exclusions::parse(list.into()).unwrap();
            let ranges = r2o_core::cidr::Cidrs::user(list).unwrap();
            let expected = original.remove_excluded(&ranges).unwrap();
            assert_eq!(config.remove_excluded().unwrap(), expected);
            check_state(&config.catalog, &original, (series, 128 + index as u32));
        }
        assert!(config.catalog.rows.is_empty());
    }
    println!(
        "Исключения R2O и R2W после каждой серии, проверок {}",
        64 * 4
    );
    assert!(clears > 1000 && offered > 2000);
    println!("Очереди коробок R2O и R2W: {choices}, предложено планов {offered}");
    println!("Привязки R2O и R2W: {total} событий, прямых проверок {clears}, выборов {choices}");
}
