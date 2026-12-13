//! Семейства по наблюдениям движка. Группировка по суффиксу соответствует
//! renderFamilies в панели R2O. У каждого варианта собственные доказательства.
use super::*;
use engine::domain_state::{GroupException, GroupKey};

pub(super) struct Variant {
    form: String,
    text: String,
    owners: Vec<usize>,
    evidence: BTreeMap<String, Option<usize>>,
    exceptions: BTreeMap<String, &'static str>,
    program: Option<Recipe>,
}

// Связи с коробками строятся один раз при изменении ревизии каталога.
// Все индексы ссылаются только на один снимок службы.
pub(super) fn build(
    s: &Snapshot,
    groups: &[String],
    records: &BTreeMap<String, usize>,
) -> Vec<Variant> {
    let state = &s.domain_state;
    if state.groups.is_empty() {
        return Vec::new();
    }
    let mut names = BTreeMap::<_, Vec<_>>::new();
    for (i, b) in s.catalog.iter().enumerate() {
        if !b.report.provisional() && b.report.recheck_since.is_none() {
            names.entry(b.target.host.as_str()).or_default().push(i);
        }
    }
    state
        .groups
        .iter()
        .map(|g| {
            let k = &g.key;
            let form = format!(
                "{} · IPv{}",
                boxes::shape_parts(k.shape, k.transport, k.client_profile),
                k.family
            );
            let mut text = format!(
                "*.{} {} {} {} {} {} {} {} {}",
                g.suffix,
                form,
                g.plan_id,
                k.scope.network,
                k.scope.port,
                k.scope.interface,
                k.probe_path,
                k.ech_origin,
                k.cluster_id
            );
            let owners = groups
                .iter()
                .enumerate()
                .filter_map(|(n, id)| {
                    let b = &s.boxes[*records.get(id)?];
                    if !g.owns_plan(b) {
                        return None;
                    }
                    text.push_str(&format!(" коробка {} {}", n + 1, id));
                    Some(n)
                })
                .collect();
            let program = state.group_program(g, &s.boxes);
            if let Some(recipe) = program {
                text.push_str(&format!(" {}", explanation(recipe)));
            }
            let mut evidence = BTreeMap::new();
            let mut exceptions = BTreeMap::new();
            for o in &state.observations {
                if g.evidence(o) {
                    let target = names
                        .get(o.name.as_str())
                        .into_iter()
                        .flatten()
                        .copied()
                        .filter(|&i| {
                            let b = &s.catalog[i];
                            b.report.plan_id == g.plan_id
                                && GroupKey::from_target(&b.target)
                                    .is_some_and(|key| key.fits(&o.key) && key.fits(k))
                        })
                        .max_by_key(|&i| s.catalog[i].at);
                    text.push_str(&format!(" {}", o.name));
                    evidence.insert(o.name.clone(), target);
                } else if let Some(exception) = g.exception(o, &s.catalog) {
                    let reason = match exception {
                        GroupException::Direct => "Напрямую работает",
                        GroupException::Rejected => "Исключено вручную",
                        GroupException::Failed => "Общий план не подошёл",
                    };
                    text.push_str(&format!(" {} {}", o.name, reason));
                    exceptions.insert(o.name.clone(), reason);
                }
            }
            Variant {
                form,
                text: text.to_lowercase(),
                owners,
                evidence,
                exceptions,
                program,
            }
        })
        .collect()
}

// В R2O coveredBy скрывает повтор только при действующем правиле.
// В Windows семейство предлагает программу при подборе. Точная привязка
// остаётся самостоятельной, поэтому другой или непроверенный план не сворачиваем.
pub(super) fn covered_by<'a>(
    s: &'a Snapshot,
    index: &Index,
    b: &engine::Binding,
    now: u64,
) -> Option<&'a str> {
    let t = &b.target;
    if index.variants.is_empty()
        || !s.running
        || !s.enabled
        || s.network != t.network
        || b.at == 0
        || b.report.provisional()
        || b.report.recheck_since.is_some()
    {
        return None;
    }
    let key = GroupKey::from_target(t)?;
    let group = s.domain_state.match_domain(&t.host, &key)?;
    // Для подбора совместимы базовая TLS 1.3 и ECH. В таблице coveredBy
    // сравнивает фактическую форму и путь строго, включая запросы QUIC.
    if group.key.shape != t.shape
        || (!group.key.probe_path.is_empty() && group.key.probe_path != key.probe_path)
        || group.plan_id != b.report.plan_id
        || !b.recipe.compatible(t)
    {
        return None;
    }
    // Ключ включает порт, интерфейс, версию обработчика и профиль клиента.
    // Для совпавшего варианта используем уже проверенную при индексации программу.
    let (_, variant) = s
        .domain_state
        .groups
        .iter()
        .zip(&index.variants)
        .find(|(g, _)| std::ptr::eq(*g, group))?;
    if variant.program != Some(b.recipe)
        || variant.exceptions.contains_key(&t.host)
        || s.experience
            .iter()
            .any(|e| e.recipe == b.recipe && &e.target == t && e.suspended(now))
    {
        return None;
    }
    Some(&group.suffix)
}

pub(super) fn matching<'a>(
    s: &'a Snapshot,
    index: &Index,
    query: &str,
    protocol: &str,
    network: bool,
) -> BTreeMap<&'a str, Vec<usize>> {
    let mut result = BTreeMap::<_, Vec<_>>::new();
    for (i, (g, v)) in s
        .domain_state
        .groups
        .iter()
        .zip(&index.variants)
        .enumerate()
    {
        let k = &g.key;
        if (!network || !s.network.is_empty() && k.scope.network == s.network)
            && (protocol == PROTOCOLS[0] || protocol == proto(k.shape, k.transport))
            && v.text.contains(query)
        {
            result.entry(g.suffix.as_str()).or_default().push(i);
        }
    }
    result
}

pub(super) fn render(
    rows: &mut Vec<Item>,
    s: &Snapshot,
    index: &Index,
    suffix: &str,
    ids: &[usize],
    open: &BTreeSet<String>,
    now: u64,
) {
    use boxes::count;
    let key = format!("family:{suffix}");
    let opened = open.contains(&key);
    let variants = ids.iter().map(|&i| &index.variants[i]);
    let names = variants
        .clone()
        .flat_map(|v| v.evidence.keys())
        .collect::<BTreeSet<_>>();
    let forms = variants
        .map(|v| v.form.as_str())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>()
        .join("  ·  ");
    let summary = format!(
        "{} · {}",
        count(ids.len(), ["вариант", "варианта", "вариантов"]),
        forms
    );
    rows.push(Item {
        family_row: true,
        opened,
        ..link(
            row(
                format!("*.{suffix}"),
                count(names.len(), ["домен", "домена", "доменов"]),
                summary,
                1,
            ),
            format!("fold:{key}"),
        )
    });
    if !opened {
        return;
    }
    for (n, &i) in ids.iter().enumerate() {
        let v = &index.variants[i];
        let g = &s.domain_state.groups[i];
        let k = &g.key;
        let status = if s.domain_state.disabled {
            "Группы отключены"
        } else if v.program.is_none() {
            "План недоступен"
        } else if !s.running || !s.enabled || s.network != k.scope.network {
            "Сохранено"
        } else {
            "Для подбора"
        };
        let context = format!(
            "{} · интерфейс {} · порт {} · вес {} · {}",
            k.scope.network,
            k.scope.interface,
            k.scope.port,
            g.evidence_count,
            boxes::ago(now, g.last_success.max(0) as u64)
        );
        rows.push(Item {
            depth: 1,
            ..row(
                format!("Вариант {} · {}", n + 1, v.form),
                status,
                context,
                1,
            )
        });
        let mut extra = Vec::new();
        if !k.probe_path.is_empty() && k.probe_path != "/" {
            extra.push(format!("Путь {}", k.probe_path));
        }
        if !k.ech_origin.is_empty() {
            extra.push(format!("ECH {}", k.ech_origin));
        }
        if k.cluster_id != 0 {
            extra.push(format!("Кластер {:08x}", k.cluster_id));
        }
        if !extra.is_empty() {
            rows.push(Item {
                depth: 2,
                ..row(extra.join(" · "), "", "", 0)
            });
        }
        for &owner in &v.owners {
            rows.push(Item {
                depth: 2,
                ..link(
                    row(
                        format!(
                            "Коробка {} · {}",
                            owner + 1,
                            v.program.map(explanation).unwrap_or("Сохранённый план")
                        ),
                        "Открыть план →",
                        &g.plan_id,
                        1,
                    ),
                    format!("plan:{}:{}", index.groups[owner], g.plan_id),
                )
            });
        }
        if v.owners.is_empty() {
            rows.push(Item {
                depth: 2,
                ..row("План без коробки", "", &g.plan_id, 2)
            });
        }
        rows.push(Item {
            depth: 1,
            ..head("Подтверждения", v.evidence.len())
        });
        for (name, target) in &v.evidence {
            let item = Item {
                depth: 2,
                ..row(
                    name,
                    if target.is_some() {
                        "К привязке →"
                    } else {
                        "Наблюдение"
                    },
                    "",
                    3,
                )
            };
            rows.push(match target {
                Some(i) => link(item, format!("focus:{}", index.search[*i].identity)),
                None => item,
            });
        }
        if !v.exceptions.is_empty() {
            rows.push(Item {
                depth: 1,
                ..head("Исключения", v.exceptions.len())
            });
            for (name, reason) in &v.exceptions {
                rows.push(Item {
                    depth: 2,
                    ..row(name, reason, "", 2)
                });
            }
        }
    }
}
