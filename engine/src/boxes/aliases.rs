//! Объединение программ из r2o-controller 8c91218, catalog.rs, AGPL-3.0-only.
//! Привязки Windows хранятся отдельно, поэтому работаем с индексами строк.
use super::{Binding, BoxRecord, SavedPlan, valid_plan_id};
use crate::{Entry, Recipe, domain_state::PlanKey};
use std::collections::{HashMap, HashSet};

impl crate::Catalog {
    /// Выполняется после восстановления старых привязок, до начала обработки.
    pub fn fold_equivalent_plans(&mut self) -> usize {
        let removed = self.fold_box_plans();
        // В том числе исправляем каталог, уже объединённый старой версией.
        if !self.prior_plans.is_empty() || self.experience.iter().any(|e| e.owner.is_some()) {
            let index = HistoryIndex::new(&self.boxes);
            for entry in self.experience.iter_mut().chain(&mut self.prior_plans) {
                if let HistoryMatch::Merged(plan) = index.resolve(entry)
                    && entry.plan_successes != 0
                    && entry.plan_successes <= entry.successes
                    && let Some(source) = &mut entry.owner
                {
                    if entry.merged_from.is_empty() {
                        entry.merged_from.clone_from(&source.plan_id);
                    }
                    source.plan_id.clone_from(&plan.id);
                }
            }
        }
        removed
    }

    fn fold_box_plans(&mut self) -> usize {
        if self.boxes.iter().all(|owner| owner.plans.len() < 2) {
            return 0;
        }
        let (grouped, _) = self.rows_by_owner();
        let referenced = self.domain_state.referenced();
        let mut removed = 0;
        for (owner, members) in self.boxes.iter_mut().zip(grouped) {
            if owner.plans.len() > 1 {
                let before = owner.plans.len();
                owner.fold_plan_aliases(&mut self.rows, &members, &referenced);
                removed += before - owner.plans.len();
            }
        }
        removed
    }
}

/// Сопоставление истории по правилам recipes_json из live.rs R2O.
/// Каталог одной сети не может дать владельца опыту из другой.
#[derive(Debug, PartialEq)]
pub enum HistoryMatch<'a> {
    Unknown,
    Missing,
    Ambiguous,
    Changed,
    Exact,
    Merged(&'a SavedPlan),
}

type Candidate<'a> = Option<(&'a str, &'a SavedPlan)>;

#[derive(Default)]
pub struct HistoryIndex<'a> {
    ids: HashMap<PlanKey<'a>, Candidate<'a>>,
    programs: HashMap<(&'a str, u32, u16, Recipe), Candidate<'a>>,
}

impl<'a> HistoryIndex<'a> {
    pub fn new(boxes: &'a [BoxRecord]) -> Self {
        let mut index = Self::default();
        for b in boxes {
            for p in &b.plans {
                let candidate = Some((b.id.as_str(), p));
                index
                    .ids
                    .entry(b.plan_key(&p.id))
                    .and_modify(|v| *v = None)
                    .or_insert(candidate);
                // В одной версии обработчика рецепт однозначно задаёт
                // программу. Прямой путь и подготовка голоса её не имеют.
                if !matches!(
                    p.recipe,
                    Recipe::Direct | Recipe::VoiceBinding | Recipe::Synthesized(_)
                ) {
                    index
                        .programs
                        .entry((&b.network, b.interface, b.backend, p.recipe))
                        .and_modify(|v| *v = None)
                        .or_insert(candidate);
                }
            }
        }
        index
    }

    pub fn resolve(&self, entry: &Entry) -> HistoryMatch<'a> {
        use HistoryMatch::*;
        let Some(source) = &entry.owner else {
            return Unknown;
        };
        if !valid_plan_id(&source.plan_id) || source.box_id.is_empty() {
            return Missing;
        }
        let t = &entry.target;
        let key = |id: &'a str| (t.network.as_str(), t.interface, t.backend, id);
        // Живой ID имеет приоритет даже после изменения программы.
        if let Some(existing) =
            self.ids
                .get(&(t.network.as_str(), t.interface, t.backend, &source.plan_id))
        {
            return match existing {
                None => Ambiguous,
                Some((owner, _)) if *owner != source.box_id => Missing,
                Some((_, p)) if p.recipe == entry.recipe && p.matches_target(t) => Exact,
                Some(_) => Changed,
            };
        }
        match self
            .programs
            .get(&(t.network.as_str(), t.interface, t.backend, entry.recipe))
        {
            Some(None) => Ambiguous,
            Some(Some((owner, p)))
                if *owner == source.box_id
                    && valid_plan_id(&p.id)
                    && p.matches_target(t)
                    && entry.recipe.compatible(t) =>
            {
                if self.ids.get(&key(&p.id)).is_some_and(Option::is_some) {
                    Merged(p)
                } else {
                    Ambiguous
                }
            }
            _ => Missing,
        }
    }
}

// Как в binding_merge_key, профиль TCP не разрешает объединить две
// привязки одного имени на одном порту. Сеть и интерфейс заданы коробкой.
// Полный адрес и профиль каждой строки в каталоге Windows сохраняются.
fn binding_merge_key(row: &Binding, plan: usize) -> (&str, usize, u8, bool, u8, u16) {
    let t = &row.target;
    (
        &t.host,
        plan,
        t.transport,
        t.endpoint.is_ipv6(),
        t.shape,
        t.endpoint.port(),
    )
}

impl BoxRecord {
    fn fold_plan_aliases(
        &mut self,
        rows: &mut [Binding],
        members: &[usize],
        referenced: &HashSet<crate::domain_state::PlanKey<'_>>,
    ) {
        let mut ids = HashMap::new();
        let mut excluded = HashSet::new();
        for (index, plan) in self.plans.iter().enumerate() {
            if let Some(previous) = ids.insert(plan.id.as_str(), index) {
                excluded.extend([previous, index]);
            }
        }
        let mut bindings = vec![Vec::new(); self.plans.len()];
        for &i in members {
            let row = &rows[i];
            if let Some(&index) = ids.get(row.report.plan_id.as_str()) {
                if !self.plans[index].matches(row) {
                    excluded.insert(index);
                }
                bindings[index].push(i);
            }
        }

        // В пределах одной версии обработчика text() уже содержит нулевой
        // идентификатор. Сравниваем саму программу. Для прямого соединения
        // и голосовой подготовки текста с директивой id нет.
        let mut representatives = HashMap::new();
        let mut aliases = Vec::new();
        for (index, plan) in self.plans.iter().enumerate() {
            if excluded.contains(&index) || !valid_plan_id(&plan.id) {
                continue;
            }
            let Some(text) = plan.recipe.text() else {
                continue;
            };
            let representative = *representatives.entry(text).or_insert(index);
            if representative != index && !referenced.contains(&self.plan_key(&plan.id)) {
                aliases.push((index, representative));
            }
        }
        if aliases.is_empty() {
            return;
        }

        // Сначала проверяем всю группу. Конфликт хотя бы одной строки
        // оставляет на месте и её программу, и все остальные привязки.
        let mut occupied = HashSet::with_capacity(members.len());
        for (index, group) in bindings.iter().enumerate() {
            for &i in group {
                occupied.insert(binding_merge_key(&rows[i], index));
            }
        }
        aliases.retain(|&(alias, representative)| {
            let mut keys = HashSet::new();
            for &i in &bindings[alias] {
                let key = binding_merge_key(&rows[i], representative);
                if occupied.contains(&key) || !keys.insert(key) {
                    return false;
                }
            }
            occupied.extend(keys);
            true
        });
        drop(occupied);

        let mut removed = HashSet::new();
        for (alias, representative) in aliases {
            let old = &self.plans[alias];
            let (added, successes, estimated) = (old.added, old.successes, old.estimated);
            let plan = &mut self.plans[representative];
            for &i in &bindings[alias] {
                rows[i].report.plan_id.clone_from(&plan.id);
            }
            plan.added = plan.added.min(added);
            plan.successes = plan.successes.saturating_add(successes);
            plan.estimated |= estimated;
            removed.insert(alias);
        }
        let mut index = 0;
        self.plans.retain(|_| {
            let keep = !removed.contains(&index);
            index += 1;
            keep
        });
    }
}
