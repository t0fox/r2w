//! Объединение программ из r2o-controller 8c91218, catalog.rs, AGPL-3.0-only.
//! Привязки Windows хранятся отдельно, поэтому работаем с индексами строк.
use super::{Binding, BoxRecord, valid_plan_id};
use std::collections::{HashMap, HashSet};

impl crate::Catalog {
    /// Выполняется после восстановления старых привязок, до начала обработки.
    pub fn fold_equivalent_plans(&mut self) -> usize {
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
