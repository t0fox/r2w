//! Порядок сохранённых программ из r2o-controller/src/discovery.rs
//! (collect_own_plans и RankedOwnPlan, af00613, AGPL-3.0-only).
//! В Windows доступны только исполнимые программы текущей версии обработчика.
use crate::{
    Catalog, Recipe, Target,
    boxes::{BoxRecord, SavedPlan},
    learning::REPEATED_EVIDENCE_RANK,
};
use r2o_core::control::{SHAPE_ECH_TCP, SHAPE_LEGACY, SHAPE_MODERN, r2o_link_shape_tcp_base};
use std::collections::HashMap;

pub(crate) struct RankedOwnPlan<'a> {
    pub owner: &'a BoxRecord,
    pub plan: &'a SavedPlan,
    plan_successes: u32,
    lead: bool,
    tier: u8,
    experience: u32,
    compatible_successes: u32,
    confirmed: u64,
}

impl RankedOwnPlan<'_> {
    fn base_rank(&self) -> impl Ord + use<> {
        use std::cmp::Reverse;
        (
            Reverse(self.lead),
            self.tier,
            Reverse(self.compatible_successes),
            Reverse(self.plan_successes),
            Reverse(self.confirmed),
        )
    }

    fn rank(&self) -> impl Ord + use<> {
        use std::cmp::Reverse;
        let repeated = if self.experience >= REPEATED_EVIDENCE_RANK {
            self.experience
        } else {
            0
        };
        (
            Reverse(self.lead),
            self.tier,
            Reverse(repeated),
            self.base_rank(),
            Reverse(self.experience),
        )
    }
}

impl Catalog {
    // Здесь сравниваем порядок программ, а не переносим результат на соседнюю цель.
    // Для QUIC R2O требует собственную пробу. Ответ клиенту её не заменяет.
    pub(crate) fn own_plans(
        &self,
        t: &Target,
        at: u64,
        bound: Option<&str>,
        tried: u16,
    ) -> Vec<RankedOwnPlan<'_>> {
        let mut ranked = Vec::<RankedOwnPlan>::new();
        if self.boxes.is_empty() || t.transport != 6 || t.prefix || !matches!(t.profile, 1 | 2) {
            return ranked;
        }
        let (want, other) = match t.shape {
            SHAPE_LEGACY => (SHAPE_LEGACY, SHAPE_MODERN),
            SHAPE_MODERN => (SHAPE_MODERN, SHAPE_LEGACY),
            SHAPE_ECH_TCP => (SHAPE_MODERN, SHAPE_ECH_TCP),
            _ => return ranked,
        };
        let excluded = tried | self.sibling_exclusions(t);
        if excluded == u16::MAX {
            return ranked;
        }
        // Проверяем штрафы один раз за подбор, даже если в каталоге тысячи целей.
        let suspended = self.suspended_recipes(at);
        let cluster = (t.shape != SHAPE_ECH_TCP)
            .then(|| t.video_cluster())
            .flatten();
        // В R2O строки лежат в коробках. Одним проходом по плоскому каталогу
        // строим тот же агрегат по паре из владельца и идентификатора программы.
        // В большой общей коробке одни и те же планы встречаются сотни раз.
        // По одному частому ключу на рецепт держим без хеширования. Если
        // различаются владелец или код программы, считаем их в общей таблице.
        let mut first = [None; 16];
        let mut by_plan = HashMap::<_, (u8, u32, u64)>::new();
        for row in &self.rows {
            let b = &row.target;
            let shape = r2o_link_shape_tcp_base(b.shape);
            if (shape != want && shape != other)
                || row.report.recheck_since.is_some()
                || excluded & row.recipe.bit() != 0
                || !matches!(
                    row.recipe,
                    Recipe::Middle | Recipe::Reverse | Recipe::Header | Recipe::Synthesized(_)
                )
                || b.transport != 6
                || b.profile != t.profile
                || b.prefix
                || b.backend != t.backend
                || b.interface != t.interface
                || b.network != t.network
                || b.endpoint.is_ipv6() != t.endpoint.is_ipv6()
                || b.endpoint.port() != t.endpoint.port()
                || !row.fresh(at)
                || !row.recipe.compatible(b)
                || suspended.contains(&(b, row.recipe))
            {
                continue;
            }
            let same_cluster = cluster.is_some() && cluster == b.video_cluster();
            if row.report.level < 3 && !row.video_trial(same_cluster) {
                continue;
            }
            let key = (
                row.report.box_id.as_str(),
                row.report.plan_id.as_str(),
                row.recipe.index(),
            );
            // Приоритет точной формы TLS выше совпадения видеокластера.
            let tier = 2 * u8::from(shape != want) + u8::from(cluster.is_some() && !same_cluster);
            let init = (tier, 0u32, row.at);
            let (primary, totals) = first[row.recipe.index()].get_or_insert((key, init));
            let best = if *primary == key {
                totals
            } else {
                by_plan.entry(key).or_insert(init)
            };
            if tier < best.0 {
                *best = (tier, 0, row.at);
            }
            if tier == best.0 {
                best.1 = best.1.saturating_add(row.report.confirmations.max(1));
                best.2 = best.2.max(row.at);
            }
        }
        by_plan.extend(first.into_iter().flatten());
        if by_plan.is_empty() {
            return ranked;
        }
        let scores = self.plan_scores(t, at);
        let mut positions = HashMap::<_, usize>::new();
        for owner in self.boxes.iter().filter(|b| b.in_scope(t)) {
            for plan in &owner.plans {
                let key = (owner.id.as_str(), plan.id.as_str(), plan.recipe.index());
                let Some(&(tier, compatible_successes, confirmed)) = by_plan.get(&key) else {
                    continue;
                };
                if plan.transport() != 6
                    || !plan.recipe.compatible(t)
                    || suspended.contains(&(t, plan.recipe))
                {
                    continue;
                }
                let candidate = RankedOwnPlan {
                    owner,
                    plan,
                    lead: bound == Some(plan.id.as_str()),
                    tier,
                    compatible_successes,
                    confirmed,
                    plan_successes: plan.successes,
                    experience: scores
                        .get(&(plan.recipe, plan.id.as_str()))
                        .copied()
                        .unwrap_or_default(),
                };
                // В скомпилированный план R2O входит идентификатор. Сохраняем
                // разные ссылки до ранжирования. Одинаковый рецепт в одном
                // подключении обработчик Windows всё равно исполняет один раз.
                let program = (plan.recipe.index(), plan.id.as_str());
                if let Some(&i) = positions.get(&program) {
                    let old = &mut ranked[i];
                    if candidate.rank() < old.rank() {
                        *old = candidate;
                    }
                } else {
                    positions.insert(program, ranked.len());
                    ranked.push(candidate);
                }
            }
        }
        ranked.sort_by_key(RankedOwnPlan::rank);
        ranked
    }
}
