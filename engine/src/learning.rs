//! Адаптер Windows с лимитом истории для r2o-controller/discovery/outcomes.rs (AGPL-3.0-only).
//! Привязки отделены от измерений. Для оценки нужен результат клиента.
use crate::{Binding, Catalog, Evidence, Recipe, Target};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
const CAPACITY: usize = 64;
const DAY: u64 = 86400;
const MAX_AGE: u64 = 7 * DAY;
const STRIKE_CAPACITY: usize = 16;
const STRIKE_TTL: u64 = 10 * 60;
pub(crate) const REPEATED_EVIDENCE_RANK: u32 = 1 << 17;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Entry {
    pub target: Target,
    pub recipe: Recipe,
    pub successes: u16,
    pub success_at: u64,
    pub average_ms: u16,
    pub average_probes: u8,
    pub rejected_at: u64,
    // Номер исполнения уникален только в текущем процессе.
    #[serde(skip)]
    rejected_by: u64,
    pub application: bool,
    // У старых записей владелец неизвестен. Стоимость по-прежнему относится
    // к рецепту, а серия подтверждений в панели — к конкретному плану.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<crate::PlanRef>,
    #[serde(default, skip_serializing_if = "crate::boxes::is_zero")]
    pub plan_successes: u16,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub merged_from: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    owner_cost: Option<PlanCost>,
    #[serde(default, skip_serializing_if = "crate::boxes::is_zero")]
    rank_only: bool,
    #[serde(default)]
    cost_fraction: u8,
}
impl Entry {
    pub fn fresh(&self, now: u64) -> bool {
        self.successes > 0 && fresh(self.success_at, now)
    }

    // Старые каталоги содержат только общий счётчик по рецепту.
    // При известном владельце учитываем исключительно его серию.
    pub fn binding_successes(&self, b: &Binding, plan_id: &str) -> Option<u32> {
        if self.rank_only || self.target != b.target || self.recipe != b.recipe {
            return None;
        }
        let Some(p) = &self.owner else {
            return Some(self.successes.into());
        };
        (p.plan_id == plan_id
            && p.box_id == b.report.box_id
            && self.plan_successes <= self.successes
            && self.plan_successes != 0)
            .then_some(self.plan_successes.into())
    }

    pub fn plan_cost(&self) -> Option<(u16, u8)> {
        if self.owner.is_none() || self.plan_successes == 0 || self.plan_successes > self.successes
        {
            return None;
        }
        if let Some(cost) = &self.owner_cost {
            return (cost.successes > 0 && cost.successes <= self.plan_successes)
                .then_some((cost.average_ms, cost.average_probes));
        }
        (self.plan_successes == self.successes).then_some((self.average_ms, self.average_probes))
    }

    fn owns(&self, box_id: &str, plan_id: &str) -> bool {
        self.owner
            .as_ref()
            .is_some_and(|p| p.box_id == box_id && p.plan_id == plan_id)
    }

    fn clear_series(&mut self) {
        self.owner = None;
        self.plan_successes = 0;
        self.merged_from.clear();
        self.owner_cost = None;
    }

    fn measured(&self) -> bool {
        self.owner
            .as_ref()
            .is_some_and(|p| !p.box_id.is_empty() && crate::boxes::valid_plan_id(&p.plan_id))
            && self.plan_successes > 0
            && self.plan_successes <= self.successes
    }

    fn separate_cost(&self) -> PlanCost {
        match self.owner_cost {
            Some(cost) if cost.successes <= self.plan_successes => PlanCost {
                success_at: self.success_at,
                ..cost
            },
            None if self.plan_successes == self.successes => self.total_cost(),
            // Старый общий замер нельзя отнести к последней программе.
            _ => PlanCost::default(),
        }
    }

    pub fn suspended(&self, now: u64) -> bool {
        self.successes > 0
            && self.rejected_at != 0
            && now
                .checked_sub(self.rejected_at)
                .is_some_and(|age| age <= STRIKE_TTL)
    }
    fn clear_rejection(&mut self) {
        self.rejected_at = 0;
        self.rejected_by = 0;
    }
    fn valid(&self, now: u64) -> bool {
        self.recipe.compatible(&self.target) && self.fresh(now)
    }
    pub(crate) fn score(&self, now: u64) -> u32 {
        if self.successes == 0 || !fresh(self.success_at, now) || self.suspended(now) {
            0
        } else {
            evidence_rank(self, now)
        }
    }

    fn plan_score(&self, now: u64) -> u32 {
        if self.rank_only || !self.measured() || !self.fresh(now) || self.suspended(now) {
            return 0;
        }
        if self.owner_cost.is_none() && self.plan_successes == self.successes {
            return evidence_rank(self, now);
        }
        // После смены владельца общая стоимость рецепта включает другие планы.
        // У старых записей отдельной стоимости может ещё не быть.
        let cost = self.separate_cost();
        if cost.successes == 0 {
            return 0;
        }
        let measured = Self {
            successes: cost.successes,
            average_ms: cost.average_ms,
            average_probes: cost.average_probes,
            ..self.clone()
        };
        evidence_rank(&measured, now)
    }

    fn total_cost(&self) -> PlanCost {
        PlanCost {
            average_ms: self.average_ms,
            average_probes: self.average_probes,
            cost_fraction: self.cost_fraction,
            successes: self.successes,
            success_at: self.success_at,
        }
    }

    fn record_total(&mut self, ms: u16, probes: u8, now: u64) {
        let mut cost = self.total_cost();
        cost.record_cost(ms, probes, now);
        self.average_ms = cost.average_ms;
        self.average_probes = cost.average_probes;
        self.cost_fraction = cost.cost_fraction;
        self.successes = cost.successes;
        self.success_at = now;
    }
}

// Отдельная оценка нужна только после смены владельца. В обычном случае
// все измерения рецепта относятся к одной программе.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
struct PlanCost {
    average_ms: u16,
    average_probes: u8,
    successes: u16,
    cost_fraction: u8,
    // Время последнего измерения хранится в самой записи истории.
    #[serde(skip)]
    success_at: u64,
}

impl PlanCost {
    fn record_cost(&mut self, ms: u16, probes: u8, now: u64) {
        if self.successes != 0 && fresh(self.success_at, now) {
            let previous_weight = i32::from(self.successes.min(3));
            let (ms, time_fraction) = blend_cost(
                self.average_ms,
                ms,
                self.cost_fraction >> 4,
                previous_weight,
            );
            let (probes, probe_fraction) = blend_cost(
                u16::from(self.average_probes),
                u16::from(probes),
                self.cost_fraction,
                previous_weight,
            );
            self.average_ms = ms;
            self.average_probes = probes as u8;
            self.cost_fraction = (time_fraction << 4) | probe_fraction;
            self.successes = self.successes.saturating_add(1);
        } else {
            self.average_ms = ms;
            self.average_probes = probes;
            self.cost_fraction = 0;
            self.successes = 1;
        }
    }
}

// Между успешными наблюдениями сохраняются четыре дробных бита.
// Первые четыре наблюдения имеют равный вес. Дальше доля нового измерения — четверть.
fn blend_cost(average: u16, sample: u16, fraction: u8, previous_weight: i32) -> (u16, u8) {
    let offset = i32::from(((fraction << 4) as i8) >> 4);
    let previous = (i32::from(average) * 16 + offset).max(0);
    let weight = previous_weight + 1;
    let weighted = (previous * previous_weight + i32::from(sample) * 16 + weight / 2) / weight;
    (((weighted + 8) / 16) as u16, (weighted & 15) as u8)
}

fn fresh(at: u64, now: u64) -> bool {
    at != 0 && at <= now && now - at <= MAX_AGE
}

fn evidence_rank(entry: &Entry, now: u64) -> u32 {
    let age = ((now - entry.success_at) / DAY) as u32;
    // Доверие уменьшается вдвое каждые три дня. Учитываем до восьми подтверждений.
    let samples = usize::from(entry.successes.min(8)) >> (age / 3);
    if samples < 2 {
        return 8 - age;
    }

    // Условная стоимость дополнительной пробы, одного дня и неопределённости
    // по малой выборке. Все надбавки выражены в единицах времени.
    const PROBE_COST: u32 = 25;
    const AGE_COST: u32 = 25;
    const UNCERTAINTY: [u32; 9] = [0, 0, 80, 54, 40, 32, 27, 23, 20];
    let cost = u32::from(entry.average_ms)
        + u32::from(entry.average_probes) * PROBE_COST
        + age * AGE_COST
        + UNCERTAINTY[samples];
    REPEATED_EVIDENCE_RANK * 2 - cost
}

impl crate::Snapshot {
    pub fn plan_history(&self) -> impl Iterator<Item = &Entry> {
        self.experience
            .iter()
            .chain(&self.prior_plans)
            .filter(|r| !r.rank_only)
    }
}

impl Catalog {
    // Правило вытеснения из Outcomes. Активную оценку рецепта оставляем
    // для подбора, даже если его прежняя серия уже не помещается в историю.
    fn limit_history(&mut self, now: u64) {
        if self.experience.len() + self.prior_plans.len() <= CAPACITY {
            return;
        }
        let active = self.experience.iter().filter(|e| !e.rank_only).count();
        let excess = (active + self.prior_plans.len()).saturating_sub(CAPACITY);
        for _ in 0..excess {
            let oldest = self
                .experience
                .iter()
                .chain(&self.prior_plans)
                .enumerate()
                // Первой идёт только что записанная серия. При нескольких
                // ответах за одну секунду сначала вытесняем более старую.
                .filter(|(_, r)| !r.rank_only)
                .min_by_key(|(i, r)| {
                    (
                        *i == 0,
                        r.fresh(now),
                        r.success_at.max(r.rejected_at),
                        std::cmp::Reverse(*i),
                    )
                })
                .map(|(i, _)| i)
                .unwrap();
            if oldest < self.experience.len() {
                let r = &mut self.experience[oldest];
                r.clear_series();
                r.rank_only = true;
            } else {
                self.prior_plans.remove(oldest - self.experience.len());
            }
        }
    }

    pub(crate) fn prune_history(&mut self, now: u64) {
        self.experience.retain(|entry| entry.valid(now));
        self.experience.truncate(CAPACITY);
        self.prior_plans.truncate(CAPACITY);
        for r in &mut self.experience {
            if r.rank_only || r.plan_successes > r.successes {
                r.clear_series();
            }
        }
        self.prior_plans.retain(|e| {
            !e.rank_only
                && e.measured()
                && e.valid(now)
                && self
                    .experience
                    .iter()
                    .any(|r| r.recipe == e.recipe && r.target == e.target)
        });
        self.limit_history(now);
        self.limit_strikes(now, STRIKE_CAPACITY);
    }
    fn limit_strikes(&mut self, now: u64, limit: usize) {
        let mut active = 0;
        for entry in &mut self.experience {
            if entry.suspended(now) {
                active += 1;
            } else {
                entry.clear_rejection();
            }
        }
        while active > limit {
            let Some(oldest) = self
                .experience
                .iter_mut()
                .filter(|e| e.rejected_at != 0)
                .min_by_key(|e| (e.rejected_at, e.rejected_by))
            else {
                break;
            };
            oldest.clear_rejection();
            active -= 1;
        }
    }
    fn touch(&mut self, target: &Target, recipe: Recipe, now: u64) {
        let entries = &mut self.experience;
        let entry = if let Some(i) = entries
            .iter()
            .position(|v| &v.target == target && v.recipe == recipe)
        {
            entries.remove(i)
        } else {
            Entry {
                target: target.clone(),
                recipe,
                successes: 0,
                success_at: 0,
                average_ms: 0,
                average_probes: 0,
                rejected_at: 0,
                rejected_by: 0,
                application: false,
                owner: None,
                plan_successes: 0,
                merged_from: String::new(),
                owner_cost: None,
                rank_only: false,
                cost_fraction: 0,
            }
        };
        entries.insert(0, entry);
        if entries.len() > CAPACITY {
            // Список упорядочен по успеху, но у старой строки мог только
            // что появиться запрет. Учитываем его время до следующей очистки.
            let i = entries
                .iter()
                .enumerate()
                .skip(1)
                .min_by_key(|(i, e)| {
                    (
                        e.fresh(now),
                        e.success_at
                            .max(if e.suspended(now) { e.rejected_at } else { 0 }),
                        std::cmp::Reverse(*i),
                    )
                })
                .unwrap()
                .0;
            let old = entries.remove(i);
            self.prior_plans
                .retain(|e| e.recipe != old.recipe || e.target != old.target);
        }
    }
    pub(crate) fn learn(&mut self, b: &Binding, attempt: usize) {
        self.learn_sample(
            &b.target,
            b.recipe,
            &b.report.box_id,
            &b.report.plan_id,
            crate::PlanSample {
                ms: b.ms,
                at: b.at,
                attempt,
                evidence: b.evidence.clone(),
            },
        );
        self.experience[0].clear_rejection();
    }

    pub(crate) fn learn_sample(
        &mut self,
        t: &Target,
        recipe: Recipe,
        box_id: &str,
        plan_id: &str,
        sample: crate::PlanSample,
    ) {
        let crate::PlanSample {
            ms,
            at,
            attempt,
            evidence,
        } = sample;
        self.touch(t, recipe, at);
        let record = &mut self.experience[0];
        let ms = ms.min(u16::MAX as u64) as u16;
        let probes = attempt.clamp(1, 255) as u8;
        if !record.fresh(at) || record.rank_only {
            record.clear_series();
            record.rank_only = false;
        }
        let changed = !record.owns(box_id, plan_id);
        let mut cost = record.separate_cost();
        if changed {
            // До изменения времени и стоимости сохраняем все измерения прежнего
            // владельца. В очереди подбора по-прежнему одна оценка на рецепт.
            let previous = self
                .prior_plans
                .iter()
                .position(|old| {
                    old.recipe == recipe
                        && &old.target == t
                        && old.owns(box_id, plan_id)
                        && old.fresh(at)
                })
                .map(|i| self.prior_plans.remove(i));
            if record.measured() {
                self.prior_plans.insert(0, record.clone());
            }
            record.clear_rejection();
            record.plan_successes = previous.as_ref().map_or(0, |p| p.plan_successes);
            cost = previous
                .as_ref()
                .map(Entry::separate_cost)
                .unwrap_or_default();
            record.owner_cost = None;
            record.merged_from = previous.map(|p| p.merged_from).unwrap_or_default();
            record.owner = (!box_id.is_empty() && !plan_id.is_empty()).then(|| crate::PlanRef {
                box_id: box_id.to_owned(),
                plan_id: plan_id.to_owned(),
            });
        }
        if record.owner.is_some() {
            if record.owner_cost.is_some() || record.plan_successes != record.successes {
                cost.record_cost(ms, probes, at);
                record.owner_cost = Some(cost);
            }
            record.plan_successes = record.plan_successes.saturating_add(1);
        }
        record.application = evidence == Evidence::Application;
        record.record_total(ms, probes, at);
        if changed {
            self.limit_history(at);
        }
    }

    pub(crate) fn strike(&mut self, t: &Target, recipe: Recipe, at: u64, id: u64) -> bool {
        let Some(i) = self.program_owner(t, recipe) else {
            return false;
        };
        let b = &self.rows[i];
        if !self.usable(b, t, at) || !self.boxes.iter().any(|owner| owner.owns_program(b)) {
            return false;
        }
        let Some(index) = self.experience.iter().position(|e| {
            &e.target == t
                && e.recipe == recipe
                && e.owns(&b.report.box_id, &b.report.plan_id)
                && e.measured()
                && e.fresh(at)
        }) else {
            return false;
        };
        self.experience[index].clear_rejection();
        self.limit_strikes(at, STRIKE_CAPACITY - 1);
        let entry = &mut self.experience[index];
        entry.rejected_at = at;
        entry.rejected_by = id;
        self.rows[i]
            .report
            .mark_recheck(at, std::time::Instant::now());
        true
    }
    pub(crate) fn recover(&mut self, t: &Target, recipe: Recipe, id: u64) -> bool {
        let Some(entry) = self
            .experience
            .iter_mut()
            .find(|e| id != 0 && e.rejected_by == id && &e.target == t && e.recipe == recipe)
        else {
            return false;
        };
        let Some(b) = self.rows.iter_mut().find(|b| {
            &b.target == t
                && b.recipe == recipe
                && entry.owns(&b.report.box_id, &b.report.plan_id)
                && b.report.recheck_since == Some(entry.rejected_at)
                && self.boxes.iter().any(|owner| owner.owns_program(b))
        }) else {
            return false;
        };
        b.report.clear_recheck();
        entry.clear_rejection();
        true
    }
    pub(crate) fn paused(&self, t: &Target, recipe: Recipe, at: u64) -> bool {
        self.experience
            .iter()
            .any(|e| e.recipe == recipe && &e.target == t && e.suspended(at))
    }
    // Для прохода по каталогу строим индекс только по активным штрафам.
    pub(crate) fn suspended_recipes(
        &self,
        at: u64,
    ) -> std::collections::HashSet<(&Target, Recipe)> {
        self.experience
            .iter()
            .filter(|e| e.suspended(at))
            .map(|e| (&e.target, e.recipe))
            .collect()
    }
    pub(crate) fn scores(&self, t: &Target, at: u64) -> [u32; 16] {
        let mut scores = [0; 16];
        for entry in self.experience.iter().filter(|v| &v.target == t) {
            scores[entry.recipe.index()] = entry.score(at);
        }
        scores
    }

    // Аналог Outcomes::ranking и Ranking::for_plan. Сеть и интерфейс Windows
    // задают область маршрута. Имя и адрес остаются частью точной привязки,
    // а для порядка проб достаточно той же программы и профиля маршрута.
    pub(crate) fn plan_scores(&self, t: &Target, at: u64) -> HashMap<(Recipe, &str), u32> {
        let mut scores = HashMap::new();
        for entry in self.experience.iter().chain(&self.prior_plans) {
            let other = &entry.target;
            if other.network != t.network
                || other.interface != t.interface
                || other.backend != t.backend
                || other.transport != t.transport
                || other.shape != t.shape
                || other.profile != t.profile
                || other.prefix != t.prefix
                || other.endpoint.port() != t.endpoint.port()
                || other.endpoint.is_ipv6() != t.endpoint.is_ipv6()
            {
                continue;
            }
            if let Some(owner) = &entry.owner {
                let score = entry.plan_score(at);
                if score > 0 {
                    let best = scores
                        .entry((entry.recipe, owner.plan_id.as_str()))
                        .or_insert(0);
                    *best = score.max(*best);
                }
            }
        }
        scores
    }

    // Сортируем весь совместимый список вместе с проверенными альтернативами.
    // Стабильная сортировка сохраняет исходный порядок при равных оценках.
    pub(crate) fn rank(
        &self,
        t: &Target,
        at: u64,
        plans: &mut [Recipe],
        tried: u16,
        cache: Option<Recipe>,
    ) {
        let scores = self.scores(t, at);
        plans.sort_by_key(|r| {
            (
                tried & r.bit() != 0,
                cache != Some(*r),
                std::cmp::Reverse(scores[r.index()]),
            )
        });
    }
    pub fn clear(&mut self) {
        self.rows.clear();
        self.boxes.clear();
        self.experience.clear();
        self.prior_plans.clear();
        self.domain_state = Default::default();
    }
}
impl Recipe {
    pub fn bit(self) -> u16 {
        1 << self.index()
    }
}
