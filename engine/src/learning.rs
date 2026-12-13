//! Адаптер Windows с лимитом истории для r2o-controller/discovery/outcomes.rs (AGPL-3.0-only).
//! Привязки отделены от измерений. Для оценки нужен результат клиента.
use crate::{Binding, Catalog, Evidence, Recipe, Target};
use serde::{Deserialize, Serialize};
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
    #[serde(skip)]
    rejected_box: String,
    pub application: bool,
    // У старых записей владелец неизвестен. Стоимость по-прежнему относится
    // к рецепту, а серия подтверждений в панели — к конкретному плану.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<crate::PlanRef>,
    #[serde(default, skip_serializing_if = "crate::boxes::is_zero")]
    pub plan_successes: u16,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub merged_from: String,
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
        if self.target != b.target || self.recipe != b.recipe {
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

    pub(crate) fn note_owner(&mut self, box_id: &str, plan_id: &str) {
        if box_id.is_empty() || plan_id.is_empty() {
            self.owner = None;
            self.merged_from.clear();
            self.plan_successes = 0;
            return;
        }
        if !self
            .owner
            .as_ref()
            .is_some_and(|p| p.box_id == box_id && p.plan_id == plan_id)
        {
            self.owner = Some(crate::PlanRef {
                box_id: box_id.to_owned(),
                plan_id: plan_id.to_owned(),
            });
            self.merged_from.clear();
            self.plan_successes = 0;
        }
        self.plan_successes = self.plan_successes.saturating_add(1).min(self.successes);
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
        self.rejected_box.clear();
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

impl Catalog {
    pub(crate) fn prune_history(&mut self, now: u64) {
        self.experience.retain(|entry| entry.valid(now));
        self.experience.truncate(CAPACITY);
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
    fn touch(&mut self, target: &Target, recipe: Recipe) -> &mut Entry {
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
                rejected_box: String::new(),
                application: false,
                owner: None,
                plan_successes: 0,
                merged_from: String::new(),
                cost_fraction: 0,
            }
        };
        entries.insert(0, entry);
        entries.truncate(CAPACITY);
        &mut entries[0]
    }
    pub(crate) fn learn(&mut self, b: &Binding, attempt: usize) {
        let record = self.learn_cost(&b.target, b.recipe, b.ms, b.at, attempt);
        record.note_owner(&b.report.box_id, &b.report.plan_id);
        record.application = b.evidence == Evidence::Application;
        record.clear_rejection();
    }
    pub(crate) fn learn_cost(
        &mut self,
        t: &Target,
        recipe: Recipe,
        ms: u64,
        at: u64,
        attempt: usize,
    ) -> &mut Entry {
        let record = self.touch(t, recipe);
        record.record_cost(
            ms.min(u16::MAX as u64) as u16,
            attempt.clamp(1, 255) as u8,
            at,
        );
        record.success_at = at;
        record
    }
    pub(crate) fn strike(&mut self, t: &Target, recipe: Recipe, at: u64, id: u64) -> bool {
        let Some(index) = self.experience.iter().position(|e| {
            &e.target == t && e.recipe == recipe && e.successes > 0 && fresh(e.success_at, at)
        }) else {
            return false;
        };
        self.experience[index].clear_rejection();
        self.limit_strikes(at, STRIKE_CAPACITY - 1);
        let owner = self.program_owner(t, recipe);
        let entry = &mut self.experience[index];
        entry.rejected_at = at;
        entry.rejected_by = id;
        if let Some(i) = owner {
            let b = &mut self.rows[i];
            entry.rejected_box.clone_from(&b.report.box_id);
            b.report.mark_recheck(at, std::time::Instant::now());
        }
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
        if let Some(b) = self
            .rows
            .iter_mut()
            .find(|b| &b.target == t && b.recipe == recipe && b.report.box_id == entry.rejected_box)
        {
            b.report.clear_recheck();
        }
        entry.clear_rejection();
        true
    }
    pub(crate) fn paused(&self, t: &Target, recipe: Recipe, at: u64) -> bool {
        self.experience
            .iter()
            .any(|e| e.recipe == recipe && &e.target == t && e.suspended(at))
    }
    pub(crate) fn scores(&self, t: &Target, at: u64) -> [u32; 16] {
        let mut scores = [0; 16];
        for entry in self.experience.iter().filter(|v| &v.target == t) {
            scores[entry.recipe as usize] = entry.score(at);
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
                std::cmp::Reverse(scores[*r as usize]),
            )
        });
    }
    pub fn clear(&mut self) {
        self.rows.clear();
        self.boxes.clear();
        self.experience.clear();
        self.domain_state = Default::default();
    }
}
impl Recipe {
    pub(crate) fn bit(self) -> u16 {
        1 << (self as u8)
    }
}
