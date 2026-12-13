//! Допуск фоновых измерений по r2o_resource_limit.rs из R2O 8c91218, AGPL-3.0-only.
//! Windows передаёт суммарное время процессоров и доступную физическую память.
//! Показаний NFQUEUE, conntrack и аппаратных прерываний у этого адаптера нет.
use std::time::{Duration, Instant};

const R2O_DEFAULT_MEASUREMENT_LIMIT: usize = 2;
const R2O_MAX_MEASUREMENT_WORKERS: usize = 64;
const R2O_MEASUREMENT_START_GAP_MS: u64 = 250;
const R2O_CPU_SAMPLE_INTERVAL_MS: u64 = 1000;
const R2O_CPU_EWMA_INTERVAL_MS: u64 = 10_000;
const R2O_CPU_RECOVERY_EWMA_INTERVAL_MS: u64 = 2 * R2O_CPU_SAMPLE_INTERVAL_MS;
pub const R2O_DISCOVERY_WORKER_STACK_BYTES: usize = 1 << 20;
const R2O_CPU_SHRINK_FREE: u64 = 250_000;
const R2O_CPU_GROW_FREE: u64 = 400_000;
const R2O_CPU_CRITICAL_FREE: u64 = 150_000;
const R2O_PRESSURE_RECOVERY_MS: u64 = 2 * R2O_CPU_SAMPLE_INTERVAL_MS;
const CPU_PPM: u64 = 1_000_000;
const R2O_MEMORY_RESERVE_MIN_KB: u64 = 16 * 1024;
const R2O_WORKER_STACK_KB: u64 = (R2O_DISCOVERY_WORKER_STACK_BYTES / 1024) as u64;
const R2O_MEMORY_MEASUREMENT_ESTIMATE_KB: u64 = R2O_WORKER_STACK_KB + 1024;

#[derive(Clone, Copy, Debug, Default)]
pub struct CheckResources {
    // Накопленные занятые и общие такты в одинаковых единицах.
    pub cpu: Option<(u64, u64)>,
    pub memory_kb: Option<(u64, u64)>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct R2oMemoryStats {
    available_kb: u64,
    total_kb: u64,
}

impl R2oMemoryStats {
    fn extra_workers(self, cost_kb: u64) -> usize {
        let available = self.available_kb.saturating_sub(R2O_MEMORY_RESERVE_MIN_KB);
        (available / cost_kb).min(R2O_MAX_MEASUREMENT_WORKERS as u64) as usize
    }
}

fn r2o_cpu_fraction(ticks: u64, total: u64) -> u64 {
    ticks.checked_mul(CPU_PPM).map_or_else(
        || (u128::from(ticks) * u128::from(CPU_PPM) / u128::from(total)) as u64,
        |scaled| scaled / total,
    )
}

fn r2o_start_gap_remaining(
    last_started: Option<Instant>,
    now: Instant,
    minimum_start_gap: Option<Duration>,
) -> Option<Duration> {
    let last_started = last_started?;
    let minimum_start_gap = minimum_start_gap?;
    let elapsed = now.saturating_duration_since(last_started);
    (elapsed < minimum_start_gap).then(|| minimum_start_gap - elapsed)
}

pub(super) struct Gate {
    limit: usize,
    first_tick: Option<Instant>,
    last_started: Option<Instant>,
    initial_starts: usize,
    grow_pending: bool,
    cpu_previous: Option<(u64, u64)>,
    cpu_free_u: Option<u64>,
    cpu_low_windows: u8,
    cpu_recovery_until_ms: u64,
    cpu_try_ms: Option<u64>,
}

impl Default for Gate {
    fn default() -> Self {
        Self {
            limit: R2O_DEFAULT_MEASUREMENT_LIMIT,
            first_tick: None,
            last_started: None,
            initial_starts: 0,
            grow_pending: false,
            cpu_previous: None,
            cpu_free_u: None,
            cpu_low_windows: 0,
            cpu_recovery_until_ms: 0,
            cpu_try_ms: None,
        }
    }
}
impl Gate {
    pub(super) fn limit(&self) -> usize {
        self.limit
    }
    pub(super) fn tick(&mut self, now: Instant) {
        if self.first_tick.is_none() {
            self.first_tick = Some(now);
            if self.last_started.is_some() {
                self.last_started = Some(now);
            }
        }
    }
    pub(super) fn ready(&mut self, now: Instant, active: usize) -> bool {
        if active >= self.limit {
            self.grow_pending = true;
            return false;
        }
        match self.first_tick {
            None => self.initial_starts < R2O_DEFAULT_MEASUREMENT_LIMIT,
            Some(_) => r2o_start_gap_remaining(
                self.last_started,
                now,
                Some(Duration::from_millis(R2O_MEASUREMENT_START_GAP_MS)),
            )
            .is_none(),
        }
    }
    pub(super) fn started(&mut self, now: Instant) {
        self.last_started = Some(now);
        if self.first_tick.is_none() {
            self.initial_starts += 1;
        }
    }
    pub(super) fn sample(
        &mut self,
        now: Instant,
        reading: CheckResources,
        active: usize,
        queued: usize,
    ) {
        self.tick(now);
        let now_ms = now
            .saturating_duration_since(self.first_tick.unwrap())
            .as_millis() as u64;
        let elapsed_ms = self
            .cpu_try_ms
            .map_or(0, |previous| now_ms.saturating_sub(previous).max(1));
        self.cpu_try_ms = Some(now_ms);
        let memory =
            reading
                .memory_kb
                .filter(|&(total, _)| total > 0)
                .map(|(total_kb, available_kb)| R2oMemoryStats {
                    total_kb,
                    available_kb,
                });
        let instant_free =
            self.cpu_previous
                .zip(reading.cpu)
                .and_then(|((old, old_total), (busy, total))| {
                    let ticks = busy.checked_sub(old)?;
                    let total = total.checked_sub(old_total)?;
                    (total != 0 && ticks <= total).then(|| CPU_PPM - r2o_cpu_fraction(ticks, total))
                });
        self.cpu_previous = reading.cpu;
        self.cpu_free_u = instant_free.map(|instant| match self.cpu_free_u {
            None => instant,
            Some(previous) => {
                let delta = instant as i64 - previous as i64;
                let elapsed_ms = elapsed_ms.min(u64::from(u32::MAX)) as i64;
                let interval = if delta > 0 {
                    R2O_CPU_RECOVERY_EWMA_INTERVAL_MS
                } else {
                    R2O_CPU_EWMA_INTERVAL_MS
                };
                let change = delta * elapsed_ms / (elapsed_ms + interval as i64);
                (previous as i64 + change) as u64
            }
        });

        let valid = self.cpu_free_u.is_some() && memory.is_some();
        let cpu_critical = instant_free.is_some_and(|free| free <= R2O_CPU_CRITICAL_FREE);
        let cpu_low = instant_free.is_some_and(|free| free < R2O_CPU_SHRINK_FREE);
        self.cpu_low_windows = if cpu_low {
            self.cpu_low_windows.saturating_add(1)
        } else {
            0
        };
        let cpu_overloaded = cpu_critical || self.cpu_low_windows >= 2;
        if cpu_overloaded {
            self.cpu_recovery_until_ms = now_ms.saturating_add(R2O_PRESSURE_RECOVERY_MS);
        }

        let cpu_shrink = cpu_overloaded
            || self
                .cpu_free_u
                .is_some_and(|free| free < R2O_CPU_SHRINK_FREE);
        let safe_free = instant_free
            .zip(self.cpu_free_u)
            .map(|(instant, smoothed)| instant.min(smoothed));

        // Для суммарных счётчиков R2O использует порог свободного CPU.
        let growth_fits = safe_free.is_some_and(|free| free >= R2O_CPU_GROW_FREE);
        let cpu_hold = now_ms < self.cpu_recovery_until_ms || (safe_free.is_some() && !growth_fits);
        let memory_short = memory.is_some_and(|m| m.available_kb < R2O_MEMORY_RESERVE_MIN_KB);
        let extra = memory.map(|m| m.extra_workers(R2O_MEMORY_MEASUREMENT_ESTIMATE_KB));
        if cpu_shrink || memory_short {
            self.limit = (self.limit / 2).max(1);
        } else if !valid {
            self.limit = self.limit.min(R2O_DEFAULT_MEASUREMENT_LIMIT);
        } else if !cpu_hold
            && extra != Some(0)
            && (self.grow_pending || (active >= self.limit && queued > 0))
            && self.limit < R2O_MAX_MEASUREMENT_WORKERS
        {
            self.limit += 1;
        }
        self.grow_pending = false;
        if let Some(extra) = extra {
            let cap = if memory_short {
                1
            } else {
                active.saturating_add(extra).max(1)
            };
            self.limit = self.limit.min(cap);
        }
    }
}
