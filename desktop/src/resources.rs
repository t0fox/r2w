//! Время процессов нормировано по суммарному времени всех процессоров.
use engine::{Snapshot, now, win::Meter};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use windows_sys::Win32::{Foundation::FILETIME, System::Threading::GetSystemTimes};

fn ticks(t: FILETIME) -> u64 {
    u64::from(t.dwHighDateTime) << 32 | u64::from(t.dwLowDateTime)
}
#[derive(Default, Clone, Copy, Serialize, Deserialize)]
pub struct Point {
    pub at: u64,
    pub system: Option<f64>,
    pub service: Option<f64>,
    pub gui: Option<f64>,
    pub engine: u64,
    pub panel: u64,
}
impl Point {
    pub fn value(&self, source: i32, cpu: bool) -> Option<f64> {
        if cpu {
            match source {
                1 => self.service,
                2 => self.gui,
                _ => Some(self.gui? + if self.engine == 0 { 0. } else { self.service? }),
            }
        } else {
            let bytes = match source {
                1 => self.engine,
                2 => self.panel,
                _ => self.engine + self.panel,
            };
            (bytes > 0).then_some(bytes as f64 / 1048576.)
        }
    }
}
#[derive(Default)]
pub struct Resources {
    meter: Meter,
    previous: Option<(u64, u64)>,
    service: Option<(u64, u64)>,
    gui: Option<(u64, u64)>,
    pub recent: VecDeque<Point>,
    pub history: VecDeque<Point>,
}
impl Resources {
    pub fn read(&mut self, snapshot: &Snapshot, collect: bool) -> bool {
        let [mut idle, mut k, mut u] = [FILETIME::default(); 3];
        let (total, system) = if unsafe { GetSystemTimes(&mut idle, &mut k, &mut u) } != 0 {
            let t = ticks(k) + ticks(u);
            let free = ticks(idle);
            let (last, before) = self.previous.replace((t, free)).unwrap_or((t, free));
            let total = t.saturating_sub(last);
            (
                total,
                (total != 0)
                    .then(|| percent(total.saturating_sub(free.saturating_sub(before)), total)),
            )
        } else {
            self.previous = None;
            (0, None)
        };
        let at = now();
        let p = Point {
            at,
            system,
            service: sample(&mut self.service, snapshot.process_times, total),
            gui: sample(&mut self.gui, engine::win::process_times(), total),
            engine: snapshot.memory,
            panel: self.meter.read().1,
        };
        if self.recent.back().is_some_and(|v| v.at == at) {
            self.recent.pop_back();
        }
        self.recent.push_back(p);
        self.recent.retain(|v| v.at <= at && at - v.at <= 300);
        if !collect
            || self
                .history
                .back()
                .is_some_and(|v| at >= v.at && at - v.at < 15)
        {
            return false;
        }
        self.history.retain(|v| v.at <= at && at - v.at < 86400);
        self.history.push_back(p);
        while self.history.len() > 5760 {
            self.history.pop_front();
        }
        true
    }
}
fn percent(busy: u64, total: u64) -> f64 {
    100. * busy.min(total) as f64 / total as f64
}
fn sample(prev: &mut Option<(u64, u64)>, current: Option<(u64, u64)>, total: u64) -> Option<f64> {
    let old = std::mem::replace(prev, current);
    let (birth, value) = current?;
    let (prior, start) = old?;
    (birth == prior && total != 0).then(|| percent(value.saturating_sub(start), total))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn one_interval_and_no_spike_on_restart() {
        let mut last = None;
        assert_eq!(sample(&mut last, Some((1, 90)), 0), None);
        // Полная загрузка одного ядра на четырёхъядерной машине.
        assert_eq!(sample(&mut last, Some((1, 190)), 400), Some(25.0));
        assert_eq!(sample(&mut last, Some((2, 500)), 400), None);
        assert_eq!(sample(&mut last, Some((2, 500)), 400), Some(0.0));
    }
}
