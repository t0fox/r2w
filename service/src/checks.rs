//! Исполнители проверок пути. Решение о запуске принимает движок. Сетевые
//! операции идут вне блокировки движка и не задерживают обслуживание IPC.
use crate::network;
use engine::{Check, CheckOutcome, CheckResources, Engine};
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::FILETIME,
    System::{
        SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX},
        Threading::GetSystemTimes,
    },
};

pub fn resources() -> CheckResources {
    let ticks = |t: FILETIME| (u64::from(t.dwHighDateTime) << 32) | u64::from(t.dwLowDateTime);
    let [mut idle, mut k, mut u] = [FILETIME::default(); 3];
    let mut m = MEMORYSTATUSEX {
        dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    // Все выходные буферы инициализированы. Время ядра уже включает простой.
    let cpu = (unsafe { GetSystemTimes(&mut idle, &mut k, &mut u) } != 0).then(|| {
        let total = ticks(k) + ticks(u);
        (total.saturating_sub(ticks(idle)), total)
    });
    let memory_kb = (unsafe { GlobalMemoryStatusEx(&mut m) } != 0)
        .then(|| (m.ullTotalPhys / 1024, m.ullAvailPhys / 1024));
    CheckResources { cpu, memory_kb }
}

#[derive(Default, Debug)]
pub struct Control {
    stopped: AtomicBool,
    #[cfg(test)]
    waiting: AtomicBool,
}
impl Control {
    pub fn stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }
    fn cancel(&self) {
        self.stopped.store(true, Ordering::Release);
    }
}

struct Worker {
    check: Check,
    control: Arc<Control>,
    handle: JoinHandle<network::CheckReport>,
    deadline: Instant,
}
#[derive(Default)]
pub struct Workers(Vec<Worker>);
impl Workers {
    pub fn cancel(&self) {
        for worker in &self.0 {
            worker.control.cancel();
        }
    }
    pub fn poll(&mut self, engine: &Arc<Mutex<Engine>>, enabled: bool) {
        self.poll_with(engine, enabled, Instant::now(), network::recheck)
    }
    fn poll_with(
        &mut self,
        engine: &Arc<Mutex<Engine>>,
        enabled: bool,
        now: Instant,
        run: fn(&Mutex<Engine>, &Check, &Control) -> network::CheckReport,
    ) {
        if !enabled && self.0.is_empty() {
            return;
        }
        let mut i = 0;
        while i < self.0.len() {
            let w = &self.0[i];
            if !enabled || now >= w.deadline || !engine.lock().unwrap().check_current(&w.check) {
                w.control.cancel();
            }
            if !w.handle.is_finished() {
                i += 1;
                continue;
            }
            let w = self.0.swap_remove(i);
            let (result, series) = w
                .handle
                .join()
                .ok()
                .filter(|_| !w.control.stopped())
                .unwrap_or((CheckOutcome::Unknown, None));
            engine
                .lock()
                .unwrap()
                .complete_report(w.check, result, series);
        }
        if !enabled {
            return;
        }
        loop {
            let job = {
                let mut e = engine.lock().unwrap();
                // После смены сети отменённые потоки должны освободить свои
                // места, даже если в новой сети счётчики уже обнулились.
                e.next_check_with_workers(now, self.0.len())
            };
            let Some(job) = job else {
                return;
            };
            let deadline = job.deadline().min(now + Duration::from_secs(9));
            let control = Arc::new(Control::default());
            let flag = control.clone();
            let state = engine.clone();
            let task = job.clone();
            match thread::Builder::new()
                .name("r2w-check".into())
                .stack_size(1 << 20)
                .spawn(move || run(&state, &task, &flag))
            {
                Ok(handle) => self.0.push(Worker {
                    check: job,
                    control,
                    handle,
                    deadline,
                }),
                Err(_) => {
                    // Локальная ошибка запуска не свидетельствует об отказе сервера.
                    engine
                        .lock()
                        .unwrap()
                        .complete_check(job, CheckOutcome::Unknown);
                    break;
                }
            }
        }
    }

    pub fn shutdown(&mut self, engine: &Mutex<Engine>) {
        self.cancel();
        for worker in self.0.drain(..) {
            let _ = worker.handle.join();
            engine
                .lock()
                .unwrap()
                .complete_check(worker.check, CheckOutcome::Unknown);
        }
    }
}

#[cfg(test)]
mod tests;
