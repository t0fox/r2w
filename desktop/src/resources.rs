//! Count only WebView2 processes descending from this instance, never Edge tabs.
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use windows_sys::Win32::{
    Foundation::{CloseHandle, FILETIME, INVALID_HANDLE_VALUE},
    System::{Diagnostics::ToolHelp::*, ProcessStatus::*, Threading::*},
};

fn ticks(t: FILETIME) -> u64 {
    u64::from(t.dwHighDateTime) << 32 | u64::from(t.dwLowDateTime)
}
fn renderers() -> Vec<u32> {
    let mut list = Vec::new();
    unsafe {
        let handle = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if handle == INVALID_HANDLE_VALUE {
            return vec![];
        }
        let mut row = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut found = Process32FirstW(handle, &mut row);
        while found != 0 {
            let name = &row.szExeFile[..row
                .szExeFile
                .iter()
                .position(|v| *v == 0)
                .unwrap_or(row.szExeFile.len())];
            if name.len() == b"msedgewebview2.exe".len()
                && String::from_utf16_lossy(name).eq_ignore_ascii_case("msedgewebview2.exe")
            {
                list.push((row.th32ProcessID, row.th32ParentProcessID));
            }
            found = Process32NextW(handle, &mut row);
        }
        CloseHandle(handle);
    }
    let root = std::process::id();
    let mut ids = HashSet::from([root]);
    loop {
        let n = ids.len();
        for &(id, parent) in &list {
            if ids.contains(&parent) {
                ids.insert(id);
            }
        }
        if n == ids.len() {
            break;
        }
    }
    ids.remove(&root);
    ids.into_iter().collect()
}
#[derive(Default)]
pub struct Resources {
    system: Option<(u64, u64)>,
    previous: HashMap<(u32, u64), u64>,
}
impl Resources {
    pub fn read(&mut self) -> Value {
        let mut memory = 0u64;
        let mut busy = 0u64;
        let mut samples = 0;
        let mut next = HashMap::new();
        let ids = renderers();
        let mut total = 0;
        let mut system = None;
        unsafe {
            let [mut idle, mut k, mut u] = [FILETIME::default(); 3];
            if GetSystemTimes(&mut idle, &mut k, &mut u) != 0 {
                let (now, free) = (ticks(k) + ticks(u), ticks(idle));
                if let Some((then, old)) = self.system.replace((now, free)) {
                    total = now.saturating_sub(then);
                    if total > 0 {
                        system = Some(
                            100. * total.saturating_sub(free.saturating_sub(old)) as f64
                                / total as f64,
                        )
                    }
                }
            }
            for &id in &ids {
                let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, 0, id);
                if h.is_null() {
                    continue;
                }
                let mut m = PROCESS_MEMORY_COUNTERS::default();
                let [mut creation, mut exit, mut kernel, mut user] = [FILETIME::default(); 4];
                if GetProcessMemoryInfo(h, &mut m, size_of_val(&m) as u32) != 0 {
                    memory += m.WorkingSetSize as u64;
                    samples += 1;
                }
                if GetProcessTimes(h, &mut creation, &mut exit, &mut kernel, &mut user) != 0 {
                    let key = (id, ticks(creation));
                    let value = ticks(kernel) + ticks(user);
                    if let Some(prev) = self.previous.get(&key) {
                        busy += value.saturating_sub(*prev)
                    }
                    next.insert(key, value);
                }
                CloseHandle(h);
            }
        }
        let cpu = (total > 0 && !next.is_empty() && !self.previous.is_empty())
            .then(|| 100. * busy as f64 / total as f64);
        self.previous = next;
        json!({"system":system,"web":{"memory":memory,"count":ids.len(),"read":samples,"cpu":cpu}})
    }
}
