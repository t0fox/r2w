//! Переносной R2W запускается без установки и регистрации в SCM.
//! UAC требуется только движку. Сохранением пользовательских данных занимается панель.
pub(crate) mod cleanup;
use engine::{
    Command, Config, Ipc, Snapshot, Storage, VERSION,
    win::{Disk, Local, request_session},
};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read},
    os::windows::{
        ffi::OsStrExt,
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    sync::Mutex,
};
use windows_sys::{
    Win32::{
        Foundation::WAIT_TIMEOUT,
        Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_READ, FILE_SHARE_WRITE},
        System::Threading::{GetProcessId, WaitForSingleObject},
        UI::Shell::*,
    },
    core::w,
};

static FILES: &[(&str, &[u8])] = &[
    (
        "R2W-Engine.exe",
        include_bytes!("../../build/r2w-engine.exe"),
    ),
    (
        "public-suffix-list.txt",
        include_bytes!("../../docs/public-suffix-list.txt"),
    ),
    ("WinDivert.dll", include_bytes!("../../build/WinDivert.dll")),
    (
        "WinDivert64.sys",
        include_bytes!("../../build/WinDivert64.sys"),
    ),
    (
        "WinDivert-LICENSE.txt",
        include_bytes!("../../build/WinDivert-LICENSE.txt"),
    ),
];
static SESSION: Mutex<Option<Session>> = Mutex::new(None);

pub fn data() -> io::Result<PathBuf> {
    Ok(std::env::current_exe()?.with_file_name("R2W.data"))
}
fn disk() -> io::Result<Disk> {
    Ok(Disk(data()?.join("state.json")))
}
fn wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain([0]).collect()
}
fn persist(c: &Config) -> io::Result<()> {
    fs::create_dir_all(data()?)?;
    disk()?.store(c)
}
pub fn preference(name: &str, value: Option<bool>) -> io::Result<bool> {
    if name != "minimize" {
        return Ok(false);
    }
    let file = data()?.join("minimize");
    if let Some(on) = value {
        fs::create_dir_all(data()?)?;
        fs::write(&file, if on { "1" } else { "0" })?;
    }
    Ok(fs::read_to_string(file).as_deref().unwrap_or("1") != "0")
}

struct Runtime {
    path: PathBuf,
    locks: Vec<File>,
    guard: Option<cleanup::Guard>,
}
impl Runtime {
    fn unpack(c: &Config) -> io::Result<Self> {
        // Для каждого сеанса создаём отдельный закрытый каталог. Не используем
        // прежние EXE и не загружаем драйвер из рабочего каталога пользователя.
        let token = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("R2W-{}-{token:x}", std::process::id()));
        fs::create_dir(&path)?;
        let mut rt = Self {
            path,
            locks: Vec::new(),
            guard: None,
        };
        rt.locks.push(
            OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(&rt.path)?,
        );
        for &(name, bytes) in FILES {
            rt.put(name, bytes)?;
        }
        rt.put("state.json", &serde_json::to_vec(c)?)?;
        rt.guard = cleanup::Guard::arm(&rt).ok();
        Ok(rt)
    }
    fn put(&mut self, name: &str, bytes: &[u8]) -> io::Result<()> {
        let path = self.path.join(name);
        drop(cleanup::create(&path, bytes)?);
        // До конца сеанса защищаем проверенные файлы от замены.
        let mut lock = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&path)?;
        let mut block = [0; 16384];
        for chunk in bytes.chunks(block.len()) {
            lock.read_exact(&mut block[..chunk.len()])?;
            if &block[..chunk.len()] != chunk {
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
        if lock.metadata()?.len() != bytes.len() as u64 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.locks.push(lock);
        Ok(())
    }
    fn forget_bootstrap(&mut self) {
        if self.locks.len() == FILES.len() + 2 {
            self.locks.pop();
            let _ = fs::remove_file(self.path.join("state.json"));
        }
    }
}
impl Drop for Runtime {
    fn drop(&mut self) {
        let n = self.locks.len().saturating_sub(1);
        self.locks.clear();
        if let Some(guard) = self.guard.take() {
            guard.finish();
            return;
        }
        for &(name, _) in FILES.iter().take(n) {
            let _ = fs::remove_file(self.path.join(name));
        }
        if n > FILES.len() {
            let _ = fs::remove_file(self.path.join("state.json"));
        }
        // Windows может удерживать SYS до выгрузки драйвера.
        let _ = fs::remove_dir(&self.path);
    }
}
struct Session {
    child: OwnedHandle,
    pid: u32,
    rt: Runtime,
    revision: String,
    stop_acknowledged: bool,
}
impl Session {
    fn start() -> io::Result<Self> {
        if Local.request(Command::Status).is_ok_and(|s| s.enabled) {
            return Err(io::Error::other(
                "Сначала выключите обработку в установленной версии R2W.",
            ));
        }
        let mut c = disk()?.load()?;
        c.enabled = false;
        persist(&c)?;
        let rt = Runtime::unpack(&c)?;
        let path = wide(&rt.path.join(FILES[0].0));
        let folder = wide(&rt.path);
        let trace = if field_mode() { " --field-trace" } else { "" };
        let args = wide(Path::new(&format!(
            "--session {}{trace}",
            std::process::id()
        )));
        let mut launch = SHELLEXECUTEINFOW {
            cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
            lpVerb: w!("runas"),
            lpFile: path.as_ptr(),
            lpParameters: args.as_ptr(),
            lpDirectory: folder.as_ptr(),
            nShow: 0,
            ..Default::default()
        };
        if unsafe { ShellExecuteExW(&mut launch) } == 0 || launch.hProcess.is_null() {
            let e = io::Error::last_os_error();
            return Err(if e.raw_os_error() == Some(1223) {
                io::Error::other("Включение отменено в окне Windows.")
            } else {
                e
            });
        }
        let child = unsafe { OwnedHandle::from_raw_handle(launch.hProcess) };
        let pid = unsafe { GetProcessId(child.as_raw_handle()) };
        if pid == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            child,
            pid,
            rt,
            revision: String::new(),
            stop_acknowledged: false,
        })
    }
    fn alive(&self) -> bool {
        unsafe { WaitForSingleObject(self.child.as_raw_handle(), 0) == WAIT_TIMEOUT }
    }
    fn request(&mut self, op: Command) -> io::Result<Snapshot> {
        let mut s = request_session(self.pid, op.clone())?;
        self.stop_acknowledged |= op == Command::Stop;
        write_field(&s);
        self.rt.forget_bootstrap();
        if s.version != VERSION {
            return Err(io::Error::other("Версия движка отличается от версии R2W."));
        }
        if !op.partial() && (op != Command::Status || self.revision != s.catalog_revision) {
            let config = Config {
                enabled: false,
                exclusions: s
                    .exclusions
                    .clone()
                    .ok_or_else(|| io::Error::other("Движок не вернул список исключений"))?,
                geneva: engine::GenevaRules::parse(
                    s.geneva
                        .clone()
                        .ok_or_else(|| io::Error::other("Движок не вернул правила Geneva"))?,
                )?,
                meta_enabled: s.meta_enabled,
                telegram: s.telegram,
                telegram_cf: s.telegram_cf,
                telegram_workers: s.telegram_workers.clone(),
                telegram_proxy: s.telegram_proxy.clone(),
                telegram_no_tcp: s.telegram_no_tcp,
                meta_disabled: s.meta_disabled,
                catalog: engine::Catalog {
                    rows: s.catalog.clone(),
                    boxes: s.boxes.clone(),
                    experience: s.experience.clone(),
                    prior_plans: s.prior_plans.clone(),
                    domain_state: s.domain_state.clone(),
                },
            };
            if let Err(err) = persist(&config) {
                // Движок уже применил изменения. Вернём фактический список в
                // редактор и повторим запись даже при прежней ревизии каталога.
                self.revision.clear();
                if !matches!(
                    op,
                    Command::Exclusions(_)
                        | Command::Geneva { .. }
                        | Command::TelegramWorkers(_)
                        | Command::TelegramRoutes(..)
                ) {
                    return Err(err);
                }
                let detail = if s.error.is_empty() {
                    String::new()
                } else {
                    format!(" · {}", s.error)
                };
                s.error = format!("Не удалось сохранить настройки сеанса на диске · {err}{detail}");
            } else {
                self.revision.clone_from(&s.catalog_revision);
            }
        }
        Ok(s)
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        if !self.stop_acknowledged && self.alive() {
            let _ = request_session(self.pid, Command::Stop);
        }
        unsafe {
            WaitForSingleObject(self.child.as_raw_handle(), 5000);
        }
    }
}
// Короткий опрос выключенного движка не требует чтения сотен привязок.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Stamp(u64, std::time::SystemTime);
fn stamp(file: &Disk) -> Option<Stamp> {
    match fs::metadata(&file.0) {
        Ok(meta) => Some(Stamp(meta.len(), meta.modified().ok()?)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Some(Stamp(0, std::time::UNIX_EPOCH)),
        Err(_) => None,
    }
}
fn idle(op: Command) -> io::Result<Snapshot> {
    static LAST: Mutex<Option<(Stamp, Snapshot)>> = Mutex::new(None);
    let disk = disk()?;
    let before = stamp(&disk);
    let brief = op.partial();
    if brief
        && let Some((saved, snapshot)) = LAST.lock().unwrap().as_ref()
        && Some(*saved) == before
    {
        return Ok(snapshot.clone());
    }
    let mut c = disk.load()?;
    let mut geneva_error = String::new();
    match op {
        Command::MetaOn | Command::MetaOff | Command::MetaProduct(..) => c.set_meta(op.clone()),
        Command::TelegramCf(enabled) => c.telegram_cf = enabled,
        Command::TelegramWorkers(ref workers) => c.telegram_workers.clone_from(workers),
        Command::TelegramRoutes(ref workers, ref proxy) => {
            c.telegram_workers.clone_from(workers);
            c.telegram_proxy.clone_from(proxy);
        }
        Command::TelegramNoTcp(disabled) => c.telegram_no_tcp = disabled,
        Command::TelegramOn | Command::TelegramOff => c.telegram = op == Command::TelegramOn,
        Command::Clear => c.catalog.clear(),
        Command::Exclusions(ref edit) => {
            c.exclusions = c.exclusions.edited(edit)?;
            c.remove_excluded()?;
        }
        Command::Geneva {
            ref previous,
            ref text,
        } => {
            if let Err(err) = c.set_geneva(previous, text.clone()) {
                geneva_error = err.to_string();
            }
        }
        Command::Status
        | Command::Overview
        | Command::Monitor
        | Command::TelegramMonitor
        | Command::Disable
        | Command::Stop => (),
        _ => return Err(io::Error::other("Сначала включите обработку.")),
    }
    if geneva_error.is_empty() && !op.query() && !matches!(op, Command::Stop | Command::Disable) {
        persist(&c)?;
    }
    let after = stamp(&disk);
    let mut snapshot = Snapshot {
        catalog_revision: after.map_or_else(
            || "idle".into(),
            |Stamp(len, time)| {
                let modified = time
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos();
                format!("idle-{len}-{modified}")
            },
        ),
        version: VERSION.into(),
        meta_enabled: c.meta_enabled,
        telegram: c.telegram,
        telegram_cf: c.telegram_cf,
        telegram_workers: c.telegram_workers,
        telegram_proxy: c.telegram_proxy,
        telegram_no_tcp: c.telegram_no_tcp,
        meta_disabled: c.meta_disabled,
        ..Default::default()
    };
    snapshot.stats.domain_groups = c.catalog.domain_state.groups.len();
    snapshot.stats.domain_observations = c.catalog.domain_state.observations.len();
    snapshot.stats.groups_disabled = c.catalog.domain_state.disabled;
    snapshot.stats.groups_frozen = c.catalog.domain_state.frozen;
    *LAST.lock().unwrap() = after
        .filter(|_| before == after)
        .map(|key| (key, snapshot.clone()));
    if !brief {
        snapshot.exclusions = Some(c.exclusions);
        snapshot.geneva = Some(c.geneva.text().to_owned());
        snapshot.geneva_error = geneva_error;
        snapshot.experience = c.catalog.experience;
        snapshot.prior_plans = c.catalog.prior_plans;
        snapshot.domain_state = c.catalog.domain_state;
        snapshot.catalog = c.catalog.rows;
        snapshot.boxes = c.catalog.boxes;
    }
    Ok(snapshot)
}
pub fn request(op: Command) -> io::Result<Snapshot> {
    let mut slot = SESSION.lock().unwrap();
    if slot.as_ref().is_some_and(|s| !s.alive()) {
        slot.take();
    }
    if slot.is_none() && op == Command::Enable {
        *slot = Some(Session::start()?);
    }
    let Some(s) = slot.as_mut() else {
        return idle(op);
    };
    let result = s.request(op.clone());
    if op == Command::Stop || !s.alive() {
        slot.take();
    }
    result
}
fn field_mode() -> bool {
    std::env::var_os("R2W_FIELD_METRICS").as_deref() == Some(std::ffi::OsStr::new("1"))
}
fn write_field(s: &Snapshot) {
    // Only the experimental portable panel writes this local, numeric snapshot.
    // Never export a Snapshot, catalog, host, user setting or packet.
    if field_mode()
        && s.enabled
        && let Ok(dir) = data()
    {
        let v = &s.stats;
        let fields = [
            v.packets,
            v.applied,
            v.ack,
            v.connected,
            v.protocol,
            v.application,
            v.timeouts,
            v.local_errors,
            v.syn_started,
            v.syn_verified,
            v.tls_alerts,
            v.h3_started,
            v.h3_completed,
            v.h3_timeout,
            v.voice_requests,
            v.voice_replies,
            v.voice_timeouts,
            v.voice_in,
            v.voice_out,
            v.voice_stage as u64,
        ];
        if let Ok(bytes) = serde_json::to_vec(&(fields, &s.field_trace)) {
            let tmp = dir.join("field.tmp");
            if fs::write(&tmp, bytes).is_ok() {
                let _ = fs::rename(tmp, dir.join("field.json"));
            }
        }
    }
}
pub fn checkpoint() {
    let Ok(mut slot) = SESSION.try_lock() else {
        return;
    };
    if let Some(s) = slot.as_mut() {
        if !s.alive() {
            slot.take();
        } else if let Ok(brief) = request_session(s.pid, Command::Overview)
            && {
                write_field(&brief);
                brief.catalog_revision != s.revision
            }
        {
            let _ = s.request(Command::Status);
        }
    }
}
