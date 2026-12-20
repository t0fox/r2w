//! Локальное управление для интерактивного сеанса, администраторов и SYSTEM.
//! Постоянный первый экземпляр исключает подмену канала между запросами.
use crate::*;
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    os::windows::{
        ffi::OsStrExt,
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle},
    },
    path::{Path, PathBuf},
    ptr::{null, null_mut},
    thread::sleep,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::*,
    Security::{Authorization::*, *},
    Storage::FileSystem::*,
    System::{Pipes::*, ProcessStatus::*, Services::*, Threading::*},
};
use windows_sys::core::w;
const NAME: &str = r"\\.\pipe\R2W.Desktop.v1";
// Читаем данные и атрибуты канала вместе с PID. Записываем только данные.
// FILE_GENERIC_WRITE также разрешил бы создавать серверный экземпляр канала.
const CLIENT_ACCESS: u32 = FILE_GENERIC_READ | FILE_WRITE_DATA;
const _: () = assert!(CLIENT_ACCESS == 0x12008b && CLIENT_ACCESS & FILE_CREATE_PIPE_INSTANCE == 0);
// Предел файла совпадает с MAX_CATALOG_BYTES контроллера R2O. Буфер
// канала Windows остаётся небольшим, длинный ответ передаём по частям.
const STATE_LIMIT: usize = 64 * 1024 * 1024;
const PIPE_BUFFER: usize = 2 * 1024 * 1024;
// Помимо каталога в снимке есть история, журнал и текущие соединения.
const SNAPSHOT_LIMIT: usize = STATE_LIMIT + PIPE_BUFFER;
const WAIT: Duration = Duration::from_millis(10);
fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
    s.encode_wide().chain([0]).collect()
}
fn check(b: i32) -> io::Result<()> {
    if b == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
fn access_error(stage: &str, e: io::Error) -> io::Error {
    if e.kind() == io::ErrorKind::PermissionDenied {
        io::Error::new(e.kind(), format!("{stage} · {e}"))
    } else {
        e
    }
}
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "Неверный ответ службы")
}

pub struct Local;
impl Local {
    fn scm(&self, start: bool) -> io::Result<u32> {
        unsafe {
            let mgr = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
            if mgr.is_null() {
                return Err(io::Error::last_os_error());
            }
            let h = OpenServiceW(
                mgr,
                w!("R2WDesktop"),
                SERVICE_QUERY_STATUS | if start { SERVICE_START } else { 0 },
            );
            let err = io::Error::last_os_error();
            CloseServiceHandle(mgr);
            if h.is_null() {
                return Err(err);
            }
            let r = (|| {
                if start
                    && StartServiceW(h, 0, null()) == 0
                    && GetLastError() != ERROR_SERVICE_ALREADY_RUNNING
                {
                    return Err(io::Error::last_os_error());
                }
                let mut status = SERVICE_STATUS_PROCESS::default();
                let mut size = 0;
                check(QueryServiceStatusEx(
                    h,
                    SC_STATUS_PROCESS_INFO,
                    (&mut status as *mut SERVICE_STATUS_PROCESS).cast(),
                    size_of_val(&status) as u32,
                    &mut size,
                ))?;
                Ok(status.dwProcessId)
            })();
            CloseServiceHandle(h);
            r
        }
    }
}
impl ServiceControl for Local {
    fn start(&self) -> io::Result<()> {
        self.scm(true).map(|_| ())
    }
}
impl Ipc for Local {
    fn request(&self, command: Command) -> io::Result<Snapshot> {
        let pid = self
            .scm(false)
            .map_err(|e| access_error("Проверка службы", e))?;
        if pid == 0 {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "Служба остановлена",
            ));
        }
        request_peer(NAME, pid, command)
    }
}
/// Переносная версия открывает собственный канал и проверяет процесс,
/// полученный от ShellExecuteExW. Одного имени службы или пути недостаточно.
fn session_name(pid: u32) -> String {
    format!("{NAME}.session.{pid}")
}
pub fn request_session(pid: u32, command: Command) -> io::Result<Snapshot> {
    request_peer(&session_name(pid), pid, command)
}
fn request_peer(name: &str, pid: u32, command: Command) -> io::Result<Snapshot> {
    let until = Instant::now() + Duration::from_secs(4);
    let mut f = loop {
        match OpenOptions::new()
            .access_mode(CLIENT_ACCESS)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(name)
        {
            Ok(f) => break f,
            Err(e) if Instant::now() < until && matches!(e.raw_os_error(), Some(231 | 2)) => {
                sleep(WAIT)
            }
            Err(e) => return Err(access_error("Открытие канала", e)),
        }
    };
    let mut server = 0;
    unsafe {
        check(GetNamedPipeServerProcessId(f.as_raw_handle(), &mut server))
            .map_err(|e| access_error("Проверка владельца канала", e))?;
    }
    if server != pid {
        return Err(invalid());
    }
    let mut cmd = serde_json::to_vec(&command)?;
    cmd.push(b'\n');
    f.write_all(&cmd)?;
    let mut buf = Vec::new();
    loop {
        if Instant::now() > until {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let mut n = 0;
        unsafe {
            check(PeekNamedPipe(
                f.as_raw_handle(),
                null_mut(),
                0,
                null_mut(),
                &mut n,
                null_mut(),
            ))?;
        }
        if n == 0 {
            sleep(WAIT);
            continue;
        }
        let start = buf.len();
        if start + n as usize > SNAPSHOT_LIMIT {
            return Err(invalid());
        }
        buf.resize(start + n as usize, 0);
        f.read_exact(&mut buf[start..])?;
        if buf.last() == Some(&b'\n') {
            let _ = f.write_all(b"!");
            return Ok(serde_json::from_slice(&buf)?);
        }
    }
}
pub struct Server(File, Option<(u32, std::os::windows::io::OwnedHandle)>);
impl Server {
    pub fn bind() -> io::Result<Self> {
        Self::open(NAME, None)
    }
    pub fn session(pid: u32) -> io::Result<Self> {
        let h = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
        if h.is_null() {
            return Err(io::Error::last_os_error());
        }
        Self::open(
            &session_name(std::process::id()),
            Some((pid, unsafe {
                std::os::windows::io::OwnedHandle::from_raw_handle(h)
            })),
        )
    }
    pub fn owner_alive(&self) -> bool {
        self.1.as_ref().is_none_or(|(_, owner)| unsafe {
            WaitForSingleObject(owner.as_raw_handle(), 0) == WAIT_TIMEOUT
        })
    }
    fn open(
        name: &str,
        owner: Option<(u32, std::os::windows::io::OwnedHandle)>,
    ) -> io::Result<Self> {
        unsafe {
            let mut descriptor = null_mut();
            // Для интерактивных клиентов исключаем FILE_CREATE_PIPE_INSTANCE.
            check(ConvertStringSecurityDescriptorToSecurityDescriptorW(
                w!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12008b;;;IU)"),
                1,
                &mut descriptor,
                null_mut(),
            ))?;
            let attrs = SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: descriptor,
                bInheritHandle: 0,
            };
            let h = CreateNamedPipeW(
                wide(name.as_ref()).as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_REJECT_REMOTE_CLIENTS | PIPE_NOWAIT,
                1,
                PIPE_BUFFER as u32,
                8192,
                100,
                &attrs,
            );
            let e = io::Error::last_os_error();
            LocalFree(descriptor);
            if h == INVALID_HANDLE_VALUE {
                return Err(e);
            }
            Ok(Self(File::from_raw_handle(h), owner))
        }
    }
    fn receive(&mut self, timeout: u64) -> io::Result<Vec<u8>> {
        let start = Instant::now();
        let mut data = Vec::new();
        while start.elapsed().as_millis() < timeout as u128 {
            // На сервере PIPE_NOWAIT пустой ReadFile может вернуть EOF
            // при активном соединении. Даём клиенту время прочитать
            // и подтвердить ответ перед очисткой буфера.
            let mut pending = 0;
            unsafe {
                check(PeekNamedPipe(
                    self.0.as_raw_handle(),
                    null_mut(),
                    0,
                    null_mut(),
                    &mut pending,
                    null_mut(),
                ))?;
            }
            if pending == 0 {
                sleep(WAIT);
                continue;
            }
            let mut b = [0; 8192];
            match self.0.read(&mut b) {
                Ok(0) => return Err(invalid()),
                Ok(n) => {
                    data.extend_from_slice(&b[..n]);
                    if data.len() > MAX_REQUEST {
                        return Err(invalid());
                    }
                    if data.ends_with(b"\n") || data == b"!" {
                        return Ok(data);
                    }
                }
                Err(e) if e.raw_os_error() == Some(ERROR_NO_DATA as i32) => sleep(WAIT),
                Err(e) => return Err(e),
            }
        }
        Err(io::ErrorKind::TimedOut.into())
    }
    // В байтовом PIPE_NOWAIT запись может заполнить лишь свободную часть
    // буфера. Клиент читает до перевода строки и подтверждает весь снимок.
    fn send_snapshot(&mut self, mut data: &[u8]) -> io::Result<()> {
        if data.len() > SNAPSHOT_LIMIT {
            return Err(invalid());
        }
        let start = Instant::now();
        let mut progress = start;
        while !data.is_empty() {
            if progress.elapsed() >= Duration::from_millis(400)
                || start.elapsed() >= Duration::from_secs(3)
            {
                return Err(io::ErrorKind::TimedOut.into());
            }
            match self.0.write(&data[..data.len().min(PIPE_BUFFER)]) {
                Ok(0) => sleep(Duration::from_millis(1)),
                Ok(n) => {
                    data = &data[n..];
                    progress = Instant::now();
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => sleep(Duration::from_millis(1)),
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
    pub fn poll(&mut self, answer: impl FnOnce(Command) -> Snapshot) -> io::Result<()> {
        let h = self.0.as_raw_handle();
        unsafe {
            if ConnectNamedPipe(h, null_mut()) != 0 {
                // Успех первого вызова в неблокирующем режиме означает ожидание клиента.
                return Ok(());
            } else {
                match GetLastError() {
                    ERROR_PIPE_LISTENING => return Ok(()),
                    ERROR_PIPE_CONNECTED => (),
                    ERROR_NO_DATA => {
                        DisconnectNamedPipe(h);
                        return Ok(());
                    }
                    _ => return Err(io::Error::last_os_error()),
                }
            }
        }
        let r = (|| {
            if let Some((pid, _)) = &self.1 {
                let mut client = 0;
                unsafe {
                    check(GetNamedPipeClientProcessId(h, &mut client))?;
                }
                if *pid != client || !self.owner_alive() {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
            }
            let command: Command = serde_json::from_slice(&self.receive(400)?)?;
            let mut data = serde_json::to_vec(&answer(command))?;
            data.push(b'\n');
            self.send_snapshot(&data)?;
            let _ = self.receive(400);
            Ok(())
        })();
        unsafe {
            DisconnectNamedPipe(h);
        }
        r
    }
}
// Два списка по 64 КиБ. При передаче управляющего символа JSON
// может записать один байт шестью символами. Буфер канала выделяется отдельно.
const MAX_REQUEST: usize = 12 * r2o_core::cidr::MAX_BYTES + 1024;
pub struct Disk(pub PathBuf);

fn state_size(size: u64) -> io::Result<usize> {
    if size > STATE_LIMIT as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Размер настроек и каталога превышает 64 МиБ",
        ));
    }
    Ok(size as usize)
}

impl Disk {
    // Чтение снимка панелью само по себе не даёт права менять файл.
    // Службе сообщаем число объединений для записи после запуска.
    pub fn load_with_migration(&self) -> io::Result<(Config, usize)> {
        self.load_for_service().map(|(c, n, _)| (c, n))
    }
    // Старый выпуск мог заново сохранить опыт по временно скрытым доменам.
    pub fn load_for_service(&self) -> io::Result<(Config, usize, bool)> {
        match File::open(&self.0) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok((Config::default(), 0, false)),
            Err(e) => Err(e),
            Ok(f) => {
                let size = state_size(f.metadata()?.len())?;
                // Файл мог вырасти после чтения метаданных. Дополнительный
                // байт отличает превышение лимита от полного документа.
                let mut bytes = Vec::with_capacity(size + 1);
                f.take(STATE_LIMIT as u64 + 1).read_to_end(&mut bytes)?;
                state_size(bytes.len() as u64)?;
                let mut c: Config = serde_json::from_slice(&bytes)?;
                drop(bytes);
                let lengths = |c: &Config| {
                    (
                        c.catalog.rows.len(),
                        c.catalog.prior_plans.len(),
                        c.catalog.experience.len(),
                        c.catalog.domain_state.observations.len(),
                    )
                };
                let before = lengths(&c);
                c.remove_excluded()?;
                let cleaned = before != lengths(&c);
                c.catalog.prune(now());
                let folded = c.catalog.fold_equivalent_plans();
                Ok((c, folded, cleaned))
            }
        }
    }
}

impl Storage for Disk {
    fn load(&self) -> io::Result<Config> {
        self.load_with_migration().map(|(config, _)| config)
    }

    fn store(&self, c: &Config) -> io::Result<()> {
        let bytes = serde_json::to_vec(c)?;
        state_size(bytes.len() as u64)?;
        // По replace_file_atomic из r2o-controller 8c91218. У каждой записи
        // собственный файл в том же каталоге, включая повтор после ошибки.
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT_ATOMIC_REPLACEMENT: AtomicU64 = AtomicU64::new(0);
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_nanos();
        let sequence = NEXT_ATOMIC_REPLACEMENT.fetch_add(1, Ordering::Relaxed);
        let tmp = self.0.with_file_name(format!(
            ".r2w-new.{}.{nonce}.{sequence}",
            std::process::id()
        ));
        let mut file = File::create_new(&tmp)?;
        let written = file.write_all(&bytes).and_then(|()| file.sync_all());
        drop(file);
        let result = written.and_then(|()| replace(&tmp, &self.0));
        if result.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        result
    }
}
fn replace(a: &Path, b: &Path) -> io::Result<()> {
    unsafe {
        check(MoveFileExW(
            wide(a.as_os_str()).as_ptr(),
            wide(b.as_os_str()).as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        ))
    }
}
/// Время создания процесса и накопленное время CPU в единицах по 100 нс.
pub fn process_times() -> Option<(u64, u64)> {
    let [mut start, mut end, mut k, mut u] = [FILETIME::default(); 4];
    let ticks = |t: FILETIME| u64::from(t.dwHighDateTime) << 32 | u64::from(t.dwLowDateTime);
    (unsafe { GetProcessTimes(GetCurrentProcess(), &mut start, &mut end, &mut k, &mut u) } != 0)
        .then(|| (ticks(start), ticks(k) + ticks(u)))
}
#[derive(Default)]
pub struct Meter(Option<(Instant, u64)>);
impl Meter {
    pub fn read(&mut self) -> (f64, u64) {
        unsafe {
            let p = GetCurrentProcess();
            let [mut a, mut b, mut k, mut u] = [FILETIME::default(); 4];
            let mut counters = PROCESS_MEMORY_COUNTERS::default();
            let count = |x: FILETIME| ((x.dwHighDateTime as u64) << 32) | x.dwLowDateTime as u64;
            let mut cpu = 0.;
            if GetProcessTimes(p, &mut a, &mut b, &mut k, &mut u) != 0 {
                let t = count(k) + count(u);
                if let Some((at, old)) = self.0.replace((Instant::now(), t)) {
                    cpu = t.saturating_sub(old) as f64
                        / 100000.
                        / at.elapsed().as_secs_f64().max(0.001)
                        / std::thread::available_parallelism().map_or(1, usize::from) as f64;
                }
            }
            GetProcessMemoryInfo(
                p,
                &mut counters,
                size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
            );
            (cpu, counters.WorkingSetSize as u64)
        }
    }
}
