//! Очистка распакованных файлов принадлежит панели, а не повышенному движку.
//! Повторная попытка допустима только для записанных при распаковке объектов.
use super::{FILES, Runtime, data};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{ERROR_DIR_NOT_EMPTY, ERROR_SHARING_VIOLATION},
    Storage::FileSystem::*,
    System::Threading::WaitForSingleObject,
};

const PREFIX: &str = "pending-";
const MAX_RECORD: u64 = 4096;

#[derive(Serialize, Deserialize, PartialEq, Eq)]
struct Id {
    volume: u32,
    index: u64,
    created: u64,
    bytes: u64,
}
impl Id {
    fn read(file: &File, directory: bool) -> io::Result<Self> {
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // Идентификатор и атрибуты читаем с того же дескриптора, по которому
        // впоследствии запрашиваем удаление. Переходы по ссылкам запрещены.
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let pair = |hi: u32, lo: u32| u64::from(hi) << 32 | u64::from(lo);
        let index = pair(info.nFileIndexHigh, info.nFileIndexLow);
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) != directory
            || (!directory && info.nNumberOfLinks != 1)
            || index == 0
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let time = info.ftCreationTime;
        Ok(Self {
            volume: info.dwVolumeSerialNumber,
            index,
            created: pair(time.dwHighDateTime, time.dwLowDateTime),
            bytes: if directory {
                0
            } else {
                pair(info.nFileSizeHigh, info.nFileSizeLow)
            },
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    session: String,
    directory: Id,
    files: Vec<(String, Id)>,
}

pub(super) struct Guard {
    record: File,
    session: String,
    waiter: Option<Child>,
}

fn valid(name: &str) -> bool {
    name.strip_prefix("R2W-")
        .and_then(|s| s.split_once('-'))
        .is_some_and(|(pid, stamp)| {
            !pid.is_empty()
                && pid.len() <= 10
                && pid.bytes().all(|b| b.is_ascii_digit())
                && (12..=32).contains(&stamp.len())
                && stamp.bytes().all(|b| b.is_ascii_hexdigit())
        })
}

fn pending(session: &str) -> String {
    format!("{PREFIX}{session}.json")
}

impl Guard {
    pub(super) fn arm(rt: &Runtime) -> io::Result<Self> {
        let session = rt
            .path
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| valid(s))
            .ok_or(io::ErrorKind::InvalidInput)?
            .to_owned();
        let directory = Id::read(&rt.locks[0], true)?;
        let files = FILES
            .iter()
            .map(|(name, _)| *name)
            .chain(["state.json"])
            .zip(&rt.locks[1..])
            .map(|(name, handle)| Ok((name.to_owned(), Id::read(handle, false)?)))
            .collect::<io::Result<_>>()?;
        let bytes = serde_json::to_vec(&Record {
            session: session.clone(),
            directory,
            files,
        })?;
        let path = data()?.join(pending(&session));
        // Пока панель держит запись, повторная очистка при запуске другой
        // копии не может затронуть текущий сеанс.
        let record = create(&path, &bytes)?;
        // Обычный процесс той же панели спит на чтении до закрытия канала.
        // Он не создаёт окно Slint, не запрашивает UAC и не опрашивает движок.
        let waiter = Self::waiter(&session).ok();
        Ok(Self {
            record,
            session,
            waiter,
        })
    }
    fn waiter(session: &str) -> io::Result<Child> {
        let mut child = Command::new(std::env::current_exe()?)
            .arg("--portable-cleanup")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(session.as_bytes())?;
        Ok(child)
    }
    pub(super) fn finish(self) {
        drop(self.record);
        // Обычное завершение не зависит от того, удалось ли запустить помощника.
        let _ = clean(&self.session);
        if let Some(mut waiter) = self.waiter {
            drop(waiter.stdin.take());
            // Процесс уже получил конец ввода. Ждём ограниченное время.
            unsafe {
                WaitForSingleObject(waiter.as_raw_handle(), 1500);
            }
        }
    }
}

pub(super) fn create(path: &Path, bytes: &[u8]) -> io::Result<File> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .access_mode(FILE_GENERIC_WRITE | DELETE)
        .share_mode(0)
        .open(path)?;
    if let Err(e) = file.write_all(bytes) {
        // При нехватке места убираем только что созданный неполный файл,
        // пока он ещё не попал в перечень проверенных объектов.
        let _ = remove(&file);
        return Err(e);
    }
    Ok(file)
}

fn open(path: &Path, record: bool) -> io::Result<File> {
    let access = DELETE | FILE_READ_ATTRIBUTES | if record { FILE_READ_DATA } else { 0 };
    OpenOptions::new()
        .access_mode(access)
        .share_mode(if record {
            0
        } else {
            FILE_SHARE_READ | FILE_SHARE_WRITE
        })
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
}

fn remove(f: &File) -> io::Result<()> {
    let flag = FILE_DISPOSITION_INFO { DeleteFile: true };
    // Дескриптор остаётся открыт до возврата Windows. Стандартное удаление
    // не принуждает систему освобождать загруженный файл или драйвер.
    if unsafe {
        SetFileInformationByHandle(
            f.as_raw_handle(),
            FileDispositionInfo,
            (&raw const flag).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn clean(session: &str) -> io::Result<()> {
    if !valid(session) {
        return Ok(());
    }
    let journal = match open(&data()?.join(pending(session)), true) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        result => result?,
    };
    if Id::read(&journal, false)?.bytes > MAX_RECORD {
        return Ok(());
    }
    let record: Record = serde_json::from_reader((&journal).take(MAX_RECORD))?;
    if record.session != session || record.files.len() != FILES.len() + 1 {
        return Ok(());
    }
    let root = std::env::temp_dir().join(session);
    let dir = match open(&root, false) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return remove(&journal),
        result => result?,
    };
    if Id::read(&dir, true)? != record.directory {
        return Ok(());
    }
    let mut driver_pending = false;
    let mut busy = None;
    for (name, id) in record.files {
        if name != "state.json" && !FILES.iter().any(|(n, _)| *n == name) {
            continue;
        }
        let result = open(&root.join(&name), false).and_then(|file| {
            if Id::read(&file, false)? == id {
                remove(&file)
            } else {
                Ok(())
            }
        });
        if let Err(e) = result {
            match e.kind() {
                io::ErrorKind::NotFound | io::ErrorKind::InvalidData => (),
                _ if name == "WinDivert64.sys" => driver_pending = true,
                _ => busy = Some(e),
            }
        }
    }
    if let Some(e) = busy {
        return Err(e);
    }
    if driver_pending {
        return Ok(());
    }
    // Чужие файлы могут остаться в папке. Обходить её рекурсивно нельзя.
    if let Err(e) = remove(&dir)
        && e.raw_os_error() != Some(ERROR_DIR_NOT_EMPTY as i32)
    {
        return Err(e);
    }
    remove(&journal)
}

pub(crate) fn watch() -> io::Result<()> {
    let mut session = String::new();
    io::stdin().take(64).read_to_string(&mut session)?;
    let start = Instant::now();
    loop {
        match clean(&session) {
            Err(e)
                if e.kind() == io::ErrorKind::PermissionDenied
                    || e.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32) =>
            {
                if start.elapsed() >= Duration::from_secs(10) {
                    return Ok(());
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            result => return result,
        }
    }
}

pub(crate) fn retry() {
    let Ok(items) = data().and_then(fs::read_dir) else {
        return;
    };
    for entry in items.flatten() {
        let name = entry.file_name();
        if let Some(session) = name
            .to_str()
            .and_then(|s| s.strip_prefix(PREFIX))
            .and_then(|s| s.strip_suffix(".json"))
        {
            let _ = clean(session);
        }
    }
}
