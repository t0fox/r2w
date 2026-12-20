use std::{
    io,
    mem::size_of,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    process::{Child, Command},
    ptr::{null, null_mut},
    thread,
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::*,
    System::{Diagnostics::ToolHelp::*, JobObjects::*, Threading::*},
    UI::WindowsAndMessaging::*,
};
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}
pub fn consent(msg: &str) -> bool {
    unsafe {
        MessageBoxW(
            null_mut(),
            wide(msg).as_ptr(),
            wide("R2W  ·  Сетевая лаборатория").as_ptr(),
            MB_YESNO | MB_DEFBUTTON2 | MB_ICONINFORMATION | MB_SETFOREGROUND,
        ) == IDYES
    }
}
pub fn conflict() -> io::Result<bool> {
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let _guard = OwnedHandle::from_raw_handle(snap);
        let mut e: PROCESSENTRY32W = std::mem::zeroed();
        e.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut e) == 0 {
            return Err(io::Error::last_os_error());
        }
        loop {
            let n = String::from_utf16_lossy(
                &e.szExeFile[..e
                    .szExeFile
                    .iter()
                    .position(|v| *v == 0)
                    .unwrap_or(e.szExeFile.len())],
            )
            .to_ascii_lowercase();
            if [
                "r2w.exe",
                "r2w-engine.exe",
                "r2w-desktop.exe",
                "r2w-service.exe",
            ]
            .contains(&n.as_str())
                && e.th32ProcessID != std::process::id()
            {
                return Ok(true);
            }
            if Process32NextW(snap, &mut e) == 0 {
                break;
            }
        }
        Ok(false)
    }
}
pub struct ChildJob {
    child: Child,
    _job: OwnedHandle,
}
impl ChildJob {
    pub fn start(mut cmd: Command) -> io::Result<Self> {
        unsafe {
            let h = CreateJobObjectW(null(), null());
            if h.is_null() {
                return Err(io::Error::last_os_error());
            }
            let job = OwnedHandle::from_raw_handle(h);
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if SetInformationJobObject(
                h,
                JobObjectExtendedLimitInformation,
                (&raw const info).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            let mut child = cmd.spawn()?;
            if AssignProcessToJobObject(h, child.as_raw_handle()) == 0 {
                let e = io::Error::last_os_error();
                let _ = child.kill();
                return Err(e);
            }
            Ok(Self { child, _job: job })
        }
    }
    #[cfg(test)]
    pub fn child_status(&mut self) -> Option<i32> {
        self.child.try_wait().ok()??.code()
    }
    pub fn alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }
    pub fn shutdown(&mut self) {
        if !self.alive() {
            return;
        }
        unsafe {
            let h = OpenEventW(
                EVENT_MODIFY_STATE,
                0,
                wide("Local\\io.github.t0fox.r2w.true.2").as_ptr(),
            );
            if !h.is_null() {
                if self.alive() {
                    SetEvent(h);
                }
                CloseHandle(h);
            }
        }
        for _ in 0..50 {
            if !self.alive() {
                return;
            }
            thread::sleep(Duration::from_millis(150))
        }
    }
}
