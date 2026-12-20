//! Fast field package. The same portable lifecycle, with no GUI build or installation.
#![windows_subsystem = "windows"]
#[allow(dead_code)]
mod portable;
use std::{
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{ERROR_ALREADY_EXISTS, GetLastError, WAIT_TIMEOUT},
    System::Threading::{CreateEventW, WaitForSingleObject},
};
fn event(index: u8) -> io::Result<OwnedHandle> {
    let name: Vec<u16> = format!("Local\\io.github.t0fox.r2w.true.{index}")
        .encode_utf16()
        .chain([0])
        .collect();
    unsafe {
        let h = CreateEventW(std::ptr::null(), 0, 0, name.as_ptr());
        if h.is_null() {
            return Err(io::Error::last_os_error());
        }
        let exists = GetLastError() == ERROR_ALREADY_EXISTS;
        let own = OwnedHandle::from_raw_handle(h);
        if exists {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        Ok(own)
    }
}
fn main() -> io::Result<()> {
    let cmd = std::env::args().nth(1).unwrap_or_default();
    if cmd == "--portable-cleanup" {
        return portable::cleanup::watch();
    }
    if cmd != "--enable" || std::env::var("R2W_FIELD_METRICS").as_deref() != Ok("1") {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let _instance = event(0)?;
    let stop = event(2)?;
    let start = Instant::now();
    let result = (|| {
        if !portable::request(engine::Command::Enable)?.enabled {
            return Err(io::Error::other("Could not start R2W"));
        }
        while start.elapsed() < Duration::from_secs(12 * 60)
            && unsafe { WaitForSingleObject(stop.as_raw_handle(), 1500) } == WAIT_TIMEOUT
        {
            if !portable::request(engine::Command::Overview)?.enabled {
                return Err(io::Error::other("Engine stopped"));
            }
        }
        Ok(())
    })();
    let _ = portable::request(engine::Command::Stop);
    result
}
