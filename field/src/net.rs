use super::*;
use std::{
    ffi::c_void,
    io,
    ptr::{null, null_mut},
    time::{Duration, Instant},
};
use windows_sys::Win32::Networking::WinHttp::*;
const SITE: &str = "r2w-field-lab-t0fox.generousgleam8.chatgpt.site";
const GIT: &str = "raw.githubusercontent.com";
struct H(*mut c_void);
impl Drop for H {
    fn drop(&mut self) {
        unsafe {
            WinHttpCloseHandle(self.0);
        }
    }
}
fn handle(p: *mut c_void) -> io::Result<H> {
    if p.is_null() {
        Err(io::Error::last_os_error())
    } else {
        Ok(H(p))
    }
}
fn check(i: i32) -> io::Result<()> {
    if i == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}
// The bearer is sent only to our single receiver. Redirects are disabled even on GitHub.
fn request(host: &str, path: &str, body: Option<&[u8]>, limit: usize) -> io::Result<Vec<u8>> {
    let start = Instant::now();
    let method = wide(if body.is_some() { "POST" } else { "GET" });
    let data = body.unwrap_or_default();
    let hdr = wide(if host == SITE {
        concat!(
            "Content-Type: application/json\r\nX-Field-Key: ",
            env!("FIELD_WRITE_KEY"),
            "\r\n"
        )
    } else {
        "Accept: application/octet-stream\r\n"
    });
    unsafe {
        let s = handle(WinHttpOpen(
            wide("R2W-Field/1.0").as_ptr(),
            WINHTTP_ACCESS_TYPE_NO_PROXY,
            null(),
            null(),
            0,
        ))?;
        check(WinHttpSetTimeouts(s.0, 5000, 6000, 7000, 10000))?;
        let c = handle(WinHttpConnect(s.0, wide(host).as_ptr(), 443, 0))?;
        let r = handle(WinHttpOpenRequest(
            c.0,
            method.as_ptr(),
            wide(path).as_ptr(),
            null(),
            null(),
            null(),
            WINHTTP_FLAG_SECURE,
        ))?;
        let redirects = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        check(WinHttpSetOption(
            r.0,
            WINHTTP_OPTION_REDIRECT_POLICY,
            (&raw const redirects).cast(),
            4,
        ))?;
        check(WinHttpSendRequest(
            r.0,
            hdr.as_ptr(),
            (hdr.len() - 1) as u32,
            if data.is_empty() {
                null()
            } else {
                data.as_ptr().cast()
            },
            data.len() as u32,
            data.len() as u32,
            0,
        ))?;
        check(WinHttpReceiveResponse(r.0, null_mut()))?;
        let mut status = 0u32;
        let mut size = 4;
        check(WinHttpQueryHeaders(
            r.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            null(),
            (&raw mut status).cast(),
            &mut size,
            null_mut(),
        ))?;
        if status != 200 {
            return Err(io::Error::other(format!("HTTP {status}")));
        }
        let mut buf = [0u8; 32768];
        let mut bytes = Vec::new();
        loop {
            let mut n = 0;
            check(WinHttpReadData(
                r.0,
                buf.as_mut_ptr().cast(),
                buf.len() as u32,
                &mut n,
            ))?;
            if n == 0 {
                break;
            }
            if bytes.len() + n as usize > limit || start.elapsed() > Duration::from_secs(90) {
                return Err(io::Error::other("Превышен лимит загрузки"));
            }
            bytes.extend_from_slice(&buf[..n as usize]);
        }
        Ok(bytes)
    }
}
pub fn send(body: &[u8]) -> io::Result<()> {
    if request(SITE, "/v1/result", Some(body), 256)? != br#"{"ok":true}"# {
        return Err(io::Error::other("Нет подтверждения приёмника"));
    }
    Ok(())
}
pub fn available() -> io::Result<Option<(String, String)>> {
    let m: String = serde_json::from_slice(&request(SITE, "/v1/build", None, 160)?)?;
    parse(&m)
}
pub fn obtain(commit: &str, digest: &str) -> io::Result<Vec<u8>> {
    let allow = request(
        GIT,
        "/t0fox/r2w/refs/heads/experimental/friend-builds/SHA256SUMS",
        None,
        160,
    )?;
    if allow != format!("{digest}  R2W.exe\n").as_bytes() {
        return Err(io::Error::other("Ожидается подтверждение сборки на GitHub"));
    }
    let data = request(
        GIT,
        &format!("/t0fox/r2w/{commit}/R2W.exe"),
        None,
        40 * 1024 * 1024,
    )?;
    validate(&data, digest)?;
    Ok(data)
}
