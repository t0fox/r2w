//! Optional adapter for a user-configured Cloudflare WARP local proxy.
//! Do not enroll, toggle the tunnel, or change global proxy or DNS settings.
use windows_sys::Win32::{
    Foundation::CloseHandle, NetworkManagement::IpHelper::*, System::Threading::*,
};
pub const SOCKS: &str = "socks5h://127.0.0.1:40000";
fn service_path() -> std::path::PathBuf {
    let dir = std::env::var_os("ProgramFiles").unwrap_or_else(|| r"C:\Program Files".into());
    std::path::PathBuf::from(dir).join(r"Cloudflare\Cloudflare WARP\warp-svc.exe")
}
pub fn installed() -> bool {
    service_path().is_file()
}

pub fn available() -> bool {
    if !installed() {
        return false;
    }
    let mut table = vec![0u32; 4096];
    loop {
        let mut size = (table.len() * 4) as u32;
        // GetExtendedTcpTable returns a DWORD count followed by rows aligned
        // to DWORD. Check both lengths before borrowing a typed slice.
        let rc = unsafe {
            GetExtendedTcpTable(
                table.as_mut_ptr().cast(),
                &mut size,
                0,
                2,
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )
        };
        if rc == 122 && size as usize > table.len() * 4 && size <= 1024 * 1024 {
            table.resize((size as usize).div_ceil(4), 0);
            continue;
        }
        let count = table[0] as usize;
        if rc != 0
            || 4 + count * size_of::<MIB_TCPROW_OWNER_PID>() > (size as usize).min(table.len() * 4)
        {
            return false;
        }
        let rows = unsafe {
            std::slice::from_raw_parts(table.as_ptr().add(1).cast::<MIB_TCPROW_OWNER_PID>(), count)
        };
        return rows.iter().any(|r| {
            r.dwLocalAddr.to_ne_bytes() == [127, 0, 0, 1]
                && u16::from_be(r.dwLocalPort as u16) == 40000
                && is_warp(r.dwOwningPid)
        });
    }
}
fn is_warp(pid: u32) -> bool {
    let mut buf = [0u16; 1024];
    let mut n = buf.len() as u32;
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return false;
        }
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut n);
        CloseHandle(h);
        ok != 0
            && String::from_utf16_lossy(&buf[..n as usize])
                .eq_ignore_ascii_case(&service_path().to_string_lossy())
    }
}
