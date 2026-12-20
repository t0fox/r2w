//! Fixed watch-page fallback for refused/failed embeds. Only the new test profile and
//! the one local page with our per-pass nonce are eligible; no external CDP input.
use serde_json::{Value, json};
use std::ptr::{null, null_mut};
use std::{
    fs,
    io::{Read, Write},
    net::{Ipv4Addr, TcpStream},
    path::Path,
    time::Duration,
};
use windows_sys::Win32::Networking::WinHttp::*;
struct Socket(*mut std::ffi::c_void);
impl Drop for Socket {
    fn drop(&mut self) {
        unsafe {
            WinHttpCloseHandle(self.0);
        }
    }
}
fn h(x: *mut std::ffi::c_void) -> Option<Socket> {
    if x.is_null() { None } else { Some(Socket(x)) }
}
fn w(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}
fn target(profile: &Path, url: &str) -> Option<(u16, String)> {
    let port: u16 = fs::read_to_string(profile.join("DevToolsActivePort"))
        .ok()?
        .lines()
        .next()?
        .parse()
        .ok()?;
    let mut conn = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).ok()?;
    conn.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    write!(
        conn,
        "GET /json/list HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    )
    .ok()?;
    let mut bytes = Vec::new();
    let mut buf = [0; 4096];
    while bytes.len() < 65536 {
        let n = conn.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        bytes.extend_from_slice(&buf[..n]);
        let Some(offset) = bytes.windows(4).position(|s| s == b"\r\n\r\n") else {
            continue;
        };
        if let Ok(pages) = serde_json::from_slice::<Vec<Value>>(&bytes[offset + 4..]) {
            let page = pages
                .iter()
                .find(|p| p["type"] == "page" && p["url"] == url)?;
            let id = page["id"].as_str()?;
            if id.len() != 32 || !id.bytes().all(|x| x.is_ascii_hexdigit()) {
                return None;
            }
            return Some((port, format!("/devtools/page/{id}")));
        }
    }
    None
}
fn call(s: &Socket, cmd: Value) -> Option<Value> {
    let mut data = serde_json::to_vec(&cmd).ok()?;
    if unsafe {
        WinHttpWebSocketSend(
            s.0,
            WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE,
            data.as_mut_ptr().cast(),
            data.len() as u32,
        )
    } != 0
    {
        return None;
    }
    data.clear();
    let mut buf = [0; 8192];
    for _ in 0..50 {
        let (mut n, mut kind) = (0, 0);
        if unsafe { WinHttpWebSocketReceive(s.0, buf.as_mut_ptr().cast(), 8192, &mut n, &mut kind) }
            != 0
        {
            return None;
        }
        if kind == WINHTTP_WEB_SOCKET_CLOSE_BUFFER_TYPE {
            return None;
        }
        data.extend_from_slice(&buf[..n as usize]);
        if data.len() > 65536 {
            return None;
        }
        if kind == WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE {
            let msg: Value = serde_json::from_slice(&data).ok()?;
            if msg["id"] == cmd["id"] {
                return Some(msg);
            }
            data.clear();
        }
    }
    None
}
const MEASURE: &str = r#"(()=>{
 if(location.hostname==='consent.youtube.com'||location.hostname==='accounts.google.com')return [4,0,0,0,0,0];
 if(location.origin!=='https://www.youtube.com'||location.pathname!=='/watch'||new URLSearchParams(location.search).get('v')!=='aqz-KE-bpKQ')return [0,0,0,0,0,0];
 const v=document.querySelector('video.html5-main-video');
 if(!v)return [1,0,0,0,0,0];
 v.muted=true;
 if(v.paused)v.play().catch(()=>{});
 const ad=!!document.querySelector('.ad-showing');
 return [ad?3:2,Math.round(v.currentTime*1000)||0,v.readyState,v.videoWidth,Number(v.duration>500&&!v.paused&&!ad),v.error?.code||0];
})()"#;
pub fn run(profile: &Path, url: &str) -> Option<[i64; 6]> {
    let (port, path) = target(profile, url)?;
    let (_s, _c, ws) = unsafe {
        let s = h(WinHttpOpen(
            w("R2W-Field/1.0").as_ptr(),
            WINHTTP_ACCESS_TYPE_NO_PROXY,
            null(),
            null(),
            0,
        ))?;
        WinHttpSetTimeouts(s.0, 1000, 1500, 2000, 3000);
        let c = h(WinHttpConnect(s.0, w("127.0.0.1").as_ptr(), port, 0))?;
        let r = h(WinHttpOpenRequest(
            c.0,
            w("GET").as_ptr(),
            w(&path).as_ptr(),
            null(),
            null(),
            null(),
            0,
        ))?;
        let no = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        if WinHttpSetOption(
            r.0,
            WINHTTP_OPTION_REDIRECT_POLICY,
            (&raw const no).cast(),
            4,
        ) == 0
            || WinHttpSetOption(r.0, WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET, null(), 0) == 0
            || WinHttpSendRequest(r.0, null(), 0, null(), 0, 0, 0) == 0
            || WinHttpReceiveResponse(r.0, null_mut()) == 0
        {
            return None;
        }
        let ws = h(WinHttpWebSocketCompleteUpgrade(r.0, 0))?;
        (s, c, ws)
    };
    let start = std::time::Instant::now();
    let _ = call(
        &ws,
        json!({"id":1,"method":"Page.navigate","params":{"url":"https://www.youtube.com/watch?v=aqz-KE-bpKQ"}}),
    )?;
    let mut result = [10, 0, 0, 0, 0, 0];
    let mut last = None;
    for id in 2..62 {
        std::thread::sleep(Duration::from_millis(500));
        let Some(msg) = call(
            &ws,
            json!({"id":id,"method":"Runtime.evaluate","params":{"expression":MEASURE,"returnByValue":true}}),
        ) else {
            break;
        };
        let Ok(v) = serde_json::from_value::<[i64; 6]>(msg["result"]["result"]["value"].clone())
        else {
            continue;
        };
        if v.iter().any(|&x| !(0..=10_000_000).contains(&x)) || v[0] > 4 {
            continue;
        }
        result[0] = 10 + v[0];
        result[1] = v[5].min(99);
        result[5] = v[2].min(4);
        if v[0] == 4 {
            break;
        }
        if v[0] == 2 && v[2] >= 2 && v[3] > 0 && v[4] == 1 {
            if result[2] == 0 {
                result[2] = start.elapsed().as_millis() as i64
            }
            if let Some(t) = last {
                let delta = v[1] - t;
                if (1..=1800).contains(&delta) {
                    result[3] += delta
                }
            }
            last = Some(v[1]);
        } else if last.take().is_some() {
            result[4] += 1
        }
        if result[3] >= 8500 || start.elapsed() > Duration::from_secs(33) {
            break;
        }
    }
    Some(result)
}
