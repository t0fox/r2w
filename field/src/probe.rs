use super::win::*;
use super::*;
use std::{
    io::{Read, Write},
    net::TcpListener,
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::{Duration, Instant},
};
fn http(url: &str, family: &str) -> Vec<i64> {
    let exe = PathBuf::from(std::env::var_os("SystemRoot").unwrap_or("C:\\Windows".into()))
        .join("System32/curl.exe");
    let res=Command::new(exe).creation_flags(0x08000000).args(["-q",family,"--http1.1","--noproxy","*","--silent","--connect-timeout","5","--max-time","9","--max-filesize","4194304","--output","NUL","--write-out","%{http_code} %{time_namelookup} %{time_connect} %{time_appconnect} %{time_starttransfer} %{size_download}","--url",url]).output();
    let mut v = vec![-1; 7];
    if let Ok(o) = res {
        v[0] = o.status.code().unwrap_or(-1) as i64;
        for (i, n) in String::from_utf8_lossy(&o.stdout)
            .split_whitespace()
            .take(6)
            .enumerate()
        {
            if let Ok(z) = n.parse::<f64>() {
                v[i + 1] = (z * if (1..=4).contains(&i) { 1000. } else { 1. }).round() as i64
            }
        }
    }
    v
}
pub fn browser(root: &Path) -> io::Result<[i64; 8]> {
    let path = ["ProgramFiles(x86)", "ProgramFiles"]
        .into_iter()
        .filter_map(std::env::var_os)
        .map(|p| PathBuf::from(p).join("Microsoft/Edge/Application/msedge.exe"))
        .find(|p| p.is_file())
        .ok_or_else(|| io::Error::other("Edge не найден"))?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let token = random_id()?;
    let addr = listener.local_addr()?;
    let html = include_str!("check.html").replace("__TOKEN__", &token);
    let profile = root.join(format!("browser-{token}"));
    std::fs::create_dir(&profile)?;
    let mut cmd = Command::new(path);
    cmd.arg(format!("--user-data-dir={}", profile.display()))
        .args([
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-sync",
            "--remote-debugging-address=127.0.0.1",
            "--remote-debugging-port=0",
            "--disable-extensions",
            "--window-size=850,750",
        ])
        .arg(format!("--app=http://{addr}/{token}"));
    let mut app = ChildJob::start(cmd)?;
    let mut result = [-1; 8];
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(38) && app.alive() {
        let Ok((mut s, _)) = listener.accept() else {
            thread::sleep(Duration::from_millis(75));
            continue;
        };
        s.set_read_timeout(Some(Duration::from_millis(300)))?;
        s.set_write_timeout(Some(Duration::from_millis(400)))?;
        let mut block = [0; 4096];
        let Ok(n) = s.read(&mut block) else { continue };
        let req = String::from_utf8_lossy(&block[..n]);
        if !req
            .lines()
            .any(|l| l.eq_ignore_ascii_case(&format!("host: {addr}")))
        {
            continue;
        }
        if req.starts_with(&format!("GET /{token} HTTP/1.")) {
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nReferrer-Policy: strict-origin-when-cross-origin\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                html.len(),
                html
            );
        } else if let Some(fields) = req
            .strip_prefix(&format!("POST /{token}/"))
            .and_then(|line| line.split_once(' '))
            .and_then(|(v, _)| parse_result(v))
        {
            result = fields;
            let _ = s.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n");
            if (result[0] >= 2 || start.elapsed() > Duration::from_secs(18))
                && (result[5] >= 8500 || result[3] > 0)
            {
                break;
            }
        } else {
            let _ = s.write_all(
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
        }
    }
    if result[5] < 8000 && app.alive() {
        println!(
            "Встроенный плеер не подтвердил видео (код {}). Проверяю обычную страницу.",
            result[3]
        );
        let dir = profile.clone();
        let url = format!("http://{addr}/{token}");
        let (tx, rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let _ = tx.send(watch::run(&dir, &url));
        });
        if let Ok(Some(report)) = rx.recv_timeout(Duration::from_secs(42)) {
            result[2..].copy_from_slice(&report);
        }
    }
    drop(app);
    thread::sleep(Duration::from_millis(450));
    let _ = std::fs::remove_dir_all(profile);
    Ok(result)
}
pub fn measure(root: &Path) -> Vec<i64> {
    let jobs = [
        ("https://www.microsoft.com/robots.txt", "-4"),
        ("https://discord.com/api/v10/gateway", "-4"),
        ("https://discord.com/api/v10/gateway", "-6"),
        ("https://www.youtube.com/", "-4"),
        ("https://www.youtube.com/", "-6"),
    ]
    .map(|(url, family)| thread::spawn(move || http(url, family)));
    let mut v = browser(root)
        .unwrap_or_else(|e| {
            println!("Проверка Edge недоступна: {e}");
            [-1; 8]
        })
        .to_vec();
    for job in jobs {
        v.extend(job.join().unwrap_or(vec![-1; 7]))
    }
    println!(
        "Discord API (v4/v6)  {} / {}   ·   Gateway Hello  {}   ·   видео  {:.1} с   ·   код плеера  {}",
        v[16],
        v[23],
        if v[0] == 2 { "да" } else { "нет" },
        v[5].max(0) as f32 / 1000.,
        v[3]
    );
    v
}
