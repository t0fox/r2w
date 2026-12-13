// Этот модуль добавляется к portable.rs только во временной копии стенда.
// Движок подключается к настоящему IPC, обработка трафика остаётся выключенной.
pub fn fixture(mode: &str) -> io::Result<()> {
    let rt = Runtime::unpack(&Config::default())?;
    let child = std::process::Command::new(rt.path.join("R2W-Engine.exe"))
        .current_dir(&rt.path)
        .arg("--session")
        .arg(std::process::id().to_string())
        .spawn()?;
    let pid = child.id();
    let mut session = Session {
        child: child.into(),
        pid,
        rt,
        revision: String::new(),
        stop_acknowledged: false,
    };
    if mode != "bootstrap" {
        let snapshot = session.request(Command::Status)?;
        session.request(Command::TelegramCf(false))?;
        assert!(!disk()?.load()?.telegram_cf);
        assert!(!snapshot.enabled);
        assert!(!session.rt.path.join("state.json").exists());
    }
    fs::write(
        "ready.tmp",
        serde_json::to_vec(&(
            session.rt.path.clone(),
            pid,
            session.rt.guard.as_ref().unwrap().helper_pid(),
        ))?,
    )?;
    fs::rename("ready.tmp", "ready.json")?;
    for _ in 0..400 {
        if Path::new("finish").is_file() {
            if mode == "stop" {
                session.request(Command::Stop)?;
            }
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    Err(io::Error::other("Истёк срок ожидания теста"))
}
