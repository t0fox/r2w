// Этот модуль добавляется к portable.rs только во временной копии стенда.
// Движок подключается к настоящему IPC, обработка трафика остаётся выключенной.
pub fn fixture(mode: &str) -> io::Result<()> {
    if mode == "stop" {
        use engine::ExclusionEdit;
        let proxy = engine::ProxyDomains::parse("own", "second.example").unwrap();
        let workers = engine::Workers::parse("first.example").unwrap();
        let reply = idle(Command::TelegramRoutes(workers.clone(), proxy.clone()))?;
        assert_eq!(reply.telegram_workers, workers);
        assert_eq!(reply.telegram_proxy, proxy);
        assert_eq!(disk()?.load()?.telegram_proxy, proxy);
        let ip = "192.0.2.7".parse().unwrap();
        let reply = idle(Command::Exclusions(ExclusionEdit::Add(ip)))?;
        assert!(reply.exclusions.unwrap().contains(ip));
        assert!(disk()?.load()?.exclusions.contains(ip));
        assert!(idle(Command::Overview)?.exclusions.is_none());
        assert!(idle(Command::Clear)?.exclusions.unwrap().contains(ip));
    }
    let rt = Runtime::unpack(&disk()?.load()?)?;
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
        if mode == "stop" {
            use engine::ExclusionEdit;
            assert_eq!(snapshot.telegram_proxy.mode(), "own");
            assert_eq!(snapshot.telegram_workers.hosts(), ["first.example"]);
            let proxy = engine::ProxyDomains::parse("public", "second.example").unwrap();
            let workers = engine::Workers::parse("other.example").unwrap();
            let reply = session.request(Command::TelegramRoutes(workers.clone(), proxy.clone()))?;
            assert_eq!(reply.telegram_proxy, proxy);
            assert_eq!(reply.telegram_workers, workers);
            let stored = disk()?.load()?;
            assert_eq!(stored.telegram_proxy, proxy);
            assert_eq!(stored.telegram_workers, workers);
            assert!(!stored.telegram_cf);
            let previous = snapshot.exclusions.unwrap().text().to_owned();
            assert_eq!(previous, "192.0.2.7\n");
            let replace = |previous: &str, list: &str| {
                Command::Exclusions(ExclusionEdit::Replace {
                    previous: previous.into(),
                    list: list.into(),
                })
            };
            let large = format!("2001:db8::1/64 #{}", "я".repeat(32_755));
            let reply = session.request(replace(&previous, &large))?;
            assert!(reply.exclusion_error.is_empty());
            assert_eq!(disk()?.load()?.exclusions.text(), large);
            assert!(session.request(Command::Monitor)?.exclusions.is_none());
            let monitor = session.request(Command::TelegramMonitor)?;
            assert!(monitor.exclusions.is_none() && monitor.catalog.is_empty());
            assert!(monitor.path_checks.is_empty() && monitor.log.is_empty());
            assert_eq!(disk()?.load()?.exclusions.text(), large);
            assert!(
                !session
                    .request(replace(&previous, ""))?
                    .exclusion_error
                    .is_empty()
            );
            assert!(
                !session
                    .request(replace(&large, "bad"))?
                    .exclusion_error
                    .is_empty()
            );
            assert_eq!(disk()?.load()?.exclusions.text(), large);
            let near_limit = format!("#{}", "\t".repeat(65535));
            let reply = session.request(replace(&large, &near_limit))?;
            assert!(reply.exclusion_error.is_empty());
            let reply = session.request(replace(&near_limit, "demo.example # Test"))?;
            assert!(reply.exclusion_error.is_empty());
            assert!(disk()?.load()?.exclusions.contains_host("sub.demo.example"));
            let reply = session.request(replace("demo.example # Test", ""))?;
            assert!(reply.exclusion_error.is_empty());
            assert_eq!(disk()?.load()?.exclusions.text(), "");
        }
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
