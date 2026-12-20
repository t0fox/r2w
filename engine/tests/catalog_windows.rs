#![cfg(windows)]

use r2w_engine::{
    Binding, BindingReport, Command, Config, Evidence, Recipe, Snapshot, Storage, Target,
    boxes::{BoxRecord, Fingerprint, SavedPlan, Signal},
    now,
    win::{Disk, Server, request_session},
};
use std::{
    fs, thread,
    time::{Duration, Instant},
};

fn populated(count: usize) -> Config {
    let mut config = Config::default();
    let at = now();
    for index in 0..count {
        let id = format!("box-{index:08x}");
        let plan_id = format!("{index:032x}");
        let network = "ethernet".to_owned();
        config.catalog.boxes.push(BoxRecord {
            id: id.clone(),
            network: network.clone(),
            interface: 7,
            backend: 1,
            created: at,
            updated: at,
            fingerprint: Fingerprint {
                method: 2,
                signals: (0..8)
                    .map(|n| Signal {
                        kind: "rst".into(),
                        ttl: 30 + n,
                        ipid: index as u16,
                        seen: 1,
                        ..Default::default()
                    })
                    .collect(),
            },
            plans: vec![SavedPlan {
                id: plan_id.clone(),
                recipe: Recipe::Middle,
                shape: 1,
                added: at,
                successes: 2,
                estimated: false,
            }],
        });
        config.catalog.rows.push(Binding {
            target: Target {
                network,
                interface: 7,
                backend: 1,
                endpoint: "192.0.2.1:443".parse().unwrap(),
                host: format!("node-{index}.example.org"),
                transport: 6,
                shape: 1,
                profile: 1,
                prefix: false,
            },
            recipe: Recipe::Middle,
            evidence: Evidence::Protocol,
            at,
            ms: 1,
            report: BindingReport {
                box_id: id,
                plan_id,
                first: at,
                confirmations: 2,
                ..Default::default()
            },
        });
    }
    config
}

#[test]
fn rollback_ignores_domain_marker_and_service_resaves_only_once() {
    let dir = std::env::temp_dir().join(format!("r2w-domain-{}-{}", std::process::id(), now()));
    fs::create_dir(&dir).unwrap();
    let disk = Disk(dir.join("state.json"));
    let mut config = populated(2);
    config.exclusions = r2w_engine::Exclusions::parse("node-0.example.org".into()).unwrap();
    disk.store(&config).unwrap();
    let original = fs::read(&disk.0).unwrap();
    let (restored, _, cleaned) = disk.load_for_service().unwrap();
    assert!(cleaned);
    assert_eq!(restored.catalog.rows.len(), 1);
    assert_eq!(restored.catalog.rows[0].target.host, "node-1.example.org");
    assert_eq!(fs::read(&disk.0).unwrap(), original);
    disk.store(&restored).unwrap();
    assert!(!disk.load_for_service().unwrap().2);
    fs::remove_dir_all(dir).unwrap();
}

// Перенос plan_alias_migration_keeps_binding_context_and_retries_atomic_save
// из r2o-controller 8c91218. В Windows программа определяется рецептом.
#[test]
fn disk_folds_only_nonconflicting_plans_and_retries_atomic_save() {
    let mut config = populated(1);
    let owner = &mut config.catalog.boxes[0];
    let template = owner.plans.pop().unwrap();
    let mut row = config.catalog.rows.pop().unwrap();
    row.report.recheck_since = Some(now());
    for (n, host, port, profile, recipe, wins) in [
        (1, "one.test", 443, 1, Recipe::Middle, 2),
        (2, "two.test", 8443, 2, Recipe::Middle, 3),
        (3, "three.test", 443, 1, Recipe::Header, 1),
        (4, "one.test", 443, 2, Recipe::Middle, 1),
    ] {
        let id = n.to_string().repeat(32);
        owner.plans.push(SavedPlan {
            id: id.clone(),
            added: template.added - n,
            recipe,
            successes: wins,
            estimated: n == 2,
            ..template.clone()
        });
        row.recipe = recipe;
        row.report.plan_id = id;
        row.report.confirmations = wins;
        row.target.host = host.into();
        row.target.profile = profile;
        row.target.endpoint.set_port(port);
        config.catalog.rows.push(row.clone());
    }

    let path = std::env::temp_dir().join(format!("r2w-alias-{}-{}", std::process::id(), now()));
    fs::create_dir(&path).unwrap();
    let disk = Disk(path.join("state.json"));
    disk.store(&config).unwrap();
    let original = fs::read(&disk.0).unwrap();
    let (restored, folded) = disk.load_with_migration().unwrap();
    assert_eq!(folded, 1);
    assert_eq!(restored.catalog.boxes[0].plans.len(), 3);
    assert_eq!(fs::read(&disk.0).unwrap(), original);
    let plans = &mut config.catalog.boxes[0].plans;
    plans.remove(1);
    plans[0].added = template.added - 2;
    plans[0].successes = 5;
    plans[0].estimated = true;
    config.catalog.rows[1]
        .report
        .plan_id
        .clone_from(&plans[0].id);
    assert_eq!(
        serde_json::to_value(&restored).unwrap(),
        serde_json::to_value(&config).unwrap()
    );

    // Удерживаем прежний файл без разрешения на замену. Ошибка должна
    // оставить его целым, а повторная запись не должна удваивать счётчики.
    use std::os::windows::fs::OpenOptionsExt;
    let lock = fs::OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(&disk.0)
        .unwrap();
    assert!(disk.store(&restored).is_err());
    drop(lock);
    assert_eq!(fs::read(&disk.0).unwrap(), original);
    assert_eq!(fs::read_dir(&path).unwrap().count(), 1);
    disk.store(&disk.load().unwrap()).unwrap();
    assert_eq!(
        fs::read(&disk.0).unwrap(),
        serde_json::to_vec(&config).unwrap()
    );
    let (again, folded) = disk.load_with_migration().unwrap();
    assert_eq!(folded, 0);
    assert_eq!(
        serde_json::to_vec(&again).unwrap(),
        serde_json::to_vec(&config).unwrap()
    );
    fs::remove_file(disk.0).unwrap();
    fs::remove_dir(path).unwrap();
}

#[test]
fn disk_keeps_large_catalog_and_rejects_an_oversized_file() {
    let config = populated(2048);
    let path = std::env::temp_dir().join(format!("r2w-catalog-{}-{}", std::process::id(), now()));
    fs::create_dir(&path).unwrap();
    let disk = Disk(path.join("state.json"));
    disk.store(&config).unwrap();
    let size = fs::metadata(&disk.0).unwrap().len();
    assert!(size > 2 * 1024 * 1024);
    let start = Instant::now();
    let restored = disk.load().unwrap();
    println!("Чтение {size} байт за {:?}", start.elapsed());
    assert!(serde_json::to_vec(&config).unwrap() == serde_json::to_vec(&restored).unwrap());
    // Избыточный хвост не должен превращать превышение лимита
    // в корректный каталог после обрезки входного файла.
    let f = fs::OpenOptions::new().write(true).open(&disk.0).unwrap();
    f.set_len(64 * 1024 * 1024 + 1).unwrap();
    drop(f);
    assert_eq!(
        disk.load().err().unwrap().kind(),
        std::io::ErrorKind::InvalidData
    );
    fs::remove_file(disk.0).unwrap();
    fs::remove_dir(path).unwrap();
}

#[test]
fn named_pipe_transfers_large_catalog_then_a_small_status() {
    let config = populated(4096);
    let large = Snapshot {
        catalog: config.catalog.rows,
        boxes: config.catalog.boxes,
        ..Default::default()
    };
    let pid = std::process::id();
    let mut server = Server::session(pid).unwrap();
    for snapshot in [&large, &Snapshot::default(), &large] {
        let bytes = serde_json::to_vec(snapshot).unwrap();
        if !snapshot.catalog.is_empty() {
            assert!(bytes.len() > 4 * 1024 * 1024);
        }
        let start = Instant::now();
        let client = thread::spawn(move || request_session(pid, Command::Status));
        while !client.is_finished() {
            server
                .poll(|cmd| {
                    assert!(matches!(cmd, Command::Status));
                    snapshot.clone()
                })
                .unwrap();
            thread::sleep(Duration::from_millis(1));
        }
        let result = client.join().unwrap().unwrap();
        println!("Передача {} байт за {:?}", bytes.len(), start.elapsed());
        assert!(serde_json::to_vec(&result).unwrap() == bytes);
    }
}

// Изолированный стенд создаётся tests/smoke.ps1 перед установкой.
// Выбираем адрес только из результатов уже выполненной проверки.
#[test]
#[ignore = "Только для одноразовой Windows CI после сетевого прогона"]
fn installed_service_exclusions() {
    use r2w_engine::{ExclusionEdit, Ipc, win::Local};
    assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
    let file = std::path::PathBuf::from(std::env::var_os("R2W_TEST_STATE").unwrap());
    let disk = Disk(file);
    let status = Local.request(Command::Status).unwrap();
    assert!(status.enabled && status.desired && status.error.is_empty());
    assert_eq!(status.exclusions.as_ref().unwrap().text(), "");
    let ip = status
        .catalog
        .first()
        .expect("Нет контрольной привязки")
        .target
        .endpoint
        .ip();
    let removed = status
        .catalog
        .iter()
        .filter(|b| b.target.endpoint.ip() == ip)
        .count();
    let other: Vec<_> = status
        .catalog
        .iter()
        .filter(|b| b.target.endpoint.ip() != ip)
        .collect();
    let update = |edit| Local.request(Command::Exclusions(edit)).unwrap();
    let replace = |previous: &str, list: &str| ExclusionEdit::Replace {
        previous: previous.into(),
        list: list.into(),
    };
    let rejected = update(replace("", "192.0.2.3/40"));
    assert!(!rejected.exclusion_error.is_empty());
    assert_eq!(rejected.network_epoch, status.network_epoch);
    let applied = update(ExclusionEdit::Add(ip));
    assert!(applied.enabled && applied.error.is_empty() && applied.exclusion_error.is_empty());
    assert_ne!(applied.network_epoch, status.network_epoch);
    assert!(applied.catalog.iter().all(|b| b.target.endpoint.ip() != ip));
    assert!(
        applied
            .experience
            .iter()
            .all(|r| r.target.endpoint.ip() != ip)
    );
    for b in &other {
        assert!(
            applied
                .catalog
                .iter()
                .any(|r| r.target == b.target && r.report.plan_id == b.report.plan_id)
        );
    }
    let previous = applied.exclusions.as_ref().unwrap().text();
    let stored = disk.load().unwrap();
    assert!(stored.enabled && stored.exclusions.contains(ip));
    assert!(
        stored
            .catalog
            .rows
            .iter()
            .all(|b| b.target.endpoint.ip() != ip)
    );
    let stale = update(replace("", ""));
    assert!(!stale.exclusion_error.is_empty());
    assert_eq!(stale.network_epoch, applied.network_epoch);
    let cleared = update(replace(previous, ""));
    assert!(cleared.enabled && cleared.error.is_empty() && cleared.exclusion_error.is_empty());
    assert_eq!(cleared.exclusions.unwrap().text(), "");
    assert_eq!(disk.load().unwrap().exclusions.text(), "");
    assert_ne!(applied.network_epoch, cleared.network_epoch);
    // Проверяем тот же локальный канал, что и редактор в панели.
    assert_eq!(cleared.geneva.as_deref(), Some(""));
    let geneva = |previous: &str, text: &str| {
        Local
            .request(Command::Geneva {
                previous: previous.into(),
                text: text.into(),
            })
            .unwrap()
    };
    let invalid = geneva("", "example.org bad-rule");
    assert!(!invalid.geneva_error.is_empty());
    assert_eq!(invalid.network_epoch, cleared.network_epoch);
    let valid = geneva("", "example.org [TCP:flags:PA]-fragment{tcp:32:True}-|");
    assert!(valid.enabled && valid.error.is_empty() && valid.geneva_error.is_empty());
    let saved = valid.geneva.unwrap();
    assert!(saved.starts_with("example.org "));
    assert_eq!(disk.load().unwrap().geneva.text(), saved);
    assert_ne!(valid.network_epoch, cleared.network_epoch);
    assert!(Local.request(Command::Monitor).unwrap().geneva.is_none());
    let stale = geneva("", "");
    assert!(!stale.geneva_error.is_empty());
    assert_eq!(stale.network_epoch, valid.network_epoch);
    assert_eq!(stale.geneva.as_deref(), Some(saved.as_str()));
    let empty = geneva(&saved, "");
    assert!(empty.enabled && empty.error.is_empty() && empty.geneva_error.is_empty());
    assert_ne!(empty.network_epoch, valid.network_epoch);
    assert!(disk.load().unwrap().geneva.blank());
    println!("Geneva через IPC службы, запись, чтение, отказ при ошибке и конфликте, очистка");
    println!(
        "Исключения с драйвером, удалено {removed}, сохранено {}, отклонены две неверные правки",
        other.len()
    );
}
