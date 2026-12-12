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
