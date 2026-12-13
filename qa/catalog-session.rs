// Проверка отдельной переносной сессии без запуска обработки трафика.
use r2w_engine::{
    Command, Config, Snapshot, Storage,
    domain_state::{DomainObservation, GroupKey},
    win::{Disk, request_session},
};
use std::{env, fs, os::windows::process::CommandExt, process};
#[test]
fn transfer_and_restart() {
    let dir = std::path::PathBuf::from(env::var_os("QA_CATALOG_DIR").unwrap());
    let file = Disk(dir.join("state.json"));
    let original = fs::read(&file.0).unwrap();
    let mut baseline: Config = serde_json::from_slice(&original).unwrap();
    assert_eq!(baseline.catalog.boxes.len(), 1);
    assert_eq!(baseline.catalog.boxes[0].plans.len(), 14);
    // Источником групп служит история наблюдений. Упрощённые снимки
    // содержат только счётчики, полное состояние сохраняет панель.
    let first = &baseline.catalog.rows[0];
    let key = GroupKey::from_target(&first.target).unwrap();
    let plan = first.report.plan_id.clone();
    assert!(
        baseline
            .catalog
            .domain_state
            .learn(DomainObservation {
                name: first.target.host.clone(),
                key: key.clone(),
                plan_id: plan.clone(),
                evidence: 1,
                source: 3,
                verified_by: 2,
                at: first.at as i64,
                last_success: first.at as i64,
                ..Default::default()
            })
            .unwrap()
    );
    file.store(&baseline).unwrap();
    let original = fs::read(&file.0).unwrap();
    let expected: u64 = baseline.catalog.boxes[0]
        .plans
        .iter()
        .map(|plan| plan.successes as u64)
        .sum();
    for cycle in 1..=2 {
        let (status, overview, monitor, elapsed) = read_session(&dir);
        for brief in [overview, monitor] {
            assert!(brief.domain_state.empty());
            assert!(brief.catalog.is_empty());
            assert_eq!(brief.stats.domain_groups, 1);
            assert_eq!(brief.stats.domain_observations, 1);
        }
        assert_eq!(status.domain_state, baseline.catalog.domain_state);
        assert_eq!(
            status
                .domain_state
                .match_domain("media.example0.org", &key)
                .unwrap()
                .plan_id,
            plan
        );
        assert_eq!(status.catalog.len(), 683);
        assert_eq!(status.boxes.len(), 1);
        assert_eq!(status.boxes[0].plans.len(), 6);
        for (old, new) in baseline.catalog.rows.iter().zip(&status.catalog) {
            assert_eq!(old.target, new.target);
            assert_eq!(old.recipe, new.recipe);
            assert_eq!(old.evidence, new.evidence);
            assert_eq!(old.report.confirmations, new.report.confirmations);
            assert_eq!(old.report.recheck_since, new.report.recheck_since);
            let plan = status.boxes[0]
                .plans
                .iter()
                .find(|p| p.id == new.report.plan_id)
                .unwrap();
            assert_eq!(new.recipe, plan.recipe);
        }
        assert_eq!(status.experience.len(), 28);
        let mut matched = 0;
        for previous in &baseline.catalog.experience {
            let current = status
                .experience
                .iter()
                .find(|r| r.target == previous.target && r.recipe == previous.recipe)
                .unwrap();
            let binding = status
                .catalog
                .iter()
                .find(|r| r.target == previous.target)
                .unwrap();
            assert_eq!(previous.successes, current.successes);
            assert_eq!(previous.plan_successes, current.plan_successes);
            assert_eq!(previous.success_at, current.success_at);
            if previous.owner.is_none() || previous.recipe != binding.recipe {
                assert_eq!(current.owner, previous.owner);
            } else {
                let owner = current.owner.as_ref().unwrap();
                assert_eq!(owner.box_id, binding.report.box_id);
                assert_eq!(
                    owner.plan_id, binding.report.plan_id,
                    "{}",
                    current.target.host
                );
                let prior = &previous.owner.as_ref().unwrap().plan_id;
                if prior != &owner.plan_id {
                    assert_eq!(&current.merged_from, prior);
                } else {
                    assert_eq!(current.merged_from, previous.merged_from);
                }
                matched += 1;
            }
        }
        assert_eq!(matched, 26);
        let wins: u64 = status.boxes[0]
            .plans
            .iter()
            .map(|p| p.successes as u64)
            .sum();
        let checks = status
            .catalog
            .iter()
            .filter(|b| b.report.recheck_since.is_some())
            .count();
        assert_eq!(expected, wins);
        assert_eq!(wins, 2726);
        assert_eq!(checks, 25);
        assert_eq!(
            fs::read(&file.0).unwrap(),
            if cycle == 1 {
                original.clone()
            } else {
                serde_json::to_vec(&baseline).unwrap()
            }
        );
        fs::write(
            dir.join(format!("snapshot-{cycle}.json")),
            serde_json::to_vec(&status).unwrap(),
        )
        .unwrap();
        println!(
            "Цикл {cycle}, запуск и получение снимка {elapsed} мкс, целей {}, планов {}, успехов {wins}, перепроверок {checks}",
            status.catalog.len(),
            status.boxes[0].plans.len()
        );
        baseline.catalog.domain_state = status.domain_state;
        baseline.catalog.experience = status.experience;
        baseline.catalog.rows = status.catalog;
        baseline.catalog.boxes = status.boxes;
        file.store(&baseline).unwrap();
    }
    for ipv6 in [false, true] {
        verify_owners(&dir, ipv6);
    }
}

fn read_session(dir: &std::path::Path) -> (Snapshot, Snapshot, Snapshot, u128) {
    let start = std::time::Instant::now();
    let mut p = process::Command::new(dir.join("R2W-Engine.exe"))
        .current_dir(dir)
        .args(["--session", &process::id().to_string()])
        .creation_flags(0x08000000)
        .spawn()
        .unwrap();
    let status = request_session(p.id(), Command::Status);
    let elapsed = start.elapsed().as_micros();
    let overview = request_session(p.id(), Command::Overview);
    let monitor = request_session(p.id(), Command::Monitor);
    let telegram = request_session(p.id(), Command::TelegramMonitor);
    let closing = request_session(p.id(), Command::Stop);
    for _ in 0..100 {
        if p.try_wait().unwrap().is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    if p.try_wait().unwrap().is_none() {
        p.kill().unwrap();
        p.wait().unwrap();
        panic!("Дочерний процесс проверки не завершился за пять секунд");
    }
    let status = status.unwrap();
    let closing = closing.unwrap();

    assert!(p.wait().unwrap().success());
    assert!(status.running && !status.desired && !status.enabled && !closing.running);
    assert!(status.error.is_empty(), "{}", status.error);
    let overview = overview.unwrap();
    let monitor = monitor.unwrap();
    let telegram = telegram.unwrap();
    let bytes = |s: &Snapshot| serde_json::to_vec(s).unwrap().len() + 1;
    for partial in [&overview, &monitor, &telegram] {
        assert_eq!(partial.catalog_revision, status.catalog_revision);
        assert_eq!(partial.network, status.network);
        assert_eq!(partial.network_epoch, status.network_epoch);
        assert!(partial.catalog.is_empty() && partial.boxes.is_empty());
        assert!(partial.experience.is_empty() && partial.domain_state.empty());
        assert!(partial.exclusions.is_none());
    }
    if status.catalog.len() == 683 {
        println!(
            "Байты IPC, Status {}, Overview {}, Monitor {}, TelegramMonitor {}",
            bytes(&status),
            bytes(&overview),
            bytes(&monitor),
            bytes(&telegram)
        );
    }
    (status, overview, monitor, elapsed)
}

mod common {
    include!("common/mod.rs");
}

fn verify_owners(dir: &std::path::Path, ipv6: bool) {
    use r2w_engine::{Engine, PacketIo, boxes::GENERIC};
    struct Sink;
    impl PacketIo for Sink {
        fn send(&mut self, _: &[u8]) -> std::io::Result<()> {
            Ok(())
        }
    }

    // Два адреса без отличительных признаков, два совместимых наблюдения
    // и один независимый ответ. Все пакеты остаются внутри теста.
    let mut engine = Engine::default();
    engine.reset("A".into());
    let mut reply = [0; 47];
    reply[..11].copy_from_slice(&[22, 3, 3, 0, 42, 2, 0, 0, 38, 3, 3]);
    let mut owners = Vec::new();
    for (i, ttl) in [None, None, Some(60), Some(61), Some(48)]
        .into_iter()
        .enumerate()
    {
        let mut hello = include_bytes!("fixtures/client.bin").to_vec();
        let sni = r2o_core::tls::complete_sni(&hello).unwrap();
        hello[sni.start] = b'a' + i as u8;
        let packet = |out, data: &[u8]| {
            let mut p = common::frame(ipv6, out, 443, false, data);
            p[match (ipv6, out) {
                (true, true) => 39,
                (true, false) => 23,
                (false, true) => 19,
                (false, false) => 15,
            }] = 10 + i as u8;
            p
        };
        let request = packet(true, &hello);
        if let Some(ttl) = ttl {
            let mut reset = packet(false, &[]);
            reset[if ipv6 { 7 } else { 8 }] = ttl;
            reset[if ipv6 { 53 } else { 33 }] = 4;
            engine.process(&request, true, 1, &mut Sink);
            engine.process(&reset, false, 1, &mut Sink);
            assert_eq!(engine.config.catalog.rows.len(), i);
        }
        engine.process(&request, true, 1, &mut Sink);
        engine.process(&packet(false, &reply), false, 1, &mut Sink);
        let catalog = &engine.config.catalog;
        assert_eq!(catalog.rows.len(), i + 1);
        let row = &catalog.rows[0];
        let id = row.report.box_id.clone();
        assert_eq!(id == GENERIC, ttl.is_none());
        assert_eq!(row.report.confirmations, 1);
        owners.push(id);
    }
    assert_eq!(owners[0], owners[1]);
    assert_eq!(owners[2], owners[3]);
    assert_ne!(owners[2], owners[4]);
    assert_eq!(engine.config.catalog.boxes.len(), 3);
    let family = if ipv6 { 6 } else { 4 };
    Disk(dir.join("state.json")).store(&engine.config).unwrap();
    let (status, _, _, _) = read_session(dir);
    assert_eq!(status.catalog.len(), 5);
    assert_eq!(status.boxes.len(), 3);
    assert_eq!(status.experience.len(), 5);
    for expected in &engine.config.catalog.rows {
        let entry = status
            .experience
            .iter()
            .find(|e| e.target == expected.target && e.recipe == expected.recipe)
            .unwrap();
        let owner = entry.owner.as_ref().unwrap();
        assert_eq!(owner.box_id, expected.report.box_id);
        assert_eq!(owner.plan_id, expected.report.plan_id);
        assert_eq!(entry.plan_successes, 1);
        let restored = status
            .catalog
            .iter()
            .find(|r| r.target == expected.target)
            .unwrap();
        assert_eq!(restored.report.box_id, expected.report.box_id);
        assert_eq!(restored.report.plan_id, expected.report.plan_id);
        assert_eq!(restored.report.confirmations, expected.report.confirmations);
        assert_eq!(restored.report.signal, expected.report.signal);
        assert_eq!(restored.recipe, expected.recipe);
        let owner = status.boxes.iter().find(|b| b.owns(restored)).unwrap();
        assert!(
            owner
                .plans
                .iter()
                .any(|p| p.id == restored.report.plan_id && p.recipe == restored.recipe)
        );
        assert_eq!(owner.fingerprint.signals.is_empty(), owner.id == GENERIC);
    }
    fs::write(
        dir.join(format!("owners-{family}.json")),
        serde_json::to_vec(&status).unwrap(),
    )
    .unwrap();
}
