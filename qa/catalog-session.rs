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
    verify_history(&dir, baseline);
    for ipv6 in [false, true] {
        verify_owners(&dir, ipv6);
    }
}

// Две коробки обслуживали одну и ту же цель одним рецептом.
// В первом плане три успеха, во втором два. Среднее по рецепту отличается от обоих.
fn verify_history(dir: &std::path::Path, mut config: Config) {
    let c = &mut config.catalog;
    c.rows.truncate(1);
    c.experience.retain(|e| e.target == c.rows[0].target);
    c.domain_state = Default::default();
    let a = &mut c.rows[0];
    a.report.confirmations = 3;
    a.report.recheck_since = None;
    let mut b = a.clone();
    b.report.box_id = "box-abcdef12".into();
    b.report.plan_id = "b".repeat(32);
    b.report.confirmations = 2;
    b.at -= 5;
    let original = &mut c.boxes[0];
    original.plans.retain(|p| p.id == a.report.plan_id);
    original.plans[0].successes = 3;
    let mut other = original.clone();
    other.id = b.report.box_id.clone();
    other.plans[0].id = b.report.plan_id.clone();
    other.plans[0].successes = 2;
    let mut former = c.experience[0].clone();
    former.owner = Some(r2w_engine::PlanRef {
        box_id: b.report.box_id.clone(),
        plan_id: b.report.plan_id.clone(),
    });
    former.successes = 2;
    former.plan_successes = 2;
    former.average_ms = 1200;
    former.average_probes = 9;
    former.success_at = b.at;
    c.prior_plans.push(former);
    let mut active = serde_json::to_value(&c.experience[0]).unwrap();
    active["successes"] = 5.into();
    active["plan_successes"] = 3.into();
    active["average_ms"] = 500.into();
    active["owner_cost"] =
        serde_json::json!({"average_ms":80, "average_probes":3, "cost_fraction":0, "successes":3});
    c.experience[0] = serde_json::from_value(active).unwrap();
    c.rows.push(b);
    c.boxes.push(other);
    let disk = Disk(dir.join("state.json"));
    for _ in 0..2 {
        disk.store(&config).unwrap();
        let (status, _, _, _) = read_session(dir);
        assert_eq!(status.catalog.len(), 2);
        assert_eq!(status.boxes.len(), 2);
        assert_eq!(status.experience.len(), 1);
        assert_eq!(status.experience[0].successes, 5);
        assert_eq!(status.experience[0].average_ms, 500);
        assert_eq!(status.prior_plans.len(), 1);
        let costs = status
            .plan_history()
            .map(|e| (e.plan_successes, e.plan_cost()))
            .collect::<Vec<_>>();
        assert_eq!(costs, [(3, Some((80, 3))), (2, Some((1200, 9)))]);
        fs::write(
            dir.join("owners-history.json"),
            serde_json::to_vec(&status).unwrap(),
        )
        .unwrap();
        config.catalog.experience = status.experience;
        config.catalog.prior_plans = status.prior_plans;
        config.catalog.boxes = status.boxes;
        config.catalog.rows = status.catalog;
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
        assert!(partial.prior_plans.is_empty());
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
