// Проверка отдельной переносной сессии без запуска обработки трафика.
use r2w_engine::{
    Command, Config, Storage,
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
    let expected: u64 = baseline.catalog.boxes[0]
        .plans
        .iter()
        .map(|plan| plan.successes as u64)
        .sum();
    for cycle in 1..=2 {
        let start = std::time::Instant::now();
        let mut p = process::Command::new(dir.join("R2W-Engine.exe"))
            .current_dir(&dir)
            .args(["--session", &process::id().to_string()])
            .creation_flags(0x08000000)
            .spawn()
            .unwrap();
        let status = request_session(p.id(), Command::Status);
        let elapsed = start.elapsed().as_micros();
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
        baseline.catalog.rows = status.catalog;
        baseline.catalog.boxes = status.boxes;
        file.store(&baseline).unwrap();
    }
}
