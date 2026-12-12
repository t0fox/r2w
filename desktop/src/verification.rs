//! Изолированный проход по представлениям. Не открывает канал управления движком.
use super::*;
use slint::Model;
pub fn run(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let dir = PathBuf::from(args.get(1).ok_or("Нет папки результатов")?);
    std::fs::create_dir_all(&dir)?;
    let snapshot: Snapshot = if let Some(file) = args.get(2) {
        serde_json::from_slice(&std::fs::read(file)?)?
    } else {
        Snapshot {
            version: engine::VERSION.into(),
            ..Default::default()
        }
    };
    let (tx, _) = mpsc::channel();
    let ui = Panel::new()?;
    let mut v = View::new(ui, tx, 0, "");
    v.ui.global::<D>().set_motion(false);
    v.ui.show()?;
    let index = screen::Index::new(&snapshot);
    v.receive(Reply {
        op: Command::Status,
        snapshot,
        index: Some(index),
    });
    let size = match args.get(3).map(String::as_str) {
        Some("small") => (720., 520.),
        Some("large") => (1440., 960.),
        _ => (1280., 832.),
    };
    v.ui.window()
        .set_size(slint::LogicalSize::new(size.0, size.1));
    slint::Timer::single_shot(Duration::from_millis(220), move || {
        if let Err(e) = capture(v, dir) {
            eprintln!("{e}");
            std::process::exit(4)
        }
        quit();
    });
    slint::run_event_loop_until_quit()?;
    Ok(())
}
fn capture(mut v: View, dir: PathBuf) -> Result<(), Box<dyn std::error::Error>> {
    let mut report = vec![];
    let mut checks = 0;
    for light in [false, true] {
        let mode = if light { "light" } else { "dark" };
        v.ui.global::<D>().set_light(light);
        for page in 0..10 {
            v.navigate(page);
            let d = v.ui.global::<D>();
            if page == 0 {
                checks += 1;
                assert_eq!(d.get_counts().row_count(), 6);
            }
            let shot = v.ui.window().take_snapshot()?;
            let file = std::fs::File::create_new(dir.join(format!("{mode}-{page}.png")))?;
            let mut out =
                png::Encoder::new(std::io::BufWriter::new(file), shot.width(), shot.height());
            out.set_color(png::ColorType::Rgba);
            out.set_depth(png::BitDepth::Eight);
            out.write_header()?.write_image_data(shot.as_bytes())?;
            report.push(serde_json::json!({"page":page,"theme":mode,"width":shot.width(),"height":shot.height(),"rows":d.get_rows().row_count(),"summary":d.get_summary().iter().map(|m|m.value.to_string()).collect::<Vec<_>>(),"history":v.resources.history.len()}));
        }
    }
    assert_eq!(checks, 2);
    v.navigate(2);
    let d = v.ui.global::<D>();
    if let Some(item) = d.get_rows().iter().find(|row| row.id.starts_with("fold:")) {
        let count = d.get_rows().row_count();
        v.action(item.id.as_str());
        assert!(v.ui.global::<D>().get_rows().row_count() > count);
        if item.family_row {
            snapshot(&v, &dir, "family")?;
            let d = v.ui.global::<D>();
            let id = d
                .get_rows()
                .iter()
                .find(|r| r.id.starts_with("focus:"))
                .unwrap()
                .id;
            v.action(&id);
            let d = v.ui.global::<D>();
            assert_eq!(d.get_targets().row_count(), 1);
            let active = d.get_targets().row_data(0).unwrap();
            assert_eq!(active.id, d.get_proof_key());
            assert_eq!(active.plan, d.get_plan_key());
            v.action("back");
        }
        v.action(item.id.as_str());
        assert_eq!(v.ui.global::<D>().get_rows().row_count(), count);
    }
    v.ui.global::<D>().set_filter(4);
    v.render();
    let plan =
        v.ui.global::<D>()
            .get_rows()
            .iter()
            .find(|r| r.id.starts_with("plan:"));
    if let Some(plan) = plan {
        v.action(plan.id.as_str());
        let d = v.ui.global::<D>();
        assert!(!d.get_inspector().is_empty());
        assert!(d.get_plans().iter().any(|p| p.id == d.get_plan_key()));
        let total = d.get_targets().row_count();
        assert!(total > 0);
        let first = d.get_targets().row_data(0).unwrap();
        snapshot(&v, &dir, "plans")?;
        d.set_light(false);
        snapshot(&v, &dir, "box-dark")?;
        d.set_proof_key(first.id.clone());
        snapshot(&v, &dir, "target-dark")?;
        d.set_box_query(first.host.clone());
        v.filter_targets();
        let d = v.ui.global::<D>();
        assert!(d.get_targets().iter().any(|r| r.id == first.id));
        d.set_box_query("missing.invalid.invalid".into());
        v.filter_targets();
        assert_eq!(v.ui.global::<D>().get_targets().row_count(), 0);
        assert!(v.key(KeyCode::Escape, false));
        assert!(v.ui.global::<D>().get_inspector().is_empty());
        v.action("tab:2");
        snapshot(&v, &dir, "boxes-dark")?;
        let d = v.ui.global::<D>();
        let card = d.get_rows().iter().find(|r| r.box_row).unwrap();
        v.action(&card.id);
        let d = v.ui.global::<D>();
        assert_eq!(d.get_targets().row_count(), total);
        assert!(d.get_plan_key().is_empty());
        snapshot(&v, &dir, "box-folded")?;
        v.action("back");
        v.action("tab:6");
        let d = v.ui.global::<D>();
        let group = d
            .get_rows()
            .iter()
            .find(|r| r.id.starts_with("fold:targets:"))
            .unwrap();
        v.action(&group.id);
        assert!(
            v.ui.global::<D>()
                .get_rows()
                .iter()
                .any(|r| r.id.starts_with("focus:"))
        );
        snapshot(&v, &dir, "bindings")?;
        v.action("tab:5");
        let d = v.ui.global::<D>();
        if let Some(row) = d
            .get_rows()
            .iter()
            .find(|r| r.id.starts_with("fold:history:"))
        {
            v.action(&row.id);
            snapshot(&v, &dir, "experience")?;
        }
        let d = v.ui.global::<D>();
        let history = d
            .get_rows()
            .iter()
            .filter(|r| r.id.starts_with("fold:history:"))
            .count();
        let rejection = d.get_rows().iter().any(|r| r.label == "Последний отказ");
        let from_history = d.get_rows().iter().find(|r| r.id.starts_with("focus:"));
        let mut history_wins = None;
        if let Some(link) = from_history {
            v.action(&link.id);
            let d = v.ui.global::<D>();
            assert_eq!(d.get_targets().row_count(), 1);
            history_wins = Some(d.get_targets().row_data(0).unwrap().wins.to_string());
            v.action("back");
            assert_eq!(v.ui.global::<D>().get_filter(), 5);
        }
        v.action("tab:3");
        let d = v.ui.global::<D>();
        let links = d
            .get_rows()
            .iter()
            .filter(|r| r.id.starts_with("focus:"))
            .take(4)
            .collect::<Vec<_>>();
        let expired = d.get_rows().iter().find(|r| r.id.starts_with("record:"));
        let mut selected = vec![];
        for link in links {
            v.action(&link.id);
            let d = v.ui.global::<D>();
            assert_eq!(d.get_targets().row_count(), 1);
            let active = d.get_targets().row_data(0).unwrap();
            assert_eq!(active.id, d.get_proof_key());
            assert_eq!(active.plan, d.get_plan_key());
            selected.push(active.wins.to_string());
            v.action("back");
        }
        if let Some(link) = expired.as_ref() {
            v.action(&link.id);
            let d = v.ui.global::<D>();
            assert!(d.get_inspector().is_empty());
            assert_eq!(d.get_filter(), 5);
            assert!(
                d.get_rows()
                    .iter()
                    .any(|r| r.value == "Привязка не сохранена")
            );
        }
        v.action("palette");
        let d = v.ui.global::<D>();
        d.set_search(first.host.clone());
        v.commands();
        let d = v.ui.global::<D>();
        let choices = d
            .get_commands()
            .iter()
            .filter(|r| r.id.starts_with("focus:"))
            .collect::<Vec<_>>();
        let mut results = vec![];
        for choice in choices {
            v.action(&choice.id);
            let d = v.ui.global::<D>();
            assert_eq!(d.get_targets().row_count(), 1);
            results.push(d.get_targets().row_data(0).unwrap().wins.to_string());
            v.action("back");
        }
        v.dismiss();
        serde_json::to_writer_pretty(
            std::fs::File::create_new(dir.join("navigation.json"))?,
            &serde_json::json!({"experience":selected,"search":results,"expired":expired.is_some(),"history":history_wins}),
        )?;
        serde_json::to_writer_pretty(
            std::fs::File::create_new(dir.join("catalog.json"))?,
            &serde_json::json!({
                "targets":total,"first":first.host.as_str(),"wins":first.wins.as_str(),"evidence":first.evidence.as_str(),"protocol":first.protocol.as_str(),
                "history":history,
                "rejection":rejection
            }),
        )?;
    }
    v.action("palette");
    assert!(v.ui.global::<D>().get_commands().row_count() >= 10);
    assert!(v.key(KeyCode::ArrowUp, false));
    assert_eq!(v.ui.global::<D>().get_choice(), 9);
    snapshot(&v, &dir, "search-end")?;
    assert!(v.key(KeyCode::ArrowDown, false));
    v.action("select");
    assert_eq!(v.ui.global::<D>().get_page(), 0);
    v.navigate(1);
    let flow =
        v.ui.global::<D>()
            .get_rows()
            .iter()
            .find(|r| r.id.starts_with("fold:event"));
    if let Some(flow) = flow {
        let n = v.ui.global::<D>().get_rows().row_count();
        v.action(flow.id.as_str());
        assert_eq!(v.ui.global::<D>().get_rows().row_count(), n + 3);
    }
    v.action("freeze");
    assert!(v.ui.global::<D>().get_frozen());
    v.action("freeze");
    v.navigate(7);
    v.action("purge");
    v.dismiss();
    assert!(v.ui.global::<D>().get_dialog().is_empty());
    v.ui.hide()?;
    serde_json::to_writer_pretty(std::fs::File::create_new(dir.join("report.json"))?, &report)?;
    Ok(())
}

fn snapshot(v: &View, dir: &std::path::Path, name: &str) -> Result<(), Box<dyn std::error::Error>> {
    let shot = v.ui.window().take_snapshot()?;
    let file = std::fs::File::create_new(dir.join(format!("{name}.png")))?;
    let mut out = png::Encoder::new(std::io::BufWriter::new(file), shot.width(), shot.height());
    out.set_color(png::ColorType::Rgba);
    out.set_depth(png::BitDepth::Eight);
    out.write_header()?.write_image_data(shot.as_bytes())?;
    Ok(())
}
