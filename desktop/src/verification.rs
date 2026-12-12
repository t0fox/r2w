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
        assert!(
            v.ui.global::<D>()
                .get_rows()
                .iter()
                .any(|r| r.id.starts_with("binding:"))
        );
        let shot = v.ui.window().take_snapshot()?;
        let file = std::fs::File::create_new(dir.join("plans.png"))?;
        let mut out = png::Encoder::new(std::io::BufWriter::new(file), shot.width(), shot.height());
        out.set_color(png::ColorType::Rgba);
        out.set_depth(png::BitDepth::Eight);
        out.write_header()?.write_image_data(shot.as_bytes())?;
    }
    v.action("palette");
    assert!(v.ui.global::<D>().get_commands().row_count() >= 10);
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
