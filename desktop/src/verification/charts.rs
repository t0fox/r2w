//! Наведение проверяем событиями окна. Сравнение ограничено нужной частью
//! кадра, чтобы анимация логотипа или движение часов не скрыли регрессию.
use super::*;
use slint::platform::WindowEvent;
use std::path::Path;

fn point(ui: &Panel, x: f32, y: f32) {
    for delta in [-2., 0.] {
        ui.window().dispatch_event(WindowEvent::PointerMoved {
            position: slint::LogicalPosition::new(x + delta, y + delta),
        });
    }
    slint::platform::update_timers_and_animations();
}

fn pixels(ui: &Panel, [x, y, right, bottom]: [usize; 4]) -> Result<Vec<u8>, slint::PlatformError> {
    let shot = ui.window().take_snapshot()?;
    let width = shot.width() as usize;
    let height = shot.height() as usize;
    // Указатель задаётся в логических пикселях, а снимок учитывает масштаб ОС.
    Ok(shot
        .as_bytes()
        .chunks_exact(width * 4)
        .take(bottom * height / 832)
        .skip(y * height / 832)
        .flat_map(|line| {
            line[x * width / 1280 * 4..right * width / 1280 * 4]
                .iter()
                .copied()
        })
        .collect())
}

fn changed(before: &[u8], after: &[u8]) -> usize {
    assert_eq!(before.len(), after.len());
    before
        .chunks_exact(4)
        .zip(after.chunks_exact(4))
        .filter(|(a, b)| a != b)
        .count()
}

// Размеры схемы приходят после первой раскладки Slint. В тестовом окне
// нет обычного обработчика tg-frame, поэтому запрашиваем кадр явно.
pub(super) fn layout_routes(v: &mut View) -> Result<(), slint::PlatformError> {
    let _ = v.ui.window().take_snapshot()?;
    slint::platform::update_timers_and_animations();
    v.frame();
    Ok(())
}

pub(super) fn run(mut v: View, dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let ui = v.ui.clone_strong();
    let d = ui.global::<D>();
    let window = ui.window();
    window.set_size(slint::LogicalSize::new(1280., 832.));
    d.set_cpu_folded(false);
    d.set_ram_folded(false);
    d.set_compact(false);
    track_motion(&ui);
    let leave = || {
        window.dispatch_event(WindowEvent::PointerExited);
        slint::platform::update_timers_and_animations();
    };
    let at = engine::now();
    // Доли 60/40 и график за минуту не зависят от памяти и CPU машины CI.
    v.resources.recent = (0..=60)
        .map(|i| resources::Point {
            at: at - 60 + i,
            system: Some(11. + 4. * (i as f64 * 0.6).sin() + (i % 7) as f64),
            service: Some(1.7),
            gui: Some(0.5),
            engine: 36 << 20,
            panel: 24 << 20,
        })
        .collect();
    v.navigate(0);
    assert_eq!(d.get_chart_ceiling(), "25%");
    snapshot(&v, dir, "overview")?;
    let ram = [777, 496, 982, 717];
    let total = pixels(&ui, ram)?;
    let mut changes = std::collections::BTreeMap::new();
    for (name, x, y, index) in [("engine", 953., 594., 1), ("panel", 795., 636., 2)] {
        point(&ui, x, 615.);
        assert_eq!(d.get_ram_hover(), index);
        changes.insert(name, changed(&total, &pixels(&ui, ram)?));
        snapshot(&v, dir, name)?;
        leave();
        assert_eq!(d.get_ram_hover(), 0);
        point(&ui, 1080., y);
        assert_eq!(d.get_ram_hover(), index);
        leave();
    }
    // В обычном окне обработчик курсора вызывает View::cursor через APP.
    APP.with_borrow_mut(|app| app.view = Some(v));
    point(&ui, 492., 580.);
    v = APP.with_borrow_mut(|app| app.view.take().unwrap());
    assert!(d.get_plot_caption().contains('%'));
    snapshot(&v, dir, "cpu")?;
    leave();

    d.set_motion(true);
    let hero = [834, 148, 1206, 282];
    v.frame();
    let initial = pixels(&ui, hero)?;
    // Медленный снимок не засчитывается в активное время анимации.
    v.frame();
    std::thread::sleep(Duration::from_millis(90));
    v.frame();
    let moving = pixels(&ui, hero)?;
    changes.insert("wave", changed(&initial, &moving));
    point(&ui, 1030., 205.);
    point(&ui, 1060., 181.);
    assert!(d.get_wave_hover() && d.get_wave_trail().row_count() > 0);
    std::thread::sleep(Duration::from_millis(185));
    slint::platform::update_timers_and_animations();
    changes.insert("wave_hover", changed(&moving, &pixels(&ui, hero)?));
    snapshot(&v, dir, "wave")?;
    leave();
    assert!(!d.get_wave_hover());
    v.action("wave");
    let phases = (d.get_swell(), d.get_drift());
    v.frame();
    assert!(d.get_wave_paused() && d.get_motion());
    assert_eq!(phases, (d.get_swell(), d.get_drift()));
    v.action("wave");
    assert!(!d.get_wave_paused());

    d.set_motion(false);
    v.navigate(3);
    layout_routes(&mut v)?;
    assert!(!d.get_telegram_compact());
    assert_eq!(d.get_telegram_lanes().row_count(), 2);
    assert_eq!(d.get_telegram_dcs().row_count(), 5);
    assert_eq!(d.get_telegram_dcs().row_data(1).unwrap().value, "3");
    d.set_motion(true);
    v.action("tg-pause");
    assert!(d.get_telegram_paused() && d.get_motion());
    snapshot(&v, dir, "routes")?;
    let sphere = [493, 498, 623, 628];
    let still = pixels(&ui, sphere)?;
    std::thread::sleep(Duration::from_millis(55));
    v.frame();
    assert_eq!(changed(&still, &pixels(&ui, sphere)?), 0);
    v.action("tg-pause");
    assert!(!d.get_telegram_paused());
    v.frame();
    // В отличие от орбит буквы в центре двигаются только вслед за мышью.
    let letters = [539, 554, 578, 574];
    let active = pixels(&ui, letters)?;
    point(&ui, 524., 536.);
    assert!(d.get_telegram_hover());
    let first = (d.get_telegram_x(), d.get_telegram_y());
    point(&ui, 584., 593.);
    assert!(d.get_telegram_hover() && d.get_telegram_x() > first.0 && d.get_telegram_y() > first.1);
    v.frame();
    snapshot(&v, dir, "globe")?;
    changes.insert("globe_hover", changed(&active, &pixels(&ui, letters)?));
    leave();
    assert!(!d.get_telegram_hover());
    v.frame();
    let initial = pixels(&ui, sphere)?;
    std::thread::sleep(Duration::from_millis(90));
    v.frame();
    changes.insert("globe", changed(&initial, &pixels(&ui, sphere)?));
    for (name, x, y, focus) in [("transport", 755., 525., 0), ("dc", 1100., 535., 3)] {
        point(&ui, x, y);
        assert_eq!(d.get_telegram_focus(), focus);
        assert!(!d.get_telegram_hover());
        v.frame();
        snapshot(&v, dir, name)?;
    }
    leave();
    assert_eq!(d.get_telegram_focus(), -1);
    assert!(changes.values().all(|n| *n > 20), "{changes:?}");
    d.set_motion(false);
    d.set_light(true);
    v.navigate(0);
    snapshot(&v, dir, "overview-light")?;
    // В архиве при движении без нажатия кнопки подпись показывает память.
    v.resources.history = (0..=480)
        .map(|i| resources::Point {
            at: at - 7200 + 15 * i,
            engine: (30 + i / 80) << 20,
            panel: (16 + i % 20 / 4) << 20,
            ..Default::default()
        })
        .collect();
    v.navigate(7);
    let _ = window.take_snapshot()?;
    APP.with_borrow_mut(|app| app.view = Some(v));
    point(&ui, 777., 337.);
    v = APP.with_borrow_mut(|app| app.view.take().unwrap());
    assert!(d.get_graph_caption().contains("МиБ"));
    snapshot(&v, dir, "history")?;
    leave();
    window.set_size(slint::LogicalSize::new(720., 960.));
    v.navigate(3);
    layout_routes(&mut v)?;
    snapshot(&v, dir, "routes-small")?;
    assert!(d.get_telegram_compact());
    point(&ui, 522., 540.);
    assert!(d.get_telegram_hover());
    leave();
    assert!(!d.get_telegram_hover());
    serde_json::to_writer(
        std::fs::File::create_new(dir.join("changes.json"))?,
        &changes,
    )?;
    ui.hide()?;
    Ok(())
}
