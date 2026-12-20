//! Изолированный проход по представлениям. Не открывает канал управления движком.
use super::*;
use slint::Model;
mod charts;
mod geneva;
mod live;
mod refresh;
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
    let (tx, rx) = mpsc::channel();
    let ui = Panel::new()?;
    let mut v = View::new(ui, tx, 0, "");
    v.ui.global::<D>().set_motion(false);
    v.ui.show()?;
    let index = screen::Index::new(&snapshot);
    v.receive(Reply {
        op: Command::Status,
        snapshot: snapshot.clone(),
        index: Some(index),
    });
    if args.get(3).is_some_and(|s| s == "wave") {
        return wave(v);
    }
    if args.get(3).is_some_and(|s| s == "scroll") {
        return scroll(v, args.get(4).ok_or("Нет страницы")?.parse()?);
    }
    if args.get(3).is_some_and(|s| s == "refresh") {
        return refresh::run(v, rx, dir, snapshot);
    }
    if args.get(3).is_some_and(|s| s == "charts") {
        return charts::run(v, &dir);
    }
    // Первый опрос запущен до перехода. После старого ответа нужен
    // ровно один текущий отчёт, даже если диагностику открывали дважды.
    v.waiting = true;
    v.navigate(7);
    v.navigate(7);
    v.waiting = false;
    v.receive(Reply {
        op: Command::Overview,
        snapshot: snapshot.clone(),
        index: None,
    });
    let requests = rx
        .try_iter()
        .filter_map(|job| match job {
            Job::Query(op) => Some(op),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(requests, [Command::Monitor]);
    v.waiting = false;
    let size = match args.get(3).map(String::as_str) {
        Some("small") => (720., 520.),
        Some("default") => (1180., 780.),
        Some("execution") => (1180., 1040.),
        Some("large") => (1440., 960.),
        _ => (1280., 832.),
    };
    v.ui.window()
        .set_size(slint::LogicalSize::new(size.0, size.1));
    if args.get(3).is_some_and(|s| s == "series") {
        return capture_series(v, &dir, &snapshot);
    }
    if args.get(3).is_some_and(|s| s == "coverage") {
        return capture_coverage(v, &dir);
    }
    // Оставляем Slint время на обработку фокуса и прокрутки к ошибке.
    v.navigate(3);
    v.action("workers");
    v.worker_reply(
        v.worker_request.unwrap(),
        Ok((
            snapshot.telegram_workers.clone(),
            snapshot.telegram_proxy.clone(),
        )),
    );
    v.ui.global::<D>()
        .set_worker_hosts("ok.example.org, ошибка, last.example.org".into());
    let _ = v.ui.window().take_snapshot()?;
    v.action("workers-save");
    slint::Timer::single_shot(Duration::from_millis(220), move || {
        if let Err(e) = capture(v, dir, snapshot) {
            eprintln!("{e}");
            std::process::exit(4)
        }
        quit();
    });
    slint::run_event_loop_until_quit()?;
    Ok(())
}
// Для замера CPU нужен активный статус карточки. Обработка сети при этом
// не включается, а из действий окна разрешена только локальная пауза.
fn wave(v: View) -> Result<(), Box<dyn std::error::Error>> {
    v.ui.window().set_size(slint::LogicalSize::new(1180., 780.));
    let d = v.ui.global::<D>();
    d.set_motion(true);
    d.on_action(|name| {
        if name == "wave" {
            with_view(|v| v.action("wave"));
            move_timer();
        }
    });
    v.ui.window().on_close_requested(|| {
        quit();
        slint::CloseRequestResponse::HideWindow
    });
    track_motion(&v.ui);
    APP.with_borrow_mut(|app| app.view = Some(v));
    move_timer();
    slint::Timer::single_shot(Duration::from_secs(90), quit);
    slint::run_event_loop_until_quit()?;
    Ok(())
}

// Воспроизводим обновления графиков на тестовом снимке без запроса к службе.
fn scroll(mut v: View, page: i32) -> Result<(), Box<dyn std::error::Error>> {
    if !matches!(page, 0 | 3 | 7) {
        return Err("Неизвестная страница проверки прокрутки".into());
    }
    v.ui.global::<D>().set_motion(true);
    v.navigate(page);
    track_motion(&v.ui);
    APP.with_borrow_mut(|app| {
        app.view = Some(v);
        app.poll
            .start(TimerMode::Repeated, Duration::from_secs(1), || {
                with_view(View::render)
            });
    });
    move_timer();
    slint::Timer::single_shot(Duration::from_millis(3300), || {
        hide();
        quit();
    });
    slint::run_event_loop_until_quit()?;
    Ok(())
}

fn check_voice_button(ui: &Panel) {
    use slint::platform::{PointerEventButton, WindowEvent};
    use std::{cell::Cell, rc::Rc};
    let copies = Rc::new(Cell::new(0));
    let calls = copies.clone();
    ui.global::<D>().on_action(move |id| {
        assert_eq!(id, "copy");
        calls.set(calls.get() + 1);
    });
    let window = ui.window();
    let width = window.size().to_logical(window.scale_factor()).width;
    let click = |y| {
        let position = slint::LogicalPosition::new(width - 128., y);
        let button = PointerEventButton::Left;
        window.dispatch_event(WindowEvent::PointerMoved { position });
        window.dispatch_event(WindowEvent::PointerPressed { position, button });
        window.dispatch_event(WindowEvent::PointerReleased { position, button });
    };
    // Правая часть счётчиков не должна нажимать кнопку над ними.
    click(239.);
    assert_eq!(copies.get(), 0);
    click(147.);
    assert_eq!(copies.get(), 1);
    window.dispatch_event(WindowEvent::PointerExited);
    ui.global::<D>().on_action(|_| {});
}

fn capture(mut v: View, dir: PathBuf, data: Snapshot) -> Result<(), Box<dyn std::error::Error>> {
    snapshot(&v, &dir, "worker-invalid")?;
    let mut report = vec![];
    let mut checks = 0;
    for light in [false, true] {
        let mode = if light { "light" } else { "dark" };
        v.ui.global::<D>().set_light(light);
        for page in 0..10 {
            v.navigate(page);
            if page == 3 {
                charts::layout_routes(&mut v)?;
            }
            let d = v.ui.global::<D>();
            if page == 0 {
                checks += 1;
                assert_eq!(d.get_counts().row_count(), 6);
            }
            let shot = v.ui.window().take_snapshot()?;
            if page == 0 {
                d.set_cpu_folded(true);
                d.set_ram_folded(true);
                d.set_cpu_mobile_folded(true);
                d.set_ram_mobile_folded(true);
                v.action("cpu");
                snapshot(&v, &dir, &format!("folded-overview-{mode}"))?;
                let d = v.ui.global::<D>();
                d.set_cpu_folded(false);
                d.set_ram_folded(false);
                d.set_cpu_mobile_folded(false);
                v.action("cpu");
            }
            if page == 1 {
                let mut expected = [0, data.activity.len(), 0, data.outcomes.len()];
                for check in &data.path_checks {
                    expected[if check.cancelled {
                        3
                    } else if check.elapsed_ms.is_some() {
                        1
                    } else {
                        2
                    }] += 1;
                }
                expected[0] = expected[1..].iter().sum();
                for scope in [1, 2, 3, 0] {
                    v.ui.global::<D>().set_live_stage(scope as i32);
                    v.render();
                    let d = v.ui.global::<D>();
                    let actual = d
                        .get_rows()
                        .iter()
                        .filter(|r| r.id.starts_with("fold:event:") || r.id.starts_with("matches:"))
                        .count();
                    assert_eq!(actual, expected[scope]);
                    assert_eq!(d.get_live_tabs().row_count(), 4);
                    assert!(
                        d.get_live_tabs()
                            .row_data(scope)
                            .unwrap()
                            .ends_with(&format!("  {actual}"))
                    );
                }
                if !light {
                    live::check(&mut v, &data, &dir)?;
                }
                for (source, label) in [
                    (engine::PlanSource::FirstSyn, "Первый SYN"),
                    (engine::PlanSource::Geneva, "Правило для домена"),
                ] {
                    if let Some(event) = data
                        .activity
                        .iter()
                        .find(|r| r.execution.as_ref().is_some_and(|x| x.source == source))
                    {
                        assert!(v.ui.global::<D>().get_rows().iter().any(|r| {
                            r.id.starts_with("fold:event:")
                                && r.label.ends_with(event.host.as_str())
                                && r.note.contains(label)
                        }));
                    }
                }
            }
            if page == 6 {
                let d = v.ui.global::<D>();
                let state = UpdateState {
                    message: "Доступна тестовая версия".to_owned(),
                    version: "0.2.0".to_owned(),
                    notes: "Обновлены карточки каталога и история подключений.\nДобавлены исключения для доменов.".into(),
                    hash: "0".repeat(64),
                    ..Default::default()
                };
                state.show(&d);
                assert_eq!(d.get_update_hash().len(), 64);
                snapshot(&v, &dir, &format!("update-preview-{mode}"))?;
                UpdateState::default().show(&d);
                assert!(d.get_update_version().is_empty() && d.get_update_hash().is_empty());
            }
            if page == 7 {
                let d = v.ui.global::<D>();
                let detail =
                    |label: &str| d.get_rows().iter().find(|row| row.label == label).unwrap();
                let value = |label: &str| detail(label).value.to_string();
                let m = &data.stats;
                let section = |key: &str| {
                    d.get_rows()
                        .iter()
                        .find(|row| row.id == format!("fold:system:{key}").as_str())
                        .unwrap()
                        .value
                        .to_string()
                };
                assert_eq!(
                    section("syn"),
                    format!("Временных планов {}", m.syn_started)
                );
                assert_eq!(value("Получен SYN-ACK"), m.syn_checked.to_string());
                for (title, first, second) in [
                    (
                        "Отправлена вся серия  /  получен ServerHello",
                        m.syn_applied,
                        m.syn_verified,
                    ),
                    (
                        "Истёк срок  /  не хватило слотов",
                        m.syn_expired,
                        m.syn_deferred,
                    ),
                    (
                        "Применено  /  пропущено",
                        m.geneva_applied,
                        m.geneva_skipped,
                    ),
                    (
                        "Проверки · начато  /  с полным ответом",
                        m.h3_started,
                        m.h3_completed,
                    ),
                    (
                        "Отправлено GET  /  полных ответов",
                        m.h3_requests,
                        m.h3_responses,
                    ),
                ] {
                    assert_eq!(value(title), format!("{first}  /  {second}"));
                }
                assert_eq!(
                    value("Ответы сервера после Geneva"),
                    m.geneva_replies.to_string()
                );
                assert_eq!(value("Проверки с повторными GET"), m.h3_series.to_string());
                assert_eq!(
                    value("Первый код последней проверки"),
                    m.h3_first_status
                        .map_or_else(|| "—".to_owned(), |v| v.to_string())
                );
                let datagrams = detail("Датаграммы в обе стороны");
                assert_eq!(datagrams.value.as_str(), m.h3_datagrams.to_string());
                assert!(
                    datagrams
                        .note
                        .ends_with(&format!("· {}", m.h3_budget_passed))
                );
                let transfer = detail("Байты HTTP/3 с заголовками и кадрами");
                assert_eq!(transfer.value.as_str(), screen::traffic(m.h3_app_bytes));
                assert!(transfer.note.ends_with(&screen::traffic(m.h3_series_bytes)));
                assert_eq!(
                    value("Отправлено  /  получен ACK"),
                    format!("{}  /  {}", m.raw_sent, m.raw_ack)
                );
                assert_eq!(
                    value("Ответ TLS  /  проверено"),
                    format!("{}  /  {}", m.raw_tls, m.raw_verified)
                );
                assert_eq!(
                    value("Успешные 2xx–3xx  /  ошибки HTTP"),
                    format!("{}  /  {}", m.h3_ok, m.h3_http_error)
                );
                for (title, status, bytes) in [
                    (
                        "Код последнего полного ответа",
                        m.h3_last_status,
                        m.h3_bytes,
                    ),
                    (
                        "Последний код при частичной передаче",
                        m.h3_progress_status,
                        m.h3_partial_bytes,
                    ),
                ] {
                    let entry = detail(title);
                    assert_eq!(
                        entry.value.as_str(),
                        status.map_or_else(|| "—".to_owned(), |v| v.to_string())
                    );
                    assert!(entry.note.ends_with(&screen::traffic(bytes)));
                }
                assert_eq!(
                    value("Неполные ответы с прогрессом"),
                    m.h3_progress.to_string()
                );
                let unknown = detail("Неопределённый результат");
                assert_eq!(unknown.value.as_str(), m.h3_unknown.to_string());
                assert!(unknown.note.contains(&format!(
                    "DNS {} · лимит {} · локальные ошибки {}",
                    m.h3_dns, m.h3_limit, m.h3_local
                )));
                assert_eq!(
                    value("Применения синтезированных планов"),
                    m.synthesized.to_string()
                );
                let before = v.ui.global::<D>().get_rows().row_count();
                v.action("fold:system:syn");
                let rows = v.ui.global::<D>().get_rows();
                assert!(!rows.iter().any(|r| r.label == "Получен SYN-ACK"));
                assert!(
                    rows.iter()
                        .any(|r| r.label == "Запущено  /  получен SYN-ACK")
                );
                v.action("fold:system:syn");
                v.action("fold:system:raw");
                let rows = v.ui.global::<D>().get_rows();
                assert!(rows.iter().any(|r| r.id == "fold:system:http3"));
                assert!(!rows.iter().any(|r| r.label == "Ответ TLS  /  проверено"));
                v.action("fold:system:raw");
                v.action("fold:system:http3");
                let rows = v.ui.global::<D>().get_rows();
                assert!(rows.iter().any(|r| r.label == "Ответ TLS  /  проверено"));
                assert!(
                    !rows
                        .iter()
                        .any(|r| r.label == "Неполные ответы с прогрессом")
                );
                v.action("fold:system:http3");
                v.action("fold:system:discovery");
                let rows = v.ui.global::<D>().get_rows();
                assert!(rows.row_count() < before);
                assert!(rows.iter().any(|r| r.id == "fold:system:video"));
                assert!(rows.iter().any(|r| r.id == "page:8"));
                v.action("fold:system:discovery");
                assert_eq!(v.ui.global::<D>().get_rows().row_count(), before);
            }
            if page == 2 && data.exclusions.is_some() {
                let d = v.ui.global::<D>();
                assert!(d.get_exclusions_available());
                v.action("exclusions");
                let d = v.ui.global::<D>();
                assert!(d.get_exclusions_open());
                let original = d.get_exclusions_text();
                d.set_exclusions_text("192.0.2.7 # Рабочий адрес\n2001:db8:1::/48".into());
                d.set_exclusions_dirty(true);
                d.set_rule_address("vpn.example.net".into());
                d.set_rule_comment("Работа".into());
                v.action("exclusions-add");
                let d = v.ui.global::<D>();
                assert!(d.get_exclusions_text().contains("vpn.example.net # Работа"));
                snapshot(&v, &dir, &format!("exclusions-{mode}"))?;
                v.action("exclusions-save");
                assert_eq!(v.ui.global::<D>().get_confirm().as_str(), "Применить");
                v.dismiss();
                v.action("exclusions-reload");
                assert_eq!(v.ui.global::<D>().get_confirm().as_str(), "Перечитать");
                v.dismiss();
                let d = v.ui.global::<D>();
                d.set_exclusions_text("# тест\n192.0.2.7/40".into());
                v.action("exclusions-save");
                let d = v.ui.global::<D>();
                assert!(d.get_dialog().is_empty() && d.get_exclusions_invalid());
                assert!(d.get_exclusions_message().contains("2"));
                v.action("exclude:192.0.2.1");
                assert!(
                    v.ui.global::<D>()
                        .get_exclusions_message()
                        .contains("Сначала")
                );
                let d = v.ui.global::<D>();
                d.set_exclusions_text(original);
                d.set_exclusions_dirty(false);
                d.set_exclusions_message("".into());
                d.set_exclusions_invalid(false);
                v.action("exclusions");
            }
            let d = v.ui.global::<D>();
            if page == 3 {
                assert_eq!(d.get_routes().row_count(), 5);
                assert_eq!(d.get_dc().row_count(), engine::TELEGRAM_DCS.len());
                for (i, label) in ["CFWorker", "HTTP/2", "CFProxy", "Прямой WSS", "Прямой TCP"]
                    .iter()
                    .enumerate()
                {
                    assert_eq!(d.get_routes().row_data(i).unwrap().label.as_str(), *label);
                }
                if let Some(stats) = &data.telegram_activity.runtime {
                    let cells = d.get_counters();
                    assert_eq!(
                        cells.row_data(0).unwrap().value.as_str(),
                        stats.active_connections.to_string()
                    );
                    assert_eq!(
                        cells.row_data(1).unwrap().value.as_str(),
                        stats.accepted_connections.to_string()
                    );
                    assert_eq!(
                        cells.row_data(2).unwrap().value.as_str(),
                        stats.mtproto_success.to_string()
                    );
                    assert_eq!(
                        cells.row_data(3).unwrap().value.as_str(),
                        stats.mtproto_failure.to_string()
                    );
                    if stats.client_response_latency_p50_us == 23499
                        && stats.client_response_latency_p95_us == 94500
                    {
                        assert_eq!(cells.row_data(5).unwrap().value.as_str(), "23 / 95 мс");
                    }
                    assert_eq!(
                        d.get_tg_clients().row_data(1).unwrap().value.as_str(),
                        data.telegram_activity.confirmed.to_string()
                    );
                    let before = d.get_rows().row_count();
                    v.action("tg-details");
                    let d = v.ui.global::<D>();
                    assert!(d.get_tg_details());
                    assert!(d.get_rows().row_count() >= before + stats.active_sessions.len() + 1);
                    let diagram = d.get_diagram();
                    d.set_diagram(false);
                    v.action("routes");
                    snapshot(&v, &dir, &format!("tg-runtime-{mode}"))?;
                    v.ui.global::<D>().set_diagram(diagram);
                    v.action("tg-details");
                    assert_eq!(v.ui.global::<D>().get_rows().row_count(), before);
                }
                if !light {
                    v.action("workers");
                    let old = v.worker_request.unwrap();
                    assert!(!v.ui.global::<D>().get_worker_ready());
                    v.action("workers");
                    v.action("workers");
                    let current = v.worker_request.unwrap();
                    assert_ne!(old, current);
                    v.worker_reply(
                        old,
                        Ok((
                            engine::Workers::parse("old.example.org").unwrap(),
                            Default::default(),
                        )),
                    );
                    assert!(v.ui.global::<D>().get_worker_hosts().is_empty());
                    v.worker_reply(current, Err(io::ErrorKind::TimedOut.into()));
                    assert!(!v.ui.global::<D>().get_worker_ready());
                    assert!(!v.ui.global::<D>().get_worker_error().is_empty());
                    v.action("workers-save");
                    assert!(!v.ui.global::<D>().get_busy());
                    v.action("workers");
                    v.action("workers");
                    v.worker_reply(
                        v.worker_request.unwrap(),
                        Ok((data.telegram_workers.clone(), data.telegram_proxy.clone())),
                    );
                    let d = v.ui.global::<D>();
                    assert!(d.get_worker_edit());
                    assert!(d.get_worker_ready());
                    assert_eq!(
                        d.get_worker_hosts().as_str(),
                        data.telegram_workers.hosts().join(", ")
                    );
                    d.set_worker_hosts("ok.example.org, ошибка, last.example.org".into());
                    v.action("workers-save");
                    let d = v.ui.global::<D>();
                    assert!(!d.get_worker_error().is_empty());
                    assert_eq!(
                        &d.get_worker_hosts().as_str()
                            [d.get_worker_start() as usize..d.get_worker_end() as usize],
                        "ошибка"
                    );
                    d.set_worker_error("".into());
                    d.set_worker_hosts("my-worker.example.org".into());
                    d.set_proxy_mode(1);
                    d.set_proxy_hosts("proxy.example.org/path".into());
                    v.action("workers-save");
                    let d = v.ui.global::<D>();
                    assert!(!d.get_proxy_error().is_empty() && !d.get_busy());
                    d.set_proxy_error("".into());
                    d.set_proxy_hosts("proxy.example.org".into());
                    v.render();
                    assert_eq!(
                        v.ui.global::<D>().get_proxy_hosts().as_str(),
                        "proxy.example.org"
                    );
                    assert_eq!(
                        v.ui.global::<D>().get_worker_hosts().as_str(),
                        "my-worker.example.org"
                    );
                    snapshot(&v, &dir, "worker-settings")?;
                    v.action("workers");
                    assert!(!v.ui.global::<D>().get_worker_edit());
                }
            }
            if page == 4 {
                check_voice_button(&v.ui);
            }
            if page == 9 && data.geneva.is_some() {
                geneva::capture(&mut v, &dir, mode)?;
            }
            let file = std::fs::File::create_new(dir.join(format!("{mode}-{page}.png")))?;
            let mut out =
                png::Encoder::new(std::io::BufWriter::new(file), shot.width(), shot.height());
            out.set_color(png::ColorType::Rgba);
            out.set_depth(png::BitDepth::Eight);
            out.write_header()?.write_image_data(shot.as_bytes())?;
            let d = v.ui.global::<D>();
            report.push(serde_json::json!({"page":page,"theme":mode,"width":shot.width(),"height":shot.height(),"rows":d.get_rows().row_count(),"summary":d.get_summary().iter().map(|m|m.value.to_string()).collect::<Vec<_>>(),"history":v.resources.history.len()}));
        }
    }
    assert_eq!(checks, 2);
    v.navigate(2);
    v.action("tab:1");
    let d = v.ui.global::<D>();
    if let Some(item) = d.get_rows().iter().find(|row| row.id.starts_with("fold:")) {
        let count = d.get_rows().row_count();
        v.action(item.id.as_str());
        assert!(v.ui.global::<D>().get_rows().row_count() > count);
        if item.family_row {
            snapshot(&v, &dir, "family")?;
            let d = v.ui.global::<D>();
            let rows: Vec<_> = d
                .get_rows()
                .iter()
                .map(|r| {
                    [
                        r.id.to_string(),
                        r.label.to_string(),
                        r.value.to_string(),
                        r.note.to_string(),
                    ]
                })
                .collect();
            std::fs::write(dir.join("family.json"), serde_json::to_vec(&rows)?)?;
            if let Some(id) = rows.iter().find(|r| r[0].starts_with("focus:")) {
                v.action(&id[0]);
                let d = v.ui.global::<D>();
                assert_eq!(d.get_targets().row_count(), 1);
                let active = d.get_targets().row_data(0).unwrap();
                assert_eq!(active.id, d.get_proof_key());
                assert_eq!(active.plan, d.get_plan_key());
                v.action("back");
            }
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
            .find(|r| r.id.starts_with("plan:") && r.value != "0 целей");
    if let Some(plan) = plan {
        v.action(plan.id.as_str());
        let d = v.ui.global::<D>();
        assert!(!d.get_inspector().is_empty());
        assert!(d.get_plans().iter().any(|p| p.id == d.get_plan_key()));
        let summaries = d.get_plans().iter().map(|p| {
            serde_json::json!({"id": p.id.as_str(), "facts": p.facts.as_str(), "proof": p.proof.as_str()})
        }).collect::<Vec<_>>();
        std::fs::write(dir.join("plans.json"), serde_json::to_vec(&summaries)?)?;
        let total = d.get_targets().row_count();
        assert!(total > 0);
        let first = d.get_targets().row_data(0).unwrap();
        snapshot(&v, &dir, "plans")?;
        d.set_light(false);
        snapshot(&v, &dir, "box-dark")?;
        if data.exclusions.is_some() {
            assert_eq!(
                first.ip.as_str(),
                data.catalog[first.index as usize]
                    .target
                    .endpoint
                    .ip()
                    .to_string()
            );
            v.action(&format!("exclude:{}", first.ip));
            assert!(
                v.ui.global::<D>()
                    .get_dialog_note()
                    .contains(first.ip.as_str())
            );
            snapshot(&v, &dir, "exclude-ip")?;
            v.dismiss();
            if first.can_exclude_domain {
                v.action(&format!("exclude-domain:{}", first.host));
                assert!(
                    v.ui.global::<D>()
                        .get_dialog_note()
                        .contains(first.host.as_str())
                );
                v.dismiss();
            }
        }
        let d = v.ui.global::<D>();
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
        let card = d
            .get_rows()
            .iter()
            .find(|r| r.box_row && r.value != "0 целей")
            .unwrap();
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
        // Поиск по прежнему ID должен открывать сохранившийся план
        // без фильтрации его целей уже отсутствующим идентификатором.
        if let Some(entry) = data.experience.iter().find(|r| !r.merged_from.is_empty()) {
            let owner = entry.owner.as_ref().unwrap();
            v.ui.global::<D>()
                .set_query(entry.merged_from.as_str().into());
            v.render();
            let rows = v.ui.global::<D>().get_rows();
            let item = rows
                .iter()
                .find(|r| r.id.starts_with("fold:history:"))
                .unwrap();
            v.action(&item.id);
            let rows = v.ui.global::<D>().get_rows();
            assert!(
                rows.iter()
                    .any(|r| r.label == "Прежний ID плана" && r.note == entry.merged_from.as_str())
            );
            let link = rows
                .iter()
                .find(|r| r.id.starts_with("history-plan:"))
                .unwrap();
            let matches = data
                .experience
                .iter()
                .filter(|e| e.merged_from == entry.merged_from)
                .count();
            assert!(
                v.ui.global::<D>()
                    .get_details()
                    .starts_with(&format!("История · {matches} из "))
            );
            snapshot(&v, &dir, "history-merged")?;
            v.action(&link.id);
            let d = v.ui.global::<D>();
            assert_eq!(d.get_plan_key(), owner.plan_id.as_str());
            let expected = data
                .catalog
                .iter()
                .filter(|b| {
                    b.report.box_id == owner.box_id
                        && b.report.plan_id == owner.plan_id
                        && b.target.network == entry.target.network
                        && b.target.interface == entry.target.interface
                        && b.target.backend == entry.target.backend
                })
                .count();
            assert_eq!(d.get_targets().row_count(), expected);
            assert!(
                d.get_targets()
                    .iter()
                    .all(|t| t.plan == owner.plan_id.as_str())
            );
            v.action("back");
            assert_eq!(v.ui.global::<D>().get_query(), entry.merged_from.as_str());
            v.action(&item.id);
            v.ui.global::<D>().set_query("".into());
            v.render();
        }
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
                "rechecking":first.rechecking,"history":history,
                "rejection":rejection
            }),
        )?;
    }
    v.action("tab:4");
    let dormant =
        v.ui.global::<D>()
            .get_rows()
            .iter()
            .filter(|r| r.id.starts_with("plan:") && r.value == "0 целей")
            .collect::<Vec<_>>();
    for (i, plan) in dormant.iter().enumerate() {
        v.action(&plan.id);
        let d = v.ui.global::<D>();
        let selected = d
            .get_plans()
            .iter()
            .find(|p| p.id == d.get_plan_key())
            .unwrap();
        let owner = data
            .boxes
            .iter()
            .find(|b| catalog::box_key(b) == d.get_inspector().as_str())
            .unwrap();
        let saved = owner
            .plans
            .iter()
            .find(|p| p.id == selected.id.as_str())
            .unwrap();
        assert!(selected.wins.contains(&saved.successes.to_string()));
        assert!(selected.proof.ends_with('0'));
        d.set_plan_filter(selected.id);
        v.filter_targets();
        assert_eq!(v.ui.global::<D>().get_targets().row_count(), 0);
        if i == 0 {
            snapshot(&v, &dir, "stored-plan")?;
        }
        v.action("back");
    }
    v.action("palette");
    assert!(v.ui.global::<D>().get_commands().row_count() >= 10);
    assert!(v.key(KeyCode::ArrowUp, false));
    assert_eq!(v.ui.global::<D>().get_choice(), 9);
    snapshot(&v, &dir, "search-end")?;
    v.ui.global::<D>().set_search("Telegram".into());
    v.commands();
    assert_eq!(v.ui.global::<D>().get_choice(), 0);
    assert_eq!(v.ui.global::<D>().get_choice_top(), 0);
    v.ui.global::<D>().set_search("".into());
    v.commands();
    assert!(v.key(KeyCode::ArrowUp, false));
    assert!(v.key(KeyCode::ArrowDown, false));
    v.action("select");
    assert_eq!(v.ui.global::<D>().get_page(), 0);
    v.navigate(1);
    if let Some(first) = data.path_checks.first() {
        let ui = v.ui.clone_strong();
        let d = ui.global::<D>();
        let checks = || {
            d.get_rows()
                .iter()
                .filter(|r| r.id.starts_with("matches:"))
                .collect::<Vec<_>>()
        };
        let current = checks();
        assert_eq!(current.len(), data.path_checks.len());
        assert_eq!(current[0].label.as_str(), first.target.host);
        snapshot(&v, &dir, "direct-checks")?;
        v.action("freeze");
        assert_eq!(checks().len(), current.len());
        d.set_filter(3);
        for (protocol, transport, label) in [("QUIC", 17, "HTTP/3"), ("TLS", 6, "RAW · TLS")] {
            d.set_protocol(protocol.into());
            v.render();
            let expected = data
                .path_checks
                .iter()
                .filter(|c| c.target.transport == transport)
                .count();
            let shown = checks();
            assert_eq!(shown.len(), expected);
            assert!(shown.iter().all(|r| r.note.starts_with(label)));
            assert!(!d.get_rows().iter().any(|r| r.id.starts_with("fold:event:")));
            assert_eq!(
                d.get_live_tabs().row_data(0).unwrap().as_str(),
                format!("Все  {expected}")
            );
            if expected > 0 {
                snapshot(&v, &dir, &format!("checks-{protocol}"))?;
            }
        }
        d.set_protocol(screen::PROTOCOLS[0].into());
        d.set_query("HTTP/3".into());
        v.render();
        assert_eq!(
            checks().len(),
            data.path_checks
                .iter()
                .filter(|c| c.target.transport == 17)
                .count()
        );
        d.set_query("".into());
        for filter in [1, 2, 4] {
            d.set_filter(filter);
            v.render();
            assert!(checks().is_empty());
        }
        let generated = data
            .activity
            .iter()
            .chain(&data.outcomes)
            .filter(|r| r.recipe.is_synthesized())
            .count();
        assert_eq!(
            d.get_rows()
                .iter()
                .filter(|r| r.id.starts_with("fold:event:"))
                .count(),
            generated
        );
        if generated > 0 {
            snapshot(&v, &dir, "synthesized")?;
        }
        d.set_filter(0);
        d.set_query(first.target.host.clone().into());
        v.render();
        assert!(checks().iter().any(|r| r.id == current[0].id));
        d.set_query("".into());
        v.action("freeze");
        v.action(current[0].id.as_str());
        assert_eq!(d.get_page(), 2);
        assert_eq!(d.get_filter(), 6);
        assert_eq!(
            d.get_query().as_str(),
            format!("{} {}", first.target.host, first.target.endpoint)
        );
        v.navigate(1);
    }
    let flow =
        v.ui.global::<D>()
            .get_rows()
            .iter()
            .find(|r| r.id.starts_with("fold:event"));
    if let Some(flow) = flow {
        let n = v.ui.global::<D>().get_rows().row_count();
        v.action(flow.id.as_str());
        let event = data
            .activity
            .first()
            .or_else(|| data.outcomes.first())
            .unwrap();
        let execution = event.execution.as_ref();
        let extra = execution.map_or(0, |x| 1 + usize::from(x.picked.is_some()));
        assert_eq!(v.ui.global::<D>().get_rows().row_count(), n + 3 + extra);
        if let Some(x) = execution
            && let (Some(picked), Some(saved)) = (&x.picked, &x.saved)
            && !picked.box_id.is_empty()
        {
            snapshot(&v, &dir, "execution")?;
            let rows = v.ui.global::<D>().get_rows();
            let origin = rows
                .iter()
                .find(|r| r.id.starts_with("origin:"))
                .unwrap()
                .id;
            let focus = rows.iter().find(|r| r.id.starts_with("focus:")).unwrap().id;
            let mut opened = Vec::new();
            for (id, expected) in [(origin, picked), (focus, saved)] {
                v.action(&id);
                let d = v.ui.global::<D>();
                assert_eq!(d.get_page(), 2);
                let owner = catalog::code(&d.get_inspector()).to_owned();
                assert_eq!(owner, expected.box_id);
                assert_eq!(d.get_plan_key().as_str(), expected.plan_id);
                if id.starts_with("focus:") {
                    assert_eq!(d.get_targets().row_count(), 1);
                }
                opened.push((owner, d.get_plan_key().to_string()));
                v.action("back");
            }
            serde_json::to_writer(
                std::fs::File::create_new(dir.join("execution.json"))?,
                &opened,
            )?;
            let common = engine::PlanRef {
                box_id: String::new(),
                plan_id: saved.plan_id.clone(),
            };
            v.action(&catalog::origin_link(x, &common));
            let plan_links = |v: &View| {
                v.ui.global::<D>()
                    .get_rows()
                    .iter()
                    .filter(|r| r.id.starts_with("plan:"))
                    .count()
            };
            assert_eq!(plan_links(&v), 1);
            let mut other = x.clone();
            other.network.push_str("-other");
            v.action(&catalog::origin_link(&other, &common));
            assert_eq!(plan_links(&v), 0);
            v.navigate(2);
            v.action("tab:5");
            v.ui.global::<D>().set_network(true);
            v.render();
            let count = data
                .outcomes
                .iter()
                .filter(|r| {
                    r.execution
                        .as_ref()
                        .is_some_and(|x| x.network == data.network)
                })
                .count();
            let head =
                v.ui.global::<D>()
                    .get_rows()
                    .iter()
                    .find(|r| r.label == "Последние замеры")
                    .unwrap();
            assert_eq!(head.value.as_str(), count.to_string());
            v.navigate(1);
            v.ui.global::<D>().set_query(picked.plan_id.as_str().into());
            v.render();
            let filtered =
                v.ui.global::<D>()
                    .get_rows()
                    .iter()
                    .filter(|r| r.id.starts_with("fold:event"))
                    .count();
            assert_eq!(filtered, 1);
            v.navigate(1);
        }
    }
    v.action("freeze");
    assert!(v.ui.global::<D>().get_frozen());
    v.action("freeze");
    v.navigate(7);
    v.action("purge");
    let dialog = v.ui.global::<D>().get_dialog();
    assert!(!dialog.is_empty());
    v.key(KeyCode::KeyK, true);
    v.action("palette");
    assert!(!v.ui.global::<D>().get_palette());
    assert_eq!(v.ui.global::<D>().get_dialog(), dialog);
    v.dismiss();
    assert!(v.ui.global::<D>().get_dialog().is_empty());
    if !data.catalog.is_empty() {
        check_box_refresh(&mut v, &dir, data)?;
    }
    v.ui.hide()?;
    serde_json::to_writer_pretty(std::fs::File::create_new(dir.join("report.json"))?, &report)?;
    Ok(())
}

fn check_box_refresh(
    v: &mut View,
    dir: &std::path::Path,
    mut data: Snapshot,
) -> Result<(), Box<dyn std::error::Error>> {
    v.navigate(2);
    v.action("tab:2");
    let d = v.ui.global::<D>();
    let cards = d
        .get_rows()
        .iter()
        .filter(|r| r.box_row)
        .collect::<Vec<_>>();
    let mut seen = std::collections::BTreeSet::new();
    let mut identities = std::collections::BTreeSet::new();
    let mut provisional = Vec::new();
    let mut distribution = Vec::new();
    let (mut voice, mut protocol) = (0, 0);
    let mut rechecks = 0;
    let mut addresses = 0;
    for card in &cards {
        v.action(&card.id);
        let d = v.ui.global::<D>();
        let info = d.get_box_info();
        let all = d.get_targets();
        distribution.push((
            info.code.to_string(),
            all.row_count(),
            d.get_plans().row_count(),
        ));
        let mut checking = 0;
        for target in all.iter() {
            assert!(seen.insert(target.index));
            assert!(identities.insert(target.id.to_string()));
            let b = &data.catalog[target.index as usize];
            assert_eq!(
                b.report.provisional(),
                target.details.contains("Предварительная привязка")
            );
            if b.report.provisional() {
                provisional.push((
                    target.id.to_string(),
                    info.code.to_string(),
                    target.plan.clone(),
                ));
            }
            assert_eq!(target.rechecking, b.report.recheck_since.is_some());
            assert_eq!(
                target.address,
                b.target.host.parse::<std::net::IpAddr>().is_ok()
            );
            addresses += usize::from(target.address);
            if target.rechecking {
                checking += 1;
                assert!(target.details.contains("Перепроверяется с "));
                match b.evidence {
                    engine::Evidence::Application => assert_eq!(target.tone, 3),
                    engine::Evidence::Protocol => assert_eq!(target.tone, 2),
                }
            }
            assert_eq!(b.target.shape == 5, info.code == catalog::VOICE);
            if b.target.shape == 3 {
                assert!(info.code.starts_with("auto-"));
            }
            voice += usize::from(target.evidence == "RTP в обе стороны");
            protocol += usize::from(
                target.protocol.starts_with("Голос") && target.evidence == "сервер ответил",
            );
        }
        if checking > 0 {
            rechecks += checking;
            assert_eq!(
                info.recheck_label,
                format!("Перепроверяется · {checking}").as_str()
            );
            assert_eq!(info.tags.row_data(0).unwrap(), info.recheck_label);
            d.set_box_query("перепроверяется".into());
            v.filter_targets();
            assert_eq!(d.get_targets().row_count(), checking);
            assert!(d.get_targets().iter().all(|target| target.rechecking));
            d.set_box_query("".into());
            v.filter_targets();
        }
        for plan in d.get_plans().iter() {
            d.set_plan_filter(plan.id.clone());
            v.filter_targets();
            let rows = v.ui.global::<D>().get_targets();
            assert!(rows.iter().all(|target| target.plan == plan.id));
            if rows.row_count() == 0 {
                assert!(
                    data.boxes
                        .iter()
                        .any(|b| catalog::box_key(b) == info.id.as_str()
                            && b.plans.iter().any(|p| p.id == plan.id.as_str()))
                );
            }
            assert_eq!(
                rows.row_count(),
                all.iter().filter(|target| target.plan == plan.id).count()
            );
        }
        v.action("back");
        assert!(v.ui.global::<D>().get_plan_filter().is_empty());
    }
    assert_eq!(seen.len(), data.catalog.len());
    for (id, owner, plan) in &provisional {
        v.action(&format!("focus:{}", id.strip_prefix("binding:").unwrap()));
        let d = v.ui.global::<D>();
        assert_eq!(d.get_box_info().code, owner.as_str());
        assert_eq!(d.get_proof_key(), id.as_str());
        assert_eq!(d.get_plan_key(), *plan);
        assert_eq!(d.get_targets().row_count(), 1);
        assert_eq!(d.get_targets().row_data(0).unwrap().id, id.as_str());
        if !dir.join("provisional.png").exists() {
            snapshot(v, dir, "provisional")?;
        }
        v.action("back");
    }
    let card = cards.iter().find(|r| r.value != "0 целей").unwrap();
    v.action(&card.id);
    let d = v.ui.global::<D>();
    let total = d.get_box_info();
    let first = d.get_targets().row_data(0).unwrap();
    let count = d.get_targets().row_count();
    v.action("back");
    let d = v.ui.global::<D>();
    let index = screen::Index::new(&data);
    let kind = index.search[first.index as usize].protocol.to_owned();
    assert_eq!(first.plan.len(), 32);
    d.set_protocol(kind.as_str().into());
    v.render();
    let d = v.ui.global::<D>();
    let preview = d.get_box_list().iter().find(|b| b.id == total.id).unwrap();
    assert_eq!(total.count, preview.count);
    assert_eq!(total.plans, preview.plans);
    v.action(&card.id);
    let d = v.ui.global::<D>();
    let matched = d.get_targets().row_count();
    assert!(matched > 0);
    assert!(
        d.get_targets()
            .iter()
            .all(|r| index.search[r.index as usize].protocol == kind)
    );
    assert_eq!(d.get_box_info().count, total.count);
    assert_eq!(d.get_all_targets().row_count(), count);
    snapshot(v, dir, "box-filter")?;
    d.set_box_protocol("".into());
    v.filter_targets();
    let d = v.ui.global::<D>();
    assert_eq!(d.get_targets().row_count(), count);
    assert_eq!(d.get_protocol(), kind.as_str());
    d.set_proof_key(first.id.clone());

    // После перестановки строк та же цель должна остаться раскрытой.
    let update = |v: &mut View, s: &Snapshot| {
        v.receive(Reply {
            op: Command::Status,
            snapshot: s.clone(),
            index: Some(screen::Index::new(s)),
        });
    };
    data.catalog.reverse();
    update(v, &data);
    let d = v.ui.global::<D>();
    assert_eq!(first.id, d.get_proof_key());
    let selected = d.get_targets().iter().find(|r| r.id == first.id).unwrap();
    assert_eq!(selected.index, data.catalog.len() as i32 - first.index - 1);
    assert_eq!(selected.wins, first.wins);
    assert_eq!(selected.details, first.details);

    // Удаление цели не должно переносить выделение на её соседа.
    if count > 1 {
        data.catalog.remove(selected.index as usize);
        update(v, &data);
        let d = v.ui.global::<D>();
        assert!(d.get_proof_key().is_empty());
        assert_eq!(d.get_targets().row_count(), count - 1);
    }
    v.action("back");
    assert_eq!(v.ui.global::<D>().get_protocol(), kind.as_str());
    v.action("tab:4");
    let d = v.ui.global::<D>();
    if let Some(row) = d
        .get_rows()
        .iter()
        .find(|r| r.id.starts_with("plan:") && r.value != "0 целей")
    {
        let q = d.get_protocol().to_lowercase();
        d.set_query(q.as_str().into());
        v.action(&row.id);
        let d = v.ui.global::<D>();
        assert_eq!(d.get_box_query(), q.as_str());
        assert_eq!(d.get_box_protocol(), kind.as_str());
        assert!(d.get_targets().row_count() > 0);
        v.action("back");
    }
    serde_json::to_writer_pretty(
        std::fs::File::create_new(dir.join("filters.json"))?,
        &serde_json::json!({"summary":total.signal.as_str(),"protocol":kind,"matched":matched,"total":count,
            "distribution":distribution,"voice":voice,"voice_protocol":protocol,"rechecks":rechecks,
            "addresses":addresses,"old":first.index,"new":selected.index,"removed":count>1}),
    )?;
    Ok(())
}

// Режим проверяет только модель карточки и переходы по ней. Подготовленные
// привязки и наблюдения поступают через тот же снимок, что при обычном запуске.
fn capture_series(
    mut v: View,
    dir: &std::path::Path,
    data: &Snapshot,
) -> Result<(), Box<dyn std::error::Error>> {
    v.navigate(2);
    v.action("tab:5");
    let items =
        v.ui.global::<D>()
            .get_rows()
            .iter()
            .filter(|r| r.id.starts_with("fold:history:"))
            .collect::<Vec<_>>();
    assert_eq!(items.len(), 2);
    assert_ne!(items[0].id, items[1].id);
    snapshot(&v, dir, "history-owners")?;
    for (i, entry) in data.plan_history().enumerate() {
        let owner = entry.owner.as_ref().unwrap();
        let (ms, probes) = entry.plan_cost().unwrap();
        assert!(items[i].value.contains(&format!("{ms} мс по плану")));
        assert!(items[i].note.contains(owner.box_id.as_str()));
        assert!(
            items[i]
                .note
                .contains(&format!("{} успеха по плану", entry.plan_successes))
        );
        v.action(&items[i].id);
        let rows = v.ui.global::<D>().get_rows();
        let links = rows
            .iter()
            .filter(|r| r.id.starts_with("history-plan:"))
            .collect::<Vec<_>>();
        assert_eq!(links.len(), 1);
        assert!(
            rows.iter()
                .any(|r| r.note.contains(&format!("по плану {probes}")))
        );
        v.action(&links[0].id);
        let d = v.ui.global::<D>();
        assert_eq!(d.get_plan_key(), owner.plan_id.as_str());
        assert_eq!(d.get_box_info().code, owner.box_id.as_str());
        assert_eq!(d.get_targets().row_count(), 1);
        assert_eq!(
            d.get_targets().row_data(0).unwrap().plan,
            owner.plan_id.as_str()
        );
        assert!(d.get_plans().iter().any(|p| p.id == d.get_plan_key()
            && p.facts.contains(&format!(
                "Повторные успехи · {}\n",
                entry.plan_successes - 1
            ))));
        v.action("back");
        v.action(&items[i].id);
    }
    for item in items {
        v.action(&item.id);
    }
    assert_eq!(
        v.ui.global::<D>()
            .get_rows()
            .iter()
            .filter(|r| r.id.starts_with("history-plan:"))
            .count(),
        2
    );
    snapshot(&v, dir, "history-expanded")?;
    Ok(())
}

fn capture_coverage(mut v: View, dir: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
    v.navigate(2);
    v.action("tab:2");
    let card =
        v.ui.global::<D>()
            .get_rows()
            .iter()
            .find(|r| r.box_row)
            .unwrap();
    v.action(card.id.as_str());
    let d = v.ui.global::<D>();
    d.set_light(false);
    let all = d.get_targets();
    let total = all.row_count();
    let initial = d.get_target_lines();
    let plain = initial
        .iter()
        .filter(|row| row.divider.is_empty())
        .map(|r| r.index)
        .collect::<Vec<_>>();
    let covered = all
        .iter()
        .filter(|r| !r.family.is_empty())
        .map(|r| (r.index, r.family.to_string()))
        .collect::<Vec<_>>();
    assert_eq!(covered.len() + plain.len(), total);
    assert_eq!(
        initial.row_count(),
        plain.len() + usize::from(!covered.is_empty())
    );
    let mut plans = d
        .get_plans()
        .iter()
        .map(|plan| plan.id.to_string())
        .collect::<Vec<_>>();
    plans.sort();
    let summary = d.get_target_count();
    snapshot(&v, dir, "folded")?;
    if let Some(first) = all.iter().find(|r| !r.family.is_empty()) {
        v.action("covered");
        let d = v.ui.global::<D>();
        assert!(d.get_covered_open());
        assert_eq!(d.get_target_count(), summary);
        assert_eq!(d.get_target_lines().row_count(), total + 1);
        assert_eq!(
            d.get_target_lines()
                .iter()
                .filter(|r| !r.family.is_empty())
                .map(|r| r.index)
                .collect::<Vec<_>>(),
            covered.iter().map(|x| x.0).collect::<Vec<_>>()
        );
        snapshot(&v, dir, "expanded")?;
        d.set_proof_key(first.id.clone());
        v.action("covered");
        assert!(v.ui.global::<D>().get_proof_key().is_empty());
        v.action("back");
        v.ui.global::<D>().set_query(first.host.clone());
        v.render();
        v.action(card.id.as_str());
        let d = v.ui.global::<D>();
        assert!(d.get_covered_open() && d.get_target_lines().iter().any(|r| r.id == first.id));
        assert_eq!(d.get_all_targets().row_count(), total);
        d.set_light(true);
        snapshot(&v, dir, "search")?;
        v.ui.window().set_size(slint::LogicalSize::new(720., 520.));
        snapshot(&v, dir, "narrow")?;
        v.ui.window().set_size(slint::LogicalSize::new(1280., 832.));
        v.action("back");
        v.action(&format!(
            "focus:{}",
            first.id.strip_prefix("binding:").unwrap()
        ));
        let d = v.ui.global::<D>();
        assert_eq!(d.get_target_lines().row_count(), 1);
        assert_eq!(d.get_target_lines().row_data(0).unwrap().id, first.id);
        assert_eq!(d.get_proof_key(), first.id);
        snapshot(&v, dir, "exact")?;
        if d.get_exclusions_available() {
            v.action(&format!("exclude:{}", first.ip));
            assert!(
                v.ui.global::<D>()
                    .get_dialog_note()
                    .contains(first.ip.as_str())
            );
            v.dismiss();
        }
        v.action("back");
        for plan in &plans {
            let d = v.ui.global::<D>();
            d.set_query(plan.as_str().into());
            v.render();
            v.action(&card.id);
            let d = v.ui.global::<D>();
            assert_eq!(d.get_targets().row_count(), total);
            assert!(d.get_covered_open());
            d.set_plan_filter(plan.as_str().into());
            v.filter_targets();
            assert!(d.get_targets().iter().all(|r| r.plan == plan.as_str()));
            assert_eq!(
                d.get_targets().row_count(),
                all.iter().filter(|r| r.plan == plan.as_str()).count()
            );
            v.action("back");
        }
    }
    let report = serde_json::json!({"plain":plain,"covered":covered,"total":total,"plans":plans});
    serde_json::to_writer_pretty(
        std::fs::File::create_new(dir.join("coverage.json"))?,
        &report,
    )?;
    v.ui.hide()?;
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
