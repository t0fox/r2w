mod checks;
mod divert;
mod http3;
mod network;
mod protector;
mod raw_probe;
mod telegram;
mod tg_check;
use engine::{
    Command, Engine, Ipc, Routing, SERVICE, Snapshot, Storage, VERSION,
    win::{Disk, Local, Meter, Server},
};
use std::{
    ffi::OsString,
    io,
    sync::{Arc, Mutex, mpsc},
    thread,
    time::{Duration, Instant},
};
use windows_service::{
    define_windows_service,
    service::{
        PowerEventParam, ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState,
        ServiceStatus, ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
};

define_windows_service!(ffi_main, service_main);
fn main() -> Result<(), Box<dyn std::error::Error>> {
    match std::env::args().nth(1).as_deref() {
        Some("--session") => {
            let client: u32 = std::env::args()
                .nth(2)
                .ok_or("Missing session owner")?
                .parse()?;
            let (_tx, rx) = mpsc::channel();
            run(rx, |_| {}, Some(client))?;
        }
        Some("--self-test") => {
            if !divert::check() {
                return Err("WinDivert filters".into());
            }
            network::Adapters.context()?;
        }
        Some("--health") => {
            let deadline = Instant::now() + Duration::from_secs(12);
            loop {
                let reason = match Local.request(Command::Status) {
                    Ok(s)
                        if s.version == VERSION
                            && s.running
                            && (!s.desired || s.enabled)
                            && s.error.is_empty() =>
                    {
                        return Ok(());
                    }
                    Ok(s) => format!("service {}: {}", s.version, s.error),
                    Err(e) => e.to_string(),
                };
                if Instant::now() >= deadline {
                    return Err(format!("IPC health check: {reason}").into());
                }
                thread::sleep(Duration::from_millis(200));
            }
        }
        Some(
            cmd @ ("--status" | "--probe" | "--enable" | "--disable" | "--clear" | "--telegram-on"
            | "--telegram-check" | "--telegram-off" | "--meta-on" | "--meta-off" | "--stop"),
        ) => {
            let op = match cmd {
                "--probe" => Command::Probe,
                "--enable" => Command::Enable,
                "--disable" => Command::Disable,
                "--clear" => Command::Clear,
                "--telegram-on" => Command::TelegramOn,
                "--telegram-check" => Command::TelegramCheck,
                "--telegram-off" => Command::TelegramOff,
                "--meta-on" => Command::MetaOn,
                "--meta-off" => Command::MetaOff,
                "--stop" => Command::Stop,
                _ => Command::Status,
            };
            println!("{}", serde_json::to_string(&Local.request(op)?)?)
        }
        None => service_dispatcher::start(SERVICE, ffi_main)?,
        _ => return Err("unknown argument".into()),
    }
    Ok(())
}
enum Signal {
    Exit,
    Sleep,
    Wake,
}
fn service_main(_: Vec<OsString>) {
    let (tx, rx) = mpsc::channel();
    let handler = move |event| {
        let message = match event {
            ServiceControl::Stop | ServiceControl::Shutdown => Signal::Exit,
            ServiceControl::PowerEvent(PowerEventParam::Suspend) => Signal::Sleep,
            ServiceControl::PowerEvent(
                PowerEventParam::ResumeAutomatic | PowerEventParam::ResumeSuspend,
            ) => Signal::Wake,
            ServiceControl::Interrogate | ServiceControl::PowerEvent(_) => {
                return ServiceControlHandlerResult::NoError;
            }
            _ => return ServiceControlHandlerResult::NotImplemented,
        };
        let _ = tx.send(message);
        ServiceControlHandlerResult::NoError
    };
    let Ok(h) = service_control_handler::register(SERVICE, handler) else {
        return;
    };
    let status = |state, code| {
        let _ = h.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: if state == ServiceState::Running {
                ServiceControlAccept::STOP
                    | ServiceControlAccept::SHUTDOWN
                    | ServiceControlAccept::POWER_EVENT
            } else {
                ServiceControlAccept::empty()
            },
            exit_code: ServiceExitCode::Win32(code),
            checkpoint: 0,
            wait_hint: Duration::from_secs(5),
            process_id: None,
        });
    };
    status(ServiceState::StartPending, 0);
    let r = run(rx, |s| status(s, 0), None);
    status(ServiceState::Stopped, if r.is_ok() { 0 } else { 1064 });
}
struct Service {
    engine: Arc<Mutex<Engine>>,
    disk: Option<Disk>,
    backend: Option<divert::Backend>,
    tg: Option<telegram::Telegram>,
    checking: Option<thread::JoinHandle<()>>,
    followup: checks::Workers,
    error: String,
    write_error: String,
    probe: Arc<Mutex<String>>,
    meter: Meter,
    metrics: (f64, u64),
    sleeping: bool,
    exit: bool,
    last_save: Instant,
}
impl Service {
    fn save(&mut self) {
        // Состояние переносной версии сохраняет только панель с обычными правами.
        let Some(disk) = &self.disk else { return };
        let snapshot = {
            let mut e = self.engine.lock().unwrap();
            if !e.dirty {
                return;
            }
            e.dirty = false;
            e.config.clone()
        };
        self.last_save = Instant::now();
        match disk.store(&snapshot) {
            Ok(()) => self.write_error.clear(),
            Err(err) => {
                self.write_error = format!("Запись настроек · {err}");
                self.engine.lock().unwrap().dirty = true
            }
        }
    }
    fn reconcile(&mut self, network: Option<&network::Network>) {
        let (desired, telegram, routes, meta) = {
            let e = self.engine.lock().unwrap();
            (
                e.config.enabled && !self.sleeping,
                e.config.telegram,
                telegram::Routes::from(&e.config),
                e.config.meta_enabled,
            )
        };
        if !desired
            || network.is_some()
            || self
                .backend
                .as_ref()
                .is_some_and(|b| b.failed() || b.1 != meta)
        {
            self.followup.cancel();
            self.backend.take();
            self.tg.take();
            // Ответ старой пробы остаётся в состоянии прежней сети.
            self.probe = Default::default();
            let mut e = self.engine.lock().unwrap();
            let context = network.map_or_else(|| e.network.clone(), |n| n.catalog.clone());
            e.reset(context);
            self.error.clear();
        }
        if desired && self.backend.is_none() {
            match divert::Backend::start(self.engine.clone()) {
                Ok(b) => {
                    self.backend = Some(b);
                    self.error.clear();
                    self.engine.lock().unwrap().record("WinDivert подключён")
                }
                Err(e) => self.error = format!("WinDivert · {e}"),
            }
        }
        if self.backend.is_some() && telegram {
            if self.tg.as_ref().is_none_or(|tg| tg.needs_restart(&routes)) {
                self.tg.take();
                self.tg = Some(telegram::Telegram::start(routes))
            }
        } else {
            self.tg.take();
        }
    }
    fn update_exclusions(&mut self, edit: &engine::ExclusionEdit) -> io::Result<()> {
        let next = {
            let e = self.engine.lock().unwrap();
            let current = &e.config.exclusions;
            let next = current.edited(edit)?;
            if next.text() == current.text() {
                return Ok(());
            }
            next
        };
        // Не держим блокировку движка при завершении его рабочих потоков.
        // Переносной сеанс сохраняет только панель, как и для остальных настроек.
        self.followup.cancel();
        self.backend.take();
        self.probe = Default::default();
        let change = (|| {
            let mut config = self.engine.lock().unwrap().config.clone();
            config.exclusions = next;
            let removed = config.remove_excluded()?;
            if let Some(disk) = &self.disk {
                disk.store(&config)?;
                self.write_error.clear();
            }
            let mut e = self.engine.lock().unwrap();
            e.apply_exclusions(config, removed);
            e.dirty = false;
            Ok(())
        })();
        // При ошибке записи возобновляем работу с предыдущими настройками.
        self.reconcile(None);
        change
    }

    fn update_geneva(&mut self, previous: &str, text: String) -> io::Result<()> {
        // Разбор и синтаксическая проверка проходят до остановки рабочих задач.
        let mut next = engine::Config {
            geneva: self.engine.lock().unwrap().config.geneva.clone(),
            ..Default::default()
        };
        next.set_geneva(previous, text)?;
        if next.geneva.text() == previous {
            return Ok(());
        }
        self.followup.cancel();
        self.backend.take();
        self.probe = Default::default();
        let change = (|| {
            let mut config = self.engine.lock().unwrap().config.clone();
            config.geneva = next.geneva;
            if let Some(disk) = &self.disk {
                disk.store(&config)?;
                self.write_error.clear();
            }
            let mut e = self.engine.lock().unwrap();
            let context = e.network.clone();
            e.config = config;
            e.reset(context);
            e.dirty = false;
            e.record("Правила Geneva обновлены");
            Ok(())
        })();
        // При ошибке сохранения старая конфигурация остаётся активной.
        self.reconcile(None);
        change
    }

    fn request(&mut self, cmd: Command) -> Snapshot {
        let mut exclusion_error = String::new();
        let mut geneva_error = String::new();
        if let Command::Geneva {
            ref previous,
            ref text,
        } = cmd
        {
            if let Err(e) = self.update_geneva(previous, text.clone()) {
                geneva_error = e.to_string();
            }
        } else if let Command::Exclusions(ref edit) = cmd {
            if let Err(error) = self.update_exclusions(edit) {
                exclusion_error = error.to_string();
            }
        } else if cmd == Command::TelegramCheck {
            if let Some(tg) = &self.tg {
                tg.check(&self.engine);
            }
        } else if cmd == Command::Probe {
            let mut state = self.probe.lock().unwrap();
            if *state != "Проверка…" && self.backend.is_some() {
                *state = "Проверка…".into();
                let engine = self.engine.clone();
                let result = self.probe.clone();
                thread::spawn(move || {
                    let message = network::probe(engine).unwrap_or_else(|e| format!("Проба · {e}"));
                    *result.lock().unwrap() = message;
                });
            }
        } else if !cmd.query() {
            {
                let mut e = self.engine.lock().unwrap();
                match cmd {
                    Command::Enable => e.config.enabled = true,
                    Command::Disable | Command::Stop => {
                        e.config.enabled = false;
                        self.exit = cmd == Command::Stop
                    }
                    Command::Clear => {
                        e.clear();
                        self.probe = Default::default();
                    }
                    Command::MetaOn
                    | Command::MetaOff
                    | Command::MetaProduct(..)
                    | Command::MetaCheck => e.meta_config(cmd.clone()),
                    Command::TelegramCf(enabled) => e.config.telegram_cf = enabled,
                    Command::TelegramWorkers(ref workers) => {
                        e.config.telegram_workers.clone_from(workers)
                    }
                    Command::TelegramRoutes(ref workers, ref proxy) => {
                        e.config.telegram_workers.clone_from(workers);
                        e.config.telegram_proxy.clone_from(proxy);
                    }
                    Command::TelegramNoTcp(disabled) => e.config.telegram_no_tcp = disabled,
                    Command::TelegramOn | Command::TelegramOff => {
                        e.config.telegram = cmd == Command::TelegramOn
                    }
                    _ => (),
                }
                e.dirty = true;
            }
            self.reconcile(None);
            self.save();
            if matches!(cmd, Command::Disable | Command::Stop) {
                self.engine.lock().unwrap().record("Обработка отключена")
            }
        }
        let telegram = cmd == Command::TelegramMonitor;
        let brief = telegram || cmd == Command::Overview;
        // Выборка сеансов нужна только для вкладки Telegram и полного снимка.
        let details = telegram || !cmd.partial();
        let process_times = engine::win::process_times();
        let e = self.engine.lock().unwrap();
        Snapshot {
            exclusions: (!cmd.partial()).then(|| e.config.exclusions.clone()),
            exclusion_error,
            geneva: (!cmd.partial()).then(|| e.config.geneva.text().to_owned()),
            geneva_error,
            process_times,
            network_epoch: format!("{}:{}", process_times.map_or(0, |t| t.0), e.network_epoch()),
            catalog_revision: format!(
                "{}:{}",
                process_times.map_or(0, |t| t.0),
                e.catalog_revision
            ),
            version: VERSION.into(),
            running: !self.exit,
            enabled: self.backend.is_some(),
            desired: e.config.enabled,
            network: e.network.clone(),
            error: if !self.write_error.is_empty() {
                self.write_error.clone()
            } else {
                self.error.clone()
            },
            probe: self.probe.lock().unwrap().clone(),
            cpu: self.metrics.0,
            memory: self.metrics.1,
            field_trace: e.field_trace(),
            stats: e.live_stats(),
            path_checks: if brief {
                Vec::new()
            } else {
                e.check_status(Instant::now())
            },
            activity: if brief { e.latest() } else { e.activity() },
            capacity: engine::MAX_FLOWS,
            outcomes: e
                .outcomes
                .iter()
                .take(if brief { 1 } else { 80 })
                .cloned()
                .collect(),
            domain_state: if cmd.partial() {
                Default::default()
            } else {
                e.config.catalog.domain_state.clone()
            },
            prior_plans: if cmd.partial() {
                Vec::new()
            } else {
                e.config.catalog.prior_plans.clone()
            },
            experience: if cmd.partial() {
                Vec::new()
            } else {
                e.config.catalog.experience.clone()
            },
            boxes: if cmd.partial() {
                Vec::new()
            } else {
                e.config.catalog.boxes.clone()
            },
            catalog: if cmd.partial() {
                Vec::new()
            } else {
                e.config.catalog.rows.clone()
            },
            log: if brief {
                Vec::new()
            } else {
                e.log.iter().cloned().collect()
            },
            meta_enabled: e.config.meta_enabled,
            meta_disabled: e.config.meta_disabled,
            protection: e.protection(),
            telegram: e.config.telegram,
            telegram_cf: e.config.telegram_cf,
            telegram_workers: e.config.telegram_workers.clone(),
            telegram_proxy: e.config.telegram_proxy.clone(),
            telegram_no_tcp: e.config.telegram_no_tcp,
            telegram_activity: self
                .tg
                .as_ref()
                .map(|tg| tg.policy.activity.snapshot(details))
                .unwrap_or_default(),
            dc_checks: if brief && !telegram {
                Vec::new()
            } else {
                self.tg
                    .as_ref()
                    .map(|t| t.report.lock().unwrap().clone())
                    .unwrap_or_default()
            },
            telegram_status: self
                .tg
                .as_ref()
                .map(|t| t.state.lock().unwrap().clone())
                .unwrap_or_default(),
        }
    }
}
fn run(
    rx: mpsc::Receiver<Signal>,
    status: impl Fn(ServiceState),
    owner: Option<u32>,
) -> io::Result<()> {
    let mut pipe = match owner {
        Some(id) => Server::session(id)?,
        None => Server::bind()?,
    };
    let disk = Disk(std::env::current_exe()?.with_file_name("state.json"));
    let mut engine = Engine::default();
    if owner.is_some() && std::env::args().nth(3).as_deref() == Some("--field-trace") {
        engine.enable_field_trace();
    }
    let (config, folded, cleaned) = disk.load_for_service()?;
    engine.config = config;
    if cleaned && owner.is_none() {
        engine.dirty = true;
    }
    if folded != 0 && owner.is_none() {
        engine.dirty = true;
        engine.record(format!("Объединено повторяющихся планов · {folded}"));
    }
    if owner.is_some() {
        // Переносная версия требует явного запуска независимо от файла состояния.
        engine.config.enabled = false;
    }
    let mut network = network::Adapters.snapshot().unwrap_or_default();
    engine.reset(network.catalog.clone());
    engine.record(if owner.is_some() {
        "Движок запущен"
    } else {
        "Служба запущена"
    });
    let mut app = Service {
        engine: Arc::new(Mutex::new(engine)),
        disk: owner.is_none().then_some(disk),
        backend: None,
        tg: None,
        checking: None,
        followup: Default::default(),
        error: String::new(),
        write_error: String::new(),
        probe: Default::default(),
        meter: Meter::default(),
        metrics: (0., 0),
        sleeping: false,
        exit: false,
        last_save: Instant::now(),
    };
    if folded != 0 {
        app.save();
    }
    app.reconcile(None);
    status(ServiceState::Running);
    let mut check = Instant::now();
    let mut route = Instant::now();
    let startup = Instant::now();
    let mut attached = owner.is_none();
    while !app.exit
        && pipe.owner_alive()
        && (attached || startup.elapsed() < Duration::from_secs(15))
    {
        match rx.recv_timeout(Duration::from_millis(40)) {
            Ok(Signal::Exit) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Ok(Signal::Sleep) => {
                app.sleeping = true;
                app.reconcile(None);
                app.save()
            }
            Ok(Signal::Wake) => {
                app.sleeping = false;
                network = network::Adapters.snapshot().unwrap_or_default();
                app.reconcile(Some(&network))
            }
            _ => (),
        }
        let _ = pipe.poll(|cmd| {
            attached = true;
            app.request(cmd)
        });
        app.followup.poll(&app.engine, app.backend.is_some());
        if check.elapsed() >= Duration::from_secs(1) {
            check = Instant::now();
            app.metrics = app.meter.read();
            let sample = app.backend.is_some().then(checks::resources);
            {
                let mut engine = app.engine.lock().unwrap();
                if let Some(reading) = sample {
                    engine.check_resources(check, reading);
                }
                engine.tick(check);
            }
            if app.backend.is_some()
                && app
                    .checking
                    .as_ref()
                    .is_none_or(thread::JoinHandle::is_finished)
                && let Some(job) = app.engine.lock().unwrap().meta_job(check)
            {
                let engine = app.engine.clone();
                app.checking = Some(thread::spawn(move || protector::verify(engine, job)));
            }
            if app.last_save.elapsed() >= Duration::from_secs(10) {
                app.save()
            }
            if route.elapsed() >= Duration::from_secs(4) {
                route = Instant::now();
                let current = network::Adapters.snapshot().unwrap_or_default();
                let changed = network != current;
                if changed {
                    let mut e = app.engine.lock().unwrap();
                    e.record(if network.catalog == current.catalog {
                        "Изменились адреса интерфейсов"
                    } else {
                        "Сеть изменилась"
                    });
                    network = current;
                }
                if changed || app.backend.is_some() || app.engine.lock().unwrap().config.enabled {
                    app.reconcile(changed.then_some(&network))
                }
            }
        }
    }
    status(ServiceState::StopPending);
    // При потере панели прекращаем приём и возвращаем задержанные пакеты,
    // пока отменяются контрольные соединения. После этого дожидаемся потоков.
    app.followup.cancel();
    app.backend.take();
    app.tg.take();
    app.followup.shutdown(&app.engine);
    app.save();
    Ok(())
}
