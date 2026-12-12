mod divert;
mod network;
mod telegram;
mod warp;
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
            cmd @ ("--status" | "--enable" | "--disable" | "--clear" | "--telegram-on"
            | "--telegram-off" | "--stop"),
        ) => {
            let op = match cmd {
                "--enable" => Command::Enable,
                "--disable" => Command::Disable,
                "--clear" => Command::Clear,
                "--telegram-on" => Command::TelegramOn,
                "--telegram-off" => Command::TelegramOff,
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
    warp_ready: bool,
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
        // Only the unelevated GUI persists portable snapshots.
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
    fn reconcile(&mut self, force: bool) {
        let (desired, telegram, use_warp) = {
            let e = self.engine.lock().unwrap();
            (
                e.config.enabled && !self.sleeping,
                e.config.telegram,
                e.config.use_warp,
            )
        };
        if !desired || force || self.backend.as_ref().is_some_and(divert::Backend::failed) {
            self.backend.take();
            self.tg.take();
            let mut e = self.engine.lock().unwrap();
            let network = e.network.clone();
            e.reset(network);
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
        self.warp_ready = warp::available();
        if self.tg.as_ref().is_some_and(|t| t.use_warp != use_warp) {
            self.tg.take();
        }
        if self.backend.is_some() && telegram && (!use_warp || self.warp_ready) {
            if self.tg.is_none() {
                self.tg = Some(telegram::Telegram::start(use_warp))
            }
        } else {
            self.tg.take();
        }
    }
    fn request(&mut self, cmd: Command) -> Snapshot {
        if cmd == Command::Probe {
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
        } else if !matches!(cmd, Command::Status | Command::Overview | Command::Monitor) {
            {
                let mut e = self.engine.lock().unwrap();
                match cmd {
                    Command::Enable => e.config.enabled = true,
                    Command::Disable | Command::Stop => {
                        e.config.enabled = false;
                        self.exit = cmd == Command::Stop
                    }
                    Command::Clear => e.clear(),
                    Command::DnsOn | Command::DnsOff => e.config.dns = cmd == Command::DnsOn,
                    Command::WarpOn | Command::WarpOff => {
                        e.config.use_warp = cmd == Command::WarpOn
                    }
                    Command::TelegramOn | Command::TelegramOff => {
                        e.config.telegram = cmd == Command::TelegramOn
                    }
                    _ => (),
                }
                e.dirty = true;
            }
            self.reconcile(false);
            self.save();
            if matches!(cmd, Command::Disable | Command::Stop) {
                self.engine.lock().unwrap().record("Обработка отключена")
            }
        }
        let brief = cmd == Command::Overview;
        let process_times = engine::win::process_times();
        let e = self.engine.lock().unwrap();
        Snapshot {
            process_times,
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
            stats: e.live_stats(),
            activity: if brief { e.latest() } else { e.activity() },
            capacity: engine::MAX_FLOWS,
            outcomes: e
                .outcomes
                .iter()
                .take(if brief { 1 } else { 80 })
                .cloned()
                .collect(),
            catalog: if brief || cmd == Command::Monitor {
                Vec::new()
            } else {
                e.config.catalog.rows.clone()
            },
            log: if brief {
                Vec::new()
            } else {
                e.log.iter().cloned().collect()
            },
            dns: e.config.dns,
            telegram: e.config.telegram,
            use_warp: e.config.use_warp,
            warp_available: self.warp_ready,
            telegram_status: if e.config.telegram && e.config.use_warp && !self.warp_ready {
                "Ожидание прокси WARP · порт 40000".into()
            } else {
                self.tg
                    .as_ref()
                    .map(|t| t.state.lock().unwrap().clone())
                    .unwrap_or_default()
            },
            warp: if self.warp_ready {
                "Локальный прокси доступен"
            } else if warp::installed() {
                "Нужен режим локального прокси на порту 40000"
            } else {
                "Клиент не обнаружен"
            }
            .into(),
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
    engine.config = disk.load()?;
    if owner.is_some() {
        // Portable never activates just because a state file says so.
        engine.config.enabled = false;
    }
    engine.reset(network::Adapters.context().unwrap_or_default());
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
        warp_ready: warp::available(),
        error: String::new(),
        write_error: String::new(),
        probe: Default::default(),
        meter: Meter::default(),
        metrics: (0., 0),
        sleeping: false,
        exit: false,
        last_save: Instant::now(),
    };
    app.reconcile(false);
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
                app.reconcile(true);
                app.save()
            }
            Ok(Signal::Wake) => {
                app.sleeping = false;
                app.engine
                    .lock()
                    .unwrap()
                    .reset(network::Adapters.context().unwrap_or_default());
                app.reconcile(true)
            }
            _ => (),
        }
        let _ = pipe.poll(|cmd| {
            attached = true;
            app.request(cmd)
        });
        if check.elapsed() >= Duration::from_secs(1) {
            check = Instant::now();
            app.metrics = app.meter.read();
            app.engine.lock().unwrap().tick(check);
            if app.last_save.elapsed() >= Duration::from_secs(10) {
                app.save()
            }
            if route.elapsed() >= Duration::from_secs(4) {
                route = Instant::now();
                let context = network::Adapters.context().unwrap_or_default();
                let changed = app.engine.lock().unwrap().network != context;
                if changed {
                    app.backend.take();
                    let mut e = app.engine.lock().unwrap();
                    e.reset(context);
                    e.record("Сеть изменилась");
                }
                if changed || app.backend.is_some() || app.engine.lock().unwrap().config.enabled {
                    app.reconcile(changed)
                } else {
                    app.warp_ready = warp::available();
                }
            }
        }
    }
    status(ServiceState::StopPending);
    app.backend.take();
    app.tg.take();
    app.save();
    Ok(())
}
