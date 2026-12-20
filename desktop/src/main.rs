#![windows_subsystem = "windows"]
mod catalog;
mod diagnostics;
mod exclusion_files;
#[cfg(feature = "portable")]
mod portable;
const PORTABLE: bool = cfg!(feature = "portable");
mod graphics;
mod resources;
mod screen;
mod update;
use engine::{Command, Ipc, ServiceControl, Snapshot, win::Local};
use std::{
    io,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};
use winreg::{RegKey, enums::HKEY_CURRENT_USER};
const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const PREFS: &str = r"Software\R2W Desktop";
static UPDATING: AtomicBool = AtomicBool::new(false);
static LOCK: Mutex<()> = Mutex::new(());

fn setting(name: &str, value: Option<bool>) -> io::Result<bool> {
    #[cfg(feature = "portable")]
    if PORTABLE {
        return portable::preference(name, value);
    }
    let hk = RegKey::predef(HKEY_CURRENT_USER);
    if name == "autostart" {
        let (key, _) = hk.create_subkey(RUN)?;
        let command = format!("\"{}\" --tray", std::env::current_exe()?.display());
        if let Some(on) = value {
            if on {
                key.set_value("R2W Desktop", &command)?
            } else if key.get_value::<String, _>("R2W Desktop").is_ok() {
                key.delete_value("R2W Desktop")?
            }
        }
        Ok(key
            .get_value::<String, _>("R2W Desktop")
            .is_ok_and(|s| s == command))
    } else if matches!(name, "updates" | "minimize") {
        let field = if name == "updates" {
            "Updates"
        } else {
            "MinimizeToTray"
        };
        let (key, _) = hk.create_subkey(PREFS)?;
        if let Some(on) = value {
            key.set_value(field, &(on as u32))?
        }
        Ok(key.get_value::<u32, _>(field).unwrap_or(1) != 0)
    } else {
        Err(io::ErrorKind::InvalidInput.into())
    }
}
fn ipc(op: Command) -> io::Result<Snapshot> {
    #[cfg(feature = "portable")]
    if PORTABLE {
        return portable::request(op);
    }
    let _g = LOCK.lock().unwrap();
    match Local.request(op.clone()) {
        Err(e) if op == Command::Enable && e.kind() == io::ErrorKind::NotConnected => {
            Local.start()?;
            for _ in 0..50 {
                match Local.request(op.clone()) {
                    Err(e) if e.kind() == io::ErrorKind::NotConnected => {
                        thread::sleep(Duration::from_millis(100))
                    }
                    result => return result,
                }
            }
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Служба не запустилась за 5 секунд",
            ))
        }
        result => result,
    }
}
slint::include_modules!();
mod verification;
mod view;
use slint::{
    CloseRequestResponse, ComponentHandle, Timer, TimerMode,
    winit_030::{
        EventResult, WinitWindowAccessor,
        winit::{
            event::{ElementState, WindowEvent},
            keyboard::{KeyCode, PhysicalKey},
        },
    },
};
use std::{cell::RefCell, path::PathBuf, sync::mpsc};
use view::View;

fn local_data() -> io::Result<PathBuf> {
    #[cfg(feature = "portable")]
    {
        portable::data()
    }
    #[cfg(not(feature = "portable"))]
    {
        std::env::var_os("LOCALAPPDATA")
            .map(|p| PathBuf::from(p).join("io.github.t0fox.r2w"))
            .ok_or_else(|| io::Error::other("Не найден LOCALAPPDATA"))
    }
}
fn start_export(
    queue: &mpsc::Sender<Job>,
    report: impl FnOnce() -> diagnostics::Report,
    refresh: bool,
) -> io::Result<&'static str> {
    static EXPORTING: AtomicBool = AtomicBool::new(false);
    if EXPORTING.swap(true, Ordering::AcqRel) {
        return Ok("Отчёт уже готовится");
    }
    let mut report = report();
    let queue = queue.clone();
    let result = thread::Builder::new()
        .name("r2w-export".into())
        .spawn(move || {
            if refresh {
                let (tx, rx) = mpsc::channel();
                let deadline = std::time::Instant::now() + diagnostics::WAIT;
                let _ = queue.send(Job::Export(deadline, tx));
                report.refresh(deadline, rx);
            }
            let message = export(&mut report).map_or_else(
                |e| format!("Не удалось сохранить отчёт · {e}"),
                |path| {
                    let status = if report.used_fallback() {
                        "Нет свежего ответа. Сохранён последний снимок"
                    } else {
                        "Отчёт сохранён"
                    };
                    format!("{status} · {}", path.display())
                },
            );
            EXPORTING.store(false, Ordering::Release);
            let _ = slint::invoke_from_event_loop(move || with_view(|v| v.toast(message)));
        });
    if let Err(e) = result {
        EXPORTING.store(false, Ordering::Release);
        return Err(e);
    }
    Ok("Готовим отчёт без имён и IP-адресов")
}

fn export(report: &mut diagnostics::Report) -> io::Result<PathBuf> {
    use std::{ffi::OsString, os::windows::ffi::OsStringExt};
    use windows_sys::Win32::{
        System::Com::CoTaskMemFree,
        UI::Shell::{FOLDERID_Downloads, SHGetKnownFolderPath},
    };
    let dir = unsafe {
        let mut p = std::ptr::null_mut();
        if SHGetKnownFolderPath(&FOLDERID_Downloads, 0, std::ptr::null_mut(), &mut p) < 0 {
            return Err(io::Error::other("Не удалось открыть «Загрузки»"));
        }
        let mut n = 0;
        while *p.add(n) != 0 {
            n += 1;
        }
        let path = PathBuf::from(OsString::from_wide(std::slice::from_raw_parts(p, n)));
        CoTaskMemFree(p.cast());
        path
    };
    let path = dir.join(format!("r2w-desktop-{}.json", diagnostics::now_ms()));
    report.save(&path)?;
    Ok(path)
}
#[derive(Default)]
struct UpdateState {
    message: String,
    version: String,
    hash: String,
    notes: String,
    checked: u64,
    error: bool,
}
impl UpdateState {
    fn show(&self, d: &D) {
        d.set_update(self.message.as_str().into());
        d.set_update_version(self.version.as_str().into());
        d.set_update_hash(self.hash.as_str().into());
        d.set_update_notes(self.notes.as_str().into());
        d.set_update_error(self.error);
        d.set_update_busy(UPDATING.load(Ordering::Acquire));
        if self.checked != 0 {
            d.set_update_checked(screen::time(self.checked).into());
        }
    }
}

fn update_now(selected: Option<(String, String)>) {
    if PORTABLE && selected.is_some() || UPDATING.swap(true, Ordering::AcqRel) {
        return;
    }
    let _ =
        slint::invoke_from_event_loop(|| with_view(|v| v.ui.global::<D>().set_update_busy(true)));
    thread::spawn(move || {
        let installing = selected.is_some();
        let result = selected
            .map(|selection| local_data().map(|dir| (selection, dir.join("Updates"))))
            .transpose()
            .map_err(|e| e.to_string())
            .and_then(|request| update::run(request).map_err(|e| e.to_string()));
        let mut status = UpdateState {
            checked: engine::now(),
            ..Default::default()
        };
        match result {
            Ok(_) if installing => {
                quit();
                return;
            }
            Ok(release) => {
                status.notes = release.notes;
                status.message = if release.available {
                    status.version = release.version;
                    status.hash = release.hash;
                    format!("Доступна версия {}", status.version)
                } else {
                    "Установлена актуальная версия".to_owned()
                };
            }
            Err(e) => {
                status.error = true;
                status.message = if !installing && e.contains("404") {
                    "Подписанный выпуск пока недоступен".into()
                } else {
                    format!("Не удалось обновить · {e}")
                };
            }
        }
        let _ = slint::invoke_from_event_loop(move || {
            UPDATING.store(false, Ordering::Release);
            APP.with_borrow_mut(|app| {
                app.update = status;
                if let Some(v) = app.view.as_mut() {
                    app.update.show(&v.ui.global::<D>());
                    v.render();
                }
            })
        });
    });
}
enum Job {
    Query(Command),
    LoadWorkers(u64),
    Export(std::time::Instant, mpsc::Sender<Snapshot>),
    Write(PathBuf, Vec<u8>),
}
struct Reply {
    op: Command,
    snapshot: Snapshot,
    index: Option<screen::Index>,
}
fn worker(rx: mpsc::Receiver<Job>) {
    #[cfg(feature = "portable")]
    portable::cleanup::retry();
    for job in rx {
        match job {
            Job::LoadWorkers(id) => {
                let result = ipc(Command::Overview).map(|s| (s.telegram_workers, s.telegram_proxy));
                let _ = slint::invoke_from_event_loop(move || {
                    with_view(|v| v.worker_reply(id, result))
                });
            }
            Job::Query(op) => {
                let response = ipc(op.clone()).map(|snapshot| {
                    let index = (!op.partial()).then(|| screen::Index::new(&snapshot));
                    Reply {
                        op: op.clone(),
                        snapshot,
                        index,
                    }
                });
                let _ = slint::invoke_from_event_loop(move || result(op, response));
            }
            Job::Export(deadline, tx) => {
                if std::time::Instant::now() < deadline
                    && let Ok(s) = ipc(Command::Status)
                {
                    let _ = tx.send(s);
                }
            }
            Job::Write(file, bytes) => {
                if let Err(e) = save(&file, &bytes) {
                    let _ = slint::invoke_from_event_loop(move || {
                        with_view(|v| v.toast(format!("Не удалось сохранить параметры · {e}")))
                    });
                }
            }
        }
    }
}
fn save(file: &std::path::Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write;
    std::fs::create_dir_all(file.parent().unwrap())?;
    let tmp = file.with_extension(format!("{}.tmp", std::process::id()));
    let mut f = std::fs::File::create_new(&tmp)?;
    f.write_all(bytes)?;
    drop(f);
    std::fs::rename(tmp, file)
}
#[derive(Default)]
struct App {
    view: Option<View>,
    tx: Option<mpsc::Sender<Job>>,
    busy: bool,
    update: UpdateState,
    poll: Timer,
    animate: Timer,
    last_page: i32,
}
thread_local! {static APP:RefCell<App>=RefCell::new(App::default());}
fn with_view(f: impl FnOnce(&mut View)) {
    APP.with_borrow_mut(|app| {
        if let Some(v) = app.view.as_mut() {
            f(v)
        }
    });
}
fn result(op: Command, response: io::Result<Reply>) {
    let query = op.query();
    if op == Command::Stop && response.is_ok() {
        quit();
        return;
    }
    if !query && response.is_err() {
        open()
    }
    APP.with_borrow_mut(|app| {
        app.busy = false;
        if let Some(v) = app.view.as_mut() {
            v.waiting = false;
            match response {
                Ok(r) => v.receive(r),
                Err(e) => v.failure(e, query),
            }
        }
    });
}
fn quit() {
    let _ = slint::quit_event_loop();
}
fn hide() {
    APP.with_borrow_mut(|app| {
        app.poll.stop();
        app.animate.stop();
        if let Some(v) = app.view.take() {
            app.last_page = v.ui.global::<D>().get_page();
            let _ = v.ui.hide();
        }
    })
}
fn action(id: &str) {
    match id {
        "open" => open(),
        "quit" => quit(),
        "enable" | "disable" | "stop-now" => {
            let op = match id {
                "enable" => Command::Enable,
                "disable" => Command::Disable,
                _ => Command::Stop,
            };
            APP.with_borrow_mut(|app| {
                if let Some(v) = app.view.as_mut() {
                    v.request(op);
                } else if !app.busy {
                    app.busy = true;
                    let _ = app.tx.as_ref().unwrap().send(Job::Query(op));
                }
            })
        }
        _ => with_view(|v| v.action(id)),
    }
}
fn move_timer() {
    APP.with_borrow(|app| {
        let Some(view) = app.view.as_ref().filter(|v| v.motion()) else {
            app.animate.stop();
            return;
        };
        let d = view.ui.global::<D>();
        let signal =
            d.get_page() == 0 && d.get_enabled() && !d.get_failed() && !d.get_wave_paused();
        let interval = Duration::from_millis(if signal { 16 } else { 33 });
        if !app.animate.running() {
            app.animate
                .start(TimerMode::Repeated, interval, || with_view(View::frame));
        } else if app.animate.interval() != interval {
            app.animate.set_interval(interval);
        }
    })
}
fn track_motion(ui: &Panel) {
    let d = ui.global::<D>();
    d.on_moving(|| {
        let _ = slint::invoke_from_event_loop(move_timer);
    });
    d.on_cursor(|x, archive| with_view(|v| v.cursor(x, archive)));
}
fn open() {
    if APP.with_borrow(|app| {
        if let Some(v) = &app.view {
            v.ui.window().set_minimized(false);
            v.ui.window().with_winit_window(|w| w.focus_window());
            true
        } else {
            false
        }
    }) {
        return;
    }
    let ui = match Panel::new() {
        Ok(ui) => ui,
        Err(e) => {
            warning(&e.to_string());
            return;
        }
    };
    let mut ctrl = false;
    ui.window().on_winit_window_event(move |w, event| {
        match event {
            WindowEvent::Resized(_) | WindowEvent::Occluded(_) => {
                let minimized = w
                    .with_winit_window(|w| w.is_minimized().unwrap_or(false))
                    .unwrap_or_default();
                let _ = slint::invoke_from_event_loop(move || {
                    if minimized && setting("minimize", None).unwrap_or(true) {
                        hide()
                    } else {
                        with_view(|v| v.minimized = minimized);
                        move_timer();
                    }
                });
            }
            WindowEvent::ModifiersChanged(m) => ctrl = m.state().control_key(),
            WindowEvent::KeyboardInput { event: k, .. } if k.state == ElementState::Pressed => {
                let mut handled = false;
                if let PhysicalKey::Code(code) = k.physical_key {
                    with_view(|v| handled = v.key(code, ctrl));
                }
                if handled {
                    return EventResult::PreventDefault;
                }
            }
            _ => (),
        }
        EventResult::Propagate
    });
    ui.window().on_close_requested(|| {
        let _ = slint::invoke_from_event_loop(hide);
        CloseRequestResponse::HideWindow
    });
    let d = ui.global::<D>();
    d.on_action(|s| {
        action(s.as_str());
        move_timer()
    });
    d.on_navigate(|page| {
        with_view(|v| v.navigate(page));
        move_timer()
    });
    d.on_filter_changed(|| {
        with_view(|v| {
            v.ui.global::<D>().set_program_scope("".into());
            v.render()
        })
    });
    d.on_filter_targets(|| with_view(|v| v.filter_targets()));
    track_motion(&ui);
    d.on_apply(|| with_view(View::apply));
    d.on_dismiss(|| with_view(View::dismiss));
    d.on_find(|| with_view(View::commands));
    let mut v = APP.with_borrow(|app| {
        View::new(
            ui,
            app.tx.as_ref().unwrap().clone(),
            app.last_page,
            &app.update.message,
        )
    });
    APP.with_borrow(|app| app.update.show(&v.ui.global::<D>()));
    if let Err(e) = v.ui.show() {
        warning(&e.to_string());
        return;
    }
    v.request(Command::Status);
    APP.with_borrow_mut(|app| {
        app.view = Some(v);
        app.poll
            .start(TimerMode::Repeated, Duration::from_secs(1), || {
                with_view(View::tick)
            });
    });
    move_timer()
}
fn warning(text: &str) {
    let text: Vec<_> = text.encode_utf16().chain([0]).collect();
    unsafe {
        windows_sys::Win32::UI::WindowsAndMessaging::MessageBoxW(
            std::ptr::null_mut(),
            text.as_ptr(),
            windows_sys::core::w!("R2W"),
            16,
        );
    }
}
fn instance(tray: bool, enable: bool, stop: bool) -> io::Result<bool> {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError},
        System::Threading::{CreateEventW, SetEvent, WaitForMultipleObjects},
    };
    // Три события сеанса не принимают произвольные команды или данные.
    let mut events = [0usize; 3];
    let mut existing = false;
    for (i, handle) in events.iter_mut().enumerate() {
        let name: Vec<_> = format!("Local\\io.github.t0fox.r2w.{PORTABLE}.{i}")
            .encode_utf16()
            .chain([0])
            .collect();
        unsafe {
            *handle = CreateEventW(std::ptr::null(), 0, 0, name.as_ptr()) as usize;
            if *handle == 0 {
                return Err(io::Error::last_os_error());
            }
            if i == 0 {
                existing = GetLastError() == ERROR_ALREADY_EXISTS;
            }
        }
    }
    if existing || stop {
        unsafe {
            if existing {
                if stop {
                    SetEvent(events[2] as _);
                } else {
                    if !tray {
                        SetEvent(events[0] as _);
                    }
                    if enable {
                        SetEvent(events[1] as _);
                    }
                }
            }
            for e in events {
                CloseHandle(e as _);
            }
        }
        return Ok(false);
    }
    thread::spawn(move || {
        let handles = events.map(|h| h as windows_sys::Win32::Foundation::HANDLE);
        loop {
            let i = unsafe { WaitForMultipleObjects(3, handles.as_ptr(), 0, u32::MAX) };
            let Some(cmd) = ["open", "enable", "quit"].get(i as usize) else {
                break;
            };
            if slint::invoke_from_event_loop(move || action(cmd)).is_err() {
                break;
            }
        }
    });
    Ok(true)
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let flag = |name: &str| args.iter().any(|a| a == name);
    #[cfg(feature = "portable")]
    if args.as_slice() == ["--portable-cleanup"] {
        return Ok(portable::cleanup::watch()?);
    }
    if flag("--self-test") {
        if engine::VERSION != env!("CARGO_PKG_VERSION") {
            std::process::exit(2)
        }
        let _ = Panel::new()?;
        return Ok(());
    }
    if args.first().is_some_and(|a| a == "--ui-test") {
        return verification::run(&args);
    }
    let start = PORTABLE && flag("--enable");
    let tray_only = flag("--tray");
    if !instance(tray_only, start, flag("--shutdown-ui"))? {
        return Ok(());
    }
    let (tx, rx) = mpsc::channel();
    let worker = thread::spawn(move || worker(rx));
    APP.with_borrow_mut(|app| app.tx = Some(tx));
    let tray = Tray::new()?;
    tray.set_portable(PORTABLE);
    tray.on_command(|cmd| {
        action(if cmd == "stop" {
            "stop-now"
        } else {
            cmd.as_str()
        })
    });
    if !tray_only {
        open()
    }
    if start {
        action("enable")
    }
    #[cfg(feature = "portable")]
    thread::spawn(|| {
        loop {
            thread::sleep(Duration::from_secs(10));
            portable::checkpoint();
        }
    });
    if !PORTABLE {
        thread::spawn(|| {
            thread::sleep(Duration::from_secs(60));
            loop {
                if setting("updates", None).unwrap_or_default() {
                    update_now(None)
                }
                thread::sleep(Duration::from_secs(86400))
            }
        });
    }
    let result = slint::run_event_loop_until_quit();
    hide();
    APP.with_borrow_mut(|app| app.tx = None);
    let _ = worker.join();
    #[cfg(feature = "portable")]
    let _ = portable::request(Command::Stop);
    result?;
    Ok(())
}
