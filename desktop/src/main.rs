#![windows_subsystem = "windows"]
mod catalog;
#[cfg(feature = "portable")]
mod portable;
const PORTABLE: bool = cfg!(feature = "portable");
mod resources;
mod update;
use engine::{
    Command, Ipc, ServiceControl, Snapshot,
    win::{Local, Meter},
};
use std::{
    io,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};
use tauri::{
    AppHandle, Manager, RunEvent, WebviewUrl, WebviewWindowBuilder,
    menu::MenuBuilder,
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
};
use winreg::{RegKey, enums::HKEY_CURRENT_USER};
const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const PREFS: &str = r"Software\R2W Desktop";
static UPDATING: AtomicBool = AtomicBool::new(false);
static LOCK: Mutex<()> = Mutex::new(());
static MESSAGE: Mutex<String> = Mutex::new(String::new());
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
    match Local.request(op) {
        Err(e) if op == Command::Enable && e.kind() == io::ErrorKind::NotConnected => {
            Local.start()?;
            for _ in 0..50 {
                match Local.request(op) {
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
fn show(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
        return;
    }
    let builder = WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()));
    #[cfg(feature = "portable")]
    let builder = if let Ok(data) = portable::data() {
        builder.data_directory(data.join("WebView2"))
    } else {
        builder
    };
    match builder
        .title(if PORTABLE {
            "R2W Portable"
        } else {
            "R2W Desktop"
        })
        .inner_size(1080., 720.)
        .min_inner_size(720., 520.)
        .center()
        .build()
    {
        Err(e) => *MESSAGE.lock().unwrap() = format!("WebView2 · {e}"),
        Ok(window) => {
            // Рекомендация для среды выполнения. В старых Evergreen может отсутствовать ICoreWebView2_19.
            let _ = window.with_webview(|wv| unsafe {
                use webview2_com::Microsoft::Web::WebView2::Win32::{
                    COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW, ICoreWebView2_19,
                };
                use windows_core::Interface;
                if let Ok(core) = wv
                    .controller()
                    .CoreWebView2()
                    .and_then(|v| v.cast::<ICoreWebView2_19>())
                {
                    let _ =
                        core.SetMemoryUsageTargetLevel(COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW);
                }
            });
        }
    }
}
fn check_update(app: &AppHandle) {
    if PORTABLE {
        return;
    }
    if UPDATING.swap(true, Ordering::AcqRel) {
        return;
    }
    let app = app.clone();
    *MESSAGE.lock().unwrap() = "Проверка обновлений…".into();
    thread::spawn(move || {
        let message = match app
            .path()
            .app_local_data_dir()
            .map_err(|e| e.to_string())
            .and_then(|d| update::run(d.join("Updates")).map_err(|e| e.to_string()))
        {
            Ok(true) => {
                app.exit(0);
                "Запуск установщика".into()
            }
            Ok(false) => "Установлена последняя версия".into(),
            Err(e) => format!("Обновление недоступно · {e}"),
        };
        *MESSAGE.lock().unwrap() = message;
        UPDATING.store(false, Ordering::Release);
    });
}
#[tauri::command]
async fn control(
    app: AppHandle,
    op: Command,
    sample: Option<bool>,
) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move||{
        static METER:std::sync::LazyLock<Mutex<Meter>>=std::sync::LazyLock::new(Default::default);
        let (s,connection) = match ipc(op) {
            Ok(s) => (s,"ready"),
            Err(e) if matches!(op,Command::Status|Command::Overview|Command::Monitor) => {
                let reason = match e.kind() {
                    io::ErrorKind::NotConnected => "stopped",
                    io::ErrorKind::PermissionDenied => "denied",
                    _ if e.raw_os_error() == Some(1060) => "missing",
                    _ => "unavailable",
                };
                (Snapshot { error:e.to_string(), ..Default::default() },reason)
            }
            Err(e)=>return Err(e.to_string())
        };
        if PORTABLE && op == Command::Stop {
            // До завершения окна движок уже сохранил каталог и освободил сеанс.
            app.exit(0);
        }
        static RESOURCES:std::sync::LazyLock<Mutex<resources::Resources>>=std::sync::LazyLock::new(Default::default);
        let resources=sample.unwrap_or(true).then(|| RESOURCES.lock().unwrap().read(s.process_times));
        let full = !matches!(op,Command::Overview|Command::Monitor);
        let catalog = full.then(|| catalog::view(&s.catalog));
        let (cpu,mem)=if resources.is_some() { METER.lock().unwrap().read() } else { Default::default() };
        Ok(serde_json::json!({"portable":PORTABLE,"catalog":catalog,"resources":resources,"service":s,"connection":connection,"version":engine::VERSION,"cpu":cpu,"memory":mem,
            "minimize":full.then(||setting("minimize",None).unwrap_or(true)),
            "updates":full.then(||setting("updates",None).unwrap_or_default()),
            "autostart":full.then(||setting("autostart",None).unwrap_or_default()),
            "update":MESSAGE.lock().unwrap().clone()}))
    }).await.map_err(|e|e.to_string())?
}
#[tauri::command]
fn preference(name: String, on: bool) -> Result<bool, String> {
    setting(&name, Some(on)).map_err(|e| e.to_string())
}
#[tauri::command]
fn upgrade(app: AppHandle) {
    check_update(&app)
}
#[tauri::command]
async fn export(app: AppHandle) -> Result<String, String> {
    let dir = app.path().download_dir().map_err(|e| e.to_string())?;
    tauri::async_runtime::spawn_blocking(move || -> io::Result<String> {
        let mut s = ipc(Command::Status)?;
        for row in &mut s.catalog {
            row.target.host.clear();
            row.target
                .endpoint
                .set_ip(if row.target.endpoint.is_ipv4() {
                    std::net::Ipv4Addr::UNSPECIFIED.into()
                } else {
                    std::net::Ipv6Addr::UNSPECIFIED.into()
                });
            row.target.network.clear()
        }
        s.network.clear();
        s.activity.clear();
        s.outcomes.clear();
        s.experience.clear();
        let path = dir.join(format!("r2w-desktop-{}.json", engine::now()));
        let f = std::fs::File::create_new(&path)?;
        serde_json::to_writer_pretty(f, &s)?;
        Ok(path.display().to_string())
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| e.to_string())
}
fn start_portable(args: impl Iterator<Item = String>) {
    if PORTABLE && args.into_iter().any(|a| a == "--enable") {
        thread::spawn(|| {
            if let Err(e) = ipc(Command::Enable) {
                *MESSAGE.lock().unwrap() = e.to_string()
            }
        });
    }
}
fn main() {
    if std::env::args().any(|a| a == "--self-test") {
        let context: tauri::Context<tauri::Wry> = tauri::generate_context!();
        if engine::VERSION != context.package_info().version.to_string() {
            std::process::exit(2)
        }
        return;
    }
    let mut context = tauri::generate_context!();
    if PORTABLE {
        context.config_mut().identifier.push_str(".portable");
    }
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, args, _| {
            if args.iter().any(|a| a == "--shutdown-ui") {
                app.exit(0)
            } else {
                if !args.iter().any(|a| a == "--tray") {
                    show(app);
                }
                start_portable(args.into_iter());
            }
        }))
        .invoke_handler(tauri::generate_handler![
            control, preference, upgrade, export
        ])
        .setup(|app| {
            if std::env::args().any(|a| a == "--shutdown-ui") {
                app.handle().exit(0);
                return Ok(());
            }
            let menu = MenuBuilder::new(app)
                .text("open", "Открыть R2W")
                .separator()
                .text("on", "Включить")
                .text("off", "Отключить обработку")
                .separator()
                .text(
                    "stop",
                    if PORTABLE {
                        "Отключить и выйти"
                    } else {
                        "Остановить службу и выйти"
                    },
                );
            let menu = if PORTABLE {
                menu
            } else {
                menu.text("quit", "Выйти из интерфейса")
            }
            .build()?;
            TrayIconBuilder::new()
                .icon(app.default_window_icon().unwrap().clone())
                .tooltip(if PORTABLE {
                    "R2W Portable"
                } else {
                    "R2W Desktop"
                })
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_tray_icon_event(|tray, event| {
                    if matches!(
                        event,
                        TrayIconEvent::Click {
                            button: MouseButton::Left,
                            button_state: MouseButtonState::Up,
                            ..
                        }
                    ) {
                        show(tray.app_handle())
                    }
                })
                .on_menu_event(|app, event| {
                    let op = match event.id().as_ref() {
                        "open" => return show(app),
                        "quit" => return app.exit(0),
                        "on" => Command::Enable,
                        "off" => Command::Disable,
                        "stop" => Command::Stop,
                        _ => return,
                    };
                    let app = app.clone();
                    thread::spawn(move || match ipc(op) {
                        Ok(_) if op == Command::Stop => app.exit(0),
                        Err(_) => {
                            let a = app.clone();
                            let _ = app.run_on_main_thread(move || show(&a));
                        }
                        _ => (),
                    });
                })
                .build(app)?;
            if !std::env::args().any(|a| a == "--tray") {
                show(app.handle())
            }
            #[cfg(feature = "portable")]
            if PORTABLE {
                start_portable(std::env::args());
                thread::spawn(|| {
                    loop {
                        thread::sleep(Duration::from_secs(10));
                        portable::checkpoint();
                    }
                });
                return Ok(());
            }
            let a = app.handle().clone();
            thread::spawn(move || {
                thread::sleep(Duration::from_secs(20));
                loop {
                    if setting("updates", None).unwrap_or(false) {
                        check_update(&a)
                    }
                    thread::sleep(Duration::from_secs(86400));
                }
            });
            Ok(())
        })
        .build(context)
        .expect("R2W Desktop");
    // Закрытие уничтожает WebView и освобождает процесс отрисовки. Приложение живёт в трее.
    app.run(|app, event| {
        #[cfg(feature = "portable")]
        if matches!(&event, RunEvent::Exit) {
            let _ = portable::request(Command::Stop);
        }
        // При сворачивании в трей освобождаем те же ресурсы, что и при закрытии.
        // Сверяемся с Windows, чтобы смена фокуса или размера не закрыла окно.
        if let RunEvent::WindowEvent {
            label,
            event: tauri::WindowEvent::Resized(_),
            ..
        } = &event
            && label == "main"
            && let Some(window) = app.get_webview_window(label)
            && window.is_minimized().unwrap_or(false)
            && setting("minimize", None).unwrap_or(true)
        {
            let _ = window.close();
        }
        if let RunEvent::ExitRequested {
            code: None, api, ..
        } = event
        {
            api.prevent_exit()
        }
    });
}
