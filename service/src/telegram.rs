mod cf_h2;
mod memory_budget;
pub(crate) mod policy;
mod response;
use policy::Policy;
use std::{
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};
use tg_ws_proxy_rs::{config::Config, server};
use tokio::sync::oneshot;
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Routes {
    cf: bool,
    workers: engine::Workers,
    proxy: engine::ProxyDomains,
    no_tcp: bool,
}
impl From<&engine::Config> for Routes {
    fn from(config: &engine::Config) -> Self {
        Self {
            cf: config.telegram_cf,
            workers: config.telegram_workers.clone(),
            proxy: config.telegram_proxy.clone(),
            no_tcp: config.telegram_no_tcp,
        }
    }
}
pub struct Telegram {
    pub state: Arc<Mutex<String>>,
    pub report: crate::tg_check::Results,
    routes: Routes,
    pub policy: Arc<Policy>,
    started: std::time::Instant,
    requests: tokio::sync::mpsc::Sender<Arc<Vec<String>>>,
    stop: Option<oneshot::Sender<()>>,
    worker: Option<thread::JoinHandle<()>>,
}
impl Telegram {
    pub fn check(&self, state: &Mutex<engine::Engine>) {
        if !self.state.lock().unwrap().starts_with("SOCKS5 ·") {
            return;
        }
        let mut engine = state.lock().unwrap();
        let mut report = self.report.lock().unwrap();
        if report.iter().any(|r| r.stage == "pending") {
            return;
        }
        let domains = Arc::new(
            engine::TELEGRAM_DCS
                .into_iter()
                .map(u32::from)
                .flat_map(|dc| {
                    [false, true]
                        .into_iter()
                        .flat_map(move |media| self.policy.names(dc, media))
                })
                .collect::<Vec<_>>(),
        );
        engine.diagnostic_hosts = Arc::downgrade(&domains);
        if self.requests.try_send(domains).is_ok() {
            report.clear();
            for dc in engine::TELEGRAM_DCS {
                for media in [false, true] {
                    report.push(engine::DcCheck {
                        via: String::new(),
                        dc,
                        media,
                        stage: "pending".into(),
                        ms: 0,
                    });
                }
            }
        }
    }
    pub fn needs_restart(&self, routes: &Routes) -> bool {
        routes != &self.routes
            || (self
                .worker
                .as_ref()
                .is_some_and(thread::JoinHandle::is_finished)
                && self.started.elapsed() >= Duration::from_secs(15))
    }
    pub fn start(routes: Routes) -> Self {
        let report = crate::tg_check::Results::default();
        let data = report.clone();
        let (requests, jobs) = tokio::sync::mpsc::channel(1);
        let state = Arc::new(Mutex::new("Запуск…".into()));
        let status = state.clone();
        let (stop, rx) = oneshot::channel();
        let mut cfg = Config::embedded_defaults().with_defaults();
        let policy = Arc::new(Policy::new(&cfg, &routes));
        let activity = policy.activity.clone();
        cfg.router = Some(policy.clone());
        // Выбор адреса выполняет Policy. Внутренний пул сервера при этом не используется.
        cfg.pool_size = 0;
        let worker = thread::spawn(move || {
            cfg.host = Some("127.0.0.1".into());
            cfg.port = 0;
            cfg.socks_enabled = true;
            cfg.socks_host = std::net::Ipv4Addr::LOCALHOST.into();
            cfg.socks_port = 11443;
            cfg.max_connections = Some(96);
            cfg.no_outbound_proxy = true;
            cfg.skip_tls_verify = false;
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    *status.lock().unwrap() = e.to_string();
                    return;
                }
            };
            rt.spawn(crate::tg_check::listen(jobs, data, activity));
            let r = rt.block_on(server::run_with_listen(
                cfg,
                async {
                    let _ = rx.await;
                },
                |info| {
                    *status.lock().unwrap() = info
                        .socks_addr
                        .map_or_else(|| "Нет SOCKS5".into(), |addr| format!("SOCKS5 · {addr}"));
                },
            ));
            if let Err(e) = r {
                *status.lock().unwrap() = e.to_string()
            }
            rt.shutdown_timeout(Duration::from_secs(1));
        });
        Self {
            report,
            routes,
            policy,
            started: std::time::Instant::now(),
            requests,
            state,
            stop: Some(stop),
            worker: Some(worker),
        }
    }
}
impl Drop for Telegram {
    fn drop(&mut self) {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
        if let Some(t) = self.worker.take() {
            let _ = t.join();
        }
    }
}
