use std::{
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};
use tg_ws_proxy_rs::{config::Config, server};
use tokio::sync::oneshot;
pub struct Telegram {
    pub use_warp: bool,
    pub state: Arc<Mutex<String>>,
    stop: Option<oneshot::Sender<()>>,
    worker: Option<thread::JoinHandle<()>>,
}
impl Telegram {
    pub fn start(use_warp: bool) -> Self {
        let state = Arc::new(Mutex::new("Запуск…".into()));
        let status = state.clone();
        let (stop, rx) = oneshot::channel();
        let worker = thread::spawn(move || {
            let mut cfg = Config::embedded_defaults();
            cfg.host = Some("127.0.0.1".into());
            cfg.port = 0;
            cfg.socks_enabled = true;
            cfg.socks_host = std::net::Ipv4Addr::LOCALHOST.into();
            cfg.socks_port = 11443;
            cfg.max_connections = Some(96);
            cfg.no_outbound_proxy = true;
            if use_warp {
                cfg.outbound_proxy = Some(crate::warp::SOCKS.into());
            }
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
            let r = rt.block_on(server::run_with_listen(
                cfg.with_defaults(),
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
            use_warp,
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
