//! Адаптер Windows для закреплённой версии протоколов R2O.
mod discovery;
mod domain;
pub use domain::registrable_domain;
mod learning;
pub use learning::Entry;
mod path;
mod protector;
pub use discovery::*;
pub use path::*;
pub use protector::*;
pub use r2o_core::tls::is_discord_rtc_websocket_port;
#[cfg(windows)]
pub mod win;

use serde::{Deserialize, Serialize};
use std::io;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const SERVICE: &str = "R2WDesktop";

pub trait PacketIo {
    // Отдельная очередь WinDivert позволяет задержать оригинал вне блокировки движка.
    fn binding(&mut self, packet: &[u8]) -> io::Result<()> {
        self.send(packet)
    }
    fn send(&mut self, packet: &[u8]) -> io::Result<()>;
}
pub trait Routing {
    fn context(&self) -> io::Result<String>;
}
pub trait Storage {
    fn load(&self) -> io::Result<Config>;
    fn store(&self, data: &Config) -> io::Result<()>;
}
pub trait ServiceControl {
    fn start(&self) -> io::Result<()>;
}
pub trait Ipc {
    fn request(&self, command: Command) -> io::Result<Snapshot>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Command {
    Status,
    Overview,
    Monitor,
    Enable,
    Disable,
    Stop,
    Clear,
    Probe,
    MetaOn,
    MetaOff,
    MetaProduct(u8, bool),
    MetaCheck,
    TelegramCheck,
    TelegramCf(bool),
    TelegramOn,
    TelegramOff,
}

#[derive(Default, Serialize, Deserialize, Clone)]
#[serde(default)]
pub struct Config {
    pub enabled: bool,
    pub catalog: Catalog,
    #[serde(default)]
    pub meta_enabled: bool,
    pub telegram: bool,
    #[serde(default)]
    pub telegram_cf: bool,
    #[serde(default)]
    pub meta_disabled: u8,
}
#[derive(Default, Serialize, Deserialize, Clone)]
#[serde(default)]
pub struct Stats {
    pub packets: u64,
    pub local_errors: u64,
    pub applied: u64,
    pub ack: u64,
    pub connected: u64,
    pub protocol: u64,
    pub application: u64,
    pub active: usize,
    pub cached: u64,
    pub timeouts: u64,
    pub meta: u64,
    pub meta_repaired: u64,
    pub rtc_hello: u64,
    pub rtc_reply: u64,
    pub rtc_port: Option<u16>,
    pub rtc_stage: u8,
    pub tls_alerts: u64,
    pub client_tls: ClientDiagnostics,
    pub family_trials: u64,
    pub ranked: u64,
    pub strikes: u64,
    pub fallbacks: u64,
    pub reassembled: u64,
    pub early: u64,
    pub retries: u64,
    pub started: u64,
    pub probe_ok: u64,
    pub probe_fail: u64,
    pub probe_unknown: u64,
    pub pending_checks: usize,
    pub learned: usize,
    pub voice_requests: u64,
    pub voice_retries: u64,
    pub voice_replies: u64,
    pub voice_stun: u64,
    pub voice_timeouts: u64,
    pub voice_in: u64,
    pub voice_out: u64,
    pub voice_stage: u8,
    pub voice_ms: Option<u64>,
    pub voice: u64,
    pub voice_recent: usize,
    pub last_ms: Option<u64>,
    pub warm_ms: Option<u64>,
    pub cold_ms: Option<u64>,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TelegramActivity {
    pub active: usize,
    pub confirmed: usize,
    pub media: usize,
    pub tcp: usize,
    pub sent: u64,
    pub received: u64,
    pub stalls: u64,
    pub failures: u64,
    pub last_error: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct DcCheck {
    pub dc: u8,
    pub media: bool,
    pub stage: String,
    pub ms: u64,
}
#[derive(Default, Serialize, Deserialize, Clone)]
pub struct Snapshot {
    #[serde(default)]
    pub catalog_revision: String,
    #[serde(default)]
    pub network_epoch: String,
    #[serde(default)]
    pub process_times: Option<(u64, u64)>,
    pub version: String,
    pub running: bool,
    pub enabled: bool,
    pub desired: bool,
    pub network: String,
    pub error: String,
    pub probe: String,
    pub cpu: f64,
    pub memory: u64,
    pub stats: Stats,
    pub catalog: Vec<Binding>,
    #[serde(default)]
    pub experience: Vec<Entry>,
    pub log: Vec<String>,
    #[serde(default)]
    pub activity: Vec<Observation>,
    #[serde(default)]
    pub outcomes: Vec<Observation>,
    #[serde(default)]
    pub capacity: usize,
    #[serde(default)]
    pub meta_enabled: bool,
    pub telegram: bool,
    #[serde(default)]
    pub telegram_cf: bool,
    #[serde(default)]
    pub meta_disabled: u8,
    pub telegram_status: String,
    #[serde(default)]
    pub telegram_activity: TelegramActivity,
    #[serde(default)]
    pub dc_checks: Vec<DcCheck>,
    #[serde(default)]
    pub protection: Vec<Protection>,
}
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Ограниченный локальный снимок Discovery. В Config не сохраняется.
#[derive(Clone, Serialize, Deserialize)]
pub struct Observation {
    pub id: u64,
    pub attempt: usize,
    pub acked: bool,
    pub at: u64,
    pub host: String,
    pub endpoint: std::net::SocketAddr,
    pub transport: u8,
    pub shape: u8,
    pub recipe: Recipe,
    pub warm: bool,
    pub ms: u64,
    pub stage: String,
}
