//! Windows policy around the pinned upstream protocol implementation.
mod discovery;
mod path;
pub use discovery::*;
pub use path::*;
#[cfg(windows)]
pub mod win;

use serde::{Deserialize, Serialize};
use std::io;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const SERVICE: &str = "R2WDesktop";

pub trait PacketIo {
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
    Enable,
    Disable,
    Stop,
    Clear,
    Probe,
    DnsOn,
    DnsOff,
    TelegramOn,
    TelegramOff,
    WarpOn,
    WarpOff,
}

#[derive(Default, Serialize, Deserialize, Clone)]
#[serde(default)]
pub struct Config {
    pub enabled: bool,
    pub catalog: Catalog,
    pub dns: bool,
    pub telegram: bool,
    pub use_warp: bool,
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
    pub dns: u64,
    pub dns_blocked: u64,
    pub meta: u64,
    pub voice: u64,
    pub last_ms: Option<u64>,
    pub warm_ms: Option<u64>,
    pub cold_ms: Option<u64>,
}
#[derive(Default, Serialize, Deserialize, Clone)]
pub struct Snapshot {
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
    pub log: Vec<String>,
    pub dns: bool,
    pub telegram: bool,
    pub use_warp: bool,
    pub telegram_status: String,
    pub warp: String,
    pub warp_available: bool,
}
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
