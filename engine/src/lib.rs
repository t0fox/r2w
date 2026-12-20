//! Адаптер Windows для закреплённой версии протоколов R2O.
pub mod boxes;
mod discovery;
mod domain;
pub mod domain_state;
pub use domain::registrable_domain;
mod exclusions;
pub use exclusions::{ExclusionEdit, Exclusions};
pub mod geneva;
pub use geneva::GenevaRules;
mod learning;
mod selection;
mod synthesis;
pub use synthesis::Synthesis;
mod probe_packets;
pub use learning::Entry;
pub use probe_packets::probe_packets;
pub use r2o_core::packet::PacketView;
mod path;
mod protector;
pub mod r2o_volume;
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

mod telegram;
pub use r2o_core::telegram_cf::{
    ATTEMPT_LIMIT as TG_ATTEMPT_LIMIT, HISTORY_LIMIT as TG_HISTORY_LIMIT,
};
pub use telegram::{ProxyDomains, Workers};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Command {
    Status,
    Overview,
    Monitor,
    TelegramMonitor,
    Enable,
    Disable,
    Stop,
    Clear,
    Exclusions(ExclusionEdit),
    Geneva { previous: String, text: String },
    Probe,
    MetaOn,
    MetaOff,
    MetaProduct(u8, bool),
    MetaCheck,
    TelegramCheck,
    TelegramCf(bool),
    TelegramWorkers(Workers),
    TelegramRoutes(Workers, ProxyDomains),
    TelegramNoTcp(bool),
    TelegramOn,
    TelegramOff,
}

impl Command {
    pub fn partial(&self) -> bool {
        matches!(self, Self::Monitor | Self::Overview | Self::TelegramMonitor)
    }
    pub fn query(&self) -> bool {
        self.partial() || matches!(self, Self::Status)
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            enabled: false,
            catalog: Catalog::default(),
            exclusions: Exclusions::default(),
            geneva: GenevaRules::default(),
            meta_enabled: false,
            telegram: false,
            telegram_cf: true,
            telegram_workers: Workers::default(),
            telegram_proxy: ProxyDomains::default(),
            telegram_no_tcp: false,
            meta_disabled: 0,
        }
    }
}
#[derive(Serialize, Deserialize, Clone)]
#[serde(default)]
pub struct Config {
    pub enabled: bool,
    pub catalog: Catalog,
    #[serde(
        skip_serializing_if = "Exclusions::blank",
        serialize_with = "exclusions::store",
        deserialize_with = "exclusions::restore"
    )]
    pub exclusions: Exclusions,
    #[serde(skip_serializing_if = "GenevaRules::blank")]
    pub geneva: GenevaRules,
    #[serde(default)]
    pub meta_enabled: bool,
    pub telegram: bool,
    pub telegram_cf: bool,
    pub telegram_workers: Workers,
    #[serde(skip_serializing_if = "ProxyDomains::is_default")]
    pub telegram_proxy: ProxyDomains,
    pub telegram_no_tcp: bool,
    #[serde(default)]
    pub meta_disabled: u8,
}
impl Config {
    pub fn set_geneva(&mut self, previous: &str, text: String) -> std::io::Result<()> {
        if previous != self.geneva.text() {
            return Err(std::io::Error::other(
                "Правила Geneva уже изменились. Обновите список перед сохранением.",
            ));
        }
        let next = GenevaRules::parse(text)?;
        self.geneva = next;
        Ok(())
    }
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
    pub group_trials: u64,
    pub group_replies: u64,
    pub own_trials: u64,
    pub own_replies: u64,
    pub domain_groups: usize,
    pub domain_observations: usize,
    pub groups_frozen: bool,
    pub groups_disabled: bool,
    pub ranked: u64,
    pub strikes: u64,
    pub fallbacks: u64,
    pub reassembled: u64,
    pub early: u64,
    pub retries: u64,
    pub synthesized: u64,
    pub syn_started: u64,
    pub syn_checked: u64,
    pub syn_applied: u64,
    pub syn_verified: u64,
    pub syn_expired: u64,
    pub syn_deferred: u64,
    pub geneva_applied: u64,
    pub geneva_skipped: u64,
    pub geneva_replies: u64,
    pub h3_first_status: Option<u16>,
    pub h3_series: u64,
    pub h3_requests: u64,
    pub h3_responses: u64,
    pub h3_datagrams: u64,
    pub h3_series_bytes: u64,
    pub h3_app_bytes: u64,
    pub h3_budget_passed: u64,
    pub raw_started: u64,
    pub raw_syn_ack: u64,
    pub raw_sent: u64,
    pub raw_ack: u64,
    pub raw_tls: u64,
    pub raw_verified: u64,
    pub raw_local: u64,
    pub h3_started: u64,
    pub h3_completed: u64,
    pub h3_ok: u64,
    pub h3_http_error: u64,
    pub h3_timeout: u64,
    pub h3_failed: u64,
    pub h3_unknown: u64,
    pub h3_dns: u64,
    pub h3_limit: u64,
    pub h3_local: u64,
    pub h3_progress: u64,
    pub h3_partial_bytes: u64,
    pub h3_progress_status: Option<u16>,
    pub h3_bytes: u64,
    pub h3_last_status: Option<u16>,
    pub started: u64,
    pub probe_ok: u64,
    pub probe_fail: u64,
    pub probe_unknown: u64,
    pub pending_checks: usize,
    pub running_checks: usize,
    pub check_limit: usize,
    pub expired_checks: u64,
    pub cancelled_checks: u64,
    pub dropped_checks: u64,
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
    pub cf_proxy: usize,
    pub cf_worker: usize,
    pub cf_h2: usize,
    pub direct_wss: usize,
    pub dc203: usize,
    pub dial_failures: u64,
    pub last_dial_error: String,
    pub sent: u64,
    pub received: u64,
    pub stalls: u64,
    pub failures: u64,
    pub last_error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime: Option<TelegramRuntime>,
    pub supports_monitor: bool,
}

// Значения за время работы прокси. Список активных сеансов ограничен,
// а общие счётчики учитывают и сеансы за пределами списка.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TelegramRuntime {
    pub active_connections: usize,
    pub accepted_connections: u64,
    pub mtproto_success: u64,
    pub mtproto_failure: u64,
    pub client_response_latency_samples: usize,
    pub client_response_latency_last_us: u64,
    pub client_response_latency_p50_us: u64,
    pub client_response_latency_p95_us: u64,
    pub last_success_dc: u32,
    pub last_success_route: String,
    pub last_success_latency_ms: u64,
    pub active_sessions: Vec<TelegramSession>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub recent_sessions: Vec<TelegramSession>,
    pub sessions_by_route: std::collections::BTreeMap<String, u64>,
    pub ttfb: std::collections::BTreeMap<String, TelegramPercentiles>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TelegramSession {
    pub id: u64,
    pub dc: u32,
    pub is_media: bool,
    pub transport: String,
    pub connected: bool,
    pub upstream_host: String,
    pub edge_ip: Option<std::net::IpAddr>,
    pub wire: String,
    pub first_response_ms: Option<u64>,
    pub bytes_from_clients: u64,
    pub bytes_from_upstreams: u64,
    pub attempts: Vec<String>,
    pub end: String,
    pub duration_ms: u64,
    pub ws_close_code: Option<u16>,
    pub socket_errno: Option<i32>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TelegramPercentiles {
    pub count: usize,
    pub p50_ms: u64,
    pub p95_ms: u64,
    pub p99_ms: u64,
}

pub const TELEGRAM_DCS: [u8; 6] = [1, 2, 3, 4, 5, 203];

#[derive(Clone, Serialize, Deserialize)]
pub struct DcCheck {
    #[serde(default)]
    pub via: String,
    pub dc: u8,
    pub media: bool,
    pub stage: String,
    pub ms: u64,
}
#[derive(Default, Serialize, Deserialize, Clone)]
pub struct Snapshot {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub field_trace: Vec<[u32; 10]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclusions: Option<Exclusions>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub exclusion_error: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geneva: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub geneva_error: String,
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
    pub boxes: Vec<boxes::BoxRecord>,
    #[serde(default)]
    pub experience: Vec<Entry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prior_plans: Vec<Entry>,
    #[serde(default, skip_serializing_if = "domain_state::DomainState::empty")]
    pub domain_state: domain_state::DomainState,
    pub log: Vec<String>,
    #[serde(default)]
    pub activity: Vec<Observation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path_checks: Vec<CheckStatus>,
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
    pub telegram_workers: Workers,
    #[serde(default, skip_serializing_if = "ProxyDomains::is_default")]
    pub telegram_proxy: ProxyDomains,
    #[serde(default)]
    pub telegram_no_tcp: bool,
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

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanSource {
    Exact,
    Group,
    Sibling,
    Saved,
    DirectCheck,
    Standard,
    Synthesized,
    FirstSyn,
    Geneva,
    Probe,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanRef {
    pub box_id: String,
    pub plan_id: String,
}
impl PlanRef {
    fn from_binding(row: &Binding) -> Option<Self> {
        let r = &row.report;
        (!r.box_id.is_empty() && !r.plan_id.is_empty()).then(|| Self {
            box_id: r.box_id.clone(),
            plan_id: r.plan_id.clone(),
        })
    }
}

// При подборе коробка, предложившая программу, и владелец подтверждения
// могут отличаться. Храним обе ссылки в событии до следующего обновления.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Execution {
    pub network: String,
    pub interface: u32,
    pub backend: u16,
    pub profile: u8,
    pub prefix: bool,
    pub source: PlanSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub picked: Option<PlanRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved: Option<PlanRef>,
}

/// Ограниченный локальный снимок Discovery. В Config не сохраняется.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution: Option<Execution>,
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
