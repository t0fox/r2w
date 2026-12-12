//! Учёт сигналов TLS из r2o-controller/src/discovery/outcomes/client.rs (AGPL-3.0-only).
//! Номер потока и поколение каталога Windows заменяют идентификатор исполнения контроллера.
use super::*;
use r2o_core::control::ClientTlsLevel as Level;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::VecDeque;

const FLOW_CAPACITY: usize = 48;
const FLOW_TTL: Duration = Duration::from_secs(30);

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct ClientDiagnostics {
    pub applied_only: u64,
    pub recheck: u64,
    pub transport_ack: u64,
    pub encrypted_record: u64,
    pub explicit_peer_alert: u64,
    pub server_hello: u64,
    pub suppressed_preferences: u64,
    pub recovered: u64,
    pub last: Option<Cow<'static, str>>,
}

impl ClientDiagnostics {
    fn count(&mut self, level: Level) -> &mut u64 {
        match level {
            Level::Applied => &mut self.applied_only,
            Level::Recheck => &mut self.recheck,
            Level::Ack => &mut self.transport_ack,
            Level::EncryptedRecord => &mut self.encrypted_record,
            Level::FatalAlert => &mut self.explicit_peer_alert,
            Level::ServerHello => &mut self.server_hello,
        }
    }
}

impl ClientDiagnostics {
    pub(super) fn promote(&mut self, f: &mut Flow, level: Level, reason: &'static str) {
        if f.http.is_some() || f.quic.is_some() || f.level.is_some_and(|prior| prior >= level) {
            return;
        }
        let previous = f.level.replace(level);
        if let Some(previous) = previous {
            let count = self.count(previous);
            *count = count.saturating_sub(1);
        }
        let count = self.count(level);
        *count = count.saturating_add(1);
        self.last = Some(Cow::Borrowed(reason));
    }
}

#[derive(Default)]
pub(super) struct Alerts(VecDeque<(Key, Flow)>);
impl Alerts {
    pub(super) fn prune(&mut self, at: Instant) {
        self.0
            .retain(|(_, f)| at.saturating_duration_since(f.start) <= FLOW_TTL);
    }
    pub(super) fn forget(&mut self, k: &Key) {
        self.0.retain(|(key, _)| key != k);
    }
    fn remember(&mut self, k: Key, f: Flow) {
        if self.0.len() >= FLOW_CAPACITY {
            self.0.pop_front();
        }
        self.0.push_back((k, f));
    }
}

impl Engine {
    fn reconcile_alert(&mut self, f: &Flow) -> &'static str {
        if f.generation != self.generation || f.target.network != self.network || f.superseded {
            return "unmatched-execution";
        }
        if f.catalog_revision != self.catalog_revision {
            return "catalog-changed";
        }
        if f.address_only
            || f.target.prefix
            || !matches!(f.target.profile, 1 | 2)
            || !matches!(f.target.shape, SHAPE_MODERN | SHAPE_LEGACY)
        {
            return "unknown-client-profile";
        }
        let wall = now();
        if !f.warm
            || self.config.catalog.exact(&f.target, wall) != Some(f.recipe)
            || self
                .failed
                .get(&f.target)
                .is_some_and(|s| s.last_flow > f.id)
        {
            return "no-current-owner";
        }
        if !self.config.catalog.strike(&f.target, f.recipe, wall, f.id) {
            return "no-comparable-local-success";
        }
        self.stats.client_tls.suppressed_preferences += 1;
        self.stats.strikes += 1;
        self.catalog_revision += 1;
        self.dirty = true;
        "preference-withdrawn"
    }
    pub(super) fn client_alert(&mut self, k: Key, mut f: Flow, at: Instant) {
        let reason = self.reconcile_alert(&f);
        self.stats
            .client_tls
            .promote(&mut f, Level::FatalAlert, reason);
        self.stats.tls_alerts += 1;
        self.observe(&f, at, "alert");
        self.reject(&f, at);
        self.alerts.remember(k, f);
    }
    // Ответ в том же диапазоне TCP может опровергнуть отказ. Он не подтверждает
    // новый план и не отменяет результаты более позднего исполнения.
    pub(super) fn later_hello(&mut self, k: &Key, seq: u32, ack: u32, data: &[u8], at: Instant) {
        if self.alerts.0.is_empty() || data.first() != Some(&22) {
            return;
        }
        let Some(index) = self.alerts.0.iter().position(|(key, f)| {
            key == k
                && f.generation == self.generation
                && f.next == seq
                && ack == f.end
                && at.saturating_duration_since(f.start) <= FLOW_TTL
        }) else {
            return;
        };
        let reply = tls::parse(data);
        if !reply.is_server_hello || reply.record_end.is_none() {
            return;
        }
        let Some((_, mut f)) = self.alerts.0.remove(index) else {
            return;
        };
        self.stats
            .client_tls
            .promote(&mut f, Level::ServerHello, "later-server-hello");
        if self.config.catalog.recover(&f.target, f.recipe, f.id) {
            self.stats.client_tls.recovered += 1;
            self.catalog_revision += 1;
            self.dirty = true;
        }
        if self
            .failed
            .get(&f.target)
            .is_some_and(|s| s.last_flow == f.id)
        {
            self.failed.remove(&f.target);
            self.checks.cancel(&f.target);
        }
        self.outcomes.retain(|row| row.id != f.id);
        self.observe(&f, at, "protocol");
        self.stats.protocol += 1;
        if f.target.is_rtc() {
            self.stats.rtc_reply += 1;
        }
    }
}
