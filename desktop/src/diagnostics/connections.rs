//! Связь между событиями, очередью и результатами только внутри одного
//! снимка. Исходные адреса и ключи остаются в памяти до обезличивания.
use engine::{Observation, Snapshot, Target};
use serde::Serialize;
use std::collections::HashMap;
use std::net::SocketAddr;

#[derive(Hash, Eq, PartialEq)]
struct Scope<'a> {
    host: &'a str,
    peer: SocketAddr,
    network: &'a str,
    interface: u32,
    backend: u16,
    transport: u8,
    shape: u8,
    profile: u8,
    prefix: bool,
}

impl<'a> Scope<'a> {
    fn event(row: &'a Observation) -> Option<Self> {
        let run = row.execution.as_ref()?;
        Some(Self {
            host: &row.host,
            peer: row.endpoint,
            network: &run.network,
            interface: run.interface,
            backend: run.backend,
            transport: row.transport,
            shape: row.shape,
            profile: run.profile,
            prefix: run.prefix,
        })
    }

    fn target(row: &'a Target) -> Self {
        Self {
            host: &row.host,
            peer: row.endpoint,
            network: &row.network,
            interface: row.interface,
            backend: row.backend,
            transport: row.transport,
            shape: row.shape,
            profile: row.profile,
            prefix: row.prefix,
        }
    }

    // Не объединяем очищенные данные или записи с неизвестным профилем.
    fn known(&self) -> bool {
        !self.host.is_empty()
            && !self.peer.ip().is_unspecified()
            && self.peer.port() != 0
            && !self.network.is_empty()
            && self.interface != 0
            && self.backend != 0
            && (self.transport == 17 || self.transport == 6 && matches!(self.profile, 1 | 2))
    }
}

#[derive(Default, Serialize)]
pub struct Connections {
    // Позиции соответствуют массивам в обезличенном Snapshot. Пропущен
    // контекст старого движка — ставим null, не угадываем цель по порту.
    activity: Vec<Option<usize>>,
    outcomes: Vec<Option<usize>>,
    path_checks: Vec<Option<usize>>,
    pub tcp_timeouts_without_ack: usize,
    pub tcp_timeouts_after_ack: usize,
    pub repeated_tcp_timeout_targets: usize,
    pub tcp_incomplete: usize,
    pub tcp_resets: usize,
    pub tcp_alerts: usize,
    pub http_errors: usize,
}

impl Connections {
    pub fn from_snapshot(s: &Snapshot) -> Self {
        let mut keys = HashMap::new();
        let mut identify = |key| {
            let id = keys.len() + 1;
            *keys.entry(key).or_insert(id)
        };
        let mut result = Self::default();
        let mut timed_out = HashMap::<usize, Option<u64>>::new();
        for r in s.activity.iter().take(super::ACTIVITY) {
            result
                .activity
                .push(Scope::event(r).filter(Scope::known).map(&mut identify));
        }
        for r in s.outcomes.iter().take(super::OUTCOMES) {
            let scope = Scope::event(r).filter(Scope::known).map(&mut identify);
            result.outcomes.push(scope);
            if r.transport != 6 {
                continue;
            }
            match r.stage.as_str() {
                "timeout" => {
                    if r.acked {
                        result.tcp_timeouts_after_ack += 1;
                    } else {
                        result.tcp_timeouts_without_ack += 1;
                    }
                    // Второй отдельный поток, а не второй снимок того же потока.
                    if let Some(scope) = scope
                        && r.id != 0
                    {
                        let first = timed_out.entry(scope).or_insert(Some(r.id));
                        if first.is_some_and(|id| id != r.id) {
                            result.repeated_tcp_timeout_targets += 1;
                            *first = None;
                        }
                    }
                }
                "incomplete" => result.tcp_incomplete += 1,
                "alert" => result.tcp_alerts += 1,
                "reset" => result.tcp_resets += 1,
                "http_error" => result.http_errors += 1,
                _ => {}
            }
        }
        for r in s.path_checks.iter().take(super::CHECKS) {
            let scope = Scope::target(&r.target);
            result
                .path_checks
                .push(scope.known().then(|| identify(scope)));
        }
        result
    }
}
