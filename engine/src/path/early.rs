//! Временная привязка на первом SYN по r2o_install_syn_probe и
//! r2o_executed_syn_probe (R2O e34cb8a, AGPL-3.0-only). Сам SYN принадлежит
//! Windows. Проба действует только на первый ClientHello этого же соединения.
use super::*;

const LIMIT: usize = 128;
const TTL: Duration = Duration::from_secs(6);

// WATCH может доставить SYN/ACK уже после ClientHello из очереди ACTIVE.
#[derive(Clone, Copy)]
pub(super) enum Handshake {
    Unknown,
    Pending(Instant),
    Measured(Duration),
}

impl Handshake {
    // r2o-datapath/src/engine.rs::tcp_silence_event
    fn silence_delay(self) -> Duration {
        match self {
            Self::Measured(rtt) => rtt
                .saturating_mul(8)
                .clamp(Duration::from_secs(1), Duration::from_secs(5)),
            _ => Duration::from_secs(2),
        }
    }
}

impl Flow {
    fn waiting_for_tls(&self) -> bool {
        self.target.transport == 6
            && self.http.is_none()
            && !self.address_only
            && !self.target.prefix
            && !self.warm
            && !self.target.is_rtc()
            && self.recipe != Recipe::Geneva
            && !self.superseded
            && !self.client_fin
            && !self.received_payload
            && (self.acked || self.reference_ttl.is_some())
    }

    pub(super) fn silent(&self, at: Instant) -> bool {
        self.waiting_for_tls()
            && (self.repeated
                || at.saturating_duration_since(self.start) >= self.handshake.silence_delay())
    }
}

#[derive(Default)]
pub(super) struct Plans(HashMap<Key, Plan>);

pub(super) struct Plan {
    deadline: Instant,
    client: u32,
    server: Option<u32>,
    // У неизвестного адреса ещё нет имени. Для повторной попытки сохраняем
    // полный контекст отказа и сверяем его с реальным SNI и профилем клиента.
    scope: Option<Target>,
    pub(super) recipe: Recipe,
    execution: Option<u64>,
}

impl Plans {
    pub(super) fn prune(&mut self, at: Instant, stats: &mut Stats) {
        let before = self.0.len();
        self.0.retain(|_, entry| at < entry.deadline);
        stats.syn_expired += (before - self.0.len()) as u64;
    }

    pub(super) fn forget(&mut self, key: &Key) {
        self.0.remove(key);
    }

    pub(super) fn reply(&mut self, key: &Key, ack: u32, seq: u32, at: Instant, stats: &mut Stats) {
        if let Some(p) = self.0.get_mut(key)
            && p.client == ack
            && p.server.is_none()
            && at < p.deadline
        {
            p.server = Some(seq.wrapping_add(1));
            stats.syn_checked += 1;
        }
    }

    pub(super) fn take(
        &mut self,
        key: &Key,
        target: &Target,
        seq: u32,
        next: u32,
        at: Instant,
        stats: &mut Stats,
    ) -> Option<Plan> {
        let p = self.0.remove(key)?;
        if at >= p.deadline {
            stats.syn_expired += 1;
            return None;
        }
        // WATCH может получить копию SYN/ACK позже ACTIVE. Если она уже
        // пришла, номер сервера обязан совпасть с ACK клиента.
        if p.execution.is_some()
            || p.client != seq
            || p.server.is_some_and(|s| s != next)
            || p.scope.as_ref().is_some_and(|s| s != target)
            || target.prefix
            || !Exclusions::valid_domain(&target.host)
            || r2o_core::cidr::is_ru_host(&target.host) && target.video_cluster().is_none()
            || !p.recipe.compatible(target)
        {
            return None;
        }
        Some(p)
    }

    pub(super) fn applied(&mut self, key: Key, mut plan: Plan, id: u64, stats: &mut Stats) {
        plan.execution = Some(id);
        self.0.insert(key, plan);
        stats.syn_applied += 1;
    }

    pub(super) fn finish(&mut self, f: &Flow, at: Instant, hello: bool, stats: &mut Stats) -> bool {
        let Some(key) = self
            .0
            .iter()
            .find_map(|(key, p)| (p.execution == Some(f.id)).then_some(*key))
        else {
            return false;
        };
        let p = self.0.remove(&key).unwrap();
        if at >= p.deadline {
            stats.syn_expired += 1;
            return false;
        }
        if hello
            && p.recipe == f.recipe
            && p.client == f.first_seq
            && p.server.is_none_or(|s| s == f.next)
            && f.acked
        {
            stats.syn_verified += 1;
            return true;
        }
        false
    }
}

impl Engine {
    pub(super) fn syn_ack(&mut self, key: &Key, ack: u32, seq: u32, ttl: u8, at: Instant) {
        let next = seq.wrapping_add(1);
        if let Some(s) = self.syn.get_mut(key)
            && s.ack == ack
            && s.reply.is_none()
            && at.saturating_duration_since(s.start) < Duration::from_secs(30)
        {
            s.reply = Some((next, at.saturating_duration_since(s.start), ttl));
        } else if let Some(f) = self.flows.get_mut(key)
            && let Handshake::Pending(start) = f.handshake
            && f.first_seq == ack
            && f.next == next
            && at.saturating_duration_since(start) < Duration::from_secs(30)
        {
            f.handshake = Handshake::Measured(at.saturating_duration_since(start));
            f.reference_ttl = Some(ttl);
        } else {
            return;
        }
        self.stats.connected += 1;
        self.early.reply(key, ack, seq, at, &mut self.stats);
    }

    // Молчание меняет очередь только у нового потока. До истечения обычного
    // срока исходный поток может подтвердиться или получить данные сервера.
    pub(super) fn quiet_recipes(&self, target: &Target, at: Instant) -> u16 {
        if target.transport != 6 || target.prefix {
            return 0;
        }
        self.quiet
            .iter()
            .filter_map(|(key, id)| {
                if key.peer != target.endpoint || key.interface != target.interface {
                    return None;
                }
                let f = self.flows.get(key)?;
                if f.source == PlanSource::FirstSyn
                    && !self.early.0.get(key).is_some_and(|p| {
                        p.execution == Some(*id) && p.recipe == f.recipe && at < p.deadline
                    })
                {
                    return None;
                }
                (f.id == *id && &f.target == target && f.waiting_for_tls()).then(|| f.recipe.bit())
            })
            .fold(0, |mask, bit| mask | bit)
    }

    pub(super) fn opening(&mut self, key: Key, ack: u32, at: Instant) {
        self.alerts.forget(&key);
        if self.syn.get(&key).is_some_and(|opening| opening.ack == ack)
            || self.flows.get(&key).is_some_and(|f| f.first_seq == ack)
        {
            // Повтор SYN не продлевает срок и не меняет выбранную программу.
            self.stats.retries += 1;
            return;
        }
        self.flows.remove(&key);
        self.early.forget(&key);
        if self.syn.len() >= MAX_FLOWS && !self.syn.contains_key(&key) {
            self.stats.syn_deferred += 1;
            return;
        }
        let catalog = &self.config.catalog;
        let wall = now();
        let same = |t: &Target| {
            t.transport == 6
                && t.endpoint == key.peer
                && t.network == self.network
                && t.interface == key.interface
        };
        let hint = catalog
            .rows
            .iter()
            .find(|row| same(&row.target) && catalog.usable(row, &row.target, wall))
            .and_then(|row| {
                if catalog.boxes.len() <= 1 {
                    Some(row)
                } else {
                    catalog.exact_binding(&row.target, wall)
                }
            })
            .map(|row| (row.clone(), self.catalog_revision));
        let known = hint.is_some();
        self.syn.insert(
            key,
            Opening {
                ack,
                start: at,
                reply: None,
                hint,
            },
        );

        // Точные привязки не вытесняем. На дополнительных портах RTC обычная
        // проверка в inspect требует реального имени *.discord.media.
        if known
            || self.network.is_empty()
            || key.interface == 0
            || !public_endpoint(key.peer.ip())
            || !is_discord_rtc_websocket_port(key.peer.port())
        {
            return;
        }
        let plans = &mut self.early;
        if plans.0.len() >= LIMIT / 2 {
            plans.prune(at, &mut self.stats);
        }
        if plans.0.len() >= LIMIT
            || plans.0.keys().any(|k| {
                k.peer == key.peer
                    && k.interface == key.interface
                    && (plans.0.len() >= LIMIT / 2 || k.local.port() == key.local.port())
            })
        {
            self.stats.syn_deferred += 1;
            return;
        }
        // Для нового IP используем первый штатный вариант Windows. После
        // ошибки учитываем уже испробованные варианты только у этой цели.
        let (scope, recipe) = if let Some((t, failed)) = self
            .failed
            .iter()
            .filter(|(t, _)| same(t))
            .max_by_key(|(_, f)| f.last)
        {
            if self.config.exclusions.matches(t)
                || t.prefix
                || self
                    .diagnostic_hosts
                    .upgrade()
                    .is_some_and(|names| names.contains(&t.host))
            {
                return;
            }
            let mut list = candidates(t, None, 0);
            catalog.rank(t, wall, &mut list, failed.tried, None);
            let Some(recipe) = list
                .into_iter()
                .find(|r| failed.tried & r.bit() == 0 && !catalog.paused(t, *r, wall))
            else {
                return;
            };
            if recipe == Recipe::Direct {
                return;
            }
            (Some(t.clone()), recipe)
        } else {
            (None, Recipe::Middle)
        };
        plans.0.insert(
            key,
            Plan {
                deadline: at + TTL,
                client: ack,
                server: None,
                scope,
                recipe,
                execution: None,
            },
        );
        self.stats.syn_started += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn silence_delay_uses_eight_round_trips_with_bounds() {
        assert_eq!(Handshake::Unknown.silence_delay(), Duration::from_secs(2));
        for (rtt, ms) in [
            (Duration::ZERO, 1000),
            (Duration::from_millis(220), 1760),
            (Duration::MAX, 5000),
        ] {
            assert_eq!(
                Handshake::Measured(rtt).silence_delay(),
                Duration::from_millis(ms)
            );
        }
    }
}
