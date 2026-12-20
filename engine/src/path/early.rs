//! Временная привязка на первом SYN по r2o_install_syn_probe и
//! r2o_executed_syn_probe (R2O e34cb8a, AGPL-3.0-only). Сам SYN принадлежит
//! Windows. Проба действует только на первый ClientHello этого же соединения.
use super::*;

const LIMIT: usize = 128;
const TTL: Duration = Duration::from_secs(6);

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
            .find(|row| same(&row.target))
            .and_then(|row| {
                if catalog.boxes.len() <= 1 {
                    catalog.usable(row, &row.target, wall).then_some(row)
                } else {
                    catalog.exact_binding(&row.target, wall)
                }
            })
            .map(|row| (row.clone(), self.catalog_revision));
        let known = hint.is_some();
        self.syn.insert(
            key,
            Opening {
                reference_ttl: None,
                ack,
                start: at,
                connected: false,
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
