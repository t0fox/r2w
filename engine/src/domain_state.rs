//! Группы доменов из r2o-controller 8c91218, catalog.rs и groups.rs, AGPL-3.0-only.
//! Привязка Windows к сети дополняет ключ R2O. На диске остаются только наблюдения.
mod groups;
#[cfg(test)]
mod tests;

use crate::{Catalog, Recipe, Target};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

pub(crate) type PlanKey<'a> = (&'a str, u32, u16, &'a str);

#[derive(Clone, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(default)]
pub struct Scope {
    pub network: String,
    pub interface: u32,
    pub backend: u16,
    pub port: u16,
    pub prefix: bool,
}

fn is_zero<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

#[derive(Clone, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(default)]
pub struct GroupKey {
    // В Windows идентификатор интерфейса и порт входят в область наблюдения.
    #[serde(default)]
    pub scope: Scope,
    pub transport: u8,
    pub family: u8,
    pub shape: u8,
    pub probe_path: String,
    pub ech_origin: String,
    /// Сеть, в которой подтверждён групповой план. 0 — wildcard для
    /// старых записей и для случаев, когда маршрут ещё не измерен.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub network_id: u64,
    /// Профиль клиента: 0 — wildcard, иначе компактный класс профиля.
    /// Сейчас это TCP-профиль (1 — без TS, 2 — с TS); сюда же можно
    /// добавить JA4-класс без изменения формата.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub client_profile: u16,
    /// Необязательный CDN-кластер: /24 (IPv4) или /64 (IPv6) вместе с
    /// семейством плана, формой и профилем. 0 — wildcard, в том числе для
    /// старых записей каталога без этого поля.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub cluster_id: u32,
    /// Cluster id, вычисленный до нормализации контекстной формы к базовой
    /// TCP-форме. Нужен только для чтения каталогов, записанных раньше;
    /// 0 — у записей, где старая и новая формула совпадают.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub cluster_id_legacy: u32,
}

impl GroupKey {
    /// Совместимость сохранённой группы с текущим наблюдением.
    /// Нулевые network_id/client_profile — wildcard; остальные поля точные.
    /// Форма сравнивается по базовой TCP-форме: контексты 8–13 отличаются
    /// только TCP timestamp, который уже учтён в client_profile, а ECH-
    /// контекст совместим с базовой modern-формой того же плана.
    fn shape_fits(&self, observed: &Self) -> bool {
        use r2o_core::control::{SHAPE_ECH_TCP, SHAPE_MODERN, r2o_link_shape_tcp_base};
        let left = r2o_link_shape_tcp_base(self.shape);
        let right = r2o_link_shape_tcp_base(observed.shape);
        left == right
            || (left == SHAPE_ECH_TCP && right == SHAPE_MODERN)
            || (left == SHAPE_MODERN && right == SHAPE_ECH_TCP)
    }

    fn cluster_fits(&self, observed: &Self) -> bool {
        if self.cluster_id == 0
            || observed.cluster_id == 0
            || self.cluster_id == observed.cluster_id
        {
            return true;
        }
        let legacy_matches = |legacy: u32, other: &Self| {
            legacy != 0
                && (legacy == other.cluster_id
                    || (other.cluster_id_legacy != 0 && legacy == other.cluster_id_legacy))
        };
        legacy_matches(self.cluster_id_legacy, observed)
            || legacy_matches(observed.cluster_id_legacy, self)
    }

    pub fn fits(&self, observed: &Self) -> bool {
        let path_matches = if self.transport == 17 {
            true
        } else {
            let left = if self.probe_path.is_empty() {
                "/"
            } else {
                self.probe_path.as_str()
            };
            let right = if observed.probe_path.is_empty() {
                "/"
            } else {
                observed.probe_path.as_str()
            };
            left == right
        };
        self.scope == observed.scope
            && self.transport == observed.transport
            && self.family == observed.family
            && self.shape_fits(observed)
            && path_matches
            && self.ech_origin == observed.ech_origin
            && (self.network_id == 0
                || observed.network_id == 0
                || self.network_id == observed.network_id)
            && (self.client_profile == 0
                || observed.client_profile == 0
                || self.client_profile == observed.client_profile)
            && self.cluster_fits(observed)
    }
}

/// Компактный cluster_id для CDN-узла. Использует только уже известные
/// признаки: /24 (IPv4) или /64 (IPv6), семейство плана, форму и профиль.
/// Если endpoint не является IP:port или семейство плана неизвестно,
/// возвращается 0 — wildcard, старые записи читаются так же.
pub fn cluster_id_for_endpoint(endpoint: &str, plan_family: &str, shape: u8, profile: u8) -> u32 {
    cluster_id_for_endpoint_with_shape(
        endpoint,
        plan_family,
        r2o_core::control::r2o_link_shape_tcp_base(shape),
        profile,
    )
}

/// Старый cluster id до нормализации контекстной формы. Возвращается только
/// для форм, у которых базовая форма отличается, чтобы новые записи не
/// раздували каталог лишним полем.
pub fn legacy_cluster_id_for_endpoint(
    endpoint: &str,
    plan_family: &str,
    shape: u8,
    profile: u8,
) -> u32 {
    if r2o_core::control::r2o_link_shape_tcp_base(shape) == shape {
        return 0;
    }
    cluster_id_for_endpoint_with_shape(endpoint, plan_family, shape, profile)
}

fn cluster_id_for_endpoint_with_shape(
    endpoint: &str,
    plan_family: &str,
    shape: u8,
    profile: u8,
) -> u32 {
    if plan_family.is_empty() {
        return 0;
    }
    let Ok(endpoint) = endpoint.parse::<std::net::SocketAddr>() else {
        return 0;
    };
    let mut hash = 0x811c_9dc5_u32;
    let mut feed = |bytes: &[u8]| {
        for byte in bytes {
            hash ^= u32::from(*byte);
            hash = hash.wrapping_mul(0x0100_0193);
        }
    };
    match endpoint.ip() {
        std::net::IpAddr::V4(ip) => feed(&ip.octets()[..3]),
        std::net::IpAddr::V6(ip) => feed(&ip.octets()[..8]),
    }
    feed(plan_family.as_bytes());
    feed(&[shape, profile]);
    hash.max(1)
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(default)]
pub struct DomainObservation {
    pub name: String,
    pub plan_id: String,
    #[serde(flatten)]
    pub key: GroupKey,
    pub evidence: u8,
    pub at: i64,
    /// 0 — неизвестно, 1 — probe, 2 — replay, 3 — client.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub source: u8,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub verified_by: u8,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub cost_ms: u16,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub probes: u8,
    /// Время последнего успешного наблюдения; 0 — успеха не было.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub last_success: i64,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(default)]
pub struct DomainGroup {
    pub suffix: String,
    pub plan_id: String,
    #[serde(flatten)]
    pub key: GroupKey,
    pub evidence_count: u32,
    #[serde(skip)]
    pub at: i64,
    /// Время последнего успешного голоса группы.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub last_success: i64,
    /// 0 — неизвестно, 1 — probe, 2 — replay, 3 — client.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub source: u8,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "Persisted")]
pub struct DomainState {
    /// Производный кеш; источником истины остаётся `domain_observations`.
    #[serde(skip)]
    pub groups: Vec<DomainGroup>,
    pub observations: Vec<DomainObservation>,
    pub frozen: bool,
    pub disabled: bool,
    pub disabled_at: Option<i64>,
}

#[derive(Debug)]
struct CatalogError(String);
impl CatalogError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Persisted {
    observations: Vec<DomainObservation>,
    frozen: bool,
    disabled: bool,
    disabled_at: Option<i64>,
}

impl TryFrom<Persisted> for DomainState {
    type Error = String;

    fn try_from(raw: Persisted) -> Result<Self, String> {
        let mut state = Self {
            observations: raw.observations,
            frozen: raw.frozen,
            disabled: raw.disabled,
            disabled_at: raw.disabled_at,
            groups: Vec::new(),
        };
        groups::restore(&mut state).map_err(|error| error.0)?;
        Ok(state)
    }
}

impl DomainState {
    pub(crate) fn rebuild(&mut self) -> std::io::Result<()> {
        groups::restore(self).map_err(|error| std::io::Error::other(error.0))
    }

    pub fn empty(&self) -> bool {
        self.observations.is_empty() && !self.frozen && !self.disabled && self.disabled_at.is_none()
    }

    pub(crate) fn referenced(&self) -> HashSet<PlanKey<'_>> {
        self.observations
            .iter()
            .filter(|o| !o.plan_id.is_empty())
            .map(|o| {
                let scope = &o.key.scope;
                (
                    scope.network.as_str(),
                    scope.interface,
                    scope.backend,
                    o.plan_id.as_str(),
                )
            })
            .collect()
    }

    pub(crate) fn expire(&mut self, now: u64) {
        groups::expire_failures(self, now as i64, crate::discovery::WEEK as i64);
    }

    pub fn forget_failures(&mut self, name: &str, transport: u8, family: u8) -> usize {
        groups::forget_failures(self, name, transport, family)
    }

    pub fn match_domain(&self, name: &str, key: &GroupKey) -> Option<&DomainGroup> {
        groups::match_domain(self, name, key)
    }

    pub fn learn(&mut self, observation: DomainObservation) -> Result<bool, String> {
        groups::learn(self, observation).map_err(|error| error.0)
    }
}

impl GroupKey {
    pub fn from_target(t: &Target) -> Option<Self> {
        use r2o_core::control::*;
        let (proto, shape) = match (t.transport, t.shape) {
            (6, SHAPE_MODERN | SHAPE_LEGACY | SHAPE_ECH_TCP) if matches!(t.profile, 1 | 2) => (
                "tls",
                if t.shape == SHAPE_ECH_TCP {
                    SHAPE_MODERN
                } else {
                    t.shape
                },
            ),
            (17, SHAPE_QUIC) => ("quic", t.shape),
            _ => return None,
        };
        if t.network.is_empty()
            || t.endpoint.port() == 0
            || t.host.parse::<std::net::IpAddr>().is_ok()
        {
            return None;
        }
        let endpoint = t.endpoint.to_string();
        Some(Self {
            scope: Scope {
                network: t.network.clone(),
                interface: t.interface,
                backend: t.backend,
                port: t.endpoint.port(),
                prefix: t.prefix,
            },
            transport: t.transport,
            family: if t.endpoint.is_ipv6() { 6 } else { 4 },
            shape,
            probe_path: "/".into(),
            client_profile: u16::from(t.profile),
            cluster_id: cluster_id_for_endpoint(&endpoint, proto, shape, t.profile),
            cluster_id_legacy: legacy_cluster_id_for_endpoint(&endpoint, proto, shape, t.profile),
            ..Default::default()
        })
    }
}

impl DomainState {
    fn record(&mut self, t: &Target, plan: &str, evidence: u8, at: u64) -> bool {
        let Some(key) = GroupKey::from_target(t) else {
            return false;
        };
        let Ok(at) = i64::try_from(at) else {
            return false;
        };
        let client = evidence == groups::BLOCKED;
        self.learn(DomainObservation {
            name: t.host.clone(),
            plan_id: plan.to_owned(),
            key,
            evidence,
            at,
            source: if client { 3 } else { 0 },
            verified_by: if client { 2 } else { 0 },
            last_success: if evidence & (groups::BLOCKED | groups::DIRECT_CLEAR) != 0 {
                at
            } else {
                0
            },
            ..Default::default()
        })
        .unwrap_or(false)
    }

    pub(crate) fn confirmed(&mut self, b: &crate::Binding) -> bool {
        if b.recipe.text_for(&b.target).is_none() || !crate::boxes::valid_plan_id(&b.report.plan_id)
        {
            return false;
        }
        self.record(&b.target, &b.report.plan_id, groups::BLOCKED, b.at)
    }

    pub(crate) fn direct_clear(&mut self, t: &Target, at: u64) -> bool {
        self.record(t, "", groups::DIRECT_CLEAR, at)
    }

    pub(crate) fn failed(&mut self, t: &Target, id: &str, at: u64) -> bool {
        self.record(t, id, groups::PLAN_FAILED, at)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GroupException {
    Direct,
    Rejected,
    Failed,
}

impl DomainGroup {
    fn same_scope(&self, owner: &crate::boxes::BoxRecord) -> bool {
        let scope = &self.key.scope;
        owner.network == scope.network
            && owner.interface == scope.interface
            && owner.backend == scope.backend
    }

    pub fn owns_plan(&self, owner: &crate::boxes::BoxRecord) -> bool {
        self.same_scope(owner)
            && owner
                .plans
                .iter()
                .any(|p| p.id == self.plan_id && p.transport() == self.key.transport)
    }

    fn contains(&self, observation: &DomainObservation) -> bool {
        let name = &observation.name;
        observation.key.fits(&self.key)
            && (name == &self.suffix
                || name
                    .strip_suffix(&self.suffix)
                    .is_some_and(|prefix| prefix.ends_with('.')))
    }

    // Условия из live.rs R2O. Вес клиентского наблюдения не равен числу имён.
    pub fn evidence(&self, observation: &DomainObservation) -> bool {
        observation.evidence & groups::BLOCKED != 0
            && observation.evidence & (groups::DIRECT_CLEAR | groups::PLAN_FAILED) == 0
            && observation.name != self.suffix
            && observation.plan_id == self.plan_id
            && self.contains(observation)
    }

    pub fn exception(
        &self,
        o: &DomainObservation,
        bindings: &[crate::Binding],
    ) -> Option<GroupException> {
        if !self.contains(o) {
            return None;
        }
        if o.evidence & groups::DIRECT_CLEAR != 0 {
            return Some(GroupException::Direct);
        }
        if o.evidence & groups::OPERATOR_REJECT != 0 {
            return Some(GroupException::Rejected);
        }
        if o.evidence & groups::PLAN_FAILED != 0
            && !bindings.iter().any(|b| {
                b.target.host == o.name
                    && !b.report.provisional()
                    && b.report.recheck_since.is_none()
                    && GroupKey::from_target(&b.target).is_some_and(|key| key.fits(&o.key))
            })
        {
            return Some(GroupException::Failed);
        }
        None
    }
}

impl DomainState {
    // Движок и панель одинаково разрешают ссылки на планы и конфликты вариантов.
    pub fn group_program(
        &self,
        group: &DomainGroup,
        boxes: &[crate::boxes::BoxRecord],
    ) -> Option<Recipe> {
        if self.disabled
            || self.groups.iter().any(|other| {
                other.plan_id != group.plan_id
                    && other.suffix == group.suffix
                    && other.key.scope == group.key.scope
                    && other.key.transport == group.key.transport
                    && other.key.family == group.key.family
                    && other.key.shape == group.key.shape
            })
        {
            return None;
        }
        let mut recipe = None;
        for plan in boxes
            .iter()
            .filter(|b| group.same_scope(b))
            .flat_map(|b| &b.plans)
            .filter(|p| p.id == group.plan_id && p.transport() == group.key.transport)
        {
            // Для синтеза передаём только параметры. group_candidate проверит
            // их для нового имени, а обработчик соберёт план с адресом и портом этой цели.
            if recipe.is_some_and(|r| r != plan.recipe)
                || (!plan.recipe.is_synthesized() && plan.recipe.text().is_none())
            {
                return None;
            }
            recipe = Some(plan.recipe);
        }
        recipe
    }
}

impl Catalog {
    // В R2O наблюдение самого имени важнее популярности соседней привязки,
    // даже если при прошлом подключении форма ClientHello отличалась.
    // При смене формы заново вычисляем кластер для текущего адреса.
    pub(crate) fn sibling_hints(&self, t: &Target, at: u64) -> HashMap<&str, (bool, u8, u64)> {
        use r2o_core::control::{SHAPE_LEGACY, SHAPE_MODERN};
        let state = &self.domain_state;
        let mut hints = HashMap::new();
        if state.disabled || state.observations.is_empty() {
            return hints;
        }
        let Some(key) = GroupKey::from_target(t) else {
            return hints;
        };
        let mut alternate = None;
        for o in &state.observations {
            if !o.name.eq_ignore_ascii_case(t.host.trim_end_matches('.'))
                || o.key.client_profile != key.client_profile
                || o.evidence & groups::BLOCKED == 0
                || o.evidence
                    & (groups::PLAN_FAILED | groups::DIRECT_CLEAR | groups::OPERATOR_REJECT)
                    != 0
                || !crate::boxes::valid_plan_id(&o.plan_id)
            {
                continue;
            }
            let success = if o.last_success == 0 {
                o.at
            } else {
                o.last_success
            };
            if success <= 0
                || !at
                    .checked_sub(success as u64)
                    .is_some_and(|age| age <= crate::discovery::WEEK)
            {
                continue;
            }
            let same_shape = o.key.shape_fits(&key);
            let expected = if same_shape {
                &key
            } else {
                let alternate = alternate.get_or_insert_with(|| {
                    GroupKey::from_target(&Target {
                        shape: if key.shape == SHAPE_LEGACY {
                            SHAPE_MODERN
                        } else {
                            SHAPE_LEGACY
                        },
                        ..t.clone()
                    })
                });
                let Some(other) = alternate else { continue };
                other
            };
            if o.key.fits(expected) {
                let rank = (same_shape, o.source, success as u64);
                let best = hints.entry(o.plan_id.as_str()).or_insert(rank);
                *best = rank.max(*best);
            }
        }
        hints
    }

    // Старый поиск по родственным именам не должен возвращать план,
    // который исключило наблюдение для этой же цели и области сети.
    pub(crate) fn sibling_exclusions(&self, t: &Target) -> u16 {
        let state = &self.domain_state;
        if state.observations.is_empty() || state.disabled {
            return 0;
        }
        let Some(key) = GroupKey::from_target(t) else {
            return 0;
        };
        let mut result = 0;
        for o in &state.observations {
            if !o.name.eq_ignore_ascii_case(t.host.trim_end_matches('.')) || !o.key.fits(&key) {
                continue;
            }
            if o.evidence & (groups::DIRECT_CLEAR | groups::OPERATOR_REJECT) != 0 {
                return u16::MAX;
            }
            if o.evidence & groups::PLAN_FAILED != 0 {
                for b in self.boxes.iter().filter(|b| b.in_scope(t)) {
                    for p in &b.plans {
                        if p.id == o.plan_id {
                            result |= p.recipe.bit();
                        }
                    }
                }
            }
        }
        result
    }

    // Группа подсказывает только очередность. Точная привязка требует
    // собственного ответа клиента и всегда имеет приоритет.
    pub(crate) fn group_candidate(&self, t: &Target, at: u64) -> Option<(Recipe, &str)> {
        let state = &self.domain_state;
        if state.groups.is_empty() {
            return None;
        }
        let key = GroupKey::from_target(t)?;
        let group = state.match_domain(&t.host, &key)?;
        let recipe = state.group_program(group, &self.boxes)?;
        (recipe.compatible(t) && !self.paused(t, recipe, at))
            .then_some((recipe, group.plan_id.as_str()))
    }
}
