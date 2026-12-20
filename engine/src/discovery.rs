//! Адаптация r2o-controller/{discovery, catalog, discovery/outcomes} для Windows.
//! Компилируем только декларативные планы, сохраняющие содержимое потока.
use crate::Synthesis;
use r2o_core::{
    control::*,
    packet::PacketView,
    plan::{EmitKind, OriginalFate, PacketInput, Plan},
    plan_text, wire,
};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::OnceLock;

const BACKEND: u16 = 1;
pub(crate) const WEEK: u64 = 7 * 86400;
const DOMAIN_CACHE_SIZE: usize = 4096;

// Список публичных суффиксов встроен в программу и неизменен за время сеанса.
// Повторно используем только результат разбора имени. Профиль, состояние сети,
// подтверждения и стоимость при каждом выборе проверяются заново.
#[derive(Default)]
pub(crate) struct Domains {
    names: std::collections::HashMap<String, Option<String>>,
    extra: Option<String>,
}

impl Domains {
    fn base(&mut self, host: &str) -> Option<&str> {
        // Если список длиннее кеша, сброс при каждом переполнении заставил
        // бы заново разбирать весь список при каждом новом подключении.
        if self.names.len() == DOMAIN_CACHE_SIZE {
            if let Some(base) = self.names.get(host) {
                return base.as_deref();
            }
            self.extra = crate::registrable_domain(host);
            return self.extra.as_deref();
        }
        if !self.names.contains_key(host) {
            self.names
                .insert(host.to_owned(), crate::registrable_domain(host));
        }
        self.names.get(host)?.as_deref()
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct Target {
    pub network: String,
    pub interface: u32,
    pub endpoint: SocketAddr,
    pub host: String,
    pub transport: u8,
    pub shape: u8,
    pub profile: u8,
    pub backend: u16,
    #[serde(default)]
    pub prefix: bool,
}
/// Метка видеокластера R2O. В Windows она влияет только на порядок проб.
/// Фильтрация исключений выполняется до обращения к каталогу.
pub fn cdn_node_cluster(host: &str) -> Option<&str> {
    let label = host.split('.').next()?;
    let (prefix, cluster) = label.split_once("---")?;
    let digits = prefix
        .strip_prefix("rr")
        .or_else(|| prefix.strip_prefix('r'))?;
    (!digits.is_empty()
        && digits.bytes().all(|byte| byte.is_ascii_digit())
        && cluster.starts_with("sn-")
        && cluster.len() > 3
        && cluster
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'))
    .then_some(cluster)
}

impl Target {
    pub(crate) fn video_cluster(&self) -> Option<&str> {
        (self.transport == 6 && self.endpoint.port() == 443 && !self.prefix)
            .then(|| cdn_node_cluster(&self.host))
            .flatten()
    }

    fn same_subnet(&self, other: &Self) -> bool {
        use std::net::IpAddr::*;
        match (self.endpoint.ip(), other.endpoint.ip()) {
            (V4(a), V4(b)) => a.octets()[..3] == b.octets()[..3],
            (V6(a), V6(b)) => a.octets()[..8] == b.octets()[..8],
            _ => false,
        }
    }

    pub(crate) fn address(
        network: &str,
        interface: u32,
        endpoint: SocketAddr,
        shape: u8,
        profile: u8,
    ) -> Self {
        Self {
            host: endpoint.ip().to_string(),
            network: network.into(),
            interface,
            endpoint,
            transport: 6,
            shape,
            profile,
            backend: BACKEND,
            prefix: false,
        }
    }
    pub fn is_rtc(&self) -> bool {
        self.transport == 6
            && r2o_core::tls::is_discord_rtc_websocket(self.host.as_bytes(), self.endpoint.port())
    }

    pub(crate) fn new(
        network: &str,
        interface: u32,
        endpoint: SocketAddr,
        name: &[u8],
        shape: u8,
        profile: u8,
    ) -> Option<Self> {
        if network.is_empty()
            || name.is_empty()
            || name.len() > 253
            || !name
                .iter()
                .all(|c| c.is_ascii_alphanumeric() || b".-_".contains(c))
        {
            return None;
        }
        Some(Self {
            network: network.into(),
            interface,
            endpoint,
            host: String::from_utf8(name.to_ascii_lowercase()).ok()?,
            transport: if matches!(shape, SHAPE_QUIC | SHAPE_VOICE) {
                17
            } else {
                6
            },
            shape,
            profile,
            backend: BACKEND,
            prefix: false,
        })
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Recipe {
    Direct,
    Middle,
    Reverse,
    Header,
    QuicSplit,
    VoiceBinding,
    Synthesized(Synthesis),
    /// Только ручное правило, подтверждения в каталог Discovery не попадают.
    Geneva,
}
impl Recipe {
    // Первые шесть индексов совпадают с прежним порядком Recipe.
    pub fn index(self) -> usize {
        match self {
            Self::Direct => 0,
            Self::Middle => 1,
            Self::Reverse => 2,
            Self::Header => 3,
            Self::QuicSplit => 4,
            Self::VoiceBinding => 5,
            Self::Synthesized(s) => s.index(),
            Self::Geneva => 15,
        }
    }
    pub fn available() -> impl Iterator<Item = Self> {
        [
            Self::Middle,
            Self::Reverse,
            Self::Header,
            Self::QuicSplit,
            Self::VoiceBinding,
            Self::Direct,
        ]
        .into_iter()
        .filter(|r| matches!(*r, Self::Direct | Self::VoiceBinding) || r.plan().is_some())
        .chain(Synthesis::all())
        .chain([Self::Geneva])
    }
    pub fn description(self) -> String {
        if let Self::Synthesized(s) = self {
            return s.description();
        }
        if self == Self::Geneva {
            return "tcp tls\nGeneva · разделение ClientHello по правилу сайта".into();
        }
        if self == Self::VoiceBinding {
            return "udp voice\nSTUN Binding → 15 ms → IP Discovery".into();
        }
        self.text()
            .and_then(|text| {
                text.split_once("\nproto ")
                    .map(|(_, body)| body.trim().to_owned())
            })
            .unwrap_or_else(|| "Direct".into())
    }
    pub fn text(self) -> Option<String> {
        let body = match self {
            Self::Middle => "tcp tls\nsplit sni_middle +0\norder forward",
            Self::Reverse => "tcp tls\nsplit sni_start +1\norder reverse",
            Self::Header => "tcp tls\nsplit payload_start +1\norder forward",
            Self::QuicSplit => "udp quic\nquicsplit 1",
            Self::Direct | Self::VoiceBinding | Self::Synthesized(_) | Self::Geneva => return None,
        };
        Some(format!(
            "r2o-plan 1 11\nid 00000000000000000000000000000000\nproto {body}\n"
        ))
    }
    fn plan(self) -> Option<&'static Plan> {
        if matches!(
            self,
            Self::VoiceBinding | Self::Geneva | Self::Synthesized(_)
        ) {
            return None;
        }
        static PLANS: OnceLock<[Option<Plan>; 5]> = OnceLock::new();
        PLANS.get_or_init(|| {
            [
                Self::Direct,
                Self::Middle,
                Self::Reverse,
                Self::Header,
                Self::QuicSplit,
            ]
            .map(|r| Some(plan_text::compile_plan(&r.text()?).ok()?.into_parts().1))
        })[self.index()]
        .as_ref()
    }
    pub fn compatible(self, t: &Target) -> bool {
        if t.backend != BACKEND {
            return false;
        }
        let tcp =
            t.transport == 6 && matches!(t.shape, SHAPE_MODERN | SHAPE_LEGACY | SHAPE_ECH_TCP);
        let quic = t.transport == 17 && t.shape == SHAPE_QUIC;
        match self {
            Self::VoiceBinding => t.transport == 17 && t.shape == SHAPE_VOICE,
            Self::Direct => {
                (t.transport == 17 && t.shape == SHAPE_VOICE)
                    || tcp
                    || quic
                    || t.transport == 6 && t.shape == SHAPE_HTTP
            }
            Self::QuicSplit => quic && !t.prefix && self.plan().is_some(),
            Self::Synthesized(s) => tcp && matches!(t.profile, 1 | 2) && s.fits(t),
            // Защита от импорта ручного решения через каталог или пробу.
            Self::Geneva => false,
            _ => tcp && matches!(t.profile, 1 | 2) && self.plan().is_some(),
        }
    }
    // Готовим всю серию до замены оригинала. Исключаем сырые пакеты, задержки,
    // вставки данных, перекрытия и некорректные директивы.
    pub(crate) fn packets(
        self,
        packet: &[u8],
        input: &PacketInput<'_>,
        target: &Target,
    ) -> Option<Vec<Vec<u8>>> {
        let actions = match self {
            Self::Synthesized(s) => s.compile(packet, input, target)?.apply(input).ok()?,
            _ => self.plan()?.apply(input).ok()?,
        };
        self.build_packets(packet, input, actions)
    }

    pub(crate) fn build_packets(
        self,
        packet: &[u8],
        input: &PacketInput<'_>,
        actions: r2o_core::plan::Actions,
    ) -> Option<Vec<Vec<u8>>> {
        if actions.fate != OriginalFate::Drop
            || !(1..=crate::synthesis::MAX_BATCH).contains(&actions.emits.len())
        {
            return None;
        }
        if matches!(self, Self::Synthesized(_) | Self::Geneva)
            && !crate::synthesis::preserves_stream(input, &actions.emits)
        {
            return None;
        }
        // Стандартный план Geneva выдаёт оба сегмента с PA и IP ID + 1.
        // Когда Windows согласовала TCP-опции, сохраняем их через тот же
        // профиль шаблона, что у автоматических планов, в том числе TS.
        let geneva_options = self == Self::Geneva
            && !PacketView::parse(packet)?
                .tcp_segment(packet)?
                .options
                .is_empty();
        let mut packets = Vec::new();
        for (index, mut emit) in actions.emits.into_iter().enumerate() {
            if emit.kind != EmitKind::Payload
                || emit.delay_us != 0
                || emit.poison != 0
                || emit.ttl != 0
                || !emit.prefix.is_empty()
                || emit.seq_shift != 0
                || emit.ipfrag != 0
                || emit.urgent
                || emit.urgent_ptr != 0
                || emit.ack.is_some()
                || emit.ack_corrupt
                || emit.tcp_window.is_some()
                || emit.ip_len.is_some()
                || emit.dataofs != 0
            {
                return None;
            }
            let mut out = vec![0; packet.len() + 128];
            let n = if self == Self::QuicSplit {
                wire::build_udp_packet(packet, &emit, &mut out)?
            } else if self == Self::Geneva {
                if geneva_options {
                    emit.wire_profile = r2o_core::plan::WIRE_TCP_TEMPLATE;
                }
                wire::build_tcp_packet_at(packet, &emit, 1, &mut out)?
            } else {
                let end = emit.seq.wrapping_add(emit.bytes.len() as u32);
                let last = end == input.seq.wrapping_add(input.payload.len() as u32);
                emit.tcp_flags = Some(input.tcp_flags? & if last { 0x18 } else { 0x10 });
                emit.wire_profile = r2o_core::plan::WIRE_TCP_TEMPLATE;
                wire::build_tcp_packet_at(packet, &emit, index, &mut out)?
            };
            out.truncate(n);
            PacketView::parse(&out)?;
            packets.push(out);
        }
        Some(packets)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Evidence {
    Protocol,
    Application,
}
// Пассивные наблюдения для панели. Не участвуют в выборе или исполнении плана.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum BoxSignal {
    Rst { ttl: u8, tos: u8, ipid: u16 },
    Silent,
    Repeat,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BindingReport {
    pub box_id: String,
    pub plan_id: String,
    // У старых записей уровень не задан. После переноса в свободную
    // привязку без истории R2O требует второго независимого ответа.
    #[serde(skip_serializing_if = "crate::boxes::is_zero")]
    pub level: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recheck_since: Option<u64>,
    // Как в R2O, после перезапуска следующая проверка считается независимой.
    #[serde(skip)]
    pub recheck_mono: Option<std::time::Instant>,
    pub signal: Option<BoxSignal>,
    pub first: u64,
    pub confirmations: u32,
}

impl BindingReport {
    pub fn provisional(&self) -> bool {
        matches!(self.level, 1 | 2)
    }

    pub(crate) fn ready(&self) -> bool {
        !self.provisional() && self.recheck_since.unwrap_or_default() == 0
    }

    pub(crate) fn mark_recheck(&mut self, wall: u64, mono: std::time::Instant) {
        if self.recheck_since.is_none() {
            self.recheck_since = Some(wall.max(1));
            self.recheck_mono = Some(mono);
        }
    }

    pub(crate) fn clear_recheck(&mut self) {
        self.recheck_since = None;
        self.recheck_mono = None;
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Binding {
    pub target: Target,
    pub recipe: Recipe,
    pub evidence: Evidence,
    #[serde(default)]
    pub report: BindingReport,
    pub at: u64,
    pub ms: u64,
}

impl Binding {
    pub(crate) fn fresh(&self, now: u64) -> bool {
        self.at != 0 && now.checked_sub(self.at).is_some_and(|age| age <= WEEK)
    }

    // В Windows уровень 2 появляется при переносе после ответа клиента.
    // Это только кандидат для узла того же кластера, без повышения уровня.
    pub(crate) fn video_trial(&self, same_cluster: bool) -> bool {
        same_cluster
            && self.report.level == 2
            && self.report.confirmations != 0
            && self.report.recheck_since.is_none()
            && crate::boxes::valid_plan_id(&self.report.plan_id)
    }
}

pub(crate) struct PlanSample {
    pub at: u64,
    pub ms: u64,
    pub attempt: usize,
    pub evidence: Evidence,
}

#[derive(Default, Clone, Serialize, Deserialize)]
pub struct Catalog {
    pub rows: Vec<Binding>,
    #[serde(default)]
    pub boxes: Vec<crate::boxes::BoxRecord>,
    #[serde(default)]
    pub experience: Vec<crate::Entry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prior_plans: Vec<crate::Entry>,
    #[serde(
        default,
        skip_serializing_if = "crate::domain_state::DomainState::empty"
    )]
    pub domain_state: crate::domain_state::DomainState,
}
impl Catalog {
    pub fn prune(&mut self, now: u64) {
        self.prune_history(now);
        self.domain_state.expire(now);
        self.rows
            .retain(|b| b.recipe.compatible(&b.target) && b.fresh(now));
        self.restore_boxes_at(Some(now));
        self.limit_orders(false);
    }
    pub(crate) fn usable(&self, b: &Binding, t: &Target, now: u64) -> bool {
        &b.target == t
            && b.report.ready()
            && b.recipe.compatible(t)
            && !self.paused(t, b.recipe, now)
            && b.fresh(now)
    }
    // В Windows метки подтверждения имеют секундную точность. При совпадении
    // времени find_bound_plan в R2O оставляет первую коробку в порядке каталога.
    // Список целей переставляется при подтверждении и для этого не подходит.
    fn best_row(&self, t: &Target, accept: impl Fn(&Binding) -> bool) -> Option<usize> {
        let mut best: Option<usize> = None;
        let mut order = None;
        for (i, b) in self.rows.iter().enumerate() {
            if &b.target != t || !accept(b) {
                continue;
            }
            if self.boxes.len() == 1 {
                // На одну точную цель в коробке приходится одна строка.
                return Some(i);
            }
            if let Some(j) = best {
                let current = &self.rows[j];
                let rank = |row: &Binding| (row.report.ready(), row.at);
                match rank(b).cmp(&rank(current)) {
                    std::cmp::Ordering::Less => continue,
                    std::cmp::Ordering::Equal => {
                        let positions = order.get_or_insert_with(|| {
                            self.boxes
                                .iter()
                                .enumerate()
                                .filter(|(_, owner)| owner.in_scope(t))
                                .map(|(n, owner)| (owner.id.as_str(), n))
                                .collect::<std::collections::HashMap<_, _>>()
                        });
                        let position = |row: &Binding| {
                            positions
                                .get(row.report.box_id.as_str())
                                .copied()
                                .unwrap_or(usize::MAX)
                        };
                        if position(b) >= position(current) {
                            continue;
                        }
                    }
                    std::cmp::Ordering::Greater => {}
                }
            }
            best = Some(i);
        }
        best
    }
    pub(crate) fn count_parallel(
        &mut self,
        owner: &crate::PlanRef,
        t: &Target,
        recipe: Recipe,
        sample: PlanSample,
    ) -> bool {
        let Some(i) = self.best_row(t, |b| self.usable(b, t, sample.at)) else {
            return false;
        };
        let row = &mut self.rows[i];
        if row.recipe != recipe
            || row.report.box_id != owner.box_id
            || row.report.plan_id != owner.plan_id
        {
            return false;
        }
        let Some(record) = self.boxes.iter_mut().find(|r| r.owns(row)) else {
            return false;
        };
        let Some(plan) = record
            .plans
            .iter_mut()
            .find(|p| p.id == owner.plan_id && p.recipe == recipe)
        else {
            return false;
        };
        plan.successes = plan.successes.saturating_add(1);
        row.report.confirmations = row.report.confirmations.max(1).saturating_add(1);
        // Сохраняем дату, задержку и владельца более нового соединения.
        // Для расчёта стоимости используем фактическое время позднего ответа.
        self.learn_sample(t, recipe, &owner.box_id, &owner.plan_id, sample);
        true
    }

    pub(crate) fn exact_binding(&self, t: &Target, now: u64) -> Option<&Binding> {
        self.best_row(t, |b| self.usable(b, t, now))
            .map(|i| &self.rows[i])
    }
    pub fn exact(&self, t: &Target, now: u64) -> Option<Recipe> {
        self.exact_binding(t, now).map(|b| b.recipe)
    }

    pub(crate) fn program_owner(&self, t: &Target, recipe: Recipe) -> Option<usize> {
        self.best_row(t, |b| b.recipe == recipe)
    }
    // Отбор по select_sibling_recovery_candidates из r2o-controller.
    // Соседняя привязка изменяет только очередь. Её подтверждение не переносим.
    pub(crate) fn family_candidate(
        &self,
        t: &Target,
        at: u64,
        domains: &mut Domains,
    ) -> Option<&Binding> {
        if t.transport != 6
            || !matches!(t.shape, SHAPE_MODERN | SHAPE_LEGACY | SHAPE_ECH_TCP)
            || self.rows.is_empty()
            || !matches!(t.profile, 1 | 2)
        {
            return None;
        }
        let excluded = self.sibling_exclusions(t);
        if excluded == u16::MAX {
            return None;
        }
        let rtc = t.is_rtc();
        let cluster = t.video_cluster();
        let mut hints = self.sibling_hints(t, at);
        // Индекс нужен только для видеосети или наблюдений самой цели.
        // Ссылка из наблюдения должна вести к программе в своей коробке.
        let mut saved = std::collections::HashMap::new();
        if cluster.is_some() || !hints.is_empty() {
            let mut programs = std::collections::HashMap::new();
            for b in self.boxes.iter().filter(|b| b.in_scope(t)) {
                for plan in b.plans.iter().filter(|p| p.transport() == t.transport) {
                    let id = plan.id.as_str();
                    if hints.contains_key(id) {
                        // Наблюдение хранит только ID. Если он указывает на
                        // разные программы, не переносим подсказку ни на одну.
                        if programs
                            .insert(id, plan.recipe)
                            .is_some_and(|r| r != plan.recipe)
                        {
                            hints.remove(id);
                        }
                    } else if cluster.is_none() {
                        continue;
                    }
                    saved.insert((b.id.as_str(), id, plan.recipe), plan.successes);
                }
            }
        }
        let suspended = self.suspended_recipes(at);
        let domain = crate::registrable_domain(&t.host);
        let brand = domain.as_deref().and_then(|d| d.split('.').next());
        let mut best = None;
        for row in &self.rows {
            let other = &row.target;
            if row.recipe == Recipe::Direct
                || excluded & row.recipe.bit() != 0
                || other.transport != t.transport
                || other.network != t.network
                || other.backend != t.backend
                || other.interface != t.interface
                || other.prefix != t.prefix
                || other.profile != t.profile
                || other.endpoint.is_ipv4() != t.endpoint.is_ipv4()
                || !row.fresh(at)
                || (other.endpoint.port() != t.endpoint.port() && !(rtc && other.is_rtc()))
                || !row.recipe.compatible(t)
                || !row.recipe.compatible(other)
            {
                continue;
            }
            let same_name = other.host == t.host;
            let same_shape = other.shape == t.shape;
            if !same_name
                && !same_shape
                && !(rtc && other.shape == SHAPE_MODERN && t.shape == SHAPE_ECH_TCP)
            {
                continue;
            }
            let video = cluster.and_then(|_| other.video_cluster());
            let same_cluster = cluster.is_some() && video == cluster && same_shape;
            if !row.report.ready() && !row.video_trial(same_cluster) {
                continue;
            }
            // Быстрый отсев до разбора PSL. Совпадение части имени само по себе
            // ничего не разрешает, ниже целиком сравниваем домен и его ярлык.
            let shared_label = brand.is_some_and(|b| other.host.contains(b));
            if !same_name && !rtc && !shared_label && video.is_none() {
                continue;
            }
            let sibling = if !same_name && shared_label {
                domains.base(&other.host)
            } else {
                None
            };
            let same_zone = sibling.is_some() && sibling == domain.as_deref();
            let same_brand = sibling.is_some_and(|d| d.split('.').next() == brand);
            if !(same_name || same_zone || same_brand || rtc || video.is_some())
                || suspended.contains(&(other, row.recipe))
                || suspended.contains(&(t, row.recipe))
            {
                continue;
            }
            let successes = saved
                .get(&(
                    row.report.box_id.as_str(),
                    row.report.plan_id.as_str(),
                    row.recipe,
                ))
                .copied();
            if cluster.is_some() && successes.is_none() {
                continue;
            }
            let hint = successes.and_then(|_| hints.get(row.report.plan_id.as_str()));
            // У видеосервера сначала проверяем соседа /24 или /64, затем
            // тот же кластер. Успехи других коробок с тем же рецептом
            // не должны перевешивать подтверждения конкретной привязки.
            let rank = (
                (same_name && same_shape, hint.map(|h| h.0)),
                same_name,
                video.is_some() && t.same_subnet(other),
                same_cluster,
                video.is_some(),
                same_zone,
                (hint.map_or(0, |h| h.1), row.report.level),
                row.report.confirmations.max(1),
                if cluster.is_some() {
                    successes.unwrap_or(0)
                } else {
                    0
                },
                same_shape,
                row.at.max(hint.map_or(0, |h| h.2)),
            );
            if best.is_none_or(|(previous, _)| rank > previous) {
                best = Some((rank, row));
            }
        }
        best.map(|(_, row)| row)
    }
    pub(crate) fn save(&mut self, row: Binding, attempt: usize) {
        self.save_observed(row, attempt, &Default::default());
    }

    // Быстрый повтор не требует заново хешировать программу и перестраивать
    // коробки. Срок и стоимость обновляем для каждого независимого ответа.
    pub(crate) fn repeat_success(&mut self, mut row: Binding, attempt: usize) {
        let Some(i) = self
            .program_owner(&row.target, row.recipe)
            .filter(|&i| !self.rows[i].report.plan_id.is_empty())
        else {
            self.save(row, attempt);
            return;
        };
        row.report = std::mem::take(&mut self.rows[i].report);
        row.report.confirmations = row.report.confirmations.max(1).saturating_add(1);
        row.report.level = row.report.level.max(3);
        row.report.clear_recheck();
        // При повторе коробка может выбрать первый равнозначный план.
        // Сохраняем опыт за тем же идентификатором, что и привязку.
        self.confirm_plan(&mut row, true);
        self.learn(&row, attempt);
        self.rows[i] = row;
        self.rows[..=i].rotate_right(1);
    }

    pub(crate) fn save_observed(
        &mut self,
        mut row: Binding,
        attempt: usize,
        fp: &crate::boxes::Fingerprint,
    ) {
        let (source, reused) = self.assign(&mut row, fp);
        self.confirm_plan(&mut row, false);
        self.learn(&row, attempt);
        // bind_confirmed ищет привязку только в коробке назначения. При
        // переносе той же программы история источника переезжает лишь
        // в свободную строку. У другой коробки может быть собственный план.
        row.report.first = row.at;
        row.report.confirmations = 1;
        row.report.level = if reused { 2 } else { 3 };
        row.report.clear_recheck();
        let mut destination = None;
        let mut transferred = None;
        let mut stale_direct = false;
        let mut position = 0;
        self.rows.retain(|b| {
            let index = position;
            position += 1;
            if b.target != row.target {
                return true;
            }
            let history = (b.report.first, b.at, b.report.confirmations, b.report.level);
            if b.report.box_id == row.report.box_id {
                if row.recipe.is_synthesized() && b.recipe != row.recipe {
                    return false;
                }
                row.report.signal = row.report.signal.or(b.report.signal);
                destination.get_or_insert(history);
            } else if source == Some(index) {
                transferred.get_or_insert(history);
            } else if b.recipe == Recipe::Direct {
                // Прямое соединение в Windows запоминается для быстрого повтора,
                // но не является отдельной программой каталога R2O.
                stale_direct = true;
            } else {
                return true;
            }
            false
        });
        if let Some((first, at, successes, level)) = destination.or(transferred) {
            let first = if first == 0 { at } else { first };
            if first != 0 {
                row.report.first = row.at.min(first);
            }
            row.report.confirmations = successes.max(1).saturating_add(1);
            row.report.level = level.max(3);
        }
        let order = row.recipe.is_synthesized();
        self.rows.insert(0, row);
        if order {
            self.limit_orders(true);
        }
        if transferred.is_some() || stale_direct {
            self.discard_empty_boxes(None);
        }
    }

    // update_direct_clear_bindings из r2o-controller. Windows дополнительно
    // проверяет адрес, порт, интерфейс, версию обработчика и полноту запроса.
    // Повторный ответ раньше минуты не считается независимым.
    pub(crate) fn update_direct_clear_bindings(
        &mut self,
        target: &Target,
        wall: u64,
        mono: std::time::Instant,
    ) -> bool {
        const RECHECK_GAP: std::time::Duration = std::time::Duration::from_secs(60);
        if target.transport != 6
            || !matches!(target.shape, SHAPE_MODERN | SHAPE_LEGACY | SHAPE_ECH_TCP)
        {
            return false;
        }
        let mut removed = false;
        let mut changed = false;
        let owners = &mut self.boxes;
        self.rows.retain_mut(|row| {
            if &row.target != target || row.recipe == Recipe::Direct {
                return true;
            }
            let marked = row.report.recheck_since.is_some();
            if marked
                && row
                    .report
                    .recheck_mono
                    .is_some_and(|start| mono.saturating_duration_since(start) < RECHECK_GAP)
            {
                return true;
            }
            if let Some(owner) = owners.iter_mut().find(|owner| owner.owns(row)) {
                owner.updated = wall.max(1);
            }
            changed = true;
            if marked {
                removed = true;
                return false;
            }
            row.report.mark_recheck(wall, mono);
            true
        });
        if removed {
            self.discard_empty_boxes(Some(wall));
        }
        changed
    }
}
pub(crate) fn candidates(t: &Target, cached: Option<Recipe>, step: usize) -> Vec<Recipe> {
    use Recipe::*;
    let mut list = vec![Middle, Reverse, Header, QuicSplit, Direct];
    list.retain(|r| r.compatible(t));
    if let Some(r) = cached.filter(|r| r.is_synthesized() && r.compatible(t)) {
        list.insert(0, r);
    }
    if let Some(pos) = list.iter().position(|&r| Some(r) == cached) {
        list.swap(0, pos)
    }
    if !list.is_empty() {
        let n = list.len();
        list.rotate_left(step % n);
    }
    list
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn domain_cache_matches_upstream_with_wildcards_exceptions_and_overflow() {
        let mut domains = Domains::default();
        for _ in 0..2 {
            for name in [
                "localhost",
                "a..org",
                "a.b.ck",
                "www.ck",
                "X.Example.CO.UK.",
                "a.github.io",
                "example.invalid",
            ] {
                for _ in 0..3 {
                    assert_eq!(
                        domains.base(name),
                        crate::registrable_domain(name).as_deref()
                    );
                }
            }
            for i in 0..=DOMAIN_CACHE_SIZE {
                let host = format!("www{i}.example.org");
                assert_eq!(domains.base(&host), Some("example.org"));
                assert!(domains.names.len() <= DOMAIN_CACHE_SIZE);
            }
            assert_eq!(domains.names.len(), DOMAIN_CACHE_SIZE);
            assert!(domains.names.contains_key("www0.example.org"));
            assert_eq!(domains.base("outside.example.co.uk"), Some("example.co.uk"));
            assert!(domains.names.contains_key("www0.example.org"));
        }
    }

    #[test]
    fn allow_list() {
        let mut t = Target::new(
            "lan",
            1,
            "[::1]:443".parse().unwrap(),
            b"test.invalid",
            SHAPE_MODERN,
            1,
        )
        .unwrap();
        assert_eq!(candidates(&t, None, 0).len(), 4);
        t.shape = SHAPE_QUIC;
        t.transport = 17;
        assert_eq!(candidates(&t, None, 0), [Recipe::QuicSplit, Recipe::Direct]);
        t.backend += 1;
        assert!(candidates(&t, None, 0).is_empty());
    }
}
