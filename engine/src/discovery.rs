//! Адаптация r2o-controller/{discovery, catalog, discovery/outcomes} для Windows.
//! Компилируем только декларативные планы, сохраняющие содержимое потока.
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
impl Target {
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Recipe {
    Direct,
    Middle,
    Reverse,
    Header,
    QuicSplit,
    VoiceBinding,
}
impl Recipe {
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
    }
    pub fn description(self) -> String {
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
            Self::Direct | Self::VoiceBinding => return None,
        };
        Some(format!(
            "r2o-plan 1 11\nid 00000000000000000000000000000000\nproto {body}\n"
        ))
    }
    fn plan(self) -> Option<&'static Plan> {
        if self == Self::VoiceBinding {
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
        })[self as usize]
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
            _ => tcp && matches!(t.profile, 1 | 2) && self.plan().is_some(),
        }
    }
    // Готовим всю серию до замены оригинала. Исключаем сырые пакеты, задержки,
    // вставки данных, перекрытия и некорректные директивы.
    pub(crate) fn packets(self, packet: &[u8], input: &PacketInput<'_>) -> Option<Vec<Vec<u8>>> {
        let actions = self.plan()?.apply(input).ok()?;
        if actions.fate != OriginalFate::Drop || !(1..=4).contains(&actions.emits.len()) {
            return None;
        }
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
            {
                return None;
            }
            let mut out = vec![0; packet.len() + 128];
            let n = if self == Self::QuicSplit {
                wire::build_udp_packet(packet, &emit, &mut out)?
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recheck_since: Option<u64>,
    pub signal: Option<BoxSignal>,
    pub first: u64,
    pub confirmations: u32,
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
#[derive(Default, Clone, Serialize, Deserialize)]
pub struct Catalog {
    pub rows: Vec<Binding>,
    #[serde(default)]
    pub boxes: Vec<crate::boxes::BoxRecord>,
    #[serde(default)]
    pub experience: Vec<crate::Entry>,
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
        self.rows.retain(|b| {
            b.recipe.compatible(&b.target) && now.checked_sub(b.at).is_some_and(|age| age <= WEEK)
        });
        self.restore_boxes_at(Some(now));
    }
    pub(crate) fn usable(&self, b: &Binding, t: &Target, now: u64) -> bool {
        &b.target == t
            && b.recipe.compatible(t)
            && !self.paused(t, b.recipe, now)
            && now.checked_sub(b.at).is_some_and(|age| age <= WEEK)
    }
    pub fn exact(&self, t: &Target, now: u64) -> Option<Recipe> {
        self.rows
            .iter()
            .find(|b| self.usable(b, t, now))
            .map(|b| b.recipe)
    }
    // Отбор по select_sibling_recovery_candidates из r2o-controller.
    // Соседняя привязка изменяет только очередь. Её подтверждение не переносим.
    pub(crate) fn family_candidate(
        &self,
        t: &Target,
        at: u64,
        domains: &mut Domains,
    ) -> Option<Recipe> {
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
                || !at.checked_sub(row.at).is_some_and(|age| age <= WEEK)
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
            // До разбора PSL пропускаем имена без общего ярлыка.
            let shared_label = brand.is_some_and(|b| other.host.split('.').any(|s| s == b));
            if !same_name && !rtc && !shared_label {
                continue;
            }
            let sibling = if !same_name && shared_label {
                domains.base(&other.host)
            } else {
                None
            };
            let same_zone = sibling.is_some() && sibling == domain.as_deref();
            let same_brand = sibling.is_some_and(|d| d.split('.').next() == brand);
            if !(same_name || same_zone || same_brand || rtc)
                || self.paused(other, row.recipe, at)
                || self.paused(t, row.recipe, at)
            {
                continue;
            }
            let successes = self
                .experience
                .iter()
                .find(|e| e.target == *other && e.recipe == row.recipe)
                .map_or(1, |e| e.successes);
            let rank = (
                same_name && same_shape,
                same_name,
                same_zone,
                successes,
                same_shape,
                row.at,
            );
            if best.is_none_or(|(previous, _)| rank > previous) {
                best = Some((rank, row.recipe));
            }
        }
        best.map(|(_, recipe)| recipe)
    }
    pub(crate) fn save(&mut self, row: Binding, attempt: usize) {
        self.save_observed(row, attempt, &Default::default());
    }

    // Быстрый повтор не требует заново хешировать программу и перестраивать
    // коробки. Срок и стоимость обновляем для каждого независимого ответа.
    pub(crate) fn repeat_success(&mut self, mut row: Binding, attempt: usize) {
        let Some(i) = self.rows.iter().position(|b| {
            b.target == row.target && b.recipe == row.recipe && !b.report.plan_id.is_empty()
        }) else {
            self.save(row, attempt);
            return;
        };
        row.report = std::mem::take(&mut self.rows[i].report);
        row.report.confirmations = row.report.confirmations.max(1).saturating_add(1);
        row.report.recheck_since = None;
        self.learn(&row, attempt);
        self.confirm_plan(&row);
        self.rows[i] = row;
        self.rows[..=i].rotate_right(1);
    }

    pub(crate) fn save_observed(
        &mut self,
        mut row: Binding,
        attempt: usize,
        fp: &crate::boxes::Fingerprint,
    ) {
        self.assign(&mut row, fp);
        self.confirm_plan(&row);
        self.learn(&row, attempt);
        // bind_confirmed считает успехи цели и программы независимо. При смене
        // программы в той же коробке сохраняем историю точной привязки.
        row.report.first = row.at;
        row.report.confirmations = 1;
        let mut moved = false;
        self.rows.retain(|b| {
            if b.target != row.target {
                return true;
            }
            moved |= b.report.box_id != row.report.box_id;
            if b.report.box_id == row.report.box_id {
                row.report.signal = row.report.signal.or(b.report.signal);
            }
            if b.recipe == row.recipe || b.report.box_id == row.report.box_id {
                let first = if b.report.first == 0 {
                    b.at
                } else {
                    b.report.first
                };
                if first != 0 {
                    row.report.first = row.report.first.min(first);
                }
                row.report.confirmations = row
                    .report
                    .confirmations
                    .max(b.report.confirmations.max(1).saturating_add(1));
            }
            false
        });
        self.rows.insert(0, row);
        // Новая цель не может оставить старую коробку без привязок.
        if moved {
            self.discard_empty_boxes(None);
        }
    }
}
pub(crate) fn candidates(t: &Target, cached: Option<Recipe>, step: usize) -> Vec<Recipe> {
    use Recipe::*;
    let mut list = vec![Middle, Reverse, Header, QuicSplit, Direct];
    list.retain(|r| r.compatible(t));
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
