//! Группировка по отпечаткам из r2o-controller 021027c, AGPL-3.0-only.
//! Изолируем каталог каждой сети, интерфейса и версии движка Windows.
mod aliases;
pub use aliases::{HistoryIndex, HistoryMatch};

use crate::{Binding, BoxSignal, Recipe, Target};
use r2o_core::control::{SHAPE_HTTP, SHAPE_QUIC, SHAPE_VOICE};
use serde::{Deserialize, Deserializer, Serialize, de::DeserializeOwned};

const MAX_SIGNALS: usize = 8;
const TTL_SLACK: u8 = 2;
pub(crate) const VOLUME_SLACK: i64 = 4;
pub const FINGERPRINT_METHOD: i32 = 2;

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(default)]
pub struct Fingerprint {
    pub method: i32,
    #[serde(deserialize_with = "null_to_default")]
    pub signals: Vec<Signal>,
}

impl Fingerprint {
    /// Сравнить новое наблюдение с сохранённым отпечатком.
    ///
    /// По контракту источника сохранённые данные идут первыми, поэтому сравнение
    /// направленное: отсутствие сохранённых типов сигналов не противоречит
    /// неполному наблюдению, но известные типы должны совпадать.
    pub fn is_compatible_with(&self, observed: &Self) -> bool {
        if self.method != observed.method {
            return false;
        }
        let mut any_agreement = false;
        for new_signal in &observed.signals {
            let mut kind_seen = false;
            let mut signal_agrees = false;
            for old_signal in self
                .signals
                .iter()
                .filter(|old_signal| old_signal.kind == new_signal.kind)
            {
                kind_seen = true;
                if same_signal(old_signal, new_signal) {
                    signal_agrees = true;
                }
            }
            if kind_seen && !signal_agrees {
                return false;
            }
            any_agreement |= signal_agrees;
        }
        any_agreement
    }

    /// Обновить только объёмные приметы, не смешивая identity (как bind_confirmed D2O).
    pub fn merge_volume_observed(&mut self, observed: &Self) {
        if self.method != observed.method {
            return;
        }
        for signal in &observed.signals {
            if !matches!(
                signal.kind.as_str(),
                "volume" | "rx-volume" | "rx-volume-wire"
            ) {
                continue;
            }
            if let Some(saved) = self
                .signals
                .iter_mut()
                .find(|saved| saved.kind == signal.kind && same_signal(saved, signal))
            {
                saved.seen = saved.seen.saturating_add(signal.seen);
                if signal.packets > 0 {
                    saved.packets = signal.packets;
                }
            }
        }
    }

    /// Учесть повторное подтверждение известных примет без изменения
    /// отпечатка остальных целей этой коробки.
    pub(crate) fn note_confirmed(&mut self, observed: &Self) {
        if self.method == observed.method {
            for signal in &mut self.signals {
                if let Some(new) = observed
                    .signals
                    .iter()
                    .find(|new| new.kind == signal.kind && same_signal(signal, new))
                {
                    signal.seen = signal.seen.saturating_add(new.seen);
                }
            }
        }
    }

    /// Добавить наблюдённые признаки по тем же допускам, что и донорский каталог.
    pub fn merge_observed(&mut self, observed: &Self) {
        if self.signals.is_empty() {
            self.method = observed.method;
        } else if self.method != observed.method {
            return;
        }
        for signal in &observed.signals {
            if let Some(saved) = self
                .signals
                .iter_mut()
                .find(|saved| saved.kind == signal.kind && same_signal(saved, signal))
            {
                saved.seen = saved.seen.saturating_add(signal.seen);
                if matches!(
                    signal.kind.as_str(),
                    "volume" | "rx-volume" | "rx-volume-wire"
                ) && signal.packets > 0
                {
                    saved.packets = signal.packets;
                }
            } else if self.signals.len() < MAX_SIGNALS {
                self.signals.push(signal.clone());
            }
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(default)]
pub struct Signal {
    pub kind: String,
    pub ttl: u8,
    pub ttl_delta: i32,
    pub tos: u8,
    pub ipid: u16,
    pub volume: i32,
    pub seen: i32,
    #[serde(skip_serializing_if = "is_zero")]
    pub packets: i32,
}

fn same_signal(saved: &Signal, observed: &Signal) -> bool {
    match saved.kind.as_str() {
        "volume" | "rx-volume" | "rx-volume-wire" => {
            (i64::from(saved.volume) - i64::from(observed.volume)).abs() <= VOLUME_SLACK
        }
        _ => {
            saved.ttl.abs_diff(observed.ttl) <= TTL_SLACK
                && saved.tos == observed.tos
                && saved.ipid == observed.ipid
        }
    }
}

pub(crate) fn is_zero<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

fn null_to_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

fn volume_bucket(volume: i32) -> i32 {
    if volume <= 0 {
        return 0;
    }
    (i32::BITS - volume.leading_zeros()) as i32
}

/// C `fnv1a` (`core/sched.c`): полный 64-битный хеш без замены `r2o-plan`.
fn r2o_box_fnv1a(text: &str) -> u64 {
    text.bytes()
        .fold(1_469_598_103_934_665_603_u64, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(1_099_511_628_211)
        })
}

fn r2o_is_volume_signal(kind: &str) -> bool {
    matches!(kind, "volume" | "rx-volume" | "rx-volume-wire")
}

const UNCLASSIFIED_BOX_ID: &str = "box-без-приметы";

/// C `box_id_for` (`core/sched.c:7648-7729`): имя коробки из отпечатка,
/// `t->box_id`, текста плана и соли конфликта.
pub(crate) fn r2o_box_id_for(
    catalog: &Catalog,
    plan_text: &str,
    observed: Option<&Fingerprint>,
    preferred_box_id: Option<&str>,
) -> String {
    if let Some(box_id) = preferred_box_id {
        return box_id.to_owned();
    }
    let Some(observed) = observed else {
        return UNCLASSIFIED_BOX_ID.to_owned();
    };
    if observed.signals.is_empty() {
        return UNCLASSIFIED_BOX_ID.to_owned();
    }
    let mut matches = catalog.boxes.iter().filter(|record| {
        record.id != UNCLASSIFIED_BOX_ID && record.fingerprint.is_compatible_with(observed)
    });
    if let Some(only) = matches.next()
        && matches.next().is_none()
    {
        return only.id.clone();
    }

    let mut hash = 1_469_598_103_934_665_603_u64;
    for signal in &observed.signals {
        let evidence = if r2o_is_volume_signal(&signal.kind) {
            format!(
                "{}/{}/{}/{}/b{}",
                signal.kind,
                signal.ttl,
                signal.tos,
                signal.ipid,
                volume_bucket(signal.volume)
            )
        } else {
            format!(
                "{}/{}/{}/{}",
                signal.kind, signal.ttl, signal.tos, signal.ipid
            )
        };
        hash ^= r2o_box_fnv1a(&evidence);
        hash = hash.wrapping_mul(1_099_511_628_211);
    }
    hash ^= r2o_box_fnv1a(plan_text);
    let mut box_id = format!("box-{:08x}", (hash & 0xffff_ffff) as u32);
    for salt in 1..64_u64 {
        let Some(clash) = catalog.boxes.iter().find(|record| record.id == box_id) else {
            break;
        };
        if clash.fingerprint.signals.is_empty() || clash.fingerprint.is_compatible_with(observed) {
            break;
        }
        hash = (hash ^ salt).wrapping_mul(1_099_511_628_211);
        box_id = format!("box-{:08x}", (hash & 0xffff_ffff) as u32);
    }
    box_id
}

pub(crate) fn valid_plan_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|byte| byte.is_ascii_hexdigit())
}

pub(crate) fn stable_plan_id(family: u8, shape: u8, text: &str) -> String {
    fn hash(seed: u64, bytes: impl IntoIterator<Item = u8>) -> u64 {
        bytes.into_iter().fold(seed, |value, byte| {
            (value ^ u64::from(byte)).wrapping_mul(0x100000001b3)
        })
    }
    let bytes = [family, shape].into_iter().chain(text.bytes());
    let first = hash(0xcbf29ce484222325, bytes.clone());
    let second = hash(0x84222325cbf29ce4, bytes.rev());
    format!("{first:016x}{second:016x}")
}

pub const GENERIC: &str = UNCLASSIFIED_BOX_ID;
pub const VOICE: &str = "auto-voice";

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct BoxRecord {
    pub id: String,
    pub network: String,
    pub interface: u32,
    pub backend: u16,
    pub created: u64,
    pub updated: u64,
    pub fingerprint: Fingerprint,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub plans: Vec<SavedPlan>,
}

// В пределах версии обработчика рецепт однозначно задаёт текст программы.
// В каталог попадают только варианты, которые движок уже подтвердил.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SavedPlan {
    pub id: String,
    pub recipe: Recipe,
    pub shape: u8,
    pub added: u64,
    pub successes: u32,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub estimated: bool,
}

impl SavedPlan {
    pub fn transport(&self) -> u8 {
        if matches!(self.shape, SHAPE_QUIC | SHAPE_VOICE) {
            17
        } else {
            6
        }
    }

    fn matches(&self, b: &Binding) -> bool {
        self.recipe == b.recipe && self.matches_target(&b.target)
    }

    fn matches_target(&self, target: &Target) -> bool {
        self.transport() == target.transport
            && (self.shape == SHAPE_HTTP) == (target.shape == SHAPE_HTTP)
            && (self.transport() == 6 || self.shape == target.shape)
    }
}

type OwnerKey<'a> = (&'a str, u32, u16, &'a str);

fn owner_key(row: &Binding) -> OwnerKey<'_> {
    let target = &row.target;
    (
        &target.network,
        target.interface,
        target.backend,
        &row.report.box_id,
    )
}

impl BoxRecord {
    fn plan_key<'a>(&'a self, id: &'a str) -> crate::domain_state::PlanKey<'a> {
        (&self.network, self.interface, self.backend, id)
    }

    fn key(&self) -> OwnerKey<'_> {
        (&self.network, self.interface, self.backend, &self.id)
    }

    pub fn in_scope(&self, t: &Target) -> bool {
        self.network == t.network && self.interface == t.interface && self.backend == t.backend
    }

    pub fn owns(&self, b: &Binding) -> bool {
        self.key() == owner_key(b)
    }

    pub(crate) fn owns_program(&self, b: &Binding) -> bool {
        self.owns(b)
            && self
                .plans
                .iter()
                .any(|p| p.id == b.report.plan_id && p.matches(b))
    }

    fn record_plan(&mut self, b: &Binding, added: u64, successes: u32, estimated: bool) {
        if let Some(plan) = self.plans.iter_mut().find(|p| p.id == b.report.plan_id) {
            plan.successes = plan.successes.saturating_add(successes);
            plan.estimated |= estimated;
            if plan.added == 0 || added != 0 && added < plan.added {
                plan.added = added;
            }
        } else {
            self.plans.push(SavedPlan {
                id: b.report.plan_id.clone(),
                recipe: b.recipe,
                shape: b.target.shape,
                added,
                successes,
                estimated,
            });
        }
    }
}

pub(crate) struct Catalog<'a> {
    boxes: Vec<&'a BoxRecord>,
}

impl From<BoxSignal> for Fingerprint {
    fn from(signal: BoxSignal) -> Self {
        let mut fp = Self::default();
        fp.observe(signal, None);
        fp
    }
}

impl Fingerprint {
    pub(crate) fn observe(&mut self, kind: BoxSignal, reference: Option<u8>) {
        let signal = match kind {
            BoxSignal::Rst { ttl, tos, ipid } => Signal {
                kind: "rst".into(),
                ttl,
                tos,
                ipid,
                ttl_delta: reference.map_or(0, |base| i32::from(ttl) - i32::from(base)),
                ..Default::default()
            },
            BoxSignal::Silent => Signal {
                kind: "silent".into(),
                ..Default::default()
            },
            BoxSignal::Repeat => Signal {
                kind: "repeat".into(),
                ..Default::default()
            },
        };
        self.merge_observed(&Self {
            method: FINGERPRINT_METHOD,
            signals: vec![Signal { seen: 1, ..signal }],
        });
    }
}

fn program(recipe: Recipe) -> String {
    recipe.text().unwrap_or_else(|| recipe.description())
}

fn plan_text(canonical: &str, id: &str) -> String {
    canonical.replace("id 00000000000000000000000000000000", &format!("id {id}"))
}

pub fn display_plan(b: &Binding, id: &str) -> String {
    if b.recipe.is_synthesized()
        && let Some(text) = b.recipe.text_for(&b.target)
    {
        return format!("# {id}\n{}", plan_text(&text, id).trim());
    }
    display_recipe(b.recipe, id)
}

pub fn display_recipe(recipe: Recipe, id: &str) -> String {
    let source = plan_text(&program(recipe), id);
    format!("# {id}\n{}", source.trim())
}

fn same_program(old: &Binding, row: &Binding) -> bool {
    let t = &row.target;
    let u = &old.target;
    u.network == t.network
        && u.interface == t.interface
        && u.backend == t.backend
        && u.transport == t.transport
        && (t.shape == SHAPE_HTTP) == (u.shape == SHAPE_HTTP)
        && (t.transport == 6 || t.shape == u.shape)
        && old.recipe == row.recipe
        && valid_plan_id(&old.report.plan_id)
}

impl crate::Catalog {
    // У неизмеренной цели используем порядок коробок и программ R2O.
    // Порядок строк меняется при каждом успешном соединении. Если подходящих
    // программ несколько, индексируем привязки один раз для всего поиска.
    fn saved_program<'a>(&'a self, catalog: &Catalog<'_>, row: &Binding) -> Option<&'a Binding> {
        let t = &row.target;
        let mut eligible = self.rows.iter().filter(|b| {
            b.target.shape == t.shape
                && b.target.endpoint.is_ipv6() == t.endpoint.is_ipv6()
                && same_program(b, row)
        });
        let first = eligible.next()?;
        if t.transport != 6 {
            return Some(first);
        }
        let mut order = catalog.boxes.iter().flat_map(|owner| {
            owner
                .plans
                .iter()
                .filter(|p| p.matches(row))
                .map(|p| (owner.id.as_str(), p.id.as_str()))
        });
        let Some(preferred) = order.next() else {
            // У старых каталогов программы восстанавливаются после привязок.
            return Some(first);
        };
        let key = |b: &'a Binding| (b.report.box_id.as_str(), b.report.plan_id.as_str());
        if key(first) == preferred {
            return Some(first);
        }
        let members: std::collections::HashMap<_, _> = std::iter::once(first)
            .chain(eligible)
            .map(|b| (key(b), b))
            .collect();
        std::iter::once(preferred)
            .chain(order)
            .find_map(|k| members.get(&k).copied())
            .or(Some(first))
    }

    // Область и лимит из tcp_order::save. В Windows одновременно работают
    // разные профили одного адреса, поэтому в ID включаем форму с профилем.
    fn assign_order(&mut self, row: &mut Binding, program: &str) {
        use r2o_core::control::{r2o_link_shape_tcp_context, tcp_order_plan_key};
        let t = &row.target;
        let family = if t.endpoint.is_ipv6() { 6 } else { 4 };
        let shape = r2o_link_shape_tcp_context(t.shape, t.profile);
        let Some(key) = tcp_order_plan_key(t.endpoint, t.host.as_bytes()) else {
            return;
        };
        let box_id = format!("order-{}", stable_plan_id(family, shape, &key));
        let plan_id = stable_plan_id(family, shape, program);
        if let Some(owner) = self
            .boxes
            .iter_mut()
            .find(|b| b.id == box_id && b.in_scope(t))
        {
            owner
                .plans
                .retain(|p| p.id == plan_id && p.recipe == row.recipe);
            owner.updated = owner.updated.max(row.at);
        } else {
            self.boxes.push(BoxRecord {
                network: t.network.clone(),
                interface: t.interface,
                backend: t.backend,
                id: box_id.clone(),
                created: first_seen(row),
                updated: row.at,
                ..Default::default()
            });
        }
        row.report.box_id = box_id;
        row.report.plan_id = plan_id;
    }

    pub(crate) fn limit_orders(&mut self, just_confirmed: bool) {
        use std::cmp::Reverse;
        const LIMIT: usize = 64;
        if self.rows.len() <= LIMIT {
            return;
        }
        // Учитываем только действующие привязки. Программы, на которые ещё
        // ссылаются доменные наблюдения, остаются подсказками без привязки.
        let mut orders = self
            .rows
            .iter()
            .enumerate()
            .filter(|(_, row)| row.recipe.is_synthesized())
            .map(|(index, row)| (just_confirmed && index == 0, row.at, Reverse(index)))
            .collect::<Vec<_>>();
        if orders.len() <= LIMIT {
            return;
        }
        orders.sort_unstable();
        let expired = orders[..orders.len() - LIMIT]
            .iter()
            .map(|&(_, _, Reverse(index))| index)
            .collect::<std::collections::HashSet<_>>();
        let mut index = 0;
        self.rows.retain(|_| {
            let keep = !expired.contains(&index);
            index += 1;
            keep
        });
        self.discard_empty_boxes(None);
    }

    // Обновление не затрагивает соседние профили, адреса, порты и формы запроса.
    pub(crate) fn assign(
        &mut self,
        row: &mut Binding,
        observed: &Fingerprint,
    ) -> (Option<usize>, bool) {
        let t = &row.target;
        if row.recipe.is_synthesized()
            && let Some(text) = row.recipe.text_for(t)
        {
            self.assign_order(row, &text);
            return (None, false);
        }
        let canonical = program(row.recipe);
        let family = if t.endpoint.is_ipv6() { 6 } else { 4 };
        let measured = (t.transport == 6 && !observed.signals.is_empty()).then_some(observed);
        let previous = self.program_owner(t, row.recipe);
        let catalog = Catalog {
            boxes: self.boxes.iter().filter(|b| b.in_scope(t)).collect(),
        };
        let source = previous
            .map(|i| &self.rows[i])
            .filter(|b| same_program(b, row));
        let origin = source.and_then(|old| catalog.boxes.iter().find(|owner| owner.owns(old)));
        let preferred = origin
            .filter(|owner| {
                measured.is_none_or(|fp| {
                    owner.id != GENERIC && owner.fingerprint.is_compatible_with(fp)
                })
            })
            .map(|owner| owner.id.as_str());

        // Для измерения R2O перебирает программы совместимых коробок в
        // порядке каталога. У программы может не остаться текущих целей.
        let owner_id = origin
            .and_then(|owner| owner.plans.iter().find(|p| p.matches(row)))
            .map(|p| p.id.as_str());
        let measured_id = measured.filter(|_| source.is_none()).and_then(|fp| {
            catalog
                .boxes
                .iter()
                .filter(|b| b.fingerprint.is_compatible_with(fp))
                .find_map(|owner| owner.plans.iter().find(|p| p.matches(row)))
                .map(|p| p.id.as_str())
        });
        let reusable = if source.is_some() {
            source
        } else if measured.is_none() {
            self.saved_program(&catalog, row)
        } else {
            None
        };
        let mut plan_id = owner_id
            .or(measured_id)
            .or_else(|| reusable.map(|b| b.report.plan_id.as_str()))
            .map(str::to_owned)
            .unwrap_or_else(|| stable_plan_id(family, t.shape, &canonical));
        let box_id = match (t.transport, t.shape) {
            (17, SHAPE_VOICE) => VOICE.to_owned(),
            (17, SHAPE_QUIC) => {
                reusable.map_or_else(|| format!("auto-{plan_id}"), |b| b.report.box_id.clone())
            }
            _ => r2o_box_id_for(
                &catalog,
                &plan_text(&canonical, &plan_id),
                measured,
                preferred,
            ),
        };
        // При переносе подтверждённой программы её идентификатор приходит
        // из исходной коробки. Соседние порты, адреса и профили не меняются.
        let mut transfer = None;
        if let Some(old) = source {
            if old.report.box_id != box_id
                && old.report.plan_id == plan_id
                && let Some(from) = self.boxes.iter_mut().find(|owner| owner.owns(old))
            {
                transfer = previous;
                from.updated = from.updated.max(row.at);
            }
        } else if let Some(saved) = catalog
            .boxes
            .iter()
            .find(|b| b.id == box_id)
            .and_then(|b| b.plans.iter().find(|plan| plan.matches(row)))
        {
            plan_id.clone_from(&saved.id);
        } else if let Some(saved) = self
            .rows
            .iter()
            .find(|b| b.report.box_id == box_id && same_program(b, row))
        {
            plan_id.clone_from(&saved.report.plan_id);
        }
        let selected = if let Some(i) = self
            .boxes
            .iter()
            .position(|b| b.id == box_id && b.in_scope(t))
        {
            &mut self.boxes[i]
        } else {
            self.boxes.push(BoxRecord {
                network: t.network.clone(),
                interface: t.interface,
                backend: t.backend,
                id: box_id.clone(),
                created: row.at,
                ..Default::default()
            });
            self.boxes.last_mut().unwrap()
        };
        if let Some(fp) = measured {
            if selected.fingerprint.signals.is_empty() {
                selected.fingerprint.merge_observed(fp);
            } else {
                // R2O_INPUT_TRANSFER учитывает повтор уже привязанной программы.
                // Первичный ответ другой цели не прибавляет встреч примете.
                if source.is_some() {
                    selected.fingerprint.note_confirmed(fp);
                }
                // В исходном bind_confirmed пакетный бюджет обновляется без удвоения seen.
                for new in &fp.signals {
                    if matches!(new.kind.as_str(), "rx-volume" | "rx-volume-wire")
                        && new.packets > 0
                    {
                        for saved in &mut selected.fingerprint.signals {
                            if saved.kind == new.kind && same_signal(saved, new) {
                                saved.packets = new.packets;
                            }
                        }
                    }
                }
            }
        }
        let first = first_seen(row);
        if selected.created == 0 || first > 0 && first < selected.created {
            selected.created = first;
        }
        selected.updated = selected.updated.max(row.at);
        row.report.box_id = box_id;
        row.report.plan_id = plan_id;
        (transfer, source.is_some() && measured.is_some())
    }

    pub(crate) fn confirm_plan(&mut self, row: &mut Binding, repeat: bool) {
        if let Some(owner) = self.boxes.iter_mut().find(|record| record.owns(row)) {
            if repeat
                && let Some(plan) = owner.plans.iter().find(|p| p.matches(row))
                && plan.id != row.report.plan_id
            {
                row.report.plan_id.clone_from(&plan.id);
            }
            owner.updated = owner.updated.max(row.at);
            owner.record_plan(row, row.at, 1, false);
        }
    }

    pub(crate) fn discard_empty_boxes(&mut self, now: Option<u64>) {
        // Измеренная коробка без текущих целей остаётся до истечения срока.
        // Индекс нужен только на время очистки, служебные поля в JSON не попадают.
        let members: std::collections::HashSet<_> = self.rows.iter().map(owner_key).collect();
        let referenced = self.domain_state.referenced();
        self.boxes.retain(|b| {
            let recent = now.is_none_or(|now| {
                b.updated == 0
                    || now
                        .checked_sub(b.updated)
                        .is_some_and(|age| age <= crate::discovery::WEEK)
            });
            (!b.fingerprint.signals.is_empty() && recent)
                || members.contains(&b.key())
                || (!referenced.is_empty()
                    && b.plans
                        .iter()
                        .any(|plan| referenced.contains(&b.plan_key(&plan.id))))
        });
    }

    pub fn restore_boxes(&mut self) {
        self.restore_boxes_at(None);
    }

    pub(crate) fn restore_boxes_at(&mut self, now: Option<u64>) {
        self.discard_empty_boxes(now);
        self.boxes.retain(|b| !b.id.is_empty() && b.id.len() <= 64);
        for b in &mut self.boxes {
            b.fingerprint.signals.truncate(MAX_SIGNALS);
        }
        let (mut grouped, missing) = self.rows_by_owner();
        if missing {
            drop(grouped);
            self.restore_membership();
            grouped = self.rows_by_owner().0;
        }
        // В старом каталоге хранились только счётчики привязок. Восстанавливаем
        // нижнюю границу один раз, не прибавляя её заново после перезапуска.
        for (owner, rows) in self.boxes.iter_mut().zip(grouped) {
            // Повторяющийся идентификатор неоднозначен. Как в R2O,
            // сохраняем обе записи и исключаем их из объединения.
            owner.plans.retain(|p| valid_plan_id(&p.id));
            let ids: std::collections::HashSet<_> =
                owner.plans.iter().map(|p| p.id.clone()).collect();
            for i in rows {
                let b = &self.rows[i];
                if ids.contains(&b.report.plan_id) {
                    continue;
                }
                let successes = if b.report.confirmations != 0 {
                    b.report.confirmations
                } else {
                    self.experience
                        .iter()
                        .chain(&self.prior_plans)
                        .find_map(|e| e.binding_successes(b, &b.report.plan_id))
                        .unwrap_or(1)
                        .max(1)
                };
                owner.record_plan(b, first_seen(b), successes, true);
            }
        }
    }

    // Временный индекс по всей области привязки исключает повторный обход
    // всех целей для каждой коробки и сохраняет порядок строк на диске.
    fn rows_by_owner(&self) -> (Vec<Vec<usize>>, bool) {
        let owners: std::collections::HashMap<_, _> = self
            .boxes
            .iter()
            .enumerate()
            .map(|(i, b)| (b.key(), i))
            .collect();
        let mut grouped = vec![Vec::new(); self.boxes.len()];
        let mut missing = false;
        for (i, row) in self.rows.iter().enumerate() {
            if valid_plan_id(&row.report.plan_id)
                && let Some(&j) = owners.get(&owner_key(row))
            {
                grouped[j].push(i);
            } else {
                missing = true;
            }
        }
        (grouped, missing)
    }

    fn restore_membership(&mut self) {
        // Привязки старой версии восстанавливаем от самой ранней. Сохраняем исходный
        // порядок строк, чтобы не менять очередь точных кандидатов.
        let mut rows = std::mem::take(&mut self.rows);
        let mut order: Vec<_> = (0..rows.len()).collect();
        order.sort_by_key(|&i| {
            (
                first_seen(&rows[i]),
                &rows[i].target,
                rows[i].recipe.index(),
            )
        });
        for i in order {
            let b = &mut rows[i];
            if !valid_plan_id(&b.report.plan_id) || !self.boxes.iter().any(|owner| owner.owns(b)) {
                let mut fp = Fingerprint::default();
                if let Some(signal) = b.report.signal {
                    fp.observe(signal, None);
                }
                self.assign(b, &fp);
            }
            self.rows.push(b.clone());
        }
        self.rows = rows;
        self.discard_empty_boxes(None);
    }
}

fn first_seen(b: &Binding) -> u64 {
    if b.report.first == 0 {
        b.at
    } else {
        b.report.first
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Evidence, Recipe};

    fn sample(at: u64, ms: u64, attempt: usize) -> crate::PlanSample {
        crate::PlanSample {
            at,
            ms,
            attempt,
            evidence: Evidence::Protocol,
        }
    }

    fn binding(host: &str, at: u64) -> Binding {
        Binding {
            target: Target {
                network: "test".into(),
                interface: 1,
                backend: 1,
                endpoint: "192.0.2.1:443".parse().unwrap(),
                host: host.into(),
                transport: 6,
                shape: 1,
                profile: 1,
                prefix: false,
            },
            recipe: Recipe::Middle,
            evidence: Evidence::Protocol,
            at,
            ms: 1,
            report: Default::default(),
        }
    }

    fn rst(ttl: u8) -> Fingerprint {
        BoxSignal::Rst {
            ttl,
            tos: 2,
            ipid: 11,
        }
        .into()
    }

    #[test]
    fn scoped_orders_have_distinct_ids_and_bounded_live_bindings() {
        let mut c = crate::Catalog::default();
        c.save(binding("fixed.test", 100), 1);
        for i in 0..65 {
            let mut row = binding(&format!("host{i}.test"), 101);
            row.recipe = Recipe::synthesize(&row.target, 0).unwrap();
            c.save(row, 5);
        }
        assert_eq!(c.rows.len(), 65);
        assert_eq!(c.boxes.len(), 65);
        assert!(c.rows.iter().all(|b| b.target.host != "host0.test"));
        assert!(c.rows.iter().any(|b| b.target.host == "fixed.test"));
        let mut next = c.rows[0].clone();
        let first = next.report.clone();
        let initial = next.recipe;
        c.save(next.clone(), 5);
        assert_eq!(c.rows[0].report.confirmations, 2);
        next.recipe = Recipe::synthesize(&next.target, initial.bit()).unwrap();
        c.save(next, 6);
        assert_eq!(c.rows[0].report.confirmations, 1);
        assert_eq!(c.rows[0].report.box_id, first.box_id);
        assert_ne!(c.rows[0].report.plan_id, first.plan_id);
        let mut profile = c.rows[0].clone();
        profile.target.profile = 2;
        c.save(profile, 6);
        assert_ne!(c.rows[0].report.box_id, first.box_id);
        assert_eq!(c.rows.len(), 65);
        let mut restored: crate::Catalog =
            serde_json::from_slice(&serde_json::to_vec(&c).unwrap()).unwrap();
        restored.prune(102);
        assert_eq!(restored.rows.len(), 65);
        assert_eq!(restored.fold_equivalent_plans(), 0);
    }

    #[test]
    fn history_pressure_keeps_a_new_alert_on_an_old_binding_across_restart() {
        let mut c = crate::Catalog::default();
        for index in 0..64 {
            c.save(binding(&format!("host{index}.test"), 100 + index), 1);
        }
        let oldest = c.rows.last().unwrap().clone();
        assert!(c.strike(&oldest.target, oldest.recipe, 170, 1));
        c.save(binding("new.test", 171), 1);
        let mut restored: crate::Catalog =
            serde_json::from_slice(&serde_json::to_vec(&c).unwrap()).unwrap();
        restored.prune(172);
        assert_eq!(restored.experience.len(), 64);
        assert!(
            !restored
                .experience
                .iter()
                .any(|e| e.target.host == "host1.test")
        );
        assert!(restored.paused(&oldest.target, oldest.recipe, 770));
        assert!(!restored.paused(&oldest.target, oldest.recipe, 771));
        assert!(restored.exact(&oldest.target, 771).is_none());
    }

    #[test]
    fn video_cluster_trials_preserve_scope_expiry_and_evidence() {
        let mut c = crate::Catalog::default();
        let mut row = binding("rr1---sn-cluster.c.youtube.com", 100);
        row.recipe = Recipe::Reverse;
        c.save(row.clone(), 1);
        c.rows[0].report.level = 2;
        let mut t = row.target.clone();
        t.host = "r22---sn-cluster.googlevideo.com".into();
        t.endpoint = "198.51.100.10:443".parse().unwrap();
        let check = |catalog: &crate::Catalog, target: &Target, at: u64, expected| {
            let sibling = catalog
                .family_candidate(target, at, &mut Default::default())
                .map(|b| b.recipe);
            let saved = catalog.own_plans(target, at, None, 0);
            assert_eq!(sibling, expected, "{target:?}");
            assert_eq!(saved.first().map(|plan| plan.plan.recipe), expected);
            assert!(catalog.exact(target, at).is_none());
        };
        let cutoff = 100 + crate::WEEK;
        check(&c, &t, cutoff, Some(row.recipe));
        check(&c, &t, cutoff + 1, None);
        check(&c, &t, 99, None);
        assert_eq!(c.rows.len(), 1);
        assert_eq!(c.rows[0].report.level, 2);
        assert_eq!(c.experience[0].successes, 1);
        assert!(c.own_plans(&t, 101, None, row.recipe.bit()).is_empty());
        for other in [
            Target {
                host: "r1---sn-other.googlevideo.com".into(),
                ..t.clone()
            },
            Target {
                host: "rr---sn-cluster.googlevideo.com".into(),
                ..t.clone()
            },
            Target {
                host: "r1---sn-cluster_.googlevideo.com".into(),
                ..t.clone()
            },
            Target {
                endpoint: "192.0.2.1:8443".parse().unwrap(),
                ..t.clone()
            },
            Target {
                endpoint: "[2001:db8::1]:443".parse().unwrap(),
                ..t.clone()
            },
            Target {
                interface: 7,
                ..t.clone()
            },
            Target {
                network: "other".into(),
                ..t.clone()
            },
            Target {
                profile: 2,
                ..t.clone()
            },
            Target {
                backend: 2,
                ..t.clone()
            },
            Target {
                prefix: true,
                ..t.clone()
            },
        ] {
            check(&c, &other, 101, None);
        }
        c.rows[0].report.confirmations = 0;
        check(&c, &t, 101, None);
        c.rows[0].report.confirmations = 1;
        c.rows[0].report.recheck_since = Some(101);
        check(&c, &t, 102, None);
        c.rows[0].report.clear_recheck();
        assert!(c.domain_state.direct_clear(&t, 102));
        check(&c, &t, 103, None);
    }

    #[test]
    fn video_peer_ranking_preserves_exact_shape_and_prefers_a_nearby_node() {
        for (remote, near, target) in [
            ("192.0.3.2:443", "192.0.2.255:443", "192.0.2.1:443"),
            (
                "[2001:db8:0:1::1]:443",
                "[2001:db8::ffff]:443",
                "[2001:db8::1]:443",
            ),
        ] {
            let mut c = crate::Catalog::default();
            let mut row = binding("rr1---sn-other.c.youtube.com", 100);
            row.recipe = Recipe::Header;
            row.target.endpoint = near.parse().unwrap();
            c.save(row.clone(), 1);
            row.target.host = "rr1---sn-ours.c.youtube.com".into();
            row.target.endpoint = remote.parse().unwrap();
            row.recipe = Recipe::Reverse;
            row.at += 1;
            c.save(row.clone(), 1);
            row.target.host = "popular.example.org".into();
            row.recipe = Recipe::Middle;
            row.at += 1;
            c.save(row.clone(), 1);
            c.rows[0].report.confirmations = 50;
            let mut t = row.target;
            t.host = "r2---sn-ours.googlevideo.com".into();
            t.endpoint = target.parse().unwrap();
            let pick = |c: &crate::Catalog| {
                c.family_candidate(&t, 110, &mut Default::default())
                    .unwrap()
                    .recipe
            };
            assert_eq!(pick(&c), Recipe::Header);
            assert_eq!(
                c.own_plans(&t, 110, None, 0)[0].plan.recipe,
                Recipe::Reverse
            );
            c.rows[2].report.recheck_since = Some(105);
            assert_eq!(pick(&c), Recipe::Reverse);
            c.rows[1].target.shape = r2o_core::control::SHAPE_LEGACY;
            assert_eq!(c.own_plans(&t, 110, None, 0)[0].plan.recipe, Recipe::Middle);
        }
    }

    #[test]
    fn sibling_order_uses_binding_counts_even_after_recipe_history_eviction() {
        let mut c = crate::Catalog::default();
        c.save(binding("one.example.org", 100), 1);
        let mut row = binding("two.example.org", 101);
        row.recipe = Recipe::Reverse;
        c.save(row, 1);
        c.rows[1].report.confirmations = 5;
        c.experience[0].successes = 30;
        let t = binding("third.example.org", 102).target;
        for _ in 0..2 {
            assert_eq!(
                c.family_candidate(&t, 102, &mut Default::default())
                    .unwrap()
                    .recipe,
                Recipe::Middle
            );
            c.experience.clear();
        }
    }

    #[test]
    fn folded_history_keeps_the_series_through_reload_and_repeat() {
        let mut c = crate::Catalog::default();
        let mut row = binding("one.test", 100);
        c.save(row.clone(), 1);
        let id = c.rows[0].report.plan_id.clone();
        let alias = "a".repeat(32);
        let second = SavedPlan {
            id: alias.clone(),
            successes: 2,
            ..c.boxes[0].plans[0].clone()
        };
        c.boxes[0].plans.push(second);
        c.experience[0]
            .owner
            .as_mut()
            .unwrap()
            .plan_id
            .clone_from(&alias);
        c.rows[0].report.plan_id.clone_from(&alias);
        assert_eq!(c.fold_equivalent_plans(), 1);
        assert_eq!(c.experience[0].merged_from, alias);
        assert_eq!(c.experience[0].owner.as_ref().unwrap().plan_id, id);
        assert_eq!(c.boxes[0].plans[0].successes, 3);
        let raw = serde_json::to_vec(&c).unwrap();
        let mut restored: crate::Catalog = serde_json::from_slice(&raw).unwrap();
        assert_eq!(restored.fold_equivalent_plans(), 0);
        assert_eq!(raw, serde_json::to_vec(&restored).unwrap());
        row.at += 1;
        restored.repeat_success(row, 1);
        assert_eq!(restored.experience[0].plan_successes, 2);
        assert_eq!(restored.boxes[0].plans[0].successes, 4);
    }

    #[test]
    fn history_fallback_requires_a_unique_compatible_program_in_the_same_scope() {
        let mut c = crate::Catalog::default();
        c.save(binding("one.test", 100), 1);
        let alias = "a".repeat(32);
        let mut entry = c.experience[0].clone();
        entry.owner.as_mut().unwrap().plan_id.clone_from(&alias);
        let original = c.boxes[0].clone();
        let mut other = original.clone();
        other.id = "box-other".into();
        other.plans[0].id = "b".repeat(32);
        let check = |boxes: &[BoxRecord], e: &crate::Entry, expected| {
            assert_eq!(HistoryIndex::new(boxes).resolve(e), expected);
        };
        use HistoryMatch::*;
        check(&[original.clone(), other.clone()], &entry, Ambiguous);
        check(std::slice::from_ref(&other), &entry, Missing);
        other.interface += 1;
        check(
            &[original.clone(), other.clone()],
            &entry,
            Merged(&original.plans[0]),
        );
        other.interface -= 1;
        other.plans[0].recipe = Recipe::Reverse;
        other.plans[0].id.clone_from(&original.plans[0].id);
        check(&[original.clone(), other.clone()], &entry, Ambiguous);
        other.plans[0].id.clone_from(&alias);
        check(&[original.clone(), other.clone()], &entry, Missing);
        other.id.clone_from(&original.id);
        check(&[original.clone(), other.clone()], &entry, Changed);
        for recipe in [Recipe::Direct, Recipe::VoiceBinding] {
            let mut r = entry.clone();
            r.recipe = recipe;
            let mut b = original.clone();
            b.plans[0].recipe = recipe;
            check(&[b], &r, Missing);
        }
        let mut invalid = entry.clone();
        invalid.owner.as_mut().unwrap().plan_id.clear();
        check(&c.boxes, &invalid, Missing);
        invalid.owner = None;
        check(&c.boxes, &invalid, Unknown);
        for field in 0..4 {
            let mut r = entry.clone();
            match field {
                0 => r.target.backend += 1,
                1 => r.target.interface += 1,
                2 => r.target.network.clear(),
                _ => r.target.shape = SHAPE_HTTP,
            }
            check(&c.boxes, &r, Missing);
        }
        // Каталог мог быть объединён до обновления приложения.
        c.experience[0] = entry;
        assert_eq!(c.fold_equivalent_plans(), 0);
        assert_eq!(c.experience[0].merged_from, alias);
        assert_eq!(
            c.experience[0].owner,
            crate::PlanRef::from_binding(&c.rows[0])
        );
    }

    #[test]
    fn repeat_and_legacy_counts_follow_the_final_binding_owner() {
        let mut c = crate::Catalog::default();
        let mut row = binding("one.test", 100);
        c.save(row.clone(), 1);
        let mut first = c.boxes[0].plans[0].clone();
        first.id = "a".repeat(32);
        c.boxes[0].plans.insert(0, first.clone());
        row.at += 1;
        c.repeat_success(row, 1);
        assert_eq!(c.rows[0].report.plan_id, first.id);
        assert_eq!(
            c.experience[0].owner,
            crate::PlanRef::from_binding(&c.rows[0])
        );
        assert_eq!(c.experience[0].plan_successes, 1);
        c.rows[0].report.confirmations = 0;
        c.experience[0].successes = 20;
        c.experience[0].plan_successes = 3;
        for expected in [3, 1, 20] {
            c.boxes[0].plans.clear();
            c.restore_boxes();
            assert_eq!(c.boxes[0].plans[0].successes, expected);
            if expected == 3 {
                c.experience[0].owner.as_mut().unwrap().box_id.push('x');
            } else {
                c.experience[0].owner = None;
            }
        }
    }

    #[test]
    fn history_recovers_the_exact_owner_after_return_and_restart() {
        let mut c = crate::Catalog::default();
        let mut row = binding("one.test", 100);
        row.ms = 50;
        c.save(row.clone(), 2);
        let a = c.experience[0].owner.clone().unwrap();
        row.at += 1;
        row.ms = 90;
        c.repeat_success(row.clone(), 4);
        let mut second = row.clone();
        second.report.box_id = "box-other".into();
        second.report.plan_id = "b".repeat(32);
        second.at += 2;
        second.ms = 1200;
        c.learn(&second, 9);
        let raw = serde_json::to_vec(&c).unwrap();
        let mut c: crate::Catalog = serde_json::from_slice(&raw).unwrap();
        c.prune(105);
        row.at = 106;
        row.ms = 100;
        c.repeat_success(row, 3);
        assert_eq!(c.experience[0].owner.as_ref(), Some(&a));
        assert_eq!(c.experience[0].successes, 4);
        assert_eq!(c.experience[0].plan_successes, 3);
        assert_eq!(c.experience[0].average_ms, 360);
        assert_eq!(c.experience[0].plan_cost(), Some((80, 3)));
        assert_eq!(c.prior_plans.len(), 1);
        assert_eq!(c.prior_plans[0].plan_cost(), Some((1200, 9)));
        assert_eq!(
            c.prior_plans[0].owner.as_ref().unwrap().plan_id,
            "b".repeat(32)
        );
        c.learn(
            &Binding {
                at: 107,
                ms: 600,
                ..second.clone()
            },
            5,
        );
        assert_eq!(c.experience[0].plan_successes, 2);
        assert_eq!(c.experience[0].plan_cost(), Some((900, 7)));
        assert_eq!(c.prior_plans[0].plan_cost(), Some((80, 3)));
        assert_eq!(c.prior_plans[0].owner.as_ref(), Some(&a));
        let raw = serde_json::to_vec(&c).unwrap();
        let mut c: crate::Catalog = serde_json::from_slice(&raw).unwrap();
        c.prune(107);
        assert_eq!(serde_json::to_vec(&c).unwrap(), raw);
        c.prune(107 + 7 * 86400);
        assert!(c.prior_plans.is_empty());
        assert_eq!(c.experience.len(), 1);
        c.clear();
        assert!(c.prior_plans.is_empty());
        assert!(c.experience.is_empty());
    }

    #[test]
    fn history_capacity_is_shared_without_affecting_ranking_or_other_interfaces() {
        let mut c = crate::Catalog::default();
        let mut old = binding("other.test", 100);
        old.report.box_id = "box-a".into();
        old.report.plan_id = "a".repeat(32);
        c.learn(&old, 1);
        let mut next = old.clone();
        next.target.interface += 1;
        for i in 0..65 {
            next.report.plan_id = format!("{i:032x}");
            next.at = 101 + i;
            c.learn(&next, 1);
        }
        assert_eq!(c.experience.len(), 2);
        assert_eq!(c.experience[0].successes, 65);
        assert!(c.scores(&old.target, 170)[old.recipe.index()] > 0);
        let snapshot = crate::Snapshot {
            experience: c.experience.clone(),
            prior_plans: c.prior_plans.clone(),
            ..Default::default()
        };
        assert_eq!(snapshot.plan_history().count(), 64);
        assert!(
            snapshot
                .plan_history()
                .all(|r| r.target.interface == 2 && r.success_at >= 102)
        );
        old.at = 171;
        c.learn(&old, 1);
        assert_eq!(c.experience[0].plan_successes, 1);
        assert_eq!(c.experience[0].successes, 2);
        assert_eq!(c.prior_plans.len(), 62);
        next.at = 171;
        for i in 65..144 {
            next.report.plan_id = format!("{i:032x}");
            c.learn(&next, 1);
            assert_eq!(
                c.experience[0].owner.as_ref().unwrap().plan_id,
                next.report.plan_id
            );
        }
        let mut cfg = crate::Config {
            catalog: c,
            ..Default::default()
        };
        cfg.exclusions = crate::Exclusions::parse("192.0.2.1".into()).unwrap();
        cfg.remove_excluded().unwrap();
        assert!(cfg.catalog.experience.is_empty());
        assert!(cfg.catalog.prior_plans.is_empty());
    }

    #[test]
    fn plan_ranking_keeps_measured_cost_with_its_program_and_route() {
        let mut c = crate::Catalog::default();
        c.save(binding("first.test", 100), 1);
        let first = c.rows[0].clone();
        let id = first.report.plan_id.as_str();
        c.learn(&first, 1);

        // У того же рецепта теперь другой ID и всего одно измерение.
        let mut next = first.clone();
        next.report.plan_id = "a".repeat(32);
        next.at = 102;
        next.ms = 900;
        c.learn(&next, 7);
        let mut restored: crate::Catalog =
            serde_json::from_slice(&serde_json::to_vec(&c).unwrap()).unwrap();
        restored.prune(103);
        let mut t = binding("other.test", 103).target;
        t.endpoint = "198.51.100.10:443".parse().unwrap();
        let scores = restored.plan_scores(&t, 103);
        assert_eq!(scores[&(first.recipe, id)], c.prior_plans[0].score(103));
        assert_eq!(scores[&(next.recipe, next.report.plan_id.as_str())], 8);
        assert!(!scores.contains_key(&(Recipe::Reverse, id)));
        assert!(restored.exact(&t, 103).is_none());
        assert!(restored.plan_scores(&t, 99).is_empty());
        assert!(
            restored
                .plan_scores(&t, 103 + crate::discovery::WEEK)
                .is_empty()
        );
        for variant in [
            Target {
                profile: 2,
                ..t.clone()
            },
            Target {
                shape: 2,
                ..t.clone()
            },
            Target {
                network: "new".into(),
                ..t.clone()
            },
            Target {
                interface: 2,
                ..t.clone()
            },
            Target {
                backend: 2,
                ..t.clone()
            },
            Target {
                transport: 17,
                ..t.clone()
            },
            Target {
                prefix: true,
                ..t.clone()
            },
            Target {
                endpoint: "192.0.2.1:8443".parse().unwrap(),
                ..t.clone()
            },
            Target {
                endpoint: "[2001:db8::1]:443".parse().unwrap(),
                ..t.clone()
            },
        ] {
            assert!(
                restored.plan_scores(&variant, 103).is_empty(),
                "{variant:?}"
            );
        }
        restored.clear();
        assert!(restored.plan_scores(&t, 103).is_empty());
    }

    #[test]
    fn own_plans_prefer_repeated_measurements_over_sibling_popularity_only_in_scope() {
        let mut c = crate::Catalog::default();
        let first = binding("first.test", 100);
        c.save(first.clone(), 1);
        c.repeat_success(first, 1);
        let mut popular = binding("popular.test", 101);
        popular.recipe = Recipe::Reverse;
        c.save(popular, 1);
        c.rows[0].report.confirmations = 20;
        let t = binding("other.test", 102).target;
        let pick = |c: &crate::Catalog| c.own_plans(&t, 102, None, 0)[0].plan.recipe;
        assert_eq!(pick(&c), Recipe::Middle);
        assert!(c.exact(&t, 102).is_none());
        c.experience[1].target.profile = 2;
        assert_eq!(pick(&c), Recipe::Reverse);
        c.experience[1].target.profile = 1;
        c.experience[1].owner.as_mut().unwrap().plan_id = "b".repeat(32);
        assert_eq!(pick(&c), Recipe::Reverse);
        c.experience[1].owner = None;
        assert_eq!(pick(&c), Recipe::Reverse);
    }

    #[test]
    fn duplicate_plan_id_across_boxes_uses_one_hint_and_the_best_measured_cost() {
        let mut c = crate::Catalog::default();
        c.save(binding("first.example.org", 100), 1);
        let first = c.rows[0].clone();
        c.learn(&first, 1);
        let expected = c.experience[0].score(105);
        let mut other = first.clone();
        other.target.host = "second.example.org".into();
        other.report.box_id = "second-box".into();
        other.report.confirmations = 4;
        other.ms = 950;
        c.boxes.push(BoxRecord {
            id: other.report.box_id.clone(),
            ..c.boxes[0].clone()
        });
        c.rows.push(other.clone());
        c.learn(&other, 2);
        c.learn(&other, 2);
        assert!(c.experience[0].score(105) < expected);
        let t = binding("third.example.org", 105).target;
        let mut observed = first.clone();
        observed.target = t.clone();
        assert!(c.domain_state.confirmed(&observed));
        for _ in 0..2 {
            let scores = c.plan_scores(&t, 105);
            assert_eq!(scores.len(), 1);
            assert_eq!(
                scores[&(first.recipe, first.report.plan_id.as_str())],
                expected
            );
            assert_eq!(c.sibling_hints(&t, 105).len(), 1);
            let ranked = c.own_plans(&t, 105, None, 0);
            assert_eq!(ranked.len(), 1);
            assert_eq!(ranked[0].owner.id, other.report.box_id);
            assert!(c.exact(&t, 105).is_none());
            c.boxes.reverse();
            c.rows.reverse();
            c.experience.reverse();
        }
        c.experience[1].owner.as_mut().unwrap().box_id = other.report.box_id;
        assert!(!c.strike(&first.target, first.recipe, 105, 5));
    }

    #[test]
    fn rejection_and_recovery_require_the_same_measured_plan() {
        let mut c = crate::Catalog::default();
        c.save(binding("first.test", 100), 1);
        let b = c.rows[0].clone();
        let original = c.experience[0].owner.clone().unwrap();
        c.experience[0].owner = None;
        assert!(!c.strike(&b.target, b.recipe, 101, 1));
        c.experience[0].owner = Some(original.clone());
        c.experience[0].owner.as_mut().unwrap().plan_id = "a".repeat(32);
        assert!(!c.strike(&b.target, b.recipe, 101, 2));
        c.experience[0].owner = Some(original.clone());
        c.boxes[0].plans[0].recipe = Recipe::Reverse;
        assert!(!c.strike(&b.target, b.recipe, 101, 3));
        assert!(c.rows[0].report.recheck_since.is_none());
        assert!(!c.experience[0].suspended(101));
        c.boxes[0].plans[0].recipe = b.recipe;
        assert!(c.strike(&b.target, b.recipe, 101, 4));
        c.rows[0].report.plan_id = "b".repeat(32);
        assert!(!c.recover(&b.target, b.recipe, 4));
        assert!(c.rows[0].report.recheck_since.is_some());
        c.rows[0].report.plan_id = original.plan_id;
        assert!(c.recover(&b.target, b.recipe, 4));
        assert!(c.rows[0].report.recheck_since.is_none());
    }

    #[test]
    fn history_separates_rejected_plan_and_keeps_parallel_outcomes_local() {
        let mut c = crate::Catalog::default();
        let mut b = binding("one.test", 100);
        c.save(b.clone(), 1);
        let a = c.experience[0].owner.clone().unwrap();
        assert!(c.strike(&b.target, b.recipe, 101, 7));
        b.at = 103;
        b.evidence = Evidence::Application;
        b.report.box_id = "box-b".into();
        b.report.plan_id = "b".repeat(32);
        c.learn(&b, 1);
        assert!(!c.experience[0].suspended(104));
        assert!(c.prior_plans[0].suspended(104));
        assert_eq!(c.prior_plans[0].owner.as_ref(), Some(&a));
        assert!(!c.recover(&b.target, b.recipe, 7));
        // До перепроверки даже поздний ответ не обновляет привязку.
        assert!(!c.count_parallel(&a, &b.target, b.recipe, sample(104, 19, 3)));
        c.rows[0].report.clear_recheck();
        assert!(c.count_parallel(&a, &b.target, b.recipe, sample(105, 19, 3)));
        assert_eq!(c.experience[0].plan_successes, 2);
        assert_eq!(c.experience[0].plan_cost(), Some((10, 2)));
        assert!(!c.experience[0].application);
        assert!(c.prior_plans[0].application);
        assert_eq!(c.prior_plans[0].plan_successes, 1);
        c.clear();
        assert!(c.prior_plans.is_empty());
    }

    #[test]
    fn history_keeps_only_the_confirmations_of_the_last_measured_owner() {
        let mut c = crate::Catalog::default();
        let mut row = binding("one.test", 100);
        c.save(row.clone(), 1);
        let owner = crate::PlanRef::from_binding(&c.rows[0]).unwrap();
        row.at += 1;
        c.repeat_success(row.clone(), 1);
        assert!(c.count_parallel(&owner, &row.target, row.recipe, sample(102, 3, 1)));
        assert_eq!(c.experience[0].plan_successes, 3);
        let raw = serde_json::to_value(&c.experience[0]).unwrap();
        let restored: crate::Entry = serde_json::from_value(raw.clone()).unwrap();
        assert_eq!(restored.owner.as_ref(), Some(&owner));
        assert_eq!(restored.plan_successes, 3);

        let mut old = raw;
        for field in ["owner", "plan_successes"] {
            old.as_object_mut().unwrap().remove(field);
        }
        c.experience[0] = serde_json::from_value(old).unwrap();
        assert!(c.experience[0].owner.is_none());
        row.at += 2;
        c.repeat_success(row.clone(), 1);
        assert_eq!(c.experience[0].successes, 4);
        assert_eq!(c.experience[0].plan_successes, 1);
        row.at += 1;
        c.save_observed(row.clone(), 1, &rst(55));
        let to = crate::PlanRef::from_binding(&c.rows[0]).unwrap();
        assert_ne!(owner.box_id, to.box_id);
        assert_eq!(c.experience[0].owner.as_ref(), Some(&to));
        assert_eq!(c.experience[0].plan_successes, 1);
        assert!(!c.count_parallel(&owner, &row.target, row.recipe, sample(105, 3, 1)));
        assert_eq!(c.experience[0].successes, 5);
        assert_eq!(c.experience[0].plan_successes, 1);
    }

    #[test]
    fn measured_transfer_leaves_a_legacy_generic_box_even_with_a_matching_signal() {
        let mut c = crate::Catalog::default();
        let mut one = binding("one.test", 100);
        let mut adjacent = one.clone();
        adjacent.target.endpoint.set_port(8443);
        c.save(one.clone(), 1);
        c.save(adjacent.clone(), 1);
        let id = c.rows[0].report.plan_id.clone();
        // Как в reused_plan_groups_targets_by_measured_signals, старый
        // каталог уже записал отпечаток одной из целей в общую коробку.
        c.boxes[0].fingerprint = rst(62);
        one.at = 120;
        c.save_observed(one, 1, &rst(62));
        assert_eq!(c.boxes.len(), 2);
        assert_eq!(c.boxes[0].updated, 120);
        assert_ne!(c.rows[0].report.box_id, GENERIC);
        assert_eq!(c.rows[0].report.plan_id, id);
        assert_eq!(c.rows[0].report.confirmations, 2);
        assert_eq!(c.rows[1].target, adjacent.target);
        assert_eq!(c.rows[1].report.box_id, GENERIC);
        assert_eq!(c.rows[1].report.confirmations, 1);
    }

    #[test]
    fn transfer_preserves_source_program_when_destination_has_an_equivalent_plan() {
        let mut c = crate::Catalog::default();
        let mut one = binding("one.test", 100);
        let mut two = binding("two.test", 101);
        two.target.endpoint = "[2001:db8::1]:443".parse().unwrap();
        c.save_observed(one.clone(), 1, &rst(60));
        c.save_observed(two, 1, &rst(70));
        let destination = c.rows[0].report.clone();
        let source = c.rows[1].report.clone();
        assert_ne!(destination.plan_id, source.plan_id);
        one.at = 120;
        c.save_observed(one.clone(), 1, &rst(70));
        assert_eq!(c.rows[0].report.box_id, destination.box_id);
        assert_eq!(c.rows[0].report.plan_id, source.plan_id);
        assert_eq!(c.rows[1].report.plan_id, destination.plan_id);
        assert_eq!(c.boxes[0].updated, 120);
        assert_eq!(c.boxes[1].plans.len(), 2);
        assert_eq!(c.boxes[1].plans[0].successes, 1);
        one.at += 1;
        c.save(one, 1);
        // Перенос завершён. При следующем подтверждении внутри коробки
        // исходный контроллер использует первую эквивалентную программу.
        assert_eq!(c.rows[0].report.plan_id, destination.plan_id);
        assert_eq!(c.boxes[1].plans[0].successes, 2);
        assert_eq!(c.boxes[1].plans[1].successes, 1);
    }

    #[test]
    fn ambiguous_measurement_uses_catalog_order_including_plans_without_bindings() {
        let mut c = crate::Catalog::default();
        let mut two = binding("two.test", 101);
        two.target.endpoint = "[2001:db8::1]:443".parse().unwrap();
        c.save_observed(binding("one.test", 100), 1, &rst(60));
        c.save_observed(two, 1, &rst(64));
        let first = c.boxes[0].plans[0].id.clone();
        assert_ne!(first, c.rows[0].report.plan_id);
        c.rows.remove(1);
        c.restore_boxes();
        for i in 0..2 {
            let mut third = binding("three.test", 102);
            third.target.shape = 2;
            c.save_observed(third, 1, &rst(62));
            assert_eq!(c.boxes.len(), 3);
            assert_eq!(c.rows[0].report.plan_id, first);
            assert_eq!(c.rows[0].report.confirmations, i + 1);
        }
    }

    #[test]
    fn ambiguous_observation_keeps_its_owner_and_does_not_move_a_neighbour() {
        let mut c = crate::Catalog::default();
        for (i, (host, ttl)) in [("a.example", 60), ("b.example", 64), ("c.example", 62)]
            .into_iter()
            .enumerate()
        {
            c.save_observed(binding(host, i as u64 + 1), 1, &rst(ttl));
        }
        assert_eq!(c.boxes.len(), 3);
        let owner = c.rows[2].report.box_id.clone();
        let other = c.rows[1].report.box_id.clone();
        c.save_observed(binding("a.example", 4), 1, &rst(62));
        assert_eq!(c.rows[0].report.box_id, owner);
        let mut sibling = binding("a.example", 5);
        sibling.target.profile = 2;
        c.save_observed(sibling, 1, &rst(60));
        assert_eq!(c.rows[0].report.box_id, owner);
        c.save_observed(binding("a.example", 6), 1, &rst(64));
        assert_eq!(c.rows[0].report.box_id, other);
        assert_eq!(c.rows[1].report.box_id, owner);
        assert_eq!(c.rows[0].report.confirmations, 3);
        c.rows.reverse();
        c.restore_boxes();
        assert_eq!(c.rows.last().unwrap().report.box_id, other);
        assert_eq!(c.boxes.len(), 3);
    }

    #[test]
    fn equal_confirmations_follow_box_order_even_after_a_reload() {
        let mut c = crate::Catalog::default();
        let mut row = binding("files.example", 100);
        c.save_observed(row.clone(), 1, &rst(60));
        let first = c.rows[0].report.box_id.clone();
        row.recipe = Recipe::Header;
        c.save_observed(row.clone(), 1, &rst(75));
        assert_eq!(c.rows.len(), 2);
        assert_ne!(c.rows[0].report.box_id, first);
        assert_eq!(c.exact(&row.target, 100), Some(Recipe::Middle));
        let mut c: crate::Catalog =
            serde_json::from_slice(&serde_json::to_vec(&c).unwrap()).unwrap();
        c.prune(100);
        assert_eq!(c.exact(&row.target, 100), Some(Recipe::Middle));
        c.rows[0].at = 101;
        c.rows.reverse();
        assert_eq!(c.exact(&row.target, 101), Some(Recipe::Header));
        assert_eq!(c.exact(&row.target, 100), Some(Recipe::Middle));
        c.rows[1].report.recheck_since = Some(101);
        assert_eq!(c.exact(&row.target, 101), Some(Recipe::Middle));
    }

    #[test]
    fn independent_plans_keep_their_own_binding_until_a_transfer() {
        let mut c = crate::Catalog::default();
        let mut row = binding("files.example", 100);
        for at in 100..109 {
            row.at = at;
            c.save_observed(row.clone(), 1, &rst(60));
        }
        let first = c.rows[0].report.clone();
        row.recipe = Recipe::Header;
        row.at = 109;
        c.save_observed(row.clone(), 1, &rst(75));
        assert_eq!(c.rows.len(), 2);
        assert_eq!(c.rows[1].report, first);
        assert_eq!(c.rows[0].report.confirmations, 1);
        assert_eq!(c.exact(&row.target, 109), Some(Recipe::Header));

        let mut c: crate::Catalog =
            serde_json::from_slice(&serde_json::to_vec(&c).unwrap()).unwrap();
        c.prune(110);
        assert_eq!(c.rows.len(), 2);
        c.rows[0].report.recheck_since = Some(110);
        assert_eq!(c.exact(&row.target, 110), Some(Recipe::Middle));
        row.at = 111;
        c.repeat_success(row.clone(), 1);
        assert_eq!(c.rows[1].report, first);
        assert_eq!(c.rows[0].report.confirmations, 2);
        // Перенос в уже занятую коробку продолжает счётчик назначения.
        row.at = 112;
        c.save_observed(row.clone(), 1, &rst(61));
        assert_eq!(c.rows.len(), 1);
        assert_eq!(c.rows[0].report.box_id, first.box_id);
        assert_eq!(c.rows[0].report.first, 100);
        assert_eq!(c.rows[0].report.confirmations, 10);
        assert_eq!(c.boxes[0].plans[0].successes, 9);
        assert_eq!(c.boxes[0].plans[1].successes, 1);
        assert_eq!(c.boxes[1].plans[0].successes, 2);
    }

    #[test]
    fn transfer_into_an_occupied_box_uses_only_destination_history() {
        let mut c = crate::Catalog::default();
        let mut row = binding("files.example", 100);
        c.save_observed(row.clone(), 1, &rst(60));
        let destination = c.rows[0].clone();
        c.rows.clear();
        row.recipe = Recipe::Header;
        for at in 101..=105 {
            row.at = at;
            c.save_observed(row.clone(), 1, &rst(75));
        }
        c.rows.push(destination);
        row.at = 106;
        c.save_observed(row, 1, &rst(60));
        assert_eq!(c.rows.len(), 1);
        assert_eq!(c.rows[0].report.confirmations, 2);
        assert_eq!(c.rows[0].report.first, 100);
    }

    #[test]
    fn saved_program_for_unmeasured_name_follows_box_order() {
        let mut c = crate::Catalog::default();
        c.save_observed(binding("a.example", 1), 1, &rst(60));
        c.save_observed(binding("b.example", 2), 1, &rst(75));
        let first = c.rows[1].report.plan_id.clone();
        let alternate = "1234567890abcdef1234567890abcdef";
        c.rows[0].report.plan_id = alternate.into();
        c.boxes[1].plans[0].id = alternate.into();
        c.save(binding("c.example", 3), 1);
        assert_eq!(c.rows[0].report.box_id, GENERIC);
        assert_eq!(c.rows[0].report.plan_id, first);
    }

    #[test]
    fn direct_clear_waits_for_an_independent_answer_and_only_retires_matching_bindings() {
        use std::time::{Duration, Instant};
        let mut c = crate::Catalog::default();
        let mut first = binding("files.example", 100);
        c.save_observed(first.clone(), 1, &rst(60));
        first.recipe = Recipe::Header;
        c.save_observed(first.clone(), 1, &rst(75));
        let t = &first.target;
        for i in 0..10 {
            let mut other = first.clone();
            match i {
                0 => other.target.host.push_str(".net"),
                1 => other.target.profile = 2,
                2 => other.target.shape = 2,
                3 => other.target.network.push_str("2"),
                4 => other.target.interface += 1,
                5 => other.target.prefix = true,
                6 => other.target.endpoint.set_port(8443),
                7 => other.target.endpoint = "192.0.2.2:443".parse().unwrap(),
                8 => other.target.endpoint = "[2001:db8::1]:443".parse().unwrap(),
                _ => other.target.backend += 1,
            }
            c.save_observed(other, 1, &rst(60));
        }
        let start = Instant::now();
        assert_eq!(c.rows.len(), 12);
        assert!(c.update_direct_clear_bindings(t, 101, start));
        assert!(c.exact(t, 101).is_none());
        assert_eq!(
            c.rows
                .iter()
                .filter(|b| b.report.recheck_since == Some(101))
                .count(),
            2
        );
        assert!(!c.update_direct_clear_bindings(t, 5000, start + Duration::from_millis(59_999)));
        assert_eq!(c.rows.len(), 12);
        let saved = serde_json::to_string(&c).unwrap();
        assert!(!saved.contains("recheck_mono"));
        let mut restored: crate::Catalog = serde_json::from_str(&saved).unwrap();
        assert!(restored.update_direct_clear_bindings(t, 102, start));
        assert!(c.update_direct_clear_bindings(t, 102, start + Duration::from_secs(60)));
        assert_eq!(c.rows.len(), 10);
        assert_eq!(
            serde_json::to_string(&c).unwrap(),
            serde_json::to_string(&restored).unwrap()
        );
        assert!(
            c.rows
                .iter()
                .all(|b| b.target != *t && b.report.recheck_since.is_none())
        );
    }

    #[test]
    fn plan_history_survives_rebinding_reload_and_last_target_transfer() {
        let mut c = crate::Catalog::default();
        let start = crate::now();
        let mut row = binding("one.example", start);
        c.save_observed(row.clone(), 1, &rst(60));
        c.save_observed(row.clone(), 1, &rst(60));
        let owner = c.rows[0].report.box_id.clone();
        let original = c.rows[0].report.plan_id.clone();
        row.recipe = Recipe::Header;
        c.save_observed(row.clone(), 1, &rst(60));
        assert_eq!(c.rows[0].report.confirmations, 3);
        assert_eq!(c.rows[0].report.box_id, owner);
        assert_ne!(c.rows[0].report.plan_id, original);
        assert_eq!(
            c.boxes[0]
                .plans
                .iter()
                .map(|p| p.successes)
                .collect::<Vec<_>>(),
            [2, 1]
        );
        let saved = serde_json::to_vec(&c).unwrap();
        let mut c: crate::Catalog = serde_json::from_slice(&saved).unwrap();
        c.prune(start);
        assert_eq!(serde_json::to_vec(&c).unwrap(), saved);
        c.save_observed(row.clone(), 1, &rst(90));
        assert_eq!(c.boxes.len(), 2);
        assert_eq!(c.boxes[0].plans[1].successes, 1);
        assert_eq!(c.boxes[1].plans[0].successes, 1);
        row.recipe = Recipe::Middle;
        c.save_observed(row, 1, &rst(61));
        assert_eq!(c.rows[0].report.box_id, owner);
        assert_eq!(c.rows[0].report.plan_id, original);
        assert_eq!(c.boxes[0].plans[0].successes, 3);
        assert_eq!(c.boxes[0].plans[1].successes, 1);
        c.prune(start + 7 * 86400 + 1);
        assert!(c.boxes.is_empty());
    }

    #[test]
    fn large_box_preserves_every_binding_and_the_oldest_target_on_reload() {
        let start = crate::now();
        let mut catalog = crate::Catalog::default();
        for n in 0..683 {
            catalog.save(binding(&format!("host-{n}.example"), start), 1);
        }
        assert_eq!(catalog.rows.len(), 683);
        let mut restored: crate::Catalog =
            serde_json::from_slice(&serde_json::to_vec(&catalog).unwrap()).unwrap();
        restored.prune(start);
        assert_eq!(restored.rows.len(), 683);
        assert_eq!(restored.boxes.len(), 1);
        assert_eq!(restored.boxes[0].plans[0].successes, 683);
        let oldest = binding("host-0.example", start);
        assert_eq!(restored.exact(&oldest.target, start), Some(oldest.recipe));
        restored.repeat_success(oldest, 1);
        assert_eq!(restored.rows[0].report.confirmations, 2);
        assert_eq!(restored.boxes[0].plans[0].successes, 684);
        restored.prune(start + 7 * 86400 + 1);
        assert!(restored.rows.is_empty() && restored.boxes.is_empty());
    }

    #[test]
    fn legacy_plan_estimates_do_not_multiply_on_reload_or_cross_interfaces() {
        let mut c = crate::Catalog::default();
        let mut row = binding("one.example", crate::now());
        c.save(row.clone(), 1);
        c.save(row.clone(), 1);
        row.target.host = "two.example".into();
        c.save(row.clone(), 1);
        row.target.interface += 1;
        c.save(row, 1);
        let mut old = serde_json::to_value(&c).unwrap();
        for owner in old["boxes"].as_array_mut().unwrap() {
            owner.as_object_mut().unwrap().remove("plans");
        }
        let mut c: crate::Catalog = serde_json::from_value(old).unwrap();
        for _ in 0..3 {
            c.prune(crate::now());
            assert_eq!(c.boxes.len(), 2);
            assert_eq!(c.boxes[0].plans[0].successes, 3);
            assert_eq!(c.boxes[1].plans[0].successes, 1);
            assert!(c.boxes[0].plans[0].estimated);
            c = serde_json::from_slice(&serde_json::to_vec(&c).unwrap()).unwrap();
        }
    }

    #[test]
    fn partial_identity_does_not_overwrite_anchor_or_cross_method() {
        let mut anchor = rst(60);
        let mut observed = rst(62);
        observed.observe(BoxSignal::Repeat, None);
        assert!(anchor.is_compatible_with(&observed));
        anchor.note_confirmed(&observed);
        assert_eq!(anchor.signals.len(), 1);
        assert_eq!(anchor.signals[0].ttl, 60);
        assert_eq!(anchor.signals[0].seen, 2);
        assert!(!anchor.is_compatible_with(&rst(63)));
        observed.method += 1;
        assert!(!anchor.is_compatible_with(&observed));
        for ttl in 1..=99 {
            anchor.merge_observed(&rst(ttl));
        }
        assert_eq!(anchor.signals.len(), MAX_SIGNALS);
    }

    #[test]
    fn volume_is_scoped_by_kind_updates_packet_budget_and_salts_conflicts() {
        let mut c = crate::Catalog::default();
        for (i, (kind, volume, packets)) in [
            ("rx-volume", 16, 20),
            ("rx-volume", 20, 34),
            ("rx-volume", 21, 13),
            ("rx-volume-wire", 16, 20),
            ("volume", 16, 0),
        ]
        .into_iter()
        .enumerate()
        {
            let fp = Fingerprint {
                method: FINGERPRINT_METHOD,
                signals: vec![Signal {
                    kind: kind.into(),
                    volume,
                    packets,
                    seen: 1,
                    ..Default::default()
                }],
            };
            c.save_observed(binding(&format!("host{i}.example"), i as u64 + 1), 1, &fp);
        }
        assert_eq!(c.boxes.len(), 4);
        let signal = &c.boxes[0].fingerprint.signals[0];
        assert_eq!((signal.volume, signal.packets, signal.seen), (16, 34, 1));
        assert_ne!(c.boxes[0].id, c.boxes[1].id);
        assert_ne!(c.boxes[2].id, c.boxes[3].id);
    }

    #[test]
    fn migration_keeps_scope_reuses_program_and_leaves_unmeasured_targets_in_generic() {
        let mut c = crate::Catalog::default();
        let mut first = binding("one.example", 2);
        first.report.signal = Some(BoxSignal::Silent);
        let mut second = first.clone();
        second.target.endpoint = "[2001:db8::1]:443".parse().unwrap();
        second.target.shape = 2;
        let mut next = first.clone();
        next.target.interface = 2;
        c.rows = vec![first, second, next, binding("unmeasured.example", 3)];
        c.restore_boxes();
        assert_eq!(c.boxes.len(), 3);
        assert_eq!(c.rows[0].report.plan_id, c.rows[1].report.plan_id);
        assert_eq!(c.rows[0].report.box_id, c.rows[1].report.box_id);
        assert_eq!(c.rows[3].report.box_id, GENERIC);
        let saved = serde_json::to_string(&c).unwrap();
        c.restore_boxes();
        assert_eq!(saved, serde_json::to_string(&c).unwrap());
    }
}
