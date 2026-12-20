//! Адаптация MultiCutOrder::recipe_text и recipe_v2 из tcp_order.rs
//! r2o-controller (af00613, AGPL-3.0-only). В файл попадают только
//! параметры генератора. Ни пакет клиента, ни произвольный код не сохраняем.
use crate::{Recipe, Target};
use r2o_core::{
    control::{SHAPE_ECH_TCP, SHAPE_LEGACY, SHAPE_MODERN},
    packet::{PacketView, client_tcp_profile},
    plan::{Emission, PacketInput, Plan, TCP_ORDER_EXEC, TcpOrder},
    plan_text, tls,
};
use serde::{Deserialize, Serialize};

const SEGMENT: usize = 1400;
pub(crate) const MAX_BATCH: usize = 4;

// В пределах SNI нужны две различные внутренние позиции. Фиксированный
// второй разрез перед последним байтом работает и при последнем расширении SNI.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Anchor {
    Start,
    Middle,
    Label,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Order {
    Forward,
    Reverse,
    Mixed,
}
impl Order {
    fn segments(self) -> &'static str {
        match self {
            Self::Forward => "1,2,3",
            Self::Reverse => "3,2,1",
            Self::Mixed => "1,3,2",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Synthesis {
    anchor: Anchor,
    order: Order,
}

impl Synthesis {
    pub(crate) fn all() -> impl Iterator<Item = Recipe> {
        [Anchor::Start, Anchor::Middle, Anchor::Label]
            .into_iter()
            .flat_map(|anchor| {
                [Order::Forward, Order::Reverse, Order::Mixed]
                    .into_iter()
                    .map(move |order| Recipe::Synthesized(Self { anchor, order }))
            })
    }

    pub(crate) fn index(self) -> usize {
        6 + 3 * self.anchor as usize + self.order as usize
    }

    fn first(self, host: &str) -> Option<(&'static str, usize)> {
        if host.len() < 4 {
            return None;
        }
        Some(match self.anchor {
            Anchor::Start => ("sni_start", 1),
            Anchor::Middle => ("sni_middle", 0),
            Anchor::Label => {
                let offset = host.find('.')?;
                // Не повторяем программу с теми же позициями и порядком.
                if offset <= 1 || offset == host.len() / 2 || offset >= host.len() - 1 {
                    return None;
                }
                ("sni_start", offset)
            }
        })
    }

    pub(crate) fn fits(self, target: &Target) -> bool {
        !target.prefix
            && self.first(&target.host).is_some()
            && TcpOrder::valid_scope(target.endpoint, &target.host)
            && !matches!(target.endpoint, std::net::SocketAddr::V6(v) if v.scope_id() != 0 || v.flowinfo() != 0)
    }

    // Пакет с продолжением после ClientHello или слишком большая серия
    // не должны удерживать очередь на неприменимом варианте.
    fn fits_input(self, t: &Target, input: &PacketInput<'_>) -> bool {
        if !input.have_sni || !matches!(input.tcp_flags, Some(0x10 | 0x18)) {
            return false;
        }
        let Some((_, offset)) = self.first(&t.host) else {
            return false;
        };
        let first = input.sni_off
            + if self.anchor == Anchor::Middle {
                t.host.len() / 2
            } else {
                offset
            };
        let second = input.sni_off + t.host.len() - 1;
        let len = input.payload.len();
        second < len
            && len <= 16_384
            && tls::complete_sni(input.payload).is_some()
            && first.div_ceil(SEGMENT)
                + (second - first).div_ceil(SEGMENT)
                + (len - second).div_ceil(SEGMENT)
                <= MAX_BATCH
    }

    pub(crate) fn description(self) -> String {
        let first = match self.anchor {
            Anchor::Start => "после первого байта",
            Anchor::Middle => "в середине имени",
            Anchor::Label => "перед первой точкой",
        };
        format!(
            "TLS · SNI {first} и перед последним байтом\nПорядок сегментов {}",
            self.order.segments()
        )
    }

    fn text(self, t: &Target) -> Option<String> {
        let (anchor, offset) = self.first(&t.host)?;
        Some(format!(
            "r2o-plan 1 {TCP_ORDER_EXEC}\nid 00000000000000000000000000000000\nproto tcp tls\nwire tcp-template-v1\ninput tls-sni\nsegment {SEGMENT}\nscope {} {}\nsplit {anchor} {offset}\nsplit sni_end -1\norder {}\n",
            t.endpoint,
            t.host,
            self.order.segments()
        ))
    }

    // План переносим только как набор параметров. Заново проверяем область,
    // TCP-профиль и разметку фактического запроса, включая отдельную пробу.
    pub(crate) fn compile(
        self,
        packet: &[u8],
        input: &PacketInput<'_>,
        t: &Target,
    ) -> Option<Plan> {
        let view = PacketView::parse(packet)?;
        let tcp = view.tcp_segment(packet)?;
        if view.dst.as_ip_addr() != t.endpoint.ip()
            || tcp.destination_port != t.endpoint.port()
            || client_tcp_profile(true, &packet[tcp.options]) != t.profile
            || tcp.sequence != input.seq
            || Some(tcp.wire_flags) != input.tcp_flags
            || &packet[tcp.payload] != input.payload
            || !input.have_sni
        {
            return None;
        }
        let hello = tls::parse(input.payload);
        let shape = if hello.ech_offer {
            SHAPE_ECH_TCP
        } else if hello.is_tls13 {
            SHAPE_MODERN
        } else {
            SHAPE_LEGACY
        };
        if shape != t.shape || hello.record_end != Some(input.payload.len()) {
            return None;
        }
        let text = Recipe::Synthesized(self).text_for(t)?;
        let compiled = plan_text::compile_plan(&text).ok()?;
        // apply_tcp_order повторно проверяет complete_sni, имя и границы
        // перед размещением каждого фрагмента по смещению TCP.
        Some(compiled.into_parts().1)
    }
}

impl Recipe {
    pub fn is_synthesized(self) -> bool {
        matches!(self, Self::Synthesized(_))
    }

    pub(crate) fn fits_input(self, t: &Target, input: &PacketInput<'_>) -> bool {
        match self {
            Self::Synthesized(s) => s.fits_input(t, input),
            _ => true,
        }
    }

    pub fn synthesize(target: &Target, tried: u16) -> Option<Self> {
        Synthesis::all().find(|r| tried & r.bit() == 0 && r.compatible(target))
    }

    /// Исполнимый текст для конкретной цели. У TCP order нет общей программы
    /// без адреса, порта и открытого имени клиента.
    pub fn text_for(self, target: &Target) -> Option<String> {
        if !self.compatible(target) {
            return None;
        }
        match self {
            Self::Synthesized(s) => s.text(target),
            _ => self.text(),
        }
    }
}

// Независимая сверка всей серии до первой отправки WinDivert. TCP seq
// может перейти через ноль. Суммы длин недостаточно при наложении диапазонов.
pub(crate) fn preserves_stream(input: &PacketInput<'_>, emits: &[Emission]) -> bool {
    let mut next = 0;
    for _ in emits {
        let Some(part) = emits
            .iter()
            .find(|e| e.seq == input.seq.wrapping_add(next as u32))
        else {
            return false;
        };
        let end = next + part.bytes.len();
        if end == next || input.payload.get(next..end) != Some(part.bytes.as_slice()) {
            return false;
        }
        next = end;
    }
    next == input.payload.len()
}
