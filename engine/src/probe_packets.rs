//! Пакеты для проверки на собственном HTTPS-соединении службы. Используем тот
//! же компилятор и сборщик, что и при обработке клиентского ClientHello.
use crate::{Recipe, Target};
use r2o_core::{
    control::{SHAPE_ECH_TCP, SHAPE_LEGACY, SHAPE_MODERN},
    packet::{PacketView, client_tcp_profile},
    plan::PacketInput,
    tls,
};

/// Подготавливаем всю серию до первой отправки. Отсутствие плана или неполный
/// ClientHello не разрешают засчитывать прямую отправку вместо выбранного плана.
pub fn probe_packets(packet: &[u8], target: &Target, recipe: Recipe) -> Option<Vec<Vec<u8>>> {
    let v = PacketView::parse(packet)?;
    let t = v.tcp_segment(packet)?;
    if v.total_len != packet.len()
        || v.fragment & 0x3fff != 0
        || v.l4_offset != if v.family == 4 { 20 } else { 40 }
        || v.dst.as_ip_addr() != target.endpoint.ip()
        || t.destination_port != 443
        || target.endpoint.port() != 443
        || target.transport != 6
        || !recipe.compatible(target)
        || !matches!(t.flags, 0x10 | 0x18)
    {
        return None;
    }
    let data = &packet[t.payload];
    let sni = tls::complete_sni(data)?;
    if !data[sni.clone()].eq_ignore_ascii_case(target.host.as_bytes()) {
        return None;
    }
    let hello = tls::parse(data);
    let shape = if hello.ech_offer {
        SHAPE_ECH_TCP
    } else if hello.is_tls13 {
        SHAPE_MODERN
    } else {
        SHAPE_LEGACY
    };
    if target.prefix
        || target.shape != shape
        || target.profile != client_tcp_profile(true, &packet[t.options])
    {
        return None;
    }
    if recipe == Recipe::Direct {
        return Some(vec![packet.to_vec()]);
    }
    let mut input = PacketInput::new(data, t.sequence);
    input.tcp_flags = Some(t.wire_flags);
    input.have_sni = true;
    input.sni_off = sni.start;
    input.sni_len = sni.len();
    input.is_tls13 = hello.is_tls13;
    let batch = recipe.packets(packet, &input, target)?;
    (2..=4).contains(&batch.len()).then_some(batch)
}
