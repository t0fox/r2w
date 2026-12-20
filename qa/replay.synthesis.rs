//! Проверка синтеза на записях. Модуль upstream добавляется из Git в replay.catalog.py.
use super::*;
use r2o_core::{
    control::{SHAPE_ECH_TCP, SHAPE_LEGACY, SHAPE_MODERN, TCP_PROFILE_NO_TS, TCP_PROFILE_TS},
    packet::client_tcp_profile,
    plan::{OriginalFate, PacketInput},
    plan_text::compile_plan,
};

fn request(t: &Target, hello: &[u8]) -> Vec<u8> {
    let v6 = t.endpoint.is_ipv6();
    let mut packet = frame(v6, true, t.endpoint.port(), false, hello);
    match t.endpoint.ip() {
        std::net::IpAddr::V4(ip) => packet[16..20].copy_from_slice(&ip.octets()),
        std::net::IpAddr::V6(ip) => packet[24..40].copy_from_slice(&ip.octets()),
    }
    if t.profile == TCP_PROFILE_TS {
        let ip = if v6 { 40 } else { 20 };
        let start = ip + 20;
        packet.splice(start..start, [1, 1, 8, 10, 0, 0, 0, 11, 0, 0, 0, 4]);
        packet[ip + 12] = 0x80;
        let size = (packet.len() - if v6 { 40 } else { 0 }) as u16;
        let offset = if v6 { 4 } else { 2 };
        packet[offset..offset + 2].copy_from_slice(&size.to_be_bytes());
    }
    packet
}

fn compare(t: &Target, recipe: Recipe, original: &upstream::MultiCutOrder, hello: &[u8]) {
    let expected = original.recipe_text(t.endpoint, &t.host, 1400).unwrap();
    let text = recipe.text_for(t).unwrap();
    assert_eq!(text, expected, "{t:?} {recipe:?}");
    let measured = original.materialize(hello, t.endpoint, &t.host, 0).unwrap();
    let packet = request(t, hello);
    let tcp = PacketView::parse(&packet)
        .unwrap()
        .tcp_segment(&packet)
        .unwrap();
    let mut input = PacketInput::new(hello, tcp.sequence);
    input.tcp_flags = Some(tcp.wire_flags);
    let sni = r2o_core::tls::complete_sni(hello).unwrap();
    input.have_sni = true;
    input.sni_off = sni.start;
    input.sni_len = sni.len();
    input.is_tls13 = t.shape != SHAPE_LEGACY;
    let apply = |s: &str| {
        compile_plan(s)
            .unwrap()
            .into_parts()
            .1
            .apply(&input)
            .unwrap()
    };
    let actions = apply(&measured);
    assert_eq!(apply(&text), actions);
    assert_eq!(actions.fate, OriginalFate::Drop);
    assert_eq!(actions.emits.len(), 3);

    // Проверяем реальный выбор после загрузки каталога и пакеты Windows.
    // Приёмник Capture не открывает сокетов и не требует WinDivert.
    let mut engine = init();
    engine.config.catalog.rows.push(Binding {
        target: t.clone(),
        recipe,
        evidence: Evidence::Protocol,
        ms: 1,
        at: now(),
        report: Default::default(),
    });
    engine.config.catalog.restore_boxes();
    engine.config = serde_json::from_slice(&serde_json::to_vec(&engine.config).unwrap()).unwrap();
    engine.config.catalog.prune(now());
    let mut sink = Capture::default();
    engine.process(&packet, true, t.interface, &mut sink);
    let trial = engine.latest().pop().unwrap();
    assert_eq!(trial.recipe, recipe, "{t:?} {recipe:?}");
    let execution = trial.execution.unwrap();
    assert_eq!(execution.source, PlanSource::Exact);
    assert_eq!(execution.profile, t.profile);
    assert_eq!(sink.0.len(), actions.emits.len());
    assert_eq!(probe_packets(&packet, t, recipe).unwrap(), sink.0);
    let wrong = Target {
        profile: if t.profile == TCP_PROFILE_TS {
            TCP_PROFILE_NO_TS
        } else {
            TCP_PROFILE_TS
        },
        ..t.clone()
    };
    assert!(probe_packets(&packet, &wrong, recipe).is_none());
    let mut wrong = t.clone();
    wrong.endpoint.set_port(8443);
    assert!(probe_packets(&packet, &wrong, recipe).is_none());
    let mut wrong = t.clone();
    wrong.host.replace_range(..1, "z");
    assert!(
        original
            .materialize(hello, wrong.endpoint, &wrong.host, 0)
            .is_none()
    );
    assert!(probe_packets(&packet, &wrong, recipe).is_none());
    let mut segments = Vec::new();
    for (out, emit) in sink.0.iter().zip(actions.emits) {
        let part = PacketView::parse(out).unwrap().tcp_segment(out).unwrap();
        assert_eq!(part.sequence, emit.seq);
        assert_eq!(part.acknowledgment, tcp.acknowledgment);
        assert_eq!(
            client_tcp_profile(true, &out[part.options.clone()]),
            t.profile
        );
        assert_eq!(out[part.options], packet[tcp.options.clone()]);
        let payload = &out[part.payload];
        assert_eq!(payload, emit.bytes);
        let start = part.sequence.wrapping_sub(tcp.sequence) as usize;
        let last = start + payload.len() == hello.len();
        assert_eq!(part.wire_flags, if last { 0x18 } else { 0x10 });
        segments.push((start, payload));
    }
    segments.sort_by_key(|s| s.0);
    let mut offset = 0;
    for (start, payload) in segments {
        assert_eq!(start, offset);
        offset += payload.len();
        assert_eq!(payload, &hello[start..offset]);
    }
    assert_eq!(offset, hello.len());
}

#[test]
fn parity_synthesis() {
    // Набор кандидатов определяет Windows. Сравниваем с MultiCutOrder R2O
    // каждую пару опор и перестановку, включая отсутствие дубликатов.
    let mut cases = 0;
    for (host, extra) in [
        ("youtube.com", Some(7)),
        ("abcd.com", None),
        ("a.example.org", None),
    ] {
        for endpoint in ["192.0.2.1:443", "[2001:db8::1]:443"] {
            for profile in [TCP_PROFILE_NO_TS, TCP_PROFILE_TS] {
                for shape in [SHAPE_LEGACY, SHAPE_MODERN, SHAPE_ECH_TCP] {
                    let t = Target {
                        network: "A".into(),
                        interface: 1,
                        endpoint: endpoint.parse().unwrap(),
                        host: host.into(),
                        transport: 6,
                        shape,
                        profile,
                        backend: 1,
                        prefix: false,
                    };
                    let hello = if shape == SHAPE_LEGACY {
                        hello_named(host)
                    } else {
                        hello_modern(host, shape == SHAPE_ECH_TCP)
                    };
                    let mut tried = 0u16;
                    for anchor in [(1, 1), (5, 0)].into_iter().chain(extra.map(|i| (1, i))) {
                        for order in [[1, 2, 3], [3, 2, 1], [1, 3, 2]] {
                            let reference =
                                upstream::MultiCutOrder::new(0, &[anchor, (2, -1)], &order)
                                    .unwrap();
                            let recipe = Recipe::synthesize(&t, tried).unwrap();
                            assert!(matches!(recipe, Recipe::Synthesized(_)));
                            assert_eq!(recipe.bit(), 1u16 << recipe.index());
                            assert_eq!(tried & recipe.bit(), 0);
                            assert!(recipe.index() >= 6);
                            tried |= recipe.bit();
                            compare(&t, recipe, &reference, &hello);
                            cases += 1;
                        }
                    }
                    assert_eq!(Recipe::synthesize(&t, tried), None);
                    assert!(
                        Recipe::synthesize(
                            &Target {
                                prefix: true,
                                ..t.clone()
                            },
                            0
                        )
                        .is_none()
                    );
                    assert!(Recipe::synthesize(&Target { profile: 0, ..t }, 0).is_none());
                }
            }
        }
    }
    assert_eq!(cases, (9 + 6 + 6) * 2 * 2 * 3);
    println!("TCP-order R2O и R2W, текст, позиции и порядок пакетов для {cases} вариантов");
}
