//! Дифференциальная проверка на исходном корпусе Geneva и записях R2O.
//! replay.catalog.py создаёт соседние модули только во временной копии.
extern crate self as r2o_datapath;
use r2o_core::{packet::PacketView, plan::Plan, plan_text, wire};
use r2w_engine::{Engine, GenevaRules, PacketIo, PlanSource, Recipe, geneva as windows};

#[path = "geneva_replay/capture.rs"]
mod capture;
mod common;
#[path = "geneva_replay/geneva.rs"]
mod geneva;
#[path = "geneva_replay/geneva_compile.rs"]
mod geneva_compile;
#[path = "geneva_replay/geneva_corpus.rs"]
mod geneva_corpus;
#[path = "geneva_replay/geneva_library.rs"]
mod geneva_library;
pub mod engine {
    use r2o_core::packet::{PacketView, TcpSegmentView};
    use r2o_core::plan::*;
    include!("geneva_replay/engine.rs");

    pub(super) fn segments(plan: &Plan, packet: &[u8]) -> Vec<WirePacket> {
        let view = PacketView::parse(packet).unwrap();
        let tcp = view.tcp_segment(packet).unwrap();
        match decide_tcp(plan, packet, &view, Some(&tcp), 0, 0, false) {
            PacketDecision::Transmit {
                packets,
                fate: OriginalFate::Drop,
            } => packets,
            outcome => panic!("Неожиданный результат R2O: {outcome:?}"),
        }
    }
}

const INPUT: &[u8] = include_bytes!("geneva_replay/clienthello_in.bin");
const ID: [u8; 16] = [0x42; 16];

#[test]
fn parity_geneva_canonical() {
    use geneva_corpus::{CORPUS, LIBRARY_CANONICAL};
    use geneva_library::GENEVA_LIBRARY;
    assert_eq!(CORPUS.len(), 145);
    assert_eq!(GENEVA_LIBRARY.len(), 58);
    assert_eq!(GENEVA_LIBRARY.len(), LIBRARY_CANONICAL.len());
    for (text, valid, canonical) in CORPUS.iter().map(|r| (r.text, r.ok, r.canonical)).chain(
        GENEVA_LIBRARY
            .iter()
            .zip(LIBRARY_CANONICAL)
            .map(|(&s, &c)| (s, true, c)),
    ) {
        let parsed = windows::canonical_strategy(text);
        assert_eq!(parsed, geneva::canonical_strategy(text), "{text}");
        assert_eq!(parsed.is_ok(), valid, "{text}");
        if valid {
            assert_eq!(parsed.unwrap(), canonical);
            assert_eq!(windows::canonical_strategy(canonical).unwrap(), canonical);
        }
    }
    eprintln!("Geneva, разбор и печать по корпусу R2O: 145 + 58");
}

#[derive(Default)]
struct Capture(Vec<Vec<u8>>);
impl PacketIo for Capture {
    fn send(&mut self, packet: &[u8]) -> std::io::Result<()> {
        self.0.push(packet.to_vec());
        Ok(())
    }
}

fn original(strategy: &str, packet: &[u8]) -> Result<Vec<u8>, String> {
    let rule = geneva::parse_strategy(strategy)?;
    geneva_compile::compile_plan_for_packet(&rule, packet, ID).map_err(|e| e.message().to_owned())
}

// В отличие от стандартного профиля R2O Windows сохраняет согласованные
// TCP-опции. В эталонный пакет вставляем только эти байты, затем обновляем
// длины и контрольные суммы. Без опций сравниваем исходные пакеты целиком.
fn with_options(mut packet: Vec<u8>, options: &[u8]) -> Vec<u8> {
    if !options.is_empty() {
        let view = PacketView::parse(&packet).unwrap();
        let tcp = view.tcp_segment(&packet).unwrap();
        assert!(tcp.options.is_empty());
        packet.splice(tcp.options, options.iter().copied());
        packet[view.l4_offset + 12] += (options.len() as u8 / 4) << 4;
        wire::finish_tcp_replacement(&mut packet, view).unwrap();
    }
    packet
}

fn compare(strategy: &str, packet: &[u8]) {
    let bytes = original(strategy, packet).unwrap();
    assert_eq!(
        windows::compile_plan_for_packet(strategy, packet, ID).unwrap(),
        bytes,
        "{strategy}"
    );
    let plan = Plan::parse(&bytes).unwrap();
    assert_eq!(plan.input_tcp_flags, Some(0x18));
    let tcp = PacketView::parse(packet)
        .unwrap()
        .tcp_segment(packet)
        .unwrap();
    let payload = &packet[tcp.payload];
    let packets = engine::segments(&plan, packet);
    assert_eq!(packets.len(), 2);

    // Проверяем выбор и отправку движком через PacketIo в памяти, включая
    // порядок, IP/TCP-заголовки, суммы и переход TCP-номера через ноль.
    let host =
        std::str::from_utf8(&payload[r2o_core::tls::complete_sni(payload).unwrap()]).unwrap();
    let mut engine = Engine::default();
    engine.reset("lan".into());
    engine.config.geneva = GenevaRules::parse(format!("{host} {strategy}")).unwrap();
    let mut sink = Capture::default();
    engine.process(packet, true, 1, &mut sink);
    let trial = engine.latest().pop().unwrap();
    assert_eq!(trial.recipe, Recipe::Geneva, "{strategy}");
    assert_eq!(trial.execution.unwrap().source, PlanSource::Geneva);
    assert_eq!(sink.0.len(), packets.len());
    for (actual, expected) in sink.0.into_iter().zip(packets) {
        assert!(wire::tcp_checksum_ok(&actual));
        assert_eq!(
            actual,
            with_options(expected.packet, &packet[tcp.options.clone()]),
            "{strategy}"
        );
    }
    assert!(engine.config.catalog.rows.is_empty());
}

#[test]
fn parity_geneva_tcp_fragments() {
    let range = PacketView::parse(INPUT)
        .unwrap()
        .tcp_segment(INPUT)
        .unwrap()
        .payload;
    let hello = &INPUT[range];
    let mut cases = 0;
    for data in [hello, include_bytes!("fixtures/client.bin").as_slice()] {
        let len = data.len() as i32;
        for v6 in [false, true] {
            let plain = common::frame(v6, true, 443, false, data);
            let timestamp = with_options(plain.clone(), &[1, 1, 8, 10, 0, 0, 0, 11, 0, 0, 0, 4]);
            for packet in [plain, timestamp] {
                for n in [-1, 1, 8, len - 1, len, len + 1, 65535] {
                    for order in ["True", "False"] {
                        for overlap in ["", ":0"] {
                            compare(
                                &format!("[TCP:flags:PA]-fragment{{tcp:{n}:{order}{overlap}}}-"),
                                &packet,
                            );
                            cases += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!(cases, 224);
    eprintln!("Geneva TCP на записях IPv4 и IPv6, 112 полных совпадений и 112 с сохранением TS");
}

#[test]
fn parity_geneva_midpoint() {
    let mut legacy = INPUT.to_vec();
    let range = PacketView::parse(INPUT)
        .unwrap()
        .tcp_segment(INPUT)
        .unwrap()
        .payload;
    assert!(geneva_compile::discovery_midpoint_candidate(&INPUT[range.clone()], 1492).is_none());
    // Тот же короткий ClientHello с TLS 1.2, как в geneva_compile_differential.
    assert!(legacy.ends_with(&[0, 43, 0, 3, 2, 3, 4]));
    *legacy.last_mut().unwrap() = 3;
    let hello = &legacy[range];
    let text = geneva_compile::discovery_midpoint_candidate(hello, 1492).unwrap();
    assert!(geneva_compile::discovery_midpoint_candidate(hello, 120).is_none());
    let split = "[TCP:flags:PA]-fragment{tcp:-1:True}-";
    let expected = plan_text::compile_plan(&text).unwrap().into_parts().0;
    assert_eq!(
        windows::compile_plan_for_packet(split, &legacy, [0; 16]).unwrap(),
        expected
    );
    compare(split, &legacy);
}

#[test]
fn parity_geneva_refusals() {
    let rejected = |strategy: &str, packet: &[u8]| {
        assert!(original(strategy, packet).is_err(), "{strategy}");
        assert!(
            windows::compile_plan_for_packet(strategy, packet, ID).is_err(),
            "{strategy}"
        );
    };
    for flags in ["A", "S", "AP", "24", "PA*", "PA:1"] {
        rejected(
            &format!("[TCP:flags:{flags}]-fragment{{tcp:-1:True}}-"),
            INPUT,
        );
    }
    for body in ["ip:8:True", "tcp:0:True", "tcp:-2:True", "tcp:8:False:1"] {
        rejected(&format!("[TCP:flags:PA]-fragment{{{body}}}-"), INPUT);
    }
    let split = "[TCP:flags:PA]-fragment{tcp:8:True}-";
    let view = PacketView::parse(INPUT).unwrap();
    for flags in [0x10, 0x02, 0x58, 0x118] {
        let mut packet = INPUT.to_vec();
        packet[view.l4_offset + 12] |= (flags >> 8) as u8;
        packet[view.l4_offset + 13] = flags as u8;
        rejected(split, &packet);
    }
    rejected(split, &INPUT[..INPUT.len() - 1]);
    rejected("[TCP:flags:PA]-fragment{tcp:8:True}(drop,)-", INPUT);
    rejected("[TCP:flags:PA]-drop-", INPUT);
}
