//! Только локальные записи TLS и приёмник в памяти. Сокеты и WinDivert не открываются.
mod common;

use common::frame;
use r2o_core::{packet::PacketView, plan::Plan};
use r2w_engine::{Config, Engine, Exclusions, GenevaRules, PacketIo, PlanSource, Recipe, geneva};
use std::time::{Duration, Instant};

const HELLO: &[u8] = include_bytes!("fixtures/client.bin");
const RULE: &str = "youtube.com [TCP:flags:PA]-fragment{tcp:23:False}-|";

#[derive(Default)]
struct Capture(Vec<Vec<u8>>);
impl PacketIo for Capture {
    fn send(&mut self, packet: &[u8]) -> std::io::Result<()> {
        self.0.push(packet.to_vec());
        Ok(())
    }
}

fn init(rules: &str) -> Engine {
    let mut engine = Engine::default();
    engine.config.set_geneva("", rules.to_owned()).unwrap();
    engine.reset("test".into());
    engine
}

fn reply(v6: bool) -> Vec<u8> {
    let mut body = [0; 47];
    body[..11].copy_from_slice(&[22, 3, 3, 0, 42, 2, 0, 0, 38, 3, 3]);
    frame(v6, false, 443, false, &body)
}

#[test]
fn config_normalizes_checks_old_version_and_revalidates_on_read() {
    let mut cfg: Config = serde_json::from_str("{}").unwrap();
    assert!(cfg.geneva.blank());
    assert!(serde_json::to_value(&cfg).unwrap().get("geneva").is_none());
    let source = "\u{feff}# Проверка\r\nYOUTUBE.COM.\t[TCP:flags:PA]-fragment{tcp:23:False:0}-\r\n";
    cfg.set_geneva("", source.into()).unwrap();
    let expected = format!("{RULE} \\/");
    assert_eq!(cfg.geneva.text(), expected);
    let empty_branches = GenevaRules::parse(RULE.replace("}-", "}(,)-")).unwrap();
    assert_eq!(empty_branches.text(), expected);
    assert!(cfg.set_geneva("", String::new()).is_err());
    let mut json = serde_json::to_value(&cfg).unwrap();
    let restored: Config = serde_json::from_value(json.clone()).unwrap();
    assert_eq!(restored.geneva.text(), expected);
    json["geneva"] = "example.com [TCP:flags:PA]-drop-|".into();
    assert!(serde_json::from_value::<Config>(json).is_err());
    cfg.set_geneva(&expected, String::new()).unwrap();
    assert!(cfg.geneva.blank());
}

#[test]
fn rejects_unsupported_forms_before_installing_any_rule() {
    let mut cfg = init(RULE).config;
    let previous = cfg.geneva.text().to_owned();
    for invalid in [
        "*.invalid.test [TCP:flags:PA]-fragment{tcp:4:True}-",
        ".invalid.test [TCP:flags:PA]-fragment{tcp:4:True}-",
        "192.0.2.1 [TCP:flags:PA]-fragment{tcp:4:True}-",
        "invalid.test:443 [TCP:flags:PA]-fragment{tcp:4:True}-",
        "YOUTUBE.COM. [TCP:flags:PA]-fragment{tcp:4:True}-",
        "invalid.test [TCP:flags:AP]-fragment{tcp:4:True}-",
        "invalid.test [TCP:flags:PA:1]-fragment{tcp:4:True}-",
        "invalid.test [TCP:flags:PA]-fragment{tcp:4:False:1}-",
        "invalid.test [TCP:flags:PA]-fragment{ip:4:True}-",
        "invalid.test [TCP:flags:PA]-fragment{tcp:0:True}-",
        "invalid.test [TCP:flags:PA]-fragment{tcp:4:true}-",
        "invalid.test [TCP:flags:PA]-fragment{tcp:4:True}(,",
        "invalid.test [TCP:flags:PA]-fragment{tcp:4:True}(,x-|",
        "invalid.test [TCP:flags:PA]-fragment{tcp:4:True}}-|",
        "invalid.test [TCP:flags:PA]-fragment{tcp:-2:True}-",
        "invalid.test [TCP:flags:PA]-fragment{tcp:4:True}(,fragment{tcp:2:True})-",
        "invalid.test [TCP:flags:PA]-duplicate(,tamper{TCP:chksum:corrupt})-",
        "invalid.test [TCP:flags:PA]-drop-",
        "invalid.test [TCP:flags:PA]-fragment{tcp:8:True}-| \\/ [TCP:flags:R]-drop-|",
        "invalid.test [TCP:flags:PA]-fragment{tcp:8:True}-| [TCP:flags:A]-drop-|",
    ] {
        let result = cfg.set_geneva(&previous, format!("{RULE}\n{invalid}"));
        let error = result.unwrap_err().to_string();
        assert!(error.starts_with("Строка 2."), "{invalid} — {error}");
        assert_eq!(cfg.geneva.text(), previous);
    }
    assert!(GenevaRules::parse("x".repeat(GenevaRules::MAX_BYTES + 1)).is_err());
}

#[test]
fn packet_compilation_preserves_stream_and_requires_real_reply() {
    for v6 in [false, true] {
        let packet = frame(v6, true, 443, false, HELLO);
        for (size, cut) in [(-1, HELLO.len() / 2), (23, 23), (65535, HELLO.len() / 2)] {
            for order in ["True", "False"] {
                let tree = format!("[TCP:flags:PA]-fragment{{tcp:{size}:{order}}}-|");
                let bytes = geneva::compile_plan_for_packet(&tree, &packet, [7; 16]).unwrap();
                let plan = Plan::parse(&bytes).unwrap();
                assert_eq!(plan.input_tcp_flags, Some(0x18));
                assert_eq!(plan.splits.len(), 1);
                assert!(plan.fakes.is_empty() && plan.poisons.is_empty());
                let mut e = init(&format!("YouTube.COM {tree}"));
                let mut sink = Capture::default();
                e.process(&packet, true, 1, &mut sink);
                let observation = e.latest().pop().unwrap();
                assert_eq!(observation.recipe, Recipe::Geneva);
                assert_eq!(observation.execution.unwrap().source, PlanSource::Geneva);
                assert_eq!(sink.0.len(), 2);
                for (i, part) in sink.0.iter().enumerate() {
                    let before = PacketView::parse(&packet).unwrap();
                    let after = PacketView::parse(part).unwrap();
                    assert_eq!((after.src, after.dst), (before.src, before.dst));
                    let full = before.tcp_segment(&packet).unwrap();
                    let tcp = after.tcp_segment(part).unwrap();
                    assert_eq!(tcp.destination_port, full.destination_port);
                    assert_eq!(tcp.source_port, full.source_port);
                    assert_eq!(tcp.acknowledgment, full.acknowledgment);
                    let last = (order == "True") == (i == 1);
                    assert_eq!(tcp.wire_flags, 0x18);
                    let expected = if last { cut..HELLO.len() } else { 0..cut };
                    assert_eq!(
                        tcp.sequence.wrapping_sub(full.sequence) as usize,
                        expected.start
                    );
                    assert_eq!(part[tcp.payload], HELLO[expected]);
                }
                e.process(&packet, true, 1, &mut sink);
                assert_eq!(e.stats.retries, 1);
                assert_eq!(e.stats.geneva_applied, 1);
                assert_eq!(e.stats.geneva_skipped, 0);
                e.process(&frame(v6, false, 443, false, &[]), false, 1, &mut sink);
                assert_eq!(e.stats.ack, 1);
                assert_eq!(e.stats.geneva_replies, 0);
                e.process(&reply(v6), false, 1, &mut sink);
                assert_eq!(e.stats.geneva_replies, 1);
                assert_eq!(e.stats.application, 0);
                assert!(e.config.catalog.rows.is_empty());
                assert!(e.config.catalog.experience.is_empty());
            }
        }
    }
}

#[test]
fn domain_is_exact_and_exclusions_take_precedence() {
    let original = frame(false, true, 443, false, HELLO);
    let mut capture = Capture::default();
    let mut probe = init(RULE);
    probe.exclude_probe(32100, "0.0.0.2:443".parse().unwrap());
    probe.process(&original, true, 1, &mut capture);
    assert_eq!(capture.0.pop().unwrap(), original);
    assert!(probe.latest().is_empty());
    assert_eq!(
        (probe.stats.geneva_applied, probe.stats.geneva_skipped),
        (0, 0)
    );
    for exclusion in ["youtube.com", "0.0.0.2"] {
        let mut engine = init(RULE);
        engine.config.exclusions = Exclusions::parse(exclusion.into()).unwrap();
        engine.process(&original, true, 1, &mut capture);
        assert!(engine.latest().is_empty());
        assert_eq!(capture.0.pop().unwrap(), original);
        assert_eq!(
            (engine.stats.geneva_applied, engine.stats.geneva_skipped),
            (0, 0)
        );
    }
    let mut engine = init(&RULE.replace("youtube.com", "tub.com"));
    let mut sub = HELLO.to_vec();
    sub[r2o_core::tls::complete_sni(HELLO).unwrap()].copy_from_slice(b"www.tub.com");
    engine.process(&frame(false, true, 443, false, &sub), true, 1, &mut capture);
    assert_ne!(engine.latest()[0].recipe, Recipe::Geneva);
    assert_eq!(engine.stats.geneva_applied, 0);
}

#[test]
fn send_failure_forwards_original_and_never_credits_a_partial_batch() {
    struct FailSecond(Vec<Vec<u8>>);
    impl PacketIo for FailSecond {
        fn send(&mut self, packet: &[u8]) -> std::io::Result<()> {
            self.0.push(packet.to_vec());
            if self.0.len() == 2 {
                return Err(std::io::Error::other("second segment"));
            }
            Ok(())
        }
    }
    let original = frame(false, true, 443, false, HELLO);
    let mut engine = init(RULE);
    let mut sink = FailSecond(vec![]);
    engine.process(&original, true, 1, &mut sink);
    assert_eq!(sink.0.len(), 3);
    assert_eq!(sink.0[2], original);
    assert!(engine.latest().is_empty());
    assert_eq!(engine.stats.local_errors, 1);
    assert_eq!(engine.stats.geneva_skipped, 1);
    assert_eq!(engine.stats.geneva_applied, 0);
    engine.process(&reply(false), false, 1, &mut sink);
    assert_eq!(engine.stats.geneva_replies, 0);
    assert!(engine.config.catalog.rows.is_empty());
}

#[test]
fn mismatch_passes_original_and_manual_timeout_does_not_modify_saved_plans() {
    let mut engine = init("");
    let mut sink = Capture::default();
    let original = frame(false, true, 443, false, HELLO);
    engine.process(&original, true, 1, &mut sink);
    engine.process(&reply(false), false, 1, &mut sink);
    assert_eq!(engine.config.catalog.rows.len(), 1);
    let before = serde_json::to_vec(&engine.config.catalog).unwrap();
    engine.config.set_geneva("", RULE.into()).unwrap();
    let mut ack_only = original.clone();
    ack_only[33] = 0x10;
    let mut extended = HELLO.to_vec();
    extended.extend([20, 3, 3, 0, 1, 1]);
    for packet in [ack_only, frame(false, true, 443, false, &extended)] {
        sink.0.clear();
        engine.process(&packet, true, 1, &mut sink);
        assert!(engine.latest().is_empty());
        assert_eq!(sink.0, [packet]);
    }
    assert_eq!(engine.stats.geneva_skipped, 2);
    engine.process(&original, true, 1, &mut sink);
    assert_eq!(engine.latest()[0].recipe, Recipe::Geneva);
    let later = Instant::now() + Duration::from_secs(8);
    engine.tick(later);
    assert!(engine.next_check(later).is_none());
    assert_eq!(engine.stats.geneva_replies, 0);
    assert_eq!(serde_json::to_vec(&engine.config.catalog).unwrap(), before);
}
