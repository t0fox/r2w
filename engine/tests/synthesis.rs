//! Замкнутая проверка реального обработчика на записи TLS без сетевых вызовов.
mod common;
use common::frame;
use r2o_core::{control::SHAPE_LEGACY, packet::PacketView, plan_text};
use r2w_engine::{Engine, PacketIo, PlanSource, Recipe, Target, boxes, now};
use std::time::{Duration, Instant};

const HELLO: &[u8] = include_bytes!("fixtures/client.bin");

#[derive(Default)]
struct Capture(Vec<Vec<u8>>);
impl PacketIo for Capture {
    fn send(&mut self, packet: &[u8]) -> std::io::Result<()> {
        self.0.push(packet.to_vec());
        Ok(())
    }
}

fn target(v6: bool) -> Target {
    Target {
        network: "lan".into(),
        interface: 3,
        endpoint: if v6 { "[::2]:443" } else { "0.0.0.2:443" }
            .parse()
            .unwrap(),
        host: "youtube.com".into(),
        transport: 6,
        shape: SHAPE_LEGACY,
        profile: 1,
        backend: 1,
        prefix: false,
    }
}

fn expire(engine: &mut Engine) {
    engine.tick(Instant::now() + Duration::from_secs(6));
}

#[test]
fn cold_search_exhausts_unique_orders_then_restarts() {
    let mut engine = Engine::default();
    let t = target(false);
    engine.reset(t.network.clone());
    let mut capture = Capture::default();
    let original = frame(false, true, 443, false, HELLO);
    let mut tried = 0;
    for attempt in 0..13 {
        capture.0.clear();
        engine.process(&original, true, t.interface, &mut capture);
        let picked = engine.latest().pop().unwrap();
        let recipe = picked.recipe;
        assert_eq!(tried & recipe.bit(), 0);
        if attempt < 4 {
            assert_eq!(
                recipe,
                [
                    Recipe::Middle,
                    Recipe::Reverse,
                    Recipe::Header,
                    Recipe::Direct
                ][attempt]
            );
        } else {
            assert_eq!(Some(recipe), Recipe::synthesize(&t, tried));
            assert_eq!(picked.execution.unwrap().source, PlanSource::Synthesized);
            assert_eq!(capture.0.len(), 3);
            // У исходного пакета начальный seq близок к u32::MAX.
            let mut pieces = capture
                .0
                .iter()
                .map(|packet| {
                    let tcp = PacketView::parse(packet)
                        .unwrap()
                        .tcp_segment(packet)
                        .unwrap();
                    (
                        tcp.sequence.wrapping_sub(u32::MAX - 30) as usize,
                        &packet[tcp.payload],
                    )
                })
                .collect::<Vec<_>>();
            pieces.sort_by_key(|part| part.0);
            let mut offset = 0;
            for (start, bytes) in pieces {
                assert_eq!(start, offset);
                offset += bytes.len();
                assert_eq!(bytes, &HELLO[start..offset]);
            }
            assert_eq!(offset, HELLO.len());
        }
        tried |= recipe.bit();
        expire(&mut engine);
    }
    assert!(Recipe::synthesize(&t, tried).is_none());
    assert_eq!(engine.stats.synthesized, 9);
    assert!(engine.config.catalog.rows.is_empty());
    assert!(engine.config.catalog.experience.is_empty());
    engine.process(&original, true, t.interface, &mut capture);
    assert_eq!(engine.latest()[0].recipe, Recipe::Middle);
}

#[test]
fn confirmation_restores_scoped_program_and_only_promotes_other_endpoint() {
    for v6 in [false, true] {
        let t = target(v6);
        let mut engine = Engine::default();
        engine.reset(t.network.clone());
        let mut capture = Capture::default();
        let original = frame(v6, true, 443, false, HELLO);
        for _ in 0..6 {
            engine.process(&original, true, t.interface, &mut capture);
            expire(&mut engine);
        }
        engine.process(&original, true, t.interface, &mut capture);
        let recipe = engine.latest()[0].recipe;
        assert!(recipe.is_synthesized());
        assert!(engine.config.catalog.boxes.is_empty());
        engine.process(&original, true, t.interface, &mut capture);
        assert_eq!(engine.latest()[0].recipe, recipe);
        assert_eq!(engine.stats.synthesized, 3);
        let mut server = [0; 47];
        server[..11].copy_from_slice(&[22, 3, 3, 0, 42, 2, 0, 0, 38, 3, 3]);
        engine.process(
            &frame(v6, false, 443, false, &server),
            false,
            t.interface,
            &mut capture,
        );
        let row = &engine.config.catalog.rows[0];
        assert_eq!(row.target, t);
        assert!(row.report.box_id.starts_with("order-"));
        assert_eq!(engine.config.catalog.experience[0].recipe, recipe);
        let text = recipe.text_for(&t).unwrap();
        assert!(text.contains("order 1,3,2"));
        assert!(plan_text::compile_plan(&text).is_ok());
        assert!(
            boxes::display_plan(row, &row.report.plan_id)
                .contains(&format!("scope {} {}", t.endpoint, t.host))
        );
        let mut restored = Engine::default();
        restored.reset(t.network.clone());
        restored.config =
            serde_json::from_slice(&serde_json::to_vec(&engine.config).unwrap()).unwrap();
        restored.config.catalog.prune(now());
        assert_eq!(restored.config.catalog.exact(&t, now()), Some(recipe));
        restored.process(&original, true, t.interface, &mut capture);
        let selected = restored.latest().pop().unwrap();
        assert_eq!(selected.recipe, recipe);
        assert_eq!(selected.execution.unwrap().source, PlanSource::Exact);
        let mut other = original.clone();
        other[if v6 { 39 } else { 19 }] = 3;
        let mut another = Engine::default();
        another.reset(t.network.clone());
        another.config = restored.config.clone();
        another.process(&other, true, t.interface, &mut capture);
        let trial = another.latest().pop().unwrap();
        assert_eq!(trial.recipe, recipe);
        assert_eq!(trial.execution.unwrap().source, PlanSource::Sibling);
        assert_eq!(another.config.catalog.rows.len(), 1);
    }
}

#[test]
fn synthesis_filters_incompatible_scopes_and_deduplicates_positions() {
    let mut t = target(false);
    let count = |t: &Target| {
        Recipe::available()
            .filter(|r| r.is_synthesized() && r.compatible(t))
            .count()
    };
    assert_eq!(count(&t), 9);
    t.host = "abcd.com".into();
    assert_eq!(count(&t), 6);
    t.prefix = true;
    assert_eq!(count(&t), 0);
    t.prefix = false;
    t.profile = 0;
    assert_eq!(count(&t), 0);
    t.profile = 1;
    t.endpoint = "0.0.0.0:443".parse().unwrap();
    assert_eq!(count(&t), 0);
    let saved: Recipe = serde_json::from_str("\"Reverse\"").unwrap();
    assert_eq!(saved.bit(), 4);
    assert_eq!(serde_json::to_string(&saved).unwrap(), "\"Reverse\"");
    assert!(
        serde_json::from_str::<Recipe>(
            r#"{"Synthesized":{"anchor":"start","order":"mixed","text":"arbitrary"}}"#
        )
        .is_err()
    );
}

#[test]
fn extra_record_skips_synthesis_without_stalling_the_queue() {
    let mut engine = Engine::default();
    let t = target(false);
    engine.reset(t.network.clone());
    let mut capture = Capture::default();
    let mut extended = HELLO.to_vec();
    extended.extend_from_slice(&[20, 3, 3, 0, 1, 1]);
    let original = frame(false, true, 443, false, &extended);
    for _ in 0..2 {
        for recipe in [
            Recipe::Middle,
            Recipe::Reverse,
            Recipe::Header,
            Recipe::Direct,
        ] {
            engine.process(&original, true, t.interface, &mut capture);
            assert_eq!(engine.latest()[0].recipe, recipe);
            expire(&mut engine);
        }
    }
    assert_eq!(engine.stats.synthesized, 0);
}
