use super::*;
mod common {
    include!("../../tests/common/mod.rs");
}
use common::frame;
const HELLO: &[u8] = include_bytes!("../../tests/fixtures/client.bin");
#[derive(Default)]
struct Capture(Vec<Vec<u8>>);
impl PacketIo for Capture {
    fn send(&mut self, data: &[u8]) -> std::io::Result<()> {
        self.0.push(data.to_vec());
        Ok(())
    }
}

fn request(port: u16, data: &[u8]) -> Vec<u8> {
    let mut p = frame(false, true, 443, false, data);
    p[20..22].copy_from_slice(&port.to_be_bytes());
    p
}

fn start(e: &mut Engine, at: Instant, port: u16, interface: u32) -> Recipe {
    let mut tx = Capture::default();
    let mut syn = request(port, &[]);
    syn[33] = 2;
    syn[24..28].copy_from_slice(&(u32::MAX - 31).to_be_bytes());
    e.inspect(&syn, true, interface, at, &mut tx);
    let mut reply = frame(false, false, 443, false, &[]);
    reply[22..24].copy_from_slice(&port.to_be_bytes());
    reply[33] = 0x12;
    reply[24..28].copy_from_slice(&43u32.to_be_bytes());
    reply[28..32].copy_from_slice(&(u32::MAX - 30).to_be_bytes());
    e.inspect(&reply, false, interface, at, &mut tx);
    e.inspect(&request(port, HELLO), true, interface, at, &mut tx);
    e.latest()[0].recipe
}

#[test]
fn reconnect_after_unacked_hello_and_client_fin() {
    let mut e = Engine::default();
    e.reset("field".into());
    let base = Instant::now();
    let mut plans = Vec::new();
    for i in 0..3u16 {
        let t = base + Duration::from_millis(5050 * i as u64);
        let port = 32100 + i;
        let recipe = start(&mut e, t, port, 1);
        plans.push(recipe);
        let mut tx = Capture::default();
        for ms in [300, 600, 1200, 2400, 4800] {
            e.inspect(
                &request(port, HELLO),
                true,
                1,
                t + Duration::from_millis(ms),
                &mut tx,
            );
            assert_eq!(e.latest()[0].recipe, recipe);
        }
        let mut fin = request(port, &[]);
        fin[33] = 0x11;
        fin[24..28].copy_from_slice(
            &(u32::MAX - 30)
                .wrapping_add(HELLO.len() as u32)
                .to_be_bytes(),
        );
        e.inspect(&fin, true, 1, t + Duration::from_millis(4930), &mut tx);
        e.tick(t + Duration::from_millis(5020));
        assert_eq!(e.outcomes[0].stage, "cancelled");
    }
    assert_eq!(e.stats.timeouts, 0);
    assert!(e.failed.is_empty() && e.config.catalog.rows.is_empty());
    assert_eq!(plans, [Recipe::Middle, Recipe::Reverse, Recipe::Header]);
}

#[test]
fn retry_hint_is_scoped_short_lived_and_cleared_on_ack() {
    for case in ["single", "burst", "ack", "expiry", "reset", "parallel"] {
        let mut e = Engine::default();
        e.reset("field".into());
        let t = Instant::now();
        let mut tx = Capture::default();
        let original = start(&mut e, t, 32100, 1);
        let times: &[u64] = match case {
            "single" => &[1400],
            "burst" => &[10, 20, 30],
            _ => &[300, 600, 1200],
        };
        for &ms in times {
            e.inspect(
                &request(32100, HELLO),
                true,
                1,
                t + Duration::from_millis(ms),
                &mut tx,
            );
        }
        let mut at = t + Duration::from_secs(2);
        assert_eq!(start(&mut e, at, 32101, 2), original);
        match case {
            "ack" => {
                let mut ack = frame(false, false, 443, false, &[]);
                ack[33] = 0x10;
                ack[28..32].copy_from_slice(
                    &(u32::MAX - 30)
                        .wrapping_add(HELLO.len() as u32)
                        .to_be_bytes(),
                );
                e.inspect(&ack, false, 1, at, &mut tx);
                assert_eq!(e.stats.ack, 1);
                assert_eq!(e.stats.protocol, 0);
            }
            "expiry" => at += Duration::from_secs(21),
            "reset" => e.reset("field".into()),
            "parallel" => {
                assert_ne!(start(&mut e, at, 32102, 1), original);
                continue;
            }
            _ => {}
        }
        assert_eq!(start(&mut e, at, 32102, 1), original, "{case}");
    }
}
