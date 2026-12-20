//! Последовательность пакетов из очередей ACTIVE и WATCH, без сокетов и сети.
mod common;
use r2w_engine::{Engine, Exclusions, PacketIo, PlanSource, Recipe};
use std::io;
use std::time::{Duration, Instant};

const HELLO: &[u8] = include_bytes!("fixtures/client.bin");
const SEQ: u32 = u32::MAX - 30;
const NEXT: u32 = 44;
const END: u32 = SEQ.wrapping_add(HELLO.len() as u32);

#[derive(Default)]
struct Capture {
    packets: Vec<Vec<u8>>,
    fail_at: Option<usize>,
}
impl PacketIo for Capture {
    fn send(&mut self, p: &[u8]) -> io::Result<()> {
        if self.fail_at == Some(self.packets.len()) {
            self.fail_at = None;
            return Err(io::ErrorKind::WriteZero.into());
        }
        self.packets.push(p.to_vec());
        Ok(())
    }
}

fn init() -> Engine {
    let mut e = Engine::default();
    e.reset("A".into());
    e
}
struct Session {
    syn: Vec<u8>,
    reply: Vec<u8>,
    hello: Vec<u8>,
    ack: Vec<u8>,
    server: Vec<u8>,
    reset: Vec<u8>,
}
impl Session {
    fn new(v6: bool, peer: u8, port: u16) -> Self {
        let frame = |out, flags, seq: u32, ack: u32, data: &[u8]| {
            let mut p = common::frame(v6, out, 443, false, data);
            let ip = if v6 { 40 } else { 20 };
            if v6 {
                let i = if out { 24 } else { 8 };
                p[i] = 0x26;
                p[i + 15] = peer;
            } else {
                let i = if out { 16 } else { 12 };
                p[i..i + 4].copy_from_slice(&[93, 184, 216, peer]);
            }
            let local = if out { ip } else { ip + 2 };
            p[local..local + 2].copy_from_slice(&port.to_be_bytes());
            p[ip + 4..ip + 8].copy_from_slice(&seq.to_be_bytes());
            p[ip + 8..ip + 12].copy_from_slice(&ack.to_be_bytes());
            p[ip + 13] = flags;
            p
        };
        let mut data = HELLO.to_vec();
        data[151..162].copy_from_slice(b"n01.example");
        let mut reply = [0; 47];
        reply[..11].copy_from_slice(&[22, 3, 3, 0, 42, 2, 0, 0, 38, 3, 3]);
        Self {
            syn: frame(true, 2, SEQ - 1, 0, &[]),
            reply: frame(false, 0x12, NEXT - 1, SEQ, &[]),
            hello: frame(true, 0x18, SEQ, NEXT, &data),
            ack: frame(false, 0x10, NEXT, END, &[]),
            server: frame(false, 0x18, NEXT, END, &reply),
            reset: frame(false, 4, NEXT, END, &[]),
        }
    }
}

#[test]
fn active_syn_is_returned_unchanged_and_only_the_matching_server_hello_confirms() {
    for v6 in [false, true] {
        for late in [false, true] {
            let mut e = init();
            let mut io = Capture::default();
            let s = Session::new(v6, 44, 32100);
            e.process(&s.syn, true, 2, &mut io);
            assert_eq!(io.packets, [s.syn.clone()]);
            assert_eq!(e.stats.syn_started, 1);
            assert_eq!(e.stats.syn_applied, 0);
            e.process(&s.syn, true, 2, &mut io);
            assert_eq!(e.stats.syn_started, 1);
            if !late {
                e.process(&s.reply, false, 2, &mut io);
            }
            e.process(&s.hello, true, 2, &mut io);
            if late {
                e.process(&s.reply, false, 2, &mut io);
            }
            assert_eq!(e.stats.syn_checked, 1);
            assert_eq!(e.stats.syn_applied, 1);
            assert_eq!(
                e.latest()[0].execution.as_ref().unwrap().source,
                PlanSource::FirstSyn
            );
            e.process(&s.ack, false, 2, &mut io);
            assert_eq!(e.stats.syn_verified, 0);
            assert!(e.config.catalog.rows.is_empty());
            e.process(&s.server, false, 3, &mut io);
            assert_eq!(e.stats.syn_verified, 0);
            e.process(&s.server, false, 2, &mut io);
            assert_eq!(e.stats.syn_verified, 1);
            assert_eq!(e.config.catalog.rows.len(), 1);
            let warm = Session::new(v6, 44, 32101);
            e.process(&warm.syn, true, 2, &mut io);
            e.process(&warm.hello, true, 2, &mut io);
            assert_eq!(e.stats.syn_started, 1);
            assert_eq!(e.stats.early, 1);
            assert_eq!(
                e.latest()[0].execution.as_ref().unwrap().source,
                PlanSource::Exact
            );
        }
    }
}

#[test]
fn next_candidate_is_scoped_to_address_name_profile_and_interface() {
    for case in ["retry", "name", "endpoint", "interface"] {
        let mut e = init();
        let mut io = Capture::default();
        let s = Session::new(false, 44, 32100);
        e.process(&s.syn, true, 2, &mut io);
        e.process(&s.hello, true, 2, &mut io);
        assert_eq!(e.latest()[0].recipe, Recipe::Middle);
        e.process(&s.reset, false, 2, &mut io);
        let mut next = Session::new(false, if case == "endpoint" { 45 } else { 44 }, 32101);
        let interface = if case == "interface" { 3 } else { 2 };
        e.process(&next.syn, true, interface, &mut io);
        if case == "name" {
            next.hello[40 + 153] = b'2';
        }
        e.process(&next.hello, true, interface, &mut io);
        let active = e.latest();
        assert_eq!(
            active[0].recipe,
            if case == "retry" {
                Recipe::Reverse
            } else {
                Recipe::Middle
            },
            "{case}"
        );
        assert_eq!(
            active[0].execution.as_ref().unwrap().source == PlanSource::FirstSyn,
            case != "name",
            "{case}"
        );
    }
}

#[test]
fn excluded_diagnostic_and_own_connections_do_not_apply_a_temporary_plan() {
    for case in [
        "ip",
        "name",
        "diagnostic",
        "own",
        "local",
        "identity",
        "seq",
        "ack",
        "expired",
        "reset",
        "network",
    ] {
        let mut e = init();
        let mut io = Capture::default();
        let mut s = Session::new(false, 44, 32100);
        let names = std::sync::Arc::new(vec!["n01.example".to_string()]);
        match case {
            "ip" => e.config.exclusions = Exclusions::parse("93.184.216.44".into()).unwrap(),
            "name" => e.config.exclusions = Exclusions::parse("n01.example".into()).unwrap(),
            "diagnostic" => e.diagnostic_hosts = std::sync::Arc::downgrade(&names),
            "own" => e.exclude_probe(32100, "93.184.216.44:443".parse().unwrap()),
            "local" => {
                s.syn[16] = 10;
                s.hello[16] = 10;
            }
            "identity" => s.hello[21] ^= 1,
            "seq" => s.hello[27] ^= 1,
            "ack" => s.reply[27] ^= 1,
            _ => {}
        }
        e.process(&s.syn, true, 2, &mut io);
        e.process(&s.reply, false, 2, &mut io);
        match case {
            "expired" => {
                e.tick(Instant::now() + Duration::from_secs(7));
                assert_eq!(e.stats.syn_expired, 1);
                e.process(&s.syn, true, 2, &mut io);
                assert_eq!(e.stats.syn_started, 1);
            }
            "reset" => e.clear(),
            "network" => e.reset("B".into()),
            _ => {}
        }
        e.process(&s.hello, true, 2, &mut io);
        assert_eq!(e.stats.syn_applied, 0, "{case}");
        if matches!(case, "ip" | "name" | "diagnostic" | "own") {
            assert_eq!(io.packets.last(), Some(&s.hello));
            assert!(e.latest().is_empty());
        }
    }
}

#[test]
fn slot_limits_reserve_half_for_new_addresses_and_release_on_expiry() {
    let mut e = init();
    let mut io = Capture::default();
    for i in 0..65 {
        e.process(&Session::new(false, 44, 32100 + i).syn, true, 2, &mut io);
    }
    assert_eq!(e.stats.syn_started, 64);
    assert_eq!(e.stats.syn_deferred, 1);
    for peer in 45..110 {
        e.process(&Session::new(false, peer, 32100).syn, true, 2, &mut io);
    }
    assert_eq!(e.stats.syn_started, 128);
    assert_eq!(e.stats.syn_deferred, 2);
    assert_eq!(io.packets.len(), 130);
    e.tick(Instant::now() + Duration::from_secs(7));
    assert_eq!(e.stats.syn_expired, 128);
    e.process(&Session::new(false, 44, 32200).syn, true, 2, &mut io);
    assert_eq!(e.stats.syn_started, 129);
}

#[test]
fn partial_emission_or_local_send_failure_never_confirms_the_probe() {
    for fail_at in [0, 1, 2] {
        let mut e = init();
        let mut io = Capture {
            fail_at: Some(fail_at),
            ..Default::default()
        };
        let s = Session::new(false, 44, 32100);
        e.process(&s.syn, true, 2, &mut io);
        assert_eq!(e.stats.syn_started, u64::from(fail_at > 0));
        e.process(&s.hello, true, 2, &mut io);
        e.process(&s.server, false, 2, &mut io);
        assert_eq!(e.stats.local_errors, 1);
        assert_eq!(e.stats.syn_applied, 0);
        assert_eq!(e.stats.syn_verified, 0);
    }
}

#[test]
fn closing_the_handshake_releases_a_slot_without_training() {
    for (out, flags) in [(true, 4), (true, 0x11), (false, 0x14)] {
        let mut e = init();
        let mut io = Capture::default();
        let s = Session::new(false, 44, 32100);
        e.process(&s.syn, true, 2, &mut io);
        let mut close = if out { s.syn.clone() } else { s.reply.clone() };
        close[33] = flags;
        if out {
            close[24..28].copy_from_slice(&SEQ.to_be_bytes());
        }
        e.process(&close, out, 2, &mut io);
        e.tick(Instant::now() + Duration::from_secs(7));
        assert_eq!(e.stats.syn_expired, 0);
        assert!(e.latest().is_empty() && e.config.catalog.rows.is_empty());
    }
}

#[test]
fn fresh_learning_takes_priority_over_a_generic_first_syn() {
    let mut e = init();
    let mut io = Capture::default();
    let s = Session::new(false, 44, 32100);
    e.process(&s.hello, true, 2, &mut io);
    e.process(&s.server, false, 2, &mut io);
    let catalog = &mut e.config.catalog;
    catalog.rows.clear();
    catalog.boxes.clear();
    catalog.experience[0].recipe = Recipe::Header;
    let cold = Session::new(false, 44, 32101);
    e.process(&cold.syn, true, 2, &mut io);
    e.process(&cold.hello, true, 2, &mut io);
    assert_eq!(e.stats.syn_started, 1);
    assert_eq!(e.stats.syn_applied, 0);
    assert_eq!(e.latest()[0].recipe, Recipe::Header);
}
