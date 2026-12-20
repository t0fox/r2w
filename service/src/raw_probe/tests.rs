//! Воспроизведение записей без сети, драйвера и системных сокетов.
use super::*;
#[path = "../../../engine/tests/common/mod.rs"]
mod packets;

const SEQ: u32 = u32::MAX - 30;
const NEXT: u32 = 44;
const HELLO: &[u8] = include_bytes!("../../../engine/tests/fixtures/client.bin");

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

struct Sample {
    engine: Mutex<Engine>,
    target: Target,
    local: SocketAddr,
    request: Vec<u8>,
    syn: Vec<u8>,
    reply: Vec<u8>,
    ack: Vec<u8>,
}
impl Sample {
    fn new(port: u16, v6: bool) -> Self {
        let endpoint: SocketAddr = if v6 {
            "[2600::44]:443"
        } else {
            "93.184.216.44:443"
        }
        .parse()
        .unwrap();
        let local = SocketAddr::new(
            if v6 { "fd00::1" } else { "192.0.2.1" }.parse().unwrap(),
            port,
        );
        let target = Target {
            network: "A".into(),
            endpoint,
            interface: 8,
            transport: 6,
            host: "n01.example".into(),
            shape: 2,
            profile: 1,
            backend: 1,
            prefix: false,
        };
        let mut engine = Engine::default();
        engine.reset(target.network.clone());
        engine.exclude_probe(port, endpoint);
        let frame = |out, flags, seq: u32, ack: u32, data: &[u8]| {
            let mut p = packets::frame(v6, out, 443, false, data);
            let (src, dst) = if out {
                (local, endpoint)
            } else {
                (endpoint, local)
            };
            let ip = if v6 { 40 } else { 20 };
            match (src.ip(), dst.ip()) {
                (IpAddr::V4(a), IpAddr::V4(b)) => {
                    p[12..16].copy_from_slice(&a.octets());
                    p[16..20].copy_from_slice(&b.octets());
                }
                (IpAddr::V6(a), IpAddr::V6(b)) => {
                    p[8..24].copy_from_slice(&a.octets());
                    p[24..40].copy_from_slice(&b.octets());
                }
                _ => unreachable!(),
            }
            p[ip..ip + 2].copy_from_slice(&src.port().to_be_bytes());
            p[ip + 2..ip + 4].copy_from_slice(&dst.port().to_be_bytes());
            p[ip + 4..ip + 8].copy_from_slice(&seq.to_be_bytes());
            p[ip + 8..ip + 12].copy_from_slice(&ack.to_be_bytes());
            p[ip + 13] = flags;
            p
        };
        let mut data = HELLO.to_vec();
        data[151..162].copy_from_slice(target.host.as_bytes());
        Self {
            engine: Mutex::new(engine),
            target,
            local,
            request: frame(true, 0x18, SEQ, NEXT, &data),
            syn: frame(true, 2, SEQ - 1, 0, &[]),
            reply: frame(false, 0x12, NEXT - 1, SEQ, &[]),
            ack: frame(false, 0x10, NEXT, SEQ.wrapping_add(data.len() as u32), &[]),
        }
    }
    fn trace(&self, recipe: Recipe) -> Trace {
        Trace::start(self.local.port(), &self.target, recipe).unwrap()
    }
    fn observe(&self, p: &[u8], out: bool) {
        let mut io = Capture::default();
        assert!(handle(p, out, 8, true, &self.engine, &mut io));
        assert!(io.packets.is_empty());
    }
    fn send(&self, io: &mut impl PacketIo) {
        assert!(handle(&self.request, true, 8, false, &self.engine, io));
    }
}

#[test]
fn joins_async_watch_and_preserves_every_byte_on_both_families() {
    for v6 in [false, true] {
        let s = Sample::new(32201, v6);
        for recipe in [
            Recipe::Direct,
            Recipe::Middle,
            Recipe::synthesize(&s.target, 0).unwrap(),
        ] {
            for delayed in [false, true] {
                let t = s.trace(recipe);
                if !delayed {
                    s.observe(&s.syn, true);
                    s.observe(&s.reply, false);
                }
                t.connected(s.local).unwrap();
                let mut io = Capture::default();
                s.send(&mut io);
                if delayed {
                    s.observe(&s.reply, false);
                    s.observe(&s.syn, true);
                }
                s.observe(&s.ack, false);
                let proof = t.finish(true);
                assert!(proof.verified(), "{recipe:?} {proof:?}");
                assert_eq!(usize::from(proof.sent), io.packets.len());
                if recipe == Recipe::Direct {
                    assert_eq!(io.packets, [s.request.clone()]);
                } else {
                    assert_eq!(
                        io.packets.len(),
                        if recipe.is_synthesized() { 3 } else { 2 }
                    );
                    let mut data = Vec::new();
                    for packet in &io.packets {
                        let view = PacketView::parse(packet).unwrap();
                        let tcp = view.tcp_segment(packet).unwrap();
                        assert_eq!(view.src.as_ip_addr(), s.local.ip());
                        assert_eq!(view.dst.as_ip_addr(), s.target.endpoint.ip());
                        assert_eq!(tcp.sequence, SEQ.wrapping_add(data.len() as u32));
                        data.extend_from_slice(&packet[tcp.payload]);
                    }
                    assert_eq!(data, s.request[s.request.len() - HELLO.len()..]);
                }
            }
        }
        assert!(s.engine.lock().unwrap().config.catalog.rows.is_empty());
    }
}

#[test]
fn no_interception_before_connect_on_other_socket_or_after_drop() {
    let s = Sample::new(32202, false);
    let mut io = Capture::default();
    let t = s.trace(Recipe::Direct);
    assert!(Trace::start(32202, &s.target, Recipe::Direct).is_err());
    assert!(!handle(&s.request, true, 8, false, &s.engine, &mut io));
    t.connected(s.local).unwrap();
    for offset in [15, 19, 20, 23] {
        let mut packet = s.request.clone();
        packet[offset] ^= 1;
        assert!(!handle(&packet, true, 8, false, &s.engine, &mut io));
    }
    drop(t);
    assert!(!handle(&s.request, true, 8, false, &s.engine, &mut io));
    assert!(io.packets.is_empty());
    let t = s.trace(Recipe::Direct);
    t.connected(s.local).unwrap();
    let missed = t.finish(false);
    assert!(missed.failed && !missed.verified());
}

#[test]
fn no_proof_for_partial_send_retransmission_or_mismatched_evidence() {
    for case in [
        "send",
        "repeat",
        "no-tls",
        "bad-syn",
        "bad-ack",
        "bad-seq",
        "wrong-host",
        "profile",
        "excluded",
        "reset",
    ] {
        let mut s = Sample::new(32203, false);
        let t = s.trace(Recipe::Middle);
        t.connected(s.local).unwrap();
        let mut io = Capture::default();
        match case {
            "send" => io.fail_at = Some(1),
            "bad-syn" => s.reply[31] ^= 1,
            "bad-ack" => s.ack[31] ^= 1,
            "bad-seq" => s.ack[27] ^= 1,
            "wrong-host" => s.request[40 + 151] = b'x',
            "profile" => s.request[32] = 0x60,
            "excluded" => {
                s.engine.get_mut().unwrap().config.exclusions =
                    engine::Exclusions::parse(s.target.host.clone()).unwrap()
            }
            "reset" => s.engine.get_mut().unwrap().reset("A".into()),
            _ => {}
        }
        s.observe(&s.syn, true);
        s.observe(&s.reply, false);
        s.send(&mut io);
        if case == "repeat" {
            s.send(&mut io);
        }
        s.observe(&s.ack, false);
        let proof = t.finish(case != "no-tls");
        assert!(!proof.verified(), "{case} {proof:?}");
        match case {
            "send" => assert!(proof.failed && proof.sent == 1),
            "repeat" => assert!(proof.failed),
            "bad-syn" => assert!(!proof.syn_ack),
            "bad-ack" | "bad-seq" => assert!(!proof.ack),
            "no-tls" => assert!(proof.syn_ack && proof.ack && !proof.tls),
            _ => assert_eq!(io.packets, [s.request]),
        }
    }
}

#[test]
fn registration_requires_https_domain_and_public_destination() {
    let mut s = Sample::new(32204, false);
    assert!(Trace::start(0, &s.target, Recipe::Direct).is_err());
    assert!(Trace::start(32204, &s.target, Recipe::QuicSplit).is_err());
    for peer in [
        "127.0.0.1:443",
        "10.0.1.1:443",
        "[::1]:443",
        "93.184.216.44:80",
    ] {
        s.target.endpoint = peer.parse().unwrap();
        assert!(Trace::start(32204, &s.target, Recipe::Direct).is_err());
    }
    s.target.endpoint = "93.184.216.44:443".parse().unwrap();
    s.target.host = s.target.endpoint.ip().to_string();
    assert!(Trace::start(32204, &s.target, Recipe::Direct).is_err());
}

#[test]
fn ack_can_arrive_while_the_send_call_is_still_returning() {
    struct DuringSend<'a>(&'a Sample, &'a Trace);
    impl PacketIo for DuringSend<'_> {
        fn send(&mut self, _: &[u8]) -> io::Result<()> {
            assert!(self.0.engine.try_lock().is_ok());
            assert!(self.1.0.state.try_lock().is_ok());
            self.0.observe(&self.0.ack, false);
            Ok(())
        }
    }
    let s = Sample::new(32205, true);
    let trace = s.trace(Recipe::Direct);
    trace.connected(s.local).unwrap();
    s.observe(&s.syn, true);
    s.observe(&s.reply, false);
    s.send(&mut DuringSend(&s, &trace));
    assert!(trace.finish(true).verified());
}

#[test]
fn malformed_or_partial_headers_do_not_authorize_a_packet_plan() {
    let mut s = Sample::new(32206, false);
    for recipe in [Recipe::Direct, Recipe::Middle] {
        assert!(engine::probe_packets(&s.request, &s.target, recipe).is_some());
        for len in 0..s.request.len() {
            assert!(engine::probe_packets(&s.request[..len], &s.target, recipe).is_none());
        }
        let mut partial = s.request.clone();
        partial.pop();
        let size = (partial.len() as u16).to_be_bytes();
        partial[2..4].copy_from_slice(&size);
        assert!(engine::probe_packets(&partial, &s.target, recipe).is_none());
    }
    s.target.profile = 2;
    assert!(engine::probe_packets(&s.request, &s.target, Recipe::Middle).is_none());
    assert!(engine::probe_packets(&s.request, &s.target, Recipe::Direct).is_none());
    s.target.profile = 1;
    s.target.shape = 1;
    assert!(engine::probe_packets(&s.request, &s.target, Recipe::Middle).is_none());
    assert!(engine::probe_packets(&s.request, &s.target, Recipe::Direct).is_none());
}

#[test]
fn active_own_syn_is_sent_once_and_cannot_start_a_client_probe() {
    for v6 in [false, true] {
        let s = Sample::new(32207, v6);
        let trace = s.trace(Recipe::Direct);
        let mut io = Capture::default();
        assert!(handle(&s.syn, true, 8, false, &s.engine, &mut io));
        assert_eq!(io.packets, [s.syn.clone()]);
        trace.connected(s.local).unwrap();
        s.observe(&s.reply, false);
        s.send(&mut io);
        s.observe(&s.ack, false);
        assert!(trace.finish(true).verified());
        assert_eq!(s.engine.lock().unwrap().stats.syn_started, 0);
    }
}

#[test]
fn connect_failure_distinguishes_local_send_failure_from_unanswered_syn() {
    let s = Sample::new(32208, false);
    assert!(s.trace(Recipe::Direct).finish(false).failed);
    for failed in [false, true] {
        let trace = s.trace(Recipe::Direct);
        let mut io = Capture {
            fail_at: failed.then_some(0),
            ..Default::default()
        };
        assert!(handle(&s.syn, true, 8, false, &s.engine, &mut io));
        let proof = trace.finish(false);
        assert_eq!(proof.failed, failed);
        assert!(!proof.syn_ack && !proof.ack && !proof.tls && !proof.verified());
        assert_eq!(proof.sent, 0);
    }
}

#[test]
fn failed_tls_retains_packet_evidence_including_a_late_ack() {
    let s = Sample::new(32209, true);
    let trace = s.trace(Recipe::Direct);
    s.observe(&s.syn, true);
    s.observe(&s.reply, false);
    trace.connected(s.local).unwrap();
    s.send(&mut Capture::default());
    assert!(trace.0.state.lock().unwrap().pending());
    s.observe(&s.ack, false);
    assert!(!trace.0.state.lock().unwrap().pending());
    let proof = trace.finish(false);
    assert!(!proof.verified());
    assert!(proof.syn_ack && proof.ack && !proof.tls && !proof.failed);
    assert!(
        proof
            .to_string()
            .contains("SYN/ACK да · отправлено 1 · ACK да · TLS нет")
    );
}
