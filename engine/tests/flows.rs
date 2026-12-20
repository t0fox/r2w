use r2o_core::{packet::PacketView, quic, wire};
use r2w_engine::*;
use std::io;
#[derive(Default)]
struct Capture(Vec<Vec<u8>>);
impl PacketIo for Capture {
    fn send(&mut self, p: &[u8]) -> io::Result<()> {
        self.0.push(p.to_vec());
        Ok(())
    }
}
mod common;
use common::frame;
fn init() -> Engine {
    let mut e = Engine::default();
    e.reset("A".into());
    e
}
const HELLO: &[u8] = include_bytes!("fixtures/client.bin");
fn server() -> Vec<u8> {
    let mut body = vec![0; 47];
    body[..11].copy_from_slice(&[22, 3, 3, 0, 42, 2, 0, 0, 38, 3, 3]);
    body
}

#[test]
fn address_only_hello_requires_clean_framing_and_never_promotes_server_hello() {
    let mut hello = HELLO.to_vec();
    let sni = r2o_core::tls::complete_sni(&hello).unwrap();
    // Неизвестное расширение той же длины, что и исходное server_name.
    hello[sni.start - 9..sni.start - 7].copy_from_slice(&0xfafau16.to_be_bytes());
    assert!(r2o_core::control::valid_no_sni_client_hello(&hello));
    for v6 in [false, true] {
        let mut e = init();
        let mut sink = Capture::default();
        let packet = frame(v6, true, 443, false, &hello);
        e.process(&packet, true, 2, &mut sink);
        assert_eq!(sink.0, [packet]);
        let observed = e.latest().pop().unwrap();
        assert_eq!(observed.host, observed.endpoint.ip().to_string());
        e.process(
            &frame(v6, false, 443, false, &server()),
            false,
            2,
            &mut sink,
        );
        assert_eq!(e.stats.protocol, 1);
        assert!(e.config.catalog.rows.is_empty() && e.config.catalog.experience.is_empty());
        let mut bad = hello.clone();
        bad[sni.start - 7] = 0xff;
        e.process(&frame(v6, true, 443, false, &bad), true, 2, &mut sink);
        assert!(e.latest().is_empty());
    }
}

#[test]
fn tls_client_half_close_does_not_penalize_reconnects() {
    for v6 in [false, true] {
        let ip = if v6 { 40 } else { 20 };
        let end = (u32::MAX - 30).wrapping_add(HELLO.len() as u32);
        let outgoing = frame(v6, true, 443, false, HELLO);
        for case in [
            "reset",
            "ack-reset",
            "closed",
            "timeout",
            "reply",
            "stale",
            "wrong-ack",
        ] {
            let mut e = init();
            let mut sink = Capture::default();
            e.process(&outgoing, true, 2, &mut sink);
            let mut fin = frame(v6, true, 443, false, &[]);
            fin[ip + 13] = 0x11;
            let seq = if case == "stale" {
                end.wrapping_sub(1)
            } else {
                end
            };
            fin[ip + 4..ip + 8].copy_from_slice(&seq.to_be_bytes());
            if case == "wrong-ack" {
                fin[ip + 8..ip + 12].copy_from_slice(&43u32.to_be_bytes());
            }
            e.process(&fin, true, 2, &mut sink);
            // FIN закрывает направление отправки. Отложенный ответ ещё возможен.
            assert_eq!(e.latest().len(), 1);
            if case != "timeout" {
                let mut reply = frame(v6, false, 443, false, &[]);
                reply[ip + 13] = match case {
                    "reset" | "stale" | "wrong-ack" => 4,
                    "ack-reset" => 0x14,
                    "closed" => 0x11,
                    "reply" => {
                        reply = frame(v6, false, 443, false, &server());
                        0x18
                    }
                    _ => unreachable!(),
                };
                reply[ip + 8..ip + 12].copy_from_slice(&end.wrapping_add(1).to_be_bytes());
                e.process(&reply, false, 2, &mut sink);
            }
            e.tick(std::time::Instant::now() + std::time::Duration::from_secs(8));
            let stale = matches!(case, "stale" | "wrong-ack");
            let expected = if stale {
                "reset"
            } else if case == "reply" {
                "protocol"
            } else {
                "cancelled"
            };
            assert_eq!(e.outcomes[0].stage, expected, "{v6} {case}");
            assert_eq!(e.stats.timeouts, 0);
            assert_eq!(e.stats.protocol, u64::from(case == "reply"));
            e.process(&outgoing, true, 2, &mut sink);
            assert_eq!(e.latest()[0].attempt, if stale { 2 } else { 1 });
        }
    }
}

#[test]
fn local_abort_fin_and_complete_http_error_are_not_timeouts() {
    for v6 in [false, true] {
        let mut e = init();
        let mut sink = Capture::default();
        let tcp = if v6 { 40 } else { 20 };
        let req = frame(v6, true, 443, false, HELLO);
        e.process(&req, true, 2, &mut sink);
        let mut rst = frame(v6, true, 443, false, &[]);
        rst[tcp + 13] = 4;
        e.process(&rst, true, 2, &mut sink);
        assert_eq!(e.live_stats().active, 1);
        rst[tcp + 4..tcp + 8].copy_from_slice(
            &(u32::MAX - 30)
                .wrapping_add(HELLO.len() as u32)
                .to_be_bytes(),
        );
        e.process(&rst, true, 2, &mut sink);
        assert_eq!(e.outcomes[0].stage, "cancelled");
        e.process(&req, true, 2, &mut sink);
        assert_eq!(e.latest()[0].attempt, 1);
        let mut fin = frame(v6, false, 443, false, &[]);
        fin[tcp + 13] = 0x11;
        e.process(&fin, false, 2, &mut sink);
        assert_eq!(e.outcomes[0].stage, "closed");
        e.process(
            &frame(
                v6,
                true,
                80,
                false,
                b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n",
            ),
            true,
            2,
            &mut sink,
        );
        e.process(
            &frame(
                v6,
                false,
                80,
                false,
                b"HTTP/1.1 503 Busy\r\nContent-Length: 0\r\n\r\n",
            ),
            false,
            2,
            &mut sink,
        );
        assert_eq!(e.outcomes[0].stage, "http_error");
        e.tick(std::time::Instant::now() + std::time::Duration::from_secs(8));
        assert_eq!(
            (e.stats.timeouts, e.stats.application, e.stats.strikes),
            (0, 0, 0)
        );
        assert!(e.config.catalog.rows.is_empty());
    }
}

#[test]
fn late_positive_cannot_overwrite_a_newer_success_or_cancel_its_failure() {
    let mut e = init();
    let mut sink = Capture::default();
    let first = frame(false, true, 443, false, HELLO);
    let mut second = first.clone();
    second[20..22].copy_from_slice(&32101u16.to_be_bytes());
    let late = frame(false, false, 443, false, &server());
    let mut alert = frame(false, false, 443, false, &[21, 3, 3, 0, 2, 2, 40]);
    alert[22..24].copy_from_slice(&32101u16.to_be_bytes());
    alert[28..32].copy_from_slice(
        &(u32::MAX - 30)
            .wrapping_add(HELLO.len() as u32)
            .to_be_bytes(),
    );
    for recovered in [false, true] {
        e.clear();
        e.process(&first, true, 1, &mut sink);
        e.process(&second, true, 1, &mut sink);
        e.process(&alert, false, 1, &mut sink);
        if recovered {
            let mut ok = late.clone();
            ok[22..24].copy_from_slice(&32101u16.to_be_bytes());
            e.process(&second, true, 1, &mut sink);
            e.process(&ok, false, 1, &mut sink);
        }
        e.process(&late, false, 1, &mut sink);
        assert_eq!(e.outcomes[0].stage, "protocol");
        assert!(e.outcomes[0].execution.as_ref().unwrap().saved.is_none());
        assert_eq!(e.config.catalog.rows.len(), usize::from(recovered));
        if recovered {
            assert_ne!(e.config.catalog.rows[0].recipe, Recipe::Middle);
        }
        e.process(&second, true, 1, &mut sink);
        assert_eq!(e.latest()[0].attempt, if recovered { 1 } else { 2 });
    }
}

#[test]
fn independent_quic_connections_share_udp_socket_and_never_inherit_tcp_exclusions() {
    let fixture = include_bytes!("fixtures/quic_v1_initial.bin");
    let hello = quic::r2o_quic_initial_client_hello_from_datagrams(&[fixture]).unwrap();
    let mut e = init();
    e.exclude_probe(32100, "0.0.0.2:443".parse().unwrap());
    let mut sink = Capture::default();
    for id in [[1; 8], [2; 8]] {
        let initial = quic::r2o_quic_initial_build(&hello, &id, 1200).unwrap();
        let packet = frame(false, true, 443, true, &initial);
        e.process(&packet, true, 1, &mut sink);
        e.process(&packet, true, 1, &mut sink);
    }
    assert_eq!(e.activity().len(), 2);
    assert_eq!(e.stats.retries, 2);
    e.process(
        &frame(false, false, 443, true, fixture),
        false,
        1,
        &mut sink,
    );
    assert_eq!(e.stats.protocol, 0);
    e.reset("B".into());
    e.process(&frame(false, true, 443, false, HELLO), true, 1, &mut sink);
    assert_eq!(e.latest()[0].transport, 6);
}
#[test]
fn tcp_v4_v6_stream_ack_catalog_and_switch() {
    for v6 in [true, false] {
        let mut e = init();
        let mut cap = Capture::default();
        let p = frame(v6, true, 443, false, HELLO);
        e.process(&p, true, 5, &mut cap);
        assert_eq!(cap.0.len(), 2);
        let mut stream = Vec::new();
        for part in cap.0 {
            assert!(wire::tcp_checksum_ok(&part));
            let t = PacketView::parse(&part)
                .unwrap()
                .tcp_segment(&part)
                .unwrap();
            assert_eq!(
                t.sequence,
                (u32::MAX - 30).wrapping_add(stream.len() as u32)
            );
            stream.extend_from_slice(&part[t.payload]);
        }
        assert_eq!(stream, HELLO);
        let mut sink = Capture::default();
        e.process(&frame(v6, false, 443, false, &[]), false, 5, &mut sink);
        assert_eq!(e.stats.ack, 1);
        assert_eq!(e.live_stats().active, 1);
        let active = e.activity();
        assert_eq!(active[0].stage, "ACK");
        assert!(active[0].acked);
        let reply = frame(v6, false, 443, false, &server());
        e.process(&reply, false, 1, &mut sink);
        assert!(e.config.catalog.rows.is_empty());
        e.process(&reply, false, 5, &mut sink);
        assert_eq!(e.stats.protocol, 1);
        assert!(e.activity().is_empty());
        assert_eq!(e.outcomes[0].id, active[0].id);
        assert_eq!(e.outcomes[0].stage, "protocol");
        assert_eq!(e.stats.application, 0);
        let saved = serde_json::to_string(&e.config).unwrap();
        let mut e = init();
        e.config = serde_json::from_str(&saved).unwrap();
        e.process(&p, true, 5, &mut sink);
        assert_eq!(e.stats.cached, 1);
        assert!(e.activity()[0].warm);
        assert!(e.outcomes.is_empty());
        e.reset("B".into());
        e.process(&reply, false, 5, &mut sink);
        assert_eq!(e.stats.protocol, 0);
        e.process(&p, true, 5, &mut sink);
        assert_eq!(e.stats.cached, 0);
        e.clear();
        e.process(&reply, false, 5, &mut sink);
        assert!(e.config.catalog.rows.is_empty());
    }
}
#[test]
fn probe_isolation_and_late_reply() {
    let mut e = init();
    let mut sink = Capture::default();
    let p = frame(false, true, 443, false, HELLO);
    e.exclude_probe(32100, "0.0.0.2:443".parse().unwrap());
    e.process(&p, true, 5, &mut sink);
    assert_eq!(e.stats.applied, 0);
    e.tick(std::time::Instant::now() + std::time::Duration::from_secs(31));
    e.process(&p, true, 5, &mut sink);
    assert_eq!(e.stats.applied, 1);
    e.tick(std::time::Instant::now() + std::time::Duration::from_secs(6));
    e.process(
        &frame(false, false, 443, false, &server()),
        false,
        5,
        &mut sink,
    );
    assert!(e.config.catalog.rows.is_empty());
    let mut cap = Capture::default();
    e.process(&p, true, 5, &mut cap);
    let first = PacketView::parse(&cap.0[0])
        .unwrap()
        .tcp_segment(&cap.0[0])
        .unwrap();
    assert_ne!(first.sequence, u32::MAX - 30);
}
#[test]
fn quic_preserves_name() {
    let data = include_bytes!("fixtures/quic_v1_initial.bin");
    for v6 in [true, false] {
        let mut e = init();
        let mut cap = Capture::default();
        e.process(&frame(v6, true, 443, true, data), true, 1, &mut cap);
        assert_eq!(cap.0.len(), 1);
        assert_eq!(e.stats.applied, 1);
        let p = &cap.0[0];
        let out = &p[PacketView::parse(p).unwrap().udp_payload_range(p).unwrap()];
        assert_ne!(data, out);
        assert_eq!(
            quic::initial_client_hello_sni(data),
            quic::initial_client_hello_sni(out)
        );
        assert!(e.config.catalog.rows.is_empty());
    }
}
#[test]
fn http_error_with_incomplete_body_does_not_time_out_or_promote_a_plan() {
    use std::time::{Duration, Instant};
    for v6 in [false, true] {
        let mut e = init();
        let mut sink = Capture::default();
        for status in [400, 403, 404, 451, 503] {
            let request = b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n";
            let response = format!("HTTP/1.1 {status} Error\r\nContent-Length: 8192\r\n\r\npart");
            e.process(&frame(v6, true, 80, false, request), true, 1, &mut sink);
            e.process(
                &frame(v6, false, 80, false, response.as_bytes()),
                false,
                1,
                &mut sink,
            );
            e.tick(Instant::now() + Duration::from_secs(8));
            assert_eq!(e.outcomes[0].stage, "http_error");
            assert_eq!(
                (e.stats.timeouts, e.stats.protocol, e.stats.application),
                (0, 0, 0)
            );
            assert!(e.config.catalog.rows.is_empty() && e.config.catalog.experience.is_empty());
        }
    }
}

#[test]
fn http_only_complete_is_application() {
    let mut e = init();
    let mut sink = Capture::default();
    for body in [b"hi".as_slice(), b"hello"] {
        e.process(
            &frame(
                false,
                true,
                80,
                false,
                b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n",
            ),
            true,
            1,
            &mut sink,
        );
        let mut data = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n".to_vec();
        data.extend(body);
        e.process(&frame(false, false, 80, false, &data), false, 1, &mut sink);
        assert_eq!(e.stats.application, if body.len() == 5 { 1 } else { 0 });
    }
}
#[test]
fn bad_packet_is_returned_once() {
    let mut e = init();
    let mut sink = Capture::default();
    let p = frame(true, true, 443, false, HELLO);
    for n in 0..p.len() {
        e.process(&p[..n], true, 1, &mut sink);
        assert_eq!(sink.0.pop().unwrap(), p[..n])
    }
    assert!(sink.0.is_empty());
    assert_eq!(e.stats.applied, 0)
}

#[test]
fn same_flight_cannot_change_recipe_or_extend_deadline() {
    let mut e = init();
    let mut cap = Capture::default();
    let p = frame(false, true, 443, false, HELLO);
    e.process(&p, true, 5, &mut cap);
    let mut retry = Capture::default();
    std::thread::sleep(std::time::Duration::from_millis(260));
    e.process(&p, true, 5, &mut retry);
    assert_eq!(cap.0, retry.0);
    e.tick(std::time::Instant::now() + std::time::Duration::from_millis(4900));
    assert_eq!(e.stats.timeouts, 1);
}

#[test]
fn split_client_hello_waits_for_the_entire_record() {
    let mut e = init();
    let mut sink = Capture::default();
    let first = frame(false, true, 443, false, &HELLO[..175]);
    e.process(&first, true, 1, &mut sink);
    assert_eq!(e.stats.applied, 1);
    let mut response = frame(false, false, 443, false, &server());
    response[28..32].copy_from_slice(&144u32.to_be_bytes());
    e.process(&response, false, 1, &mut sink);
    assert_eq!(e.stats.ack, 0);
    assert!(e.config.catalog.rows.is_empty());
    response[28..32].copy_from_slice(&183u32.to_be_bytes());
    e.process(&response, false, 1, &mut sink);
    assert!(e.config.catalog.rows[0].target.prefix);
    e.process(&frame(false, true, 443, false, HELLO), true, 1, &mut sink);
    assert_eq!(e.stats.cached, 0);
}

#[test]
fn meta_aaaa_is_independent_and_survives_failed_refresh_within_ttl() {
    use std::{net::IpAddr, time::Instant};
    let name = "www.instagram.com";
    let mut e = init();
    e.meta_config(Command::MetaOn);
    let mut sink = Capture::default();
    let ip: IpAddr = "2a03:2880::1234".parse().unwrap();
    assert!(meta_edge(ip));
    assert!(meta_edge("2620:0:1cff::1".parse().unwrap()));
    assert!(!meta_edge("2620:0:1d00::1".parse().unwrap()));
    assert!(!meta_edge("::ffff:157.240.1.1".parse().unwrap()));
    let query = r2o_core::dns::build_address_query(42, name, 28).unwrap();
    let request = frame(true, true, 53, true, &query);
    let mut negative = query.clone();
    negative[2..4].copy_from_slice(&[0x81, 0x83]);
    let response = frame(true, false, 53, true, &negative);
    e.process(&request, true, 1, &mut sink);
    let job = e.meta_job(Instant::now()).unwrap();
    assert_eq!(&job.query().unwrap()[2..], &query[2..]);
    e.meta_result(job, Some((ip, 60)));
    e.meta_config(Command::MetaCheck);
    for _ in 0..8 {
        let Some(job) = e.meta_job(Instant::now()) else {
            break;
        };
        e.meta_result(job, None);
    }
    assert_eq!(e.protection()[1].verified, 1);
    assert!(e.protection()[1].failed > 0);
    e.process(&request, true, 1, &mut sink);
    e.process(&response, false, 1, &mut sink);
    let packet = sink.0.last().unwrap();
    assert_eq!(
        r2o_core::dns::parse_address_reply(&packet[48..], &query, name).unwrap(),
        [ip]
    );
    let a = r2o_core::dns::build_a_query(42, name).unwrap();
    let mut nx = a.clone();
    nx[2..4].copy_from_slice(&[0x81, 0x83]);
    e.process(&frame(true, true, 53, true, &a), true, 1, &mut sink);
    e.process(&frame(true, false, 53, true, &nx), false, 1, &mut sink);
    assert_eq!(e.stats.meta_repaired, 1);
    e.reset("B".into());
    e.process(&request, true, 1, &mut sink);
    e.process(&response, false, 1, &mut sink);
    assert_eq!(sink.0.last().unwrap(), &response);
}

#[test]
fn protector_only_repairs_verified_matching_a_records() {
    let mut e = init();
    let mut sink = Capture::default();
    let q = r2o_core::dns::build_a_query(213, "www.instagram.com").unwrap();
    let mut a = q.clone();
    a[2..4].copy_from_slice(&[0x81, 0x80]);
    a[7] = 1;
    a.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 0, 0, 0, 0]);
    let query = frame(false, true, 53, true, &q);
    let response = frame(false, false, 53, true, &a);
    e.process(&query, true, 1, &mut sink);
    assert!(e.meta_job(std::time::Instant::now()).is_none());
    e.meta_config(Command::MetaOn);
    e.process(&query, true, 1, &mut sink);
    let job = e.meta_job(std::time::Instant::now()).unwrap();
    assert_eq!(job.host, "www.instagram.com");
    assert!(job.addresses(&a, &e.config.exclusions).is_empty());
    let mut list = job.query().unwrap();
    list[2..4].copy_from_slice(&[0x81, 0x80]);
    list[7] = 4;
    for last in 1..=4 {
        list.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 157, 240, 1, last]);
    }
    let rules = Exclusions::parse("157.240.1.1\n157.240.1.2".into()).unwrap();
    assert_eq!(
        job.addresses(&list, &rules),
        [
            ("157.240.1.3".parse().unwrap(), 60),
            ("157.240.1.4".parse().unwrap(), 60)
        ]
    );
    assert!(!meta_edge("127.0.0.1".parse().unwrap()));
    e.meta_result(job, Some(("157.240.1.1".parse().unwrap(), 60)));
    e.process(&response, false, 2, &mut sink);
    assert_eq!(e.stats.meta, 0);
    e.process(&response, false, 1, &mut sink);
    assert_eq!((e.stats.meta, e.stats.meta_repaired), (1, 1));
    let payload = &sink.0.last().unwrap()[28..];
    assert_eq!(
        r2o_core::dns::parse_a_reply(payload, &q, "www.instagram.com").unwrap()[0].octets(),
        [157, 240, 1, 1]
    );
    let mut valid = a.clone();
    let n = valid.len();
    valid[n - 4..].copy_from_slice(&[1, 2, 3, 4]);
    e.process(&query, true, 1, &mut sink);
    let good = frame(false, false, 53, true, &valid);
    e.process(&good, false, 1, &mut sink);
    assert_eq!(sink.0.last().unwrap(), &good);
    let mut secure = q.clone();
    secure[11] = 1;
    secure.extend_from_slice(&[0, 0, 41, 16, 0, 0, 0, 128, 0, 0, 0]);
    e.process(&frame(false, true, 53, true, &secure), true, 1, &mut sink);
    e.process(&response, false, 1, &mut sink);
    assert_eq!(sink.0.last().unwrap(), &response);
    e.process(&query, true, 1, &mut sink);
    e.meta_config(Command::MetaProduct(1, false));
    e.process(&response, false, 1, &mut sink);
    assert_eq!(e.stats.meta_repaired, 1);
    assert_eq!(e.protection()[1].seen, 0);
    let late = e.meta_job(std::time::Instant::now()).unwrap();
    e.reset("B".into());
    e.meta_result(late, Some(("157.240.1.1".parse().unwrap(), 60)));
    assert!(e.protection().iter().all(|p| p.verified == 0));
}

fn discovery(reply: bool) -> [u8; 74] {
    let mut d = [0u8; 74];
    d[..4].copy_from_slice(&[0, if reply { 2 } else { 1 }, 0, 70]);
    d[7] = 9;
    if reply {
        d[8..17].copy_from_slice(b"192.0.2.1");
        d[73] = 8;
    }
    d
}

#[test]
fn failed_voice_send_is_local_and_never_retires_a_newer_socket() {
    use std::time::{Duration, Instant};
    struct RejectOriginal;
    impl PacketIo for RejectOriginal {
        fn binding(&mut self, _: &[u8]) -> io::Result<()> {
            Ok(())
        }
        fn send(&mut self, _: &[u8]) -> io::Result<()> {
            Err(io::ErrorKind::WouldBlock.into())
        }
    }
    for v6 in [false, true] {
        let mut e = init();
        let request = frame(v6, true, 19337, true, &discovery(false));
        let reply = frame(v6, false, 19337, true, &discovery(true));
        let mut sink = Capture::default();
        e.process(&request, true, 2, &mut RejectOriginal);
        assert_eq!((e.stats.local_errors, e.stats.voice_stage), (1, 7));
        e.process(&reply, false, 2, &mut sink);
        e.tick(Instant::now() + Duration::from_secs(8));
        assert_eq!((e.stats.voice_replies, e.stats.voice_timeouts), (0, 0));
        e.process(&request, true, 2, &mut sink);
        let previous = e.voice_attempt_id();
        e.reset("B".into());
        e.process(&request, true, 2, &mut sink);
        e.voice_send_failed(previous);
        e.process(&reply, false, 2, &mut sink);
        assert_eq!((e.stats.voice_replies, e.stats.voice_stage), (1, 2));
        e.process(&request, true, 3, &mut sink);
        let current = e.voice_attempt_id();
        e.voice_send_failed(current);
        e.voice_send_failed(current);
        e.tick(Instant::now() + Duration::from_secs(8));
        assert_eq!((e.stats.local_errors, e.stats.voice_timeouts), (1, 0));
        assert_eq!(e.stats.voice_stage, 7);
        assert!(e.config.catalog.rows.is_empty());
    }
}

#[test]
fn stun_ice_rotates_four_ids_without_resetting_the_rtp_proof() {
    use r2o_core::stun::binding_request;
    for v6 in [false, true] {
        let mut e = init();
        let mut sink = Capture::default();
        let request = |id| frame(v6, true, 50006, true, &binding_request([id; 12]));
        let reply = |id| {
            let mut data = binding_request([id; 12]).to_vec();
            data[0] = 1;
            data[3] = 12;
            data.extend_from_slice(&[0, 32, 0, 8, 0, 1, 0, 9, 1, 2, 3, 4]);
            frame(v6, false, 50006, true, &data)
        };
        for id in [1, 2, 3, 4, 5, 5] {
            e.process(&request(id), true, 1, &mut sink);
        }
        assert_eq!(e.stats.voice_requests, 1);
        e.process(&reply(1), false, 1, &mut sink);
        e.process(&reply(2), false, 3, &mut sink);
        assert_eq!(e.stats.voice_replies, 0);
        e.process(&reply(2), false, 1, &mut sink);
        e.process(&reply(5), false, 1, &mut sink);
        assert_eq!(e.stats.voice_replies, 1);
        for seq in 0..3 {
            for out in [false, true] {
                let mut rtp = [0; 16];
                rtp[0] = 128;
                rtp[1] = 111;
                rtp[3] = seq;
                rtp[11] = if out { 19 } else { 13 };
                e.process(&frame(v6, out, 50006, true, &rtp), out, 1, &mut sink);
            }
            e.process(&request(6 + seq), true, 1, &mut sink);
        }
        assert_eq!(
            (e.stats.voice, e.stats.voice_requests, e.stats.voice_stage),
            (1, 1, 3)
        );
        assert!(e.config.catalog.rows.is_empty());
    }
}

#[test]
fn discord_discovery_multi_port_requires_exact_reply_and_media() {
    for v6 in [true, false] {
        for port in [19294, 19344, 50002, 51892] {
            let mut e = init();
            let mut sink = Capture::default();
            let request = frame(v6, true, port, true, &discovery(false));
            e.process(&request, true, 1, &mut sink);
            assert_eq!(sink.0.len(), 2);
            let bind = &sink.0[0];
            assert!(r2o_core::stun::is_binding_request(
                &bind[PacketView::parse(bind)
                    .unwrap()
                    .udp_payload_range(bind)
                    .unwrap()]
            ));
            assert_eq!(sink.0[1], request);
            let mut wrong = discovery(true);
            wrong[7] = 8;
            e.process(&frame(v6, false, port, true, &wrong), false, 1, &mut sink);
            let response = frame(v6, false, port, true, &discovery(true));
            e.process(&response, false, 2, &mut sink);
            assert_eq!(e.stats.voice_replies, 0);
            e.process(&response, false, 1, &mut sink);
            assert_eq!(e.stats.voice_replies, 1);
            assert!(e.config.catalog.rows.is_empty());
            for out in [true, false] {
                assert_eq!(e.stats.voice, 0);
                for seq in 0..6 {
                    let mut rtp = [0; 16];
                    rtp[0] = 128;
                    rtp[1] = 120;
                    rtp[3] = seq;
                    rtp[11] = if out { 9 } else { 7 };
                    let packet = frame(v6, out, port, true, &rtp);
                    e.process(&packet, out, 1, &mut sink);
                    assert_eq!(sink.0.last().unwrap(), &packet);
                }
            }
            assert_eq!((e.stats.voice, e.stats.voice_stage), (1, 3));
            assert_eq!(e.config.catalog.rows[0].recipe, Recipe::VoiceBinding);
            e.reset("A".into());
            e.process(&request, true, 1, &mut sink);
            assert_eq!(e.stats.cached, 1);
            e.reset("B".into());
            e.process(&request, true, 1, &mut sink);
            assert_eq!(e.stats.cached, 0);
        }
    }
}
#[test]
fn discord_retry_falls_back_and_late_reply_is_ignored() {
    let mut e = init();
    let mut sink = Capture::default();
    let request = frame(false, true, 50002, true, &discovery(false));
    e.process(&request, true, 1, &mut sink);
    e.tick(std::time::Instant::now() + std::time::Duration::from_secs(6));
    e.process(
        &frame(false, false, 50002, true, &discovery(true)),
        false,
        1,
        &mut sink,
    );
    assert_eq!((e.stats.voice_timeouts, e.stats.voice_replies), (1, 0));
    assert!(e.config.catalog.rows.is_empty());
    e.process(&request, true, 1, &mut sink);
    assert_eq!((e.stats.voice_requests, e.stats.voice_stun), (2, 1));
    assert_eq!(sink.0.last().unwrap(), &request);
}

#[test]
fn local_failure_never_commits_a_recipe() {
    #[derive(Default)]
    struct RefuseOnce(Vec<Vec<u8>>);
    impl PacketIo for RefuseOnce {
        fn send(&mut self, p: &[u8]) -> io::Result<()> {
            self.0.push(p.to_vec());
            if self.0.len() == 1 {
                Err(io::ErrorKind::WouldBlock.into())
            } else {
                Ok(())
            }
        }
    }
    let mut e = init();
    let mut tx = RefuseOnce::default();
    let p = frame(false, true, 443, false, HELLO);
    e.process(&p, true, 5, &mut tx);
    assert_eq!(tx.0[1], p);
    assert_eq!(e.stats.local_errors, 1);
    e.process(
        &frame(false, false, 443, false, &server()),
        false,
        5,
        &mut tx,
    );
    assert!(e.config.catalog.rows.is_empty());
}

#[test]
fn discovery_window_is_bounded_and_cleared_on_network_change() {
    use std::time::{Duration, Instant};
    let mut e = init();
    let mut sink = Capture::default();
    let p = frame(false, true, 443, false, HELLO);
    for _ in 0..87 {
        e.process(&p, true, 5, &mut sink);
        e.tick(Instant::now() + Duration::from_secs(6));
    }
    assert_eq!(e.outcomes.len(), 80);
    assert_eq!(e.outcomes[0].stage, "timeout");
    assert_eq!(e.outcomes[0].attempt, 87);
    assert_eq!(e.live_stats().active, 0);
    e.reset("new".into());
    assert!(e.outcomes.is_empty());
}

// В образце ClientHello из R2O заменяем только SNI и длины содержащих его полей.
fn hello_named(host: &str) -> Vec<u8> {
    let mut data = HELLO.to_vec();
    let range = r2o_core::tls::complete_sni(HELLO).unwrap();
    let delta = host.len() as i32 - range.len() as i32;
    for offset in [3, 7, 140, 144, 146, 149] {
        let n = (u16::from_be_bytes([data[offset], data[offset + 1]]) as i32 + delta) as u16;
        data[offset..offset + 2].copy_from_slice(&n.to_be_bytes());
    }
    data.splice(range, host.bytes());
    let name = r2o_core::tls::complete_sni(&data).unwrap();
    assert_eq!(&data[name], host.as_bytes());
    data
}

fn quic_named(host: &str) -> Vec<u8> {
    let hello = hello_named(host);
    quic::r2o_quic_initial_build(&hello[5..], &[0x51; 8], 1200).unwrap()
}

#[test]
fn video_initial_fallback_is_local_scoped_and_respects_the_current_catalog() {
    use std::time::{Duration, Instant};
    for v6 in [false, true] {
        let mut e = init();
        let mut sink = Capture::default();
        for host in [
            "googlevideo.com",
            "rr2---sn-test.GoogleVideo.com.",
            "v.c.youtube.com",
        ] {
            let packet = frame(v6, true, 443, true, &quic_named(host));
            e.process(&packet, true, 1, &mut sink);
            assert!(sink.0.is_empty());
            assert!(e.latest().is_empty());
            assert_eq!(e.outcomes[0].stage, "quic-denied");
            assert!(e.outcomes[0].execution.is_none());
            assert!(!e.outcomes[0].acked);
        }
        e.tick(Instant::now() + Duration::from_secs(6));
        assert_eq!(
            (e.stats.timeouts, e.stats.protocol, e.stats.applied),
            (0, 0, 0)
        );
        assert!(e.config.catalog.rows.is_empty() && e.config.catalog.experience.is_empty());
        for host in [
            "notgooglevideo.com",
            "googlevideo.com.invalid",
            "www.youtube.com",
        ] {
            let packet = frame(v6, true, 443, true, &quic_named(host));
            e.process(&packet, true, 1, &mut sink);
            assert!(!sink.0.is_empty());
            assert_eq!(e.latest()[0].host, host);
            sink.0.clear();
        }
        let host = "rr1---sn-test.googlevideo.com";
        let packet = frame(v6, true, 443, true, &quic_named(host));
        let prior = e.latest().pop().unwrap();
        let scope = std::sync::Arc::new(vec![host.to_owned()]);
        e.diagnostic_hosts = std::sync::Arc::downgrade(&scope);
        let previous = e.outcomes.len();
        e.process(&packet, true, 1, &mut sink);
        assert_eq!(sink.0.pop().unwrap(), packet);
        assert_eq!(e.outcomes.len(), previous);
        assert!(e.latest().is_empty());
        drop(scope);
        let mut binding = Binding {
            target: Target {
                host: host.into(),
                network: "A".into(),
                interface: 1,
                endpoint: prior.endpoint,
                transport: 17,
                shape: r2o_core::control::SHAPE_QUIC,
                profile: 0,
                backend: prior.execution.unwrap().backend,
                prefix: false,
            },
            recipe: Recipe::Direct,
            evidence: Evidence::Protocol,
            report: Default::default(),
            at: now(),
            ms: 7,
        };
        e.config.catalog.rows.push(binding.clone());
        e.process(&packet, true, 1, &mut sink);
        assert_eq!(sink.0.pop().unwrap(), packet);
        assert!(e.latest()[0].warm);
        e.reset("A".into());
        e.process(&packet, true, 2, &mut sink);
        assert!(sink.0.is_empty());
        binding.report.recheck_since = Some(now());
        e.config.catalog.rows[0] = binding;
        e.process(&packet, true, 1, &mut sink);
        assert!(sink.0.is_empty());
    }
}

#[test]
fn excluded_names_skip_http_tls_and_quic_without_excluding_a_shared_peer() {
    for v6 in [false, true] {
        let mut e = init();
        let mut sink = Capture::default();
        e.config.exclusions = Exclusions::parse("googlevideo.com\n192.0.2.7".into()).unwrap();
        let host = "rr1---sn-test.GoogleVideo.com";
        for (port, udp, data) in [
            (443, false, hello_named("192.0.2.7")),
            (443, true, quic_named(host)),
            (443, false, hello_named(host)),
            (
                80,
                false,
                format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes(),
            ),
        ] {
            let request = frame(v6, true, port, udp, &data);
            e.process(&request, true, 1, &mut sink);
            assert_eq!(sink.0.pop().unwrap(), request);
            assert!(sink.0.is_empty() && e.latest().is_empty() && e.outcomes.is_empty());
        }
        let other = frame(v6, true, 443, false, &hello_named("other.example.org"));
        e.process(&other, true, 1, &mut sink);
        assert_eq!(e.latest()[0].host, "other.example.org");
        let excluded = frame(v6, true, 443, false, &hello_named(host));
        e.process(&excluded, true, 1, &mut sink);
        let reply = frame(v6, false, 443, false, &server());
        e.process(&reply, false, 1, &mut sink);
        assert!(e.latest().is_empty() && e.config.catalog.rows.is_empty());
        e.process(&other, true, 1, &mut sink);
        e.process(&reply, false, 1, &mut sink);
        assert_eq!(e.config.catalog.rows[0].target.host, "other.example.org");
        assert_eq!(e.config.catalog.rows.len(), 1);
    }
}

#[test]
fn upstream_rtc_signaling_matches_port_and_sni_and_rejects_alert() {
    for port in [
        443, 2048, 2049, 2050, 2051, 2052, 2053, 2083, 2087, 2096, 8443, 4443, 2054,
    ] {
        let mut e = init();
        let mut cap = Capture::default();
        let data = hello_named("ams123.Discord.Media");
        let p = frame(false, true, port, false, &data);
        e.process(&p, true, 5, &mut cap);
        if !is_discord_rtc_websocket_port(port) {
            assert_eq!(cap.0, [p]);
            assert!(e.activity().is_empty());
            continue;
        }
        assert_eq!(e.stats.rtc_hello, 1);
        let mut alert = frame(false, false, port, false, &[21, 3, 3, 0, 2, 2, 40]);
        let ack = (u32::MAX - 30).wrapping_add(data.len() as u32);
        alert[28..32].copy_from_slice(&ack.to_be_bytes());
        e.process(&alert, false, 5, &mut cap);
        assert_eq!(e.outcomes[0].stage, "alert");
        assert!(e.config.catalog.rows.is_empty());
        e.process(&p, true, 5, &mut cap);
        assert_eq!(e.activity()[0].attempt, 2);
        e.process(
            &frame(false, false, port, false, &server()),
            false,
            5,
            &mut cap,
        );
        assert_eq!((e.stats.rtc_reply, e.stats.rtc_stage), (1, 2));
        if port != 443 {
            let other = frame(false, true, port, false, &hello_named("notdiscord.media"));
            cap.0.clear();
            e.process(&other, true, 5, &mut cap);
            assert_eq!(cap.0, [other]);
            assert!(e.activity().is_empty());
        }
    }
}
#[test]
fn rtc_sibling_is_a_trial_and_requires_independent_confirmation() {
    let mut e = init();
    let mut cap = Capture::default();
    let request = frame(
        true,
        true,
        2053,
        false,
        &hello_named("ams123.discord.media"),
    );
    e.process(&request, true, 4, &mut cap);
    e.process(
        &frame(true, false, 2053, false, &server()),
        false,
        4,
        &mut cap,
    );
    e.config.catalog.rows[0].recipe = Recipe::Reverse;
    let sibling = frame(
        true,
        true,
        2087,
        false,
        &hello_named("ams124.discord.media"),
    );
    e.process(&sibling, true, 4, &mut cap);
    assert_eq!(e.stats.family_trials, 1);
    assert_eq!(e.stats.cached, 0);
    assert_eq!(e.config.catalog.rows.len(), 1);
    assert_eq!(e.activity()[0].recipe, Recipe::Reverse);
    e.process(
        &frame(true, false, 2087, false, &server()),
        false,
        4,
        &mut cap,
    );
    assert_eq!(e.config.catalog.rows.len(), 2);
    e.reset("other".into());
    e.process(&sibling, true, 4, &mut cap);
    assert_eq!((e.stats.cached, e.stats.family_trials), (0, 0));
}
#[test]
fn network_connect_counter_requires_a_matching_syn() {
    let mut e = init();
    let mut cap = Capture::default();
    let mut syn = frame(false, true, 443, false, &[]);
    syn[33] = 2;
    let mut ack = frame(false, false, 443, false, &[]);
    ack[33] = 0x12;
    e.process(&syn, true, 4, &mut cap);
    e.process(&ack, false, 4, &mut cap);
    ack[28..32].copy_from_slice(&(u32::MAX - 29).to_be_bytes());
    e.process(&ack, false, 3, &mut cap);
    assert_eq!(e.stats.connected, 0);
    e.process(&ack, false, 4, &mut cap);
    e.process(&ack, false, 4, &mut cap);
    assert_eq!(e.stats.connected, 1);
    assert_eq!(e.stats.protocol, 0);
}

#[test]
fn interleaved_rtp_needs_progress_on_one_ssrc_and_survives_parallel_signaling() {
    let mut e = init();
    let mut sink = Capture::default();
    for reply in [false, true] {
        e.process(
            &frame(false, !reply, 51892, true, &discovery(reply)),
            !reply,
            1,
            &mut sink,
        );
    }
    let signal = frame(false, true, 443, false, &hello_named("rtc.discord.media"));
    e.process(&signal, true, 1, &mut sink);
    assert_eq!(e.stats.voice_stage, 2);
    for seq in [1, 2, 2, 3] {
        assert_eq!(e.stats.voice, 0);
        for (out, ssrc) in [(true, 9), (false, 42), (false, 43)] {
            let mut rtp = [0; 16];
            rtp[0] = 128;
            rtp[1] = 111;
            rtp[3] = seq;
            rtp[11] = ssrc;
            e.process(&frame(false, out, 51892, true, &rtp), out, 1, &mut sink);
        }
    }
    assert_eq!((e.stats.voice_stage, e.stats.voice), (3, 1));
    assert_eq!((e.stats.voice_out, e.stats.voice_in), (3, 6));
    let mut new_channel = discovery(false);
    new_channel[7] = 25;
    e.process(
        &frame(false, true, 51892, true, &new_channel),
        true,
        1,
        &mut sink,
    );
    e.process(
        &frame(false, false, 51892, true, &discovery(true)),
        false,
        1,
        &mut sink,
    );
    assert_eq!(e.stats.voice_stage, 1);
    assert_eq!(e.stats.voice_replies, 1);
}

#[test]
fn rtp_progress_matches_upstream_with_wrap_duplicates_and_invalid_headers() {
    let mut e = init();
    let mut cap = Capture::default();
    for reply in [false, true] {
        e.process(
            &frame(false, !reply, 50002, true, &discovery(reply)),
            !reply,
            1,
            &mut cap,
        );
    }
    let mut rtp = [0; 16];
    rtp[11] = 9;
    for (a, b) in [
        (0x80, 72),
        (0x80, 200),
        (0x82, 120),
        (0x90, 120),
        (0xa0, 120),
    ] {
        rtp[0] = a;
        rtp[1] = b;
        e.process(&frame(false, true, 50002, true, &rtp), true, 1, &mut cap);
    }
    assert_eq!(e.stats.voice_out, 0);
    rtp[0] = 128;
    rtp[1] = 120;
    for out in [true, false] {
        for seq in [65535u16, 65535, 0, 65534, 0, 1] {
            assert_eq!(e.stats.voice, 0);
            rtp[2..4].copy_from_slice(&seq.to_be_bytes());
            e.process(&frame(false, out, 50002, true, &rtp), out, 1, &mut cap);
        }
    }
    assert_eq!(e.stats.voice, 1);
}

fn tls_frame(v6: bool, out: bool, port: u16, data: &[u8]) -> Vec<u8> {
    let mut p = frame(v6, out, 443, false, data);
    let offset = if v6 { 40 } else { 20 };
    if out {
        p[offset..offset + 2].copy_from_slice(&port.to_be_bytes());
    } else {
        p[offset + 2..offset + 4].copy_from_slice(&port.to_be_bytes());
        p[offset + 8..offset + 12].copy_from_slice(
            &(u32::MAX - 30)
                .wrapping_add(HELLO.len() as u32)
                .to_be_bytes(),
        );
    }
    p
}
const FATAL: &[u8] = &[21, 3, 3, 0, 2, 2, 40];

#[test]
fn incomplete_tls_is_not_silence_or_a_reason_to_replace_a_working_binding() {
    use std::time::{Duration, Instant};
    for v6 in [false, true] {
        for fin in [false, true] {
            let mut e = init();
            let mut sink = Capture::default();
            let send = tls_frame(v6, true, 32100, HELLO);
            e.process(&send, true, 2, &mut sink);
            e.process(&tls_frame(v6, false, 32100, &server()), false, 2, &mut sink);
            let row = e.config.catalog.rows[0].clone();
            e.process(&send, true, 2, &mut sink);
            let mut truncated = tls_frame(v6, false, 32100, &server()[..20]);
            if fin {
                truncated[if v6 { 53 } else { 33 }] |= 1;
            }
            e.process(&truncated, false, 2, &mut sink);
            e.tick(Instant::now() + Duration::from_secs(8));
            assert_eq!(e.outcomes[0].stage, "incomplete");
            assert_eq!(
                (e.stats.timeouts, e.stats.protocol, e.stats.application),
                (0, 1, 0)
            );
            assert!(e.check_status(Instant::now()).is_empty());
            assert_eq!(e.config.catalog.exact(&row.target, now()), Some(row.recipe));
            e.process(&send, true, 2, &mut sink);
            assert_eq!(e.latest()[0].attempt, 1);
            assert!(e.latest()[0].warm);
        }
    }
}

#[test]
fn tls_strongest_signal_counts_once_for_each_execution() {
    for v6 in [true, false] {
        let mut e = init();
        let mut sink = Capture::default();
        let send = tls_frame(v6, true, 32100, HELLO);
        for _ in 0..2 {
            e.process(&send, true, 2, &mut sink);
        }
        assert_eq!(e.stats.client_tls.applied_only, 1);
        for data in [&[][..], &FATAL[..6], &[]] {
            e.process(&tls_frame(v6, false, 32100, data), false, 2, &mut sink);
        }
        assert_eq!(e.stats.client_tls.transport_ack, 1);
        assert_eq!(e.stats.client_tls.applied_only, 0);
        let encrypted = tls_frame(v6, false, 32100, &[23, 3, 3, 0, 1, 1]);
        e.process(&encrypted, false, 2, &mut sink);
        assert_eq!(e.stats.client_tls.encrypted_record, 1);
        assert_eq!(e.stats.client_tls.transport_ack, 0);
        assert_eq!(e.stats.protocol, 0);
        for _ in 0..2 {
            e.process(&tls_frame(v6, false, 32100, FATAL), false, 2, &mut sink);
        }
        assert_eq!(e.stats.client_tls.encrypted_record, 0);
        assert_eq!(e.stats.client_tls.explicit_peer_alert, 1);
        assert_eq!(e.stats.strikes, 0);
        assert!(e.config.catalog.experience.is_empty());
        assert!(!e.dirty);
        e.process(&send, true, 2, &mut sink);
        assert_eq!(e.latest()[0].attempt, 2);
        assert_ne!(e.latest()[0].recipe, e.outcomes[0].recipe);
        let answer = tls_frame(v6, false, 32100, &server());
        e.process(&answer, false, 2, &mut sink);
        assert_eq!(e.stats.client_tls.explicit_peer_alert, 1);
        assert_eq!(e.stats.client_tls.server_hello, 1);
        assert_eq!(e.stats.application, 0);
        assert_eq!(e.config.catalog.experience.len(), 1);
        let snapshot: Stats =
            serde_json::from_slice(&serde_json::to_vec(&e.stats).unwrap()).unwrap();
        assert_eq!(
            snapshot.client_tls.last.as_deref(),
            Some("handshake-progress")
        );
    }
}

#[test]
fn later_tls_hello_only_reverses_the_matching_live_rejection() {
    use std::time::{Duration, Instant};
    for v6 in [true, false] {
        for case in 0..5 {
            let mut e = init();
            let mut sink = Capture::default();
            let send = tls_frame(v6, true, 32100, HELLO);
            let answer = tls_frame(v6, false, 32100, &server());
            e.process(&send, true, 1, &mut sink);
            e.process(&answer, false, 1, &mut sink);
            let owner = e.config.catalog.rows[0].clone();
            e.process(&send, true, 1, &mut sink);
            e.process(&tls_frame(v6, false, 32100, FATAL), false, 1, &mut sink);
            assert_eq!(e.stats.strikes, 1);
            assert_eq!(e.config.catalog.exact(&owner.target, now()), None);
            e.process(&answer, false, 2, &mut sink);
            e.process(&tls_frame(v6, false, 32101, &server()), false, 1, &mut sink);
            let mut wrong = answer.clone();
            wrong[if v6 { 51 } else { 31 }] ^= 1;
            e.process(&wrong, false, 1, &mut sink);
            assert_eq!(e.stats.client_tls.recovered, 0);
            match case {
                1 => e.tick(Instant::now() + Duration::from_secs(31)),
                2 => e.reset("B".into()),
                3 => {
                    let mut syn = tls_frame(v6, true, 32100, &[]);
                    syn[if v6 { 53 } else { 33 }] = 2;
                    e.process(&syn, true, 1, &mut sink);
                }
                4 => {
                    e.process(&tls_frame(v6, true, 32101, HELLO), true, 1, &mut sink);
                    e.process(&tls_frame(v6, false, 32101, FATAL), false, 1, &mut sink);
                }
                _ => {}
            }
            for _ in 0..2 {
                e.process(&answer, false, 1, &mut sink);
            }
            let corrected = matches!(case, 0 | 4);
            assert_eq!(
                e.config.catalog.exact(&owner.target, now()),
                corrected.then_some(owner.recipe)
            );
            assert_eq!(e.stats.client_tls.recovered, u64::from(corrected));
            assert_eq!(e.config.catalog.experience[0].successes, 1);
            if corrected {
                assert_eq!(e.stats.client_tls.server_hello, 2);
                assert_eq!(e.stats.client_tls.explicit_peer_alert, u64::from(case == 4));
                assert_eq!(e.outcomes.len(), if case == 4 { 3 } else { 2 });
                e.process(&send, true, 1, &mut sink);
                assert_eq!(e.latest()[0].attempt, if case == 4 { 3 } else { 1 });
            }
        }
    }
}

#[test]
fn stale_catalog_or_missing_history_cannot_penalize_a_binding() {
    for reason in [
        "catalog-changed",
        "no-comparable-local-success",
        "no-current-owner",
    ] {
        let mut e = init();
        let mut sink = Capture::default();
        let send = tls_frame(false, true, 32100, HELLO);
        let answer = tls_frame(false, false, 32100, &server());
        e.process(&send, true, 1, &mut sink);
        e.process(&answer, false, 1, &mut sink);
        e.process(&send, true, 1, &mut sink);
        match reason {
            "catalog-changed" => {
                e.process(&send, true, 3, &mut sink);
                e.process(&answer, false, 3, &mut sink);
            }
            "no-comparable-local-success" => e.config.catalog.experience.clear(),
            _ => e.config.catalog.rows.clear(),
        }
        e.process(&tls_frame(false, false, 32100, FATAL), false, 1, &mut sink);
        assert_eq!(e.stats.client_tls.last.as_deref(), Some(reason));
        assert_eq!(e.stats.strikes, 0);
        assert!(
            e.config
                .catalog
                .experience
                .iter()
                .all(|e| !e.suspended(now()))
        );
    }
}

#[test]
fn limit_rejections_but_keep_their_successful_history() {
    let mut e = init();
    let mut sink = Capture::default();
    let send = tls_frame(false, true, 32100, HELLO);
    let answer = tls_frame(false, false, 32100, &server());
    let alert = tls_frame(false, false, 32100, FATAL);
    for interface in 1..=17 {
        e.process(&send, true, interface, &mut sink);
        e.process(&answer, false, interface, &mut sink);
        e.process(&send, true, interface, &mut sink);
        e.process(&alert, false, interface, &mut sink);
    }
    assert_eq!(e.config.catalog.experience.len(), 17);
    for entry in &e.config.catalog.experience {
        assert_eq!(entry.suspended(now()), entry.target.interface != 1);
    }
    let mut restored: Config =
        serde_json::from_slice(&serde_json::to_vec(&e.config).unwrap()).unwrap();
    restored.catalog.prune(now() + 601);
    assert_eq!(restored.catalog.experience.len(), 17);
    assert!(
        restored
            .catalog
            .experience
            .iter()
            .all(|e| e.rejected_at == 0)
    );
}

// Передаём запись только в движок с приёмником в памяти. Сокеты не открываются.
fn fail_for_check(e: &mut Engine, n: u8, v6: bool) {
    let mut sink = Capture::default();
    let mut req = frame(
        v6,
        true,
        443,
        false,
        &hello_named(&format!("node{n}.example.org")),
    );
    let mut rst = frame(v6, false, 443, false, &[]);
    if v6 {
        let addr = [0x26, 0x06, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, n];
        req[24..40].copy_from_slice(&addr);
        rst[8..24].copy_from_slice(&addr);
    } else {
        let addr = [93, 184, 216, n];
        req[16..20].copy_from_slice(&addr);
        rst[12..16].copy_from_slice(&addr);
    }
    rst[if v6 { 53 } else { 33 }] = 4;
    e.process(&req, true, 1, &mut sink);
    e.process(&rst, false, 1, &mut sink);
}

#[test]
fn scheduler_ages_entries_and_debits_only_real_starts() {
    use std::time::{Duration, Instant};
    let mut e = init();
    e.tick(Instant::now());
    for n in 1..=65 {
        fail_for_check(&mut e, n, false);
    }
    let now = Instant::now();
    let stats = e.live_stats();
    assert_eq!((stats.pending_checks, stats.dropped_checks), (64, 1));
    let before = e.check_status(now);
    assert_eq!(before[0].target.host, "node64.example.org");
    assert!(before.iter().all(|c| c.elapsed_ms.is_none()));
    let aged = now + Duration::from_secs(15);
    assert_eq!(e.check_status(aged)[0].target.host, "node1.example.org");
    for idx in 0..32 {
        let at = aged + Duration::from_millis(idx * 250);
        let c = e.next_check(at).unwrap();
        assert_eq!(c.target.host, format!("node{}.example.org", idx + 1));
        let active = e.check_status(at);
        assert_eq!(active[0].elapsed_ms, Some(0));
        assert!(active[0].wait_ms >= 15_000);
        e.finish_check(c, None);
    }
    assert!(e.next_check(aged + Duration::from_secs(9)).is_none());
    e.tick(now + Duration::from_secs(31));
    let stats = e.live_stats();
    assert_eq!(
        (stats.pending_checks, stats.expired_checks, stats.started),
        (0, 32, 32)
    );
    assert_eq!(stats.probe_unknown, 32);
}

#[test]
fn scheduler_tracks_slot_demand_after_workers_release_their_places() {
    use std::time::{Duration, Instant};
    let mut e = init();
    let base = Instant::now();
    let sample = |busy, total| CheckResources {
        cpu: Some((busy, total)),
        memory_kb: Some((4_000_000, 2_000_000)),
    };
    e.check_resources(base, sample(10, 100));
    fail_for_check(&mut e, 1, false);
    fail_for_check(&mut e, 2, false);
    fail_for_check(&mut e, 1, false);
    let at = Instant::now();
    let first = e.check_status(at);
    assert!(first[0].promoted);
    assert_eq!(first[0].target.host, "node1.example.org");
    assert!(e.next_check_with_workers(at, 2).is_none());
    assert_eq!(e.live_stats().started, 0);
    e.check_resources(at + Duration::from_secs(1), sample(20, 200));
    assert_eq!(e.live_stats().check_limit, 3);
    let c = e
        .next_check_with_workers(at + Duration::from_secs(1), 2)
        .unwrap();
    e.check_resources(at + Duration::from_secs(2), sample(120, 300));
    assert_eq!(e.live_stats().check_limit, 1);
    assert!(e.next_check(at + Duration::from_secs(2)).is_none());
    assert!(e.check_current(&c));
    e.end_check(c, false);
    assert_eq!(e.live_stats().probe_fail, 1);
    e.clear();
    assert_eq!(e.live_stats().pending_checks, 0);
}

#[test]
fn scheduler_fresh_signal_and_promotion_follow_upstream() {
    use std::time::Instant;
    for repeated in [false, true] {
        let mut e = init();
        fail_for_check(&mut e, 1, false);
        fail_for_check(&mut e, 2, true);
        fail_for_check(&mut e, 3, false);
        if repeated {
            fail_for_check(&mut e, 2, true);
        }
        assert_eq!(e.live_stats().pending_checks, 3);
        let job = e.next_check(Instant::now()).unwrap();
        assert_eq!(
            job.target.host,
            if repeated {
                "node2.example.org"
            } else {
                "node3.example.org"
            }
        );
    }
}

#[test]
fn scheduler_does_not_block_independent_checks_or_lose_the_new_epoch() {
    use std::time::{Duration, Instant};
    let mut e = init();
    let mut started = Instant::now();
    e.tick(started);
    for n in 1..=3 {
        fail_for_check(&mut e, n, n == 2);
    }
    started = Instant::now();
    let first = e.next_check(started).unwrap();
    assert!(e.next_check(started + Duration::from_millis(249)).is_none());
    let second = e
        .next_check(started + Duration::from_millis(250))
        .expect("Второй адрес ждёт завершения первого");
    assert!(e.next_check(started + Duration::from_millis(500)).is_none());
    assert_ne!(
        first.target.endpoint.is_ipv6(),
        second.target.endpoint.is_ipv6()
    );
    e.end_check(second, true);
    let third = e.next_check(started + Duration::from_millis(500)).unwrap();
    assert_eq!(third.target.host, "node1.example.org");
    assert_eq!(e.stats.probe_ok, 1);
    e.reset("A".into());
    fail_for_check(&mut e, 1, false);
    let current = e.next_check(Instant::now()).unwrap();
    e.end_check(third, true);
    e.end_check(first, false);
    assert!(e.check_current(&current));
    assert_eq!(e.stats.probe_ok + e.stats.probe_fail, 0);
    e.finish_check(current, None);
    assert_eq!(e.stats.probe_unknown, 1);
    assert_eq!(e.live_stats().pending_checks, 0);
    assert!(e.config.catalog.rows.is_empty());
}

#[test]
fn queued_check_follows_latest_retry_once_and_running_checks_cannot_overwrite_it() {
    use std::time::{Duration, Instant};
    let mut sink = Capture::default();
    let mut req = frame(false, true, 443, false, &hello_named("demo.example.org"));
    req[16..20].copy_from_slice(&[93, 184, 216, 34]);
    let later = Instant::now() + Duration::from_secs(6);
    for started in [false, true] {
        let mut e = init();
        e.process(&req, true, 1, &mut sink);
        e.tick(later);
        let current = started.then(|| e.next_check(later).unwrap());
        e.process(&req, true, 1, &mut sink);
        e.tick(later);
        assert_eq!(e.live_stats().pending_checks, 1);
        let job = current.unwrap_or_else(|| e.next_check(later).unwrap());
        assert_eq!(e.check_current(&job), !started);
        e.end_check(job, true);
        assert_eq!(e.stats.started, 1);
        assert_eq!(e.stats.probe_ok, u64::from(!started));
        assert!(e.next_check(later).is_none());
        e.process(&req, true, 1, &mut sink);
        assert_eq!(e.latest()[0].recipe == Recipe::Direct, !started);
    }
    let mut e = init();
    e.process(&req, true, 1, &mut sink);
    e.tick(later);
    let job = e.next_check(later).unwrap();
    e.finish_check(job, None);
    assert_eq!(
        (e.stats.probe_ok, e.stats.probe_fail, e.stats.probe_unknown),
        (0, 0, 1)
    );
    e.process(&req, true, 1, &mut sink);
    e.tick(later);
    assert!(e.next_check(later).is_none());
}

#[test]
fn repeated_failure_cannot_extend_a_pending_check_indefinitely() {
    use std::time::{Duration, Instant};
    let mut sink = Capture::default();
    let mut req = frame(false, true, 443, false, &hello_named("demo.example.org"));
    req[16..20].copy_from_slice(&[93, 184, 216, 34]);
    let mut e = init();
    let later = Instant::now() + Duration::from_secs(6);
    e.process(&req, true, 1, &mut sink);
    e.tick(later);
    e.process(&req, true, 1, &mut sink);
    e.tick(later + Duration::from_secs(20));
    assert!(e.next_check(later + Duration::from_secs(31)).is_none());
    assert_eq!(e.stats.started, 0);
}

#[test]
fn older_voice_session_cannot_replace_the_latest_confirmed_path() {
    use std::time::{Duration, Instant};
    for v6 in [true, false] {
        let mut e = init();
        let mut cap = Capture::default();
        let mut send = |e: &mut Engine, client: u16, out: bool, data: &[u8]| {
            let mut p = frame(v6, out, 51892, true, data);
            let start = (if v6 { 40 } else { 20 }) + if out { 0 } else { 2 };
            p[start..start + 2].copy_from_slice(&client.to_be_bytes());
            e.process(&p, out, 3, &mut cap);
        };
        send(&mut e, 32100, true, &discovery(false));
        send(&mut e, 32100, false, &discovery(true));
        send(&mut e, 32101, true, &discovery(false));
        e.tick(Instant::now() + Duration::from_secs(6));
        send(&mut e, 32102, true, &discovery(false));
        send(&mut e, 32102, false, &discovery(true));
        assert_eq!(e.stats.voice_retries, 1);
        for client in [32102, 32100] {
            for out in [true, false] {
                for seq in 0..3 {
                    let mut rtp = [0; 16];
                    rtp[0] = 128;
                    rtp[1] = 111;
                    rtp[3] = seq;
                    rtp[11] = if out { 9 } else { 7 };
                    send(&mut e, client, out, &rtp);
                }
            }
            assert_eq!(e.config.catalog.rows.len(), 1);
            assert_eq!(e.config.catalog.rows[0].recipe, Recipe::Direct);
            assert_eq!(e.config.catalog.experience.len(), 1);
        }
        assert_eq!(e.stats.voice, 2);
        assert_eq!(e.live_stats().voice_recent, 2);
        e.tick(Instant::now() + Duration::from_secs(121));
        assert_eq!(e.live_stats().voice_recent, 0);
    }
}

fn hello_modern(host: &str, ech: bool) -> Vec<u8> {
    let mut data = hello_named(host);
    let mut extra = vec![0, 43, 0, 3, 2, 3, 4];
    if ech {
        extra.extend_from_slice(&[0xfe, 13, 0, 11, 0, 0, 1, 0, 1, 1, 0, 0, 0, 1, 3]);
    }
    for offset in [3, 7, 140] {
        let n = u16::from_be_bytes([data[offset], data[offset + 1]]) + extra.len() as u16;
        data[offset..offset + 2].copy_from_slice(&n.to_be_bytes());
    }
    data.extend_from_slice(&extra);
    let info = r2o_core::tls::parse(&data);
    assert!(info.is_tls13);
    assert_eq!(info.ech_offer, ech);
    data
}

#[test]
fn upstream_modern_to_ech_is_a_trial_for_rtc_only() {
    for v6 in [true, false] {
        let mut e = init();
        let mut cap = Capture::default();
        let request = frame(v6, true, 443, false, &hello_modern("discord.com", false));
        e.process(&request, true, 4, &mut cap);
        e.process(&frame(v6, false, 443, false, &server()), false, 4, &mut cap);
        e.config.catalog.rows[0].recipe = Recipe::Reverse;
        for (name, iface, expected) in [
            ("api.example.com", 4, false),
            ("latency.discord.media.example.com", 4, false),
            ("latency.discord.media", 3, false),
            ("latency.discord.media", 4, true),
        ] {
            e.reset("A".into());
            let packet = frame(v6, true, 443, false, &hello_modern(name, true));
            e.process(&packet, true, iface, &mut cap);
            assert_eq!(e.stats.family_trials, u64::from(expected));
            assert_eq!(e.latest()[0].recipe == Recipe::Reverse, expected);
            assert_eq!(e.stats.cached, 0);
            assert_eq!(e.config.catalog.rows.len(), 1);
        }
        e.process(&frame(v6, false, 443, false, &server()), false, 4, &mut cap);
        assert_eq!(e.config.catalog.rows.len(), 2);
        assert_eq!(
            e.config.catalog.rows[0].target.shape,
            r2o_core::control::SHAPE_ECH_TCP
        );
        assert_eq!(
            e.config.catalog.rows[1].target.shape,
            r2o_core::control::SHAPE_MODERN
        );
    }
}

#[test]
fn sibling_ranking_respects_public_suffix_and_client_scope() {
    assert_eq!(
        registrable_domain("A.B.Example.Co.UK.").as_deref(),
        Some("example.co.uk")
    );
    assert_eq!(
        registrable_domain("www.city.kawasaki.jp").as_deref(),
        Some("city.kawasaki.jp")
    );
    for name in ["co.uk", "service.invalid", "a..com", "192.0.2.1"] {
        assert_eq!(registrable_domain(name), None);
    }
    let mut e = init();
    let mut cap = Capture::default();
    let request = frame(false, true, 443, false, &hello_named("a.example.co.uk"));
    e.process(&request, true, 4, &mut cap);
    e.process(
        &frame(false, false, 443, false, &server()),
        false,
        4,
        &mut cap,
    );
    e.config.catalog.rows[0].recipe = Recipe::Reverse;
    for (name, v6, expected) in [
        ("other.co.uk", false, false),
        ("example.other.co.uk", false, false),
        ("media.ample.co.uk", false, false),
        ("media.example.co.uk", false, true),
        ("media.example.net", false, true),
        ("media.example.co.uk", true, false),
    ] {
        e.reset("A".into());
        e.process(
            &frame(v6, true, 443, false, &hello_named(name)),
            true,
            4,
            &mut cap,
        );
        assert_eq!(e.latest()[0].recipe == Recipe::Reverse, expected, "{name}");
        assert_eq!(e.config.catalog.rows.len(), 1);
        assert_eq!(e.stats.cached, 0);
    }
}

#[test]
fn experience_survives_reload_without_promoting_other_paths() {
    let mut e = init();
    let mut sink = Capture::default();
    let request = frame(false, true, 443, false, HELLO);
    let response = frame(false, false, 443, false, &server());
    for _ in 0..3 {
        e.process(&request, true, 1, &mut sink);
        e.process(&response, false, 1, &mut sink);
    }
    assert_eq!(e.config.catalog.experience[0].successes, 3);
    let first = e.config.catalog.rows[0].clone();
    e.process(&request, true, 1, &mut sink);
    let mut alert = frame(false, false, 443, false, &[21, 3, 3, 0, 2, 2, 40]);
    alert[28..32].copy_from_slice(
        &(u32::MAX - 30)
            .wrapping_add(HELLO.len() as u32)
            .to_be_bytes(),
    );
    e.process(&alert, false, 1, &mut sink);
    let mut restored = init();
    restored.config = serde_json::from_slice(&serde_json::to_vec(&e.config).unwrap()).unwrap();
    assert!(
        restored
            .config
            .catalog
            .exact(&first.target, now())
            .is_none()
    );
    // Окончание штрафа снова разрешает пробу. Оно само по себе
    // не переподтверждает утраченную привязку.
    assert!(!restored.config.catalog.experience[0].suspended(now() + 601));
    assert_eq!(
        restored.config.catalog.exact(&first.target, now() + 601),
        None
    );
    restored.process(&request, true, 1, &mut sink);
    assert_ne!(restored.activity()[0].recipe, first.recipe);
    restored.process(&response, false, 1, &mut sink);
    assert_eq!(restored.config.catalog.experience.len(), 2);
    assert_eq!(restored.config.catalog.rows.len(), 1);
    restored.clear();
    assert!(restored.config.catalog.experience.is_empty());
    let mut legacy: Config = serde_json::from_str(r#"{"catalog":{"rows":[]}}"#).unwrap();
    legacy.catalog.prune(now());
    assert!(legacy.catalog.experience.is_empty());
}

#[test]
fn quic_flights_are_reassembled_only_on_the_original_path() {
    let data = include_bytes!("fixtures/quic_v1_initial.bin");
    let name = String::from_utf8(quic::initial_client_hello_sni(data).unwrap()).unwrap();
    let (a, b) = quic::r2o_quic_hello_split(data, &name).unwrap();
    for v6 in [true, false] {
        for (one, two) in [(&a, &b), (&b, &a)] {
            let mut e = init();
            let mut sink = Capture::default();
            let first = frame(v6, true, 443, true, one);
            let last = frame(v6, true, 443, true, two);
            e.process(&first, true, 1, &mut sink);
            e.process(&last, true, 2, &mut sink);
            assert!(e.activity().is_empty());
            e.process(&last, true, 1, &mut sink);
            assert_eq!(sink.0, [first, last.clone(), last]);
            assert_eq!(e.stats.reassembled, 1);
            assert_eq!(e.activity()[0].host, name);
            assert_eq!(e.activity()[0].recipe, Recipe::Direct);
            assert!(e.config.catalog.rows.is_empty());
        }
    }
}

#[test]
fn isolated_check_needs_fresh_client_success_and_is_cancelled_by_network_change() {
    use std::time::{Duration, Instant};
    let mut e = init();
    let mut sink = Capture::default();
    let mut req = frame(false, true, 443, false, &hello_named("demo.example.org"));
    req[16..20].copy_from_slice(&[93, 184, 216, 34]);
    e.process(&req, true, 1, &mut sink);
    let later = Instant::now() + Duration::from_secs(6);
    e.tick(later);
    let c = e.next_check(later).unwrap();
    assert!(e.next_check(later).is_none());
    assert!(e.check_current(&c));
    e.end_check(c, true);
    assert_eq!(e.stats.probe_ok, 1);
    assert!(e.config.catalog.rows.is_empty());
    assert!(e.config.catalog.experience.is_empty());
    e.process(&req, true, 1, &mut sink);
    assert_eq!(e.activity()[0].recipe, Recipe::Direct);
    assert_eq!(e.stats.cached, 0);
    let mut answer = frame(false, false, 443, false, &server());
    answer[12..16].copy_from_slice(&[93, 184, 216, 34]);
    e.process(&answer, false, 1, &mut sink);
    assert_eq!(e.config.catalog.rows[0].recipe, Recipe::Direct);
    e.reset("B".into());
    e.process(&req, true, 1, &mut sink);
    e.tick(later);
    let c = e.next_check(later).unwrap();
    e.clear();
    assert!(!e.check_current(&c));
    e.end_check(c, true);
    assert_eq!(e.stats.probe_ok, 0);
    req[16..20].copy_from_slice(&[10, 0, 0, 3]);
    e.process(&req, true, 1, &mut sink);
    e.tick(later);
    assert!(e.next_check(later).is_none());
}

#[test]
fn retries_exhaust_available_candidates_before_repeating() {
    let mut e = init();
    let mut sink = Capture::default();
    let req = frame(true, true, 443, false, HELLO);
    let mut tried = vec![];
    for _ in 0..4 {
        e.process(&req, true, 1, &mut sink);
        let recipe = e.activity()[0].recipe;
        assert!(!tried.contains(&recipe));
        tried.push(recipe);
        e.tick(std::time::Instant::now() + std::time::Duration::from_secs(6));
    }
    assert!(tried.contains(&Recipe::Direct));
    assert!(e.config.catalog.experience.is_empty());
    assert_eq!(e.stats.fallbacks, 3);
}

#[test]
fn older_socket_cannot_undo_a_confirmed_retry() {
    let mut e = init();
    let mut cap = Capture::default();
    let request = frame(false, true, 443, false, HELLO);
    let mut other = request.clone();
    other[20..22].copy_from_slice(&32101u16.to_be_bytes());
    e.process(&request, true, 1, &mut cap);
    e.process(&other, true, 1, &mut cap);
    let mut response = frame(false, false, 443, false, &server());
    response[22..24].copy_from_slice(&32101u16.to_be_bytes());
    e.process(&response, false, 1, &mut cap);
    assert_eq!(e.stats.protocol, 1);
    e.tick(std::time::Instant::now() + std::time::Duration::from_secs(6));
    assert_eq!(e.stats.timeouts, 1);
    e.process(&request, true, 1, &mut cap);
    assert_eq!(e.stats.cached, 1);
    assert_eq!(e.stats.fallbacks, 0);
}

#[test]
fn early_candidate_must_match_the_actual_hello_and_survive_watch_delay() {
    let mut e = init();
    let mut cap = Capture::default();
    let mut syn = frame(false, true, 443, false, &[]);
    syn[33] = 2;
    syn[24..28].copy_from_slice(&(u32::MAX - 31).to_be_bytes());
    let request = frame(false, true, 443, false, HELLO);
    let response = frame(false, false, 443, false, &server());
    e.process(&request, true, 1, &mut cap);
    e.process(&syn, true, 1, &mut cap);
    e.process(&response, false, 1, &mut cap);
    assert_eq!(e.stats.protocol, 1);
    syn[20..22].copy_from_slice(&32101u16.to_be_bytes());
    let mut next = request.clone();
    next[20..22].copy_from_slice(&32101u16.to_be_bytes());
    e.process(&syn, true, 1, &mut cap);
    e.process(&next, true, 1, &mut cap);
    assert_eq!(e.stats.early, 1);
    let other = frame(false, true, 443, false, &hello_named("other.example"));
    syn[20..22].copy_from_slice(&32102u16.to_be_bytes());
    let mut other = other;
    other[20..22].copy_from_slice(&32102u16.to_be_bytes());
    e.process(&syn, true, 1, &mut cap);
    e.process(&other, true, 1, &mut cap);
    assert_eq!(e.stats.early, 1);
    assert_eq!(e.stats.cached, 1);
}

#[test]
fn early_choice_uses_box_order_even_when_the_second_owner_is_first_in_memory() {
    for v6 in [false, true] {
        let mut e = init();
        let mut cap = Capture::default();
        let request = frame(v6, true, 443, false, HELLO);
        e.process(&request, true, 1, &mut cap);
        e.process(&frame(v6, false, 443, false, &server()), false, 1, &mut cap);
        let c = &mut e.config.catalog;
        let first = c.rows[0].clone();
        let mut other = first.clone();
        let mut owner = c.boxes[0].clone();
        owner.id = "box-00000002".into();
        owner.plans[0].id = "c".repeat(32);
        owner.plans[0].recipe = Recipe::Header;
        other.report.box_id = owner.id.clone();
        other.report.plan_id = owner.plans[0].id.clone();
        other.recipe = Recipe::Header;
        c.boxes.push(owner);
        c.rows.insert(0, other);
        let mut syn = frame(v6, true, 443, false, &[]);
        let offset = if v6 { 40 } else { 20 };
        syn[offset + 13] = 2;
        syn[offset + 4..offset + 8].copy_from_slice(&(u32::MAX - 31).to_be_bytes());
        e.process(&syn, true, 1, &mut cap);
        e.process(&request, true, 1, &mut cap);
        assert_eq!(e.stats.early, 1);
        let active = e.latest();
        let x = active[0].execution.as_ref().unwrap();
        assert_eq!(x.source, PlanSource::Exact);
        assert_eq!(x.picked.as_ref().unwrap().box_id, first.report.box_id);
        assert_eq!(active[0].recipe, first.recipe);
    }
}

#[test]
fn diagnostic_route_cannot_populate_client_history() {
    let mut e = init();
    let mut cap = Capture::default();
    let scope = std::sync::Arc::new(vec!["diagnostic.example".to_string()]);
    e.diagnostic_hosts = std::sync::Arc::downgrade(&scope);
    let req = frame(false, true, 443, false, &hello_named("diagnostic.example"));
    let reply = frame(false, false, 443, false, &server());
    e.process(&req, true, 1, &mut cap);
    e.process(&reply, false, 1, &mut cap);
    assert!(e.config.catalog.experience.is_empty());
    assert_eq!(cap.0, vec![req.clone(), reply.clone()]);
    drop(scope);
    e.process(&req, true, 1, &mut cap);
    e.process(&reply, false, 1, &mut cap);
    assert_eq!(e.config.catalog.experience.len(), 1);
}

#[test]
fn rtc_retry_changes_socket_without_reusing_old_replies() {
    use std::time::{Duration, Instant};
    let mut e = init();
    let mut sink = Capture::default();
    let mut request = frame(false, true, 51892, true, &discovery(false));
    e.process(&request, true, 3, &mut sink);
    e.tick(Instant::now() + Duration::from_secs(6));
    request[20..22].copy_from_slice(&32101u16.to_be_bytes());
    e.process(&request, true, 3, &mut sink);
    assert_eq!((e.stats.voice_stun, e.stats.voice_retries), (1, 1));
    let mut response = frame(false, false, 51892, true, &discovery(true));
    e.process(&response, false, 3, &mut sink);
    assert_eq!(e.stats.voice_replies, 0);
    response[22..24].copy_from_slice(&32101u16.to_be_bytes());
    e.process(&response, false, 3, &mut sink);
    assert_eq!(e.stats.voice_replies, 1);
    for out in [false, true] {
        for seq in 0..3 {
            let mut rtp = [0; 16];
            rtp[0] = 128;
            rtp[1] = 111;
            rtp[3] = seq;
            rtp[11] = if out { 9 } else { 1 };
            let mut p = frame(false, out, 51892, true, &rtp);
            let start = if out { 20 } else { 22 };
            p[start..start + 2].copy_from_slice(&32101u16.to_be_bytes());
            e.process(&p, out, 3, &mut sink);
        }
    }
    assert_eq!(e.stats.voice_stage, 3);
    assert_eq!(e.config.catalog.experience[0].average_probes, 2);
    assert_eq!(e.config.catalog.experience[0].recipe, Recipe::Direct);
    e.tick(Instant::now() + Duration::from_secs(121));
    assert_eq!(e.stats.voice_stage, 6);
    e.process(&request, true, 4, &mut sink);
    assert_eq!((e.stats.voice_stun, e.stats.voice_retries), (2, 1));
}

#[test]
fn ipv6_discovery_needs_valid_address_and_rtp_on_the_current_socket() {
    let mut e = init();
    let mut cap = Capture::default();
    let mut query = discovery(false);
    let mut reply = discovery(true);
    let addr = b"2001:db8:0:1::ab";
    reply[8..8 + addr.len()].copy_from_slice(addr);
    e.process(&frame(true, true, 50002, true, &query), true, 1, &mut cap);
    query[7] = 19;
    e.process(&frame(true, true, 50002, true, &query), true, 1, &mut cap);
    e.process(&frame(true, false, 50002, true, &reply), false, 1, &mut cap);
    assert_eq!(e.stats.voice_replies, 0);
    reply[7] = 19;
    reply[71] = b'1';
    e.process(&frame(true, false, 50002, true, &reply), false, 1, &mut cap);
    assert_eq!(e.stats.voice_replies, 0);
    reply[71] = 0;
    e.process(&frame(true, false, 50002, true, &reply), false, 1, &mut cap);
    assert_eq!(e.stats.voice_replies, 1);
    e.tick(std::time::Instant::now() + std::time::Duration::from_secs(121));
    assert_eq!(e.stats.voice_stage, 5);
    assert!(e.config.catalog.rows.is_empty());
    assert!(e.config.catalog.experience.is_empty());
}

#[test]
fn old_history_expires_during_a_long_session_without_restarting() {
    let mut e = init();
    let mut cap = Capture::default();
    e.process(&frame(false, true, 443, false, HELLO), true, 1, &mut cap);
    e.process(
        &frame(false, false, 443, false, &server()),
        false,
        1,
        &mut cap,
    );
    let revision = e.catalog_revision;
    e.config.catalog.rows[0].at = now() - 7 * 86400 - 1;
    e.config.catalog.experience[0].success_at = now() - 7 * 86400 - 1;
    e.dirty = false;
    e.tick(std::time::Instant::now());
    assert!(e.dirty && e.catalog_revision > revision);
    assert!(e.config.catalog.experience.is_empty() && e.config.catalog.rows.is_empty());
}

#[test]
fn catalog_report_keeps_observations_only_for_the_confirmed_target() {
    for v6 in [false, true] {
        for reset in [false, true] {
            let mut e = init();
            let mut sink = Capture::default();
            let request = frame(v6, true, 443, false, HELLO);
            let response = frame(v6, false, 443, false, &server());
            e.process(&request, true, 1, &mut sink);
            let expected = if reset {
                let mut rst = frame(v6, false, 443, false, &[]);
                rst[if v6 { 53 } else { 33 }] = 4;
                e.process(&rst, false, 1, &mut sink);
                BoxSignal::Rst {
                    ttl: 64,
                    tos: 0,
                    ipid: 0,
                }
            } else {
                e.tick(std::time::Instant::now() + std::time::Duration::from_secs(6));
                BoxSignal::Silent
            };
            assert!(e.config.catalog.rows.is_empty());
            for interface in [2, 1, 1] {
                e.process(&request, true, interface, &mut sink);
                e.process(&response, false, interface, &mut sink);
                let row = &e.config.catalog.rows[0];
                assert_eq!(row.report.signal, (interface == 1).then_some(expected));
            }
            assert_eq!(e.config.catalog.rows.len(), 2);
            let saved = serde_json::to_vec(&e.config.catalog).unwrap();
            let restored: Catalog = serde_json::from_slice(&saved).unwrap();
            assert_eq!(restored.rows[0].report.signal, Some(expected));
            assert_eq!(restored.rows[0].report.confirmations, 2);
            assert_eq!(restored.rows[1].report.confirmations, 1);
        }
    }
}

#[test]
fn warm_replies_keep_counting_while_the_panel_batches_refreshes() {
    for v6 in [false, true] {
        let mut e = init();
        let mut sink = Capture::default();
        for port in 32100..32132 {
            let request = tls_frame(v6, true, port, HELLO);
            let reply = tls_frame(v6, false, port, &server());
            for _ in 0..2 {
                e.process(&request, true, 1, &mut sink);
            }
            for _ in 0..2 {
                e.process(&reply, false, 1, &mut sink);
            }
        }
        assert_eq!(e.stats.protocol, 32);
        assert_eq!(e.stats.cached, 31);
        assert_eq!(e.config.catalog.rows[0].report.confirmations, 32);
        assert_eq!(e.config.catalog.experience[0].successes, 32);
        let revision = e.catalog_revision;
        assert!(revision < 32);
        e.tick(std::time::Instant::now() + std::time::Duration::from_secs(12));
        assert!(e.catalog_revision > revision);
        let saved = serde_json::to_vec(&e.config.catalog).unwrap();
        let mut restored: Catalog = serde_json::from_slice(&saved).unwrap();
        restored.prune(now());
        assert_eq!(restored.rows[0].report.confirmations, 32);
        assert_eq!(restored.experience[0].successes, 32);
        assert_eq!(restored.boxes[0].plans[0].successes, 32);
    }
}

#[test]
fn repeated_hello_and_silence_survive_reload_as_one_fingerprint() {
    for v6 in [false, true] {
        let mut e = init();
        let mut sink = Capture::default();
        let request = frame(v6, true, 443, false, HELLO);
        let response = frame(v6, false, 443, false, &server());
        for _ in 0..2 {
            e.process(&request, true, 1, &mut sink);
        }
        e.tick(std::time::Instant::now() + std::time::Duration::from_secs(6));
        e.process(&request, true, 1, &mut sink);
        e.process(&response, false, 1, &mut sink);
        let saved = serde_json::to_vec(&e.config.catalog).unwrap();
        let mut restored: Catalog = serde_json::from_slice(&saved).unwrap();
        restored.prune(now());
        assert_eq!(restored.boxes.len(), 1);
        let owner = &restored.boxes[0];
        let signals = &owner.fingerprint.signals;
        assert_eq!(
            signals.iter().map(|s| s.kind.as_str()).collect::<Vec<_>>(),
            ["silent", "repeat"]
        );
        assert!(owner.owns(&restored.rows[0]));
        assert_eq!(restored.rows[0].report.plan_id.len(), 32);
        e.config.catalog = restored;
        let previous = e.config.catalog.rows[0].recipe;
        e.process(&request, true, 1, &mut sink);
        e.tick(std::time::Instant::now() + std::time::Duration::from_secs(6));
        assert!(e.config.catalog.rows[0].report.recheck_since.is_some());
        e.process(&request, true, 1, &mut sink);
        e.process(&response, false, 1, &mut sink);
        assert_ne!(e.config.catalog.rows[0].recipe, previous);
        assert!(e.config.catalog.rows[0].report.recheck_since.is_none());
        assert_eq!(e.config.catalog.boxes.len(), 1);
        assert_eq!(e.config.catalog.boxes[0].fingerprint.signals[0].seen, 1);
        e.clear();
        assert!(e.config.catalog.boxes.is_empty());
    }
}

#[test]
fn http_retransmit_preserves_parser_deadline_and_unique_response_bytes() {
    let request = b"GET /index HTTP/1.1\r\nHost: example.org\r\n\r\n";
    let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\nabcdefghijkl";
    for v6 in [false, true] {
        let tcp = if v6 { 40 } else { 20 };
        for origin in [44u32, u32::MAX - 15] {
            let mut start = frame(v6, true, 80, false, request);
            start[tcp + 8..tcp + 12].copy_from_slice(&origin.to_be_bytes());
            let segment = |offset: usize, end: usize, fin: bool| {
                let mut p = frame(v6, false, 80, false, &reply[offset..end]);
                p[tcp + 4..tcp + 8]
                    .copy_from_slice(&origin.wrapping_add(offset as u32).to_be_bytes());
                p[tcp + 13] |= u8::from(fin);
                p
            };
            for reorder in [false, true] {
                let mut e = init();
                let mut sink = Capture::default();
                e.process(&start, true, 1, &mut sink);
                let id = e.latest()[0].id;
                let head = segment(0, 20, false);
                e.process(&head, false, 1, &mut sink);
                e.process(&start, true, 1, &mut sink);
                assert_eq!(e.latest()[0].id, id);
                assert_eq!(e.stats.retries, 1);
                e.process(&head, false, 1, &mut sink);
                let middle = segment(18, 45, false);
                let end = segment(44, reply.len(), true);
                let (one, two) = if reorder {
                    (end, middle)
                } else {
                    (middle, end)
                };
                e.process(&one, false, 1, &mut sink);
                e.process(&one, false, 1, &mut sink);
                assert_eq!(e.stats.application, 0);
                e.process(&two, false, 1, &mut sink);
                assert_eq!(e.stats.application, 1);
                assert_eq!(e.stats.ack, 1);
                assert_eq!(e.outcomes[0].id, id);
                assert_eq!(e.config.catalog.rows[0].report.confirmations, 1);
                assert_eq!(e.config.catalog.boxes[0].plans[0].successes, 1);
                assert_eq!(
                    sink.0,
                    [
                        start.clone(),
                        head.clone(),
                        start.clone(),
                        head,
                        one.clone(),
                        one,
                        two
                    ]
                );
            }
        }
    }
}

#[test]
fn http_missing_or_conflicting_bytes_cannot_become_a_volume_signal() {
    let mut e = init();
    let mut sink = Capture::default();
    let request = frame(
        false,
        true,
        80,
        false,
        b"GET /index HTTP/1.1\r\nHost: example.org\r\n\r\n",
    );
    let mut partial = b"HTTP/1.1 200 OK\r\nContent-Length: 32768\r\n\r\n".to_vec();
    partial.resize(partial.len() + 16 * 1024, 17);
    let start = frame(false, false, 80, false, &partial);
    let later = |offset: usize, byte: u8| {
        let mut p = frame(false, false, 80, false, &[byte; 2]);
        let seq = 44 + (partial.len() + offset) as u32;
        p[24..28].copy_from_slice(&seq.to_be_bytes());
        p
    };
    for mode in [0, 0, 1, 2, 3] {
        e.process(&request, true, 1, &mut sink);
        e.process(&start, false, 1, &mut sink);
        e.process(&later(4, 18), false, 1, &mut sink);
        match mode {
            0 => e.tick(std::time::Instant::now() + std::time::Duration::from_secs(6)),
            1 => e.process(&later(4, 19), false, 1, &mut sink),
            2 => e.process(&later(8192, 18), false, 1, &mut sink),
            _ => {
                for i in 1..=8 {
                    e.process(&later(4 + i * 2, 18), false, 1, &mut sink);
                }
            }
        }
        assert_eq!(e.outcomes[0].stage, "incomplete");
        assert_eq!(e.live_stats().active, 0);
        assert_eq!(e.stats.timeouts, 0);
        assert!(e.config.catalog.rows.is_empty());
    }
    let control = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\n\r\nOK";
    e.process(&request, true, 1, &mut sink);
    e.process(
        &frame(false, false, 80, false, control),
        false,
        1,
        &mut sink,
    );
    assert_eq!(e.stats.application, 1);
    assert_eq!(e.config.catalog.rows[0].report.box_id, boxes::GENERIC);
    assert!(e.config.catalog.boxes[0].fingerprint.signals.is_empty());
}

#[test]
fn volume_requires_two_matching_cuts_then_complete_control_for_same_resource() {
    for (second_path, kb, control, expected) in [
        ("a", 16, "gzip", true),
        ("a", 20, "gzip", true),
        ("b", 16, "gzip", false),
        ("a", 21, "gzip", false),
        ("a", 16, "identity", false),
    ] {
        let mut e = init();
        let mut sink = Capture::default();
        for (path, size, encoding, complete) in [
            ("a", 16, "identity", false),
            (second_path, kb, "identity", false),
            ("a", 2, control, true),
        ] {
            let req = format!(
                "GET /{path} HTTP/1.1\r\nHost: example.org\r\nAccept-Encoding: {encoding}\r\n\r\n"
            );
            e.process(
                &frame(false, true, 80, false, req.as_bytes()),
                true,
                1,
                &mut sink,
            );
            let len = if complete { size * 1024 } else { 32000 };
            let mut data = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {len}\r\nContent-Encoding: {encoding}\r\n\r\n"
            )
            .into_bytes();
            data.resize(data.len() + size * 1024, 17);
            let mut reply = frame(false, false, 80, false, &data);
            reply[33] |= 1;
            e.process(&reply, false, 1, &mut sink);
            if !complete {
                assert!(e.config.catalog.rows.is_empty());
            }
        }
        let catalog = &e.config.catalog;
        assert_eq!(catalog.rows.len(), 1);
        assert_eq!(catalog.boxes.len(), 1);
        let signals = &catalog.boxes[0].fingerprint.signals;
        assert_eq!(!signals.is_empty(), expected);
        if expected {
            assert_eq!(signals[0].kind, "rx-volume");
            assert_eq!(signals[0].volume, (16 + kb as i32) / 2);
            assert_eq!(signals[0].packets, 1);
        }
    }
}

#[test]
fn client_group_requires_a_direct_comparison_and_never_promotes_a_neighbour() {
    for confirmed in [false, true] {
        let mut e = init();
        let mut sink = Capture::default();
        let request = frame(false, true, 443, false, &hello_named("video.example.org"));
        let mut reset = frame(false, false, 443, false, &[]);
        reset[33] = 4;
        let ack = frame(false, false, 443, false, &[]);
        let response = frame(false, false, 443, false, &server());
        let mut direct = false;
        for _ in 0..5 {
            e.process(&request, true, 1, &mut sink);
            if e.latest()[0].recipe == Recipe::Direct {
                direct = true;
                if confirmed {
                    e.process(&ack, false, 1, &mut sink);
                }
            }
            e.process(&reset, false, 1, &mut sink);
            assert!(e.config.catalog.domain_state.empty());
        }
        assert!(direct);
        e.process(&request, true, 1, &mut sink);
        let chosen = e.latest()[0].recipe;
        // После четырёх штатных вариантов и первого измеренного порядка
        // проверяется обратный порядок двух разрезов того же имени.
        assert!(chosen.is_synthesized());
        assert_eq!(
            e.latest()[0].execution.as_ref().unwrap().source,
            PlanSource::Synthesized
        );
        e.process(&response, false, 1, &mut sink);
        assert!(
            chosen
                .text_for(&e.config.catalog.rows[0].target)
                .unwrap()
                .contains("order 3,2,1")
        );
        let state = &e.config.catalog.domain_state;
        assert_eq!(state.groups.len(), usize::from(confirmed));
        if !confirmed {
            continue;
        }
        assert_eq!(state.groups[0].suffix, "example.org");
        assert_eq!(state.groups[0].evidence_count, 3);
        let bytes = serde_json::to_vec(&e.config).unwrap();
        e.config = serde_json::from_slice(&bytes).unwrap();
        let other = frame(false, true, 443, false, &hello_named("files.example.org"));
        e.process(&other, true, 1, &mut sink);
        assert_eq!(e.latest()[0].recipe, chosen);
        assert_eq!(e.stats.group_trials, 1);
        assert_eq!(e.stats.group_replies, 0);
        assert_eq!(e.live_stats().domain_groups, 1);
        assert_eq!(e.live_stats().domain_observations, 1);
        assert_eq!(e.stats.cached, 0);
        assert_eq!(e.config.catalog.rows.len(), 1);
        assert_eq!(e.config.catalog.domain_state.observations.len(), 1);
        e.process(&ack, false, 1, &mut sink);
        e.process(&reset, false, 1, &mut sink);
        let state = &e.config.catalog.domain_state;
        assert_eq!(state.observations.len(), 2);
        let key = &state.groups[0].key;
        assert!(state.match_domain("files.example.org", key).is_none());
        assert!(state.match_domain("images.example.org", key).is_some());
        e.reset("A".into());
        e.process(&other, true, 1, &mut sink);
        assert_ne!(
            e.latest()[0].recipe,
            chosen,
            "исключённый план снова предложен по соседу"
        );
        e.reset("B".into());
        e.process(&other, true, 1, &mut sink);
        assert_eq!(e.latest()[0].recipe, Recipe::Middle);
        e.clear();
        assert!(e.config.catalog.domain_state.empty());
    }
}

#[test]
fn successful_direct_recheck_retires_a_reset_before_a_late_planned_response() {
    let mut e = init();
    let mut sink = Capture::default();
    let addr = [93, 184, 216, 34];
    let mut request = frame(false, true, 443, false, &hello_named("video.example.org"));
    request[16..20].copy_from_slice(&addr);
    let mut reset = frame(false, false, 443, false, &[]);
    reset[12..16].copy_from_slice(&addr);
    let ack = reset.clone();
    reset[33] = 4;
    let mut reply = frame(false, false, 443, false, &server());
    reply[12..16].copy_from_slice(&addr);
    e.process(&request, true, 1, &mut sink);
    e.process(&reply, false, 1, &mut sink);
    // В исходном каталоге для данного адреса выбран прямой путь.
    e.config.catalog.rows[0].recipe = Recipe::Direct;
    for direct in [true, false] {
        e.process(&request, true, 1, &mut sink);
        assert_eq!(e.latest()[0].recipe == Recipe::Direct, direct);
        e.process(&ack, false, 1, &mut sink);
        e.process(&reset, false, 1, &mut sink);
    }
    let job = e.next_check(std::time::Instant::now()).unwrap();
    // План успел уйти до получения результата самостоятельной проверки.
    e.process(&request, true, 1, &mut sink);
    assert_ne!(e.latest()[0].recipe, Recipe::Direct);
    e.end_check(job, true);
    e.process(&reply, false, 1, &mut sink);
    assert_eq!(e.stats.probe_ok, 1);
    assert_eq!(e.config.catalog.rows.len(), 1);
    let state = &e.config.catalog.domain_state;
    assert!(state.groups.is_empty());
    assert_eq!(state.observations.len(), 1);
    assert!(state.observations[0].plan_id.is_empty());
}

#[test]
fn own_saved_plan_is_a_trial_for_an_unrelated_name_in_the_same_scope() {
    for v6 in [false, true] {
        let mut e = init();
        let mut sink = Capture::default();
        let req = frame(v6, true, 443, false, &hello_named("one.example.org"));
        let reply = frame(v6, false, 443, false, &server());
        let next = frame(v6, true, 443, false, &hello_named("two.another.net"));
        let mut rst = frame(v6, false, 443, false, &[]);
        rst[if v6 { 53 } else { 33 }] = 4;
        // Сначала срабатывает второй вариант для одной цели.
        e.process(&req, true, 1, &mut sink);
        e.process(&rst, false, 1, &mut sink);
        e.process(&req, true, 1, &mut sink);
        assert_eq!(e.latest()[0].recipe, Recipe::Reverse);
        e.process(&reply, false, 1, &mut sink);
        let owner = e.config.catalog.rows[0].clone();
        assert_eq!(owner.report.confirmations, 1);
        for (network, iface) in [("A", 2), ("B", 1)] {
            e.reset(network.into());
            e.process(&next, true, iface, &mut sink);
            assert_eq!(e.latest()[0].recipe, Recipe::Middle);
        }
        e.reset("A".into());
        e.process(&next, true, 1, &mut sink);
        assert_eq!(e.latest()[0].recipe, Recipe::Reverse);
        assert_eq!(e.stats.cached, 0);
        assert_eq!(e.stats.family_trials, 0);
        assert_eq!(e.stats.own_trials, 1);
        let x = e.latest()[0].execution.clone().unwrap();
        assert_eq!(x.source, PlanSource::Saved);
        assert_eq!(x.picked.as_ref().unwrap().box_id, owner.report.box_id);
        assert_eq!(x.picked.as_ref().unwrap().plan_id, owner.report.plan_id);
        assert!(x.saved.is_none());
        assert_eq!(e.config.catalog.rows.len(), 1);
        e.process(&next, true, 1, &mut sink);
        assert_eq!(e.latest()[0].recipe, Recipe::Reverse);
        e.process(&rst, false, 1, &mut sink);
        e.process(&next, true, 1, &mut sink);
        assert_ne!(e.latest()[0].recipe, Recipe::Reverse);
        e.process(&reply, false, 1, &mut sink);
        assert_eq!(e.config.catalog.rows.len(), 2);
        assert_eq!(e.config.catalog.rows[1].report, owner.report);
        assert_eq!(e.config.catalog.rows[0].report.confirmations, 1);
    }
}

#[test]
fn parallel_replies_count_independent_sockets_once_even_in_reverse_order() {
    for v6 in [false, true] {
        let offset = if v6 { 40 } else { 20 };
        let mut e = init();
        let mut sink = Capture::default();
        for round in 0..3 {
            for i in 0..8u16 {
                let mut req = frame(v6, true, 443, false, HELLO);
                req[offset..offset + 2].copy_from_slice(&(32100 + i).to_be_bytes());
                e.process(&req, true, 1, &mut sink);
                e.process(&req, true, 1, &mut sink);
            }
            assert_eq!(e.activity().len(), 8);
            for i in (0..8u16).rev() {
                let mut reply = frame(v6, false, 443, false, &server());
                reply[offset + 2..offset + 4].copy_from_slice(&(32100 + i).to_be_bytes());
                e.process(&reply, false, 1, &mut sink);
                e.process(&reply, false, 1, &mut sink);
            }
            let count = (round + 1) * 8;
            assert_eq!(e.stats.protocol, u64::from(count));
            assert_eq!(e.config.catalog.rows.len(), 1);
            let b = &e.config.catalog.rows[0];
            assert_eq!(b.report.confirmations, count);
            assert_eq!(e.config.catalog.boxes[0].plans[0].successes, count);
            assert_eq!(u32::from(e.config.catalog.experience[0].successes), count);
            for r in e.outcomes.iter().take(8) {
                let x = r.execution.as_ref().unwrap();
                assert_eq!(x.network, "A");
                assert_eq!(x.interface, 1);
                assert_eq!(x.profile, b.target.profile);
                assert_eq!(
                    x.source,
                    if round == 0 {
                        PlanSource::Standard
                    } else {
                        PlanSource::Exact
                    }
                );
                let saved = x.saved.as_ref().unwrap();
                assert_eq!(saved.plan_id, b.report.plan_id);
                assert_eq!(saved.box_id, b.report.box_id);
                if round > 0 {
                    assert_eq!(x.picked.as_ref(), Some(saved));
                }
            }
        }
        let restored: Config =
            serde_json::from_slice(&serde_json::to_vec(&e.config).unwrap()).unwrap();
        assert_eq!(restored.catalog.rows[0].report.confirmations, 24);
    }
}

#[test]
fn excluded_peer_skips_both_directions_on_every_port_and_cannot_relearn() {
    for v6 in [false, true] {
        let mut e = init();
        let mut sink = Capture::default();
        let request = frame(v6, true, 443, false, HELLO);
        let response = frame(v6, false, 443, false, &server());
        e.process(&request, true, 1, &mut sink);
        assert_eq!(e.activity().len(), 1);
        let mut c = e.config.clone();
        let text = if v6 { "::2/127" } else { "0.0.0.2/31" };
        c.exclusions = Exclusions::parse(text.into()).unwrap();
        let epoch = e.network_epoch();
        e.apply_exclusions(c, 0);
        assert_ne!(e.network_epoch(), epoch);
        sink.0.clear();
        let mut packets = vec![response.clone(), request.clone(), response.clone()];
        for (port, udp) in [
            (80, false),
            (8443, false),
            (443, true),
            (53, true),
            (50000, true),
        ] {
            packets.push(frame(v6, true, port, udp, HELLO));
            packets.push(frame(v6, false, port, udp, &server()));
        }
        for (i, p) in packets.iter().enumerate() {
            e.process(p, i % 2 == 1, 1, &mut sink);
        }
        assert_eq!(sink.0, packets);
        assert_eq!(e.stats.applied, 0);
        assert!(e.activity().is_empty() && e.outcomes.is_empty());
        assert!(e.config.catalog.rows.is_empty() && e.config.catalog.experience.is_empty());
        e.clear();
        assert_eq!(e.config.exclusions.text(), text);
        let mut c = e.config.clone();
        c.exclusions = Default::default();
        e.apply_exclusions(c, 0);
        e.process(&request, true, 1, &mut sink);
        e.process(&response, false, 1, &mut sink);
        assert_eq!(e.config.catalog.rows.len(), 1);
        assert_eq!(e.config.catalog.rows[0].report.confirmations, 1);
    }
}

#[test]
fn exclusion_change_retires_pending_running_and_late_checks() {
    use std::time::Instant;
    for v6 in [false, true] {
        let mut e = init();
        e.tick(Instant::now());
        for n in 1..=3 {
            fail_for_check(&mut e, n, v6);
        }
        let check = e.next_check(Instant::now()).unwrap();
        assert_eq!(e.check_status(Instant::now()).len(), 3);
        let mut config = e.config.clone();
        let list = if v6 {
            "2606:4700::/64"
        } else {
            "93.184.216.0/24"
        };
        config.exclusions = Exclusions::parse(list.into()).unwrap();
        e.apply_exclusions(config, 0);
        assert!(e.check_status(Instant::now()).is_empty());
        assert!(!e.check_current(&check));
        e.end_check(check, true);
        fail_for_check(&mut e, 1, v6);
        assert_eq!(e.stats.probe_ok, 0);
        assert!(e.config.catalog.domain_state.empty());
        assert!(e.config.catalog.rows.is_empty());
        assert!(e.check_status(Instant::now()).is_empty());
        fail_for_check(&mut e, 2, !v6);
        assert_eq!(e.check_status(Instant::now()).len(), 1);
    }
}

fn probe_frame(v6: bool, udp: bool, out: bool, data: &[u8]) -> Vec<u8> {
    let mut packet = frame(v6, out, 443, udp, data);
    if v6 {
        let start = if out { 24 } else { 8 };
        packet[start..start + 16]
            .copy_from_slice(&[0x26, 6, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 34]);
    } else {
        let start = if out { 16 } else { 12 };
        packet[start..start + 4].copy_from_slice(&[93, 184, 216, 34]);
    }
    packet
}

#[test]
fn raw_synthesis_needs_all_four_stages_and_real_client_confirmation() {
    use std::time::Instant;
    for v6 in [false, true] {
        for missing in 0..=5 {
            let mut e = init();
            let mut sink = Capture::default();
            let request = probe_frame(v6, false, true, &hello_named("video.example.org"));
            let reply = probe_frame(v6, false, false, &server());
            e.process(&request, true, 1, &mut sink);
            e.process(&reply, false, 1, &mut sink);
            e.config.catalog.rows[0].recipe = Recipe::Direct;
            e.process(&request, true, 1, &mut sink);
            assert_eq!(e.latest()[0].recipe, Recipe::Direct);
            let mut rst = probe_frame(v6, false, false, &[]);
            rst[if v6 { 53 } else { 33 }] = 4;
            e.process(&rst, false, 1, &mut sink);
            let check = e.next_check(Instant::now()).unwrap();
            let r = check.recipe();
            assert!(r.is_synthesized());
            assert!(!e.register_http3(&check, 32100));
            let evidence = RawEvidence {
                syn_ack: missing != 1,
                sent: missing != 2,
                ack: missing != 3,
                tls: missing != 4,
                local: missing == 5,
            };
            e.complete_check(check.clone(), CheckOutcome::Raw(evidence));
            e.complete_check(check, CheckOutcome::Raw(evidence));
            assert_eq!(e.stats.raw_verified, u64::from(missing == 0));
            assert_eq!(e.stats.raw_started, 1);
            assert_eq!(e.stats.probe_ok, e.stats.raw_verified);
            assert_eq!(e.stats.raw_local, u64::from(missing == 5));
            assert!(e.config.catalog.rows.iter().all(|b| b.recipe != r));
            e.process(&request, true, 1, &mut sink);
            assert_eq!(e.latest()[0].recipe == r, missing == 0);
            if missing == 0 {
                let execution = e.latest()[0].execution.clone().unwrap();
                assert_eq!(execution.source, PlanSource::Probe);
                e.process(&reply, false, 1, &mut sink);
                assert!(e.config.catalog.rows.iter().any(|b| b.recipe == r));
                e.reset("A".into());
                e.process(&request, true, 1, &mut sink);
                assert_eq!(e.latest()[0].recipe, r);
                assert!(e.latest()[0].warm);
            }
        }
    }
}

#[test]
fn http3_result_stays_separate_from_client_and_other_socket_proofs() {
    use CheckOutcome::*;
    use std::time::{Duration, Instant};
    for v6 in [false, true] {
        for outcome in [
            Http3 {
                status: 206,
                body_bytes: 777,
            },
            Http3 {
                status: 403,
                body_bytes: 15,
            },
            H3Failed,
            H3Timeout,
            Unknown,
            Raw(Default::default()),
        ] {
            let mut e = init();
            let mut sink = Capture::default();
            let datagram = probe_frame(v6, true, true, &quic_named("quic.example.org"));
            e.process(&datagram, true, 1, &mut sink);
            assert_eq!(e.latest()[0].recipe, Recipe::QuicSplit);
            let at = Instant::now() + Duration::from_secs(6);
            e.tick(at);
            let c = e.next_check(at).unwrap();
            assert_eq!(c.target.transport, 17);
            assert!(!e.register_http3(&c, 0));
            assert!(e.register_http3(&c, 32100));
            assert!(!e.register_http3(&c, 32100));
            e.process(&datagram, true, 1, &mut sink);
            assert!(e.activity().is_empty());
            fail_for_check(&mut e, 34, v6);
            assert_eq!(e.live_stats().pending_checks, 2);
            e.unregister_http3(&c, 32100);
            e.complete_check(c.clone(), outcome);
            e.complete_check(c, outcome);
            assert_eq!(e.stats.h3_started, 1);
            assert_eq!(e.stats.protocol, 0);
            assert!(e.config.catalog.rows.is_empty());
            assert_eq!(e.stats.raw_started, 0);
            let ok = matches!(outcome, Http3 { status: 206, .. });
            assert_eq!(e.stats.probe_ok, u64::from(ok));
            assert_eq!(e.stats.h3_ok, u64::from(ok));
            match outcome {
                Http3 { status, body_bytes } => {
                    assert_eq!(e.stats.h3_completed, 1);
                    assert_eq!(e.stats.h3_last_status, Some(status));
                    assert_eq!(e.stats.h3_bytes, body_bytes);
                    assert_eq!(e.stats.h3_http_error, u64::from(!ok));
                    assert_eq!(e.stats.probe_fail, 0);
                }
                H3Timeout => assert_eq!(e.stats.h3_timeout, 1),
                H3Failed => assert_eq!(e.stats.h3_failed, 1),
                _ => assert_eq!(e.stats.h3_unknown, 1),
            }
            e.process(&datagram, true, 1, &mut sink);
            assert_eq!(e.latest()[0].recipe, Recipe::Direct);
            assert_eq!(
                e.latest()[0].execution.as_ref().unwrap().source == PlanSource::DirectCheck,
                ok
            );
        }
    }
}

#[test]
fn http3_registration_is_scoped_to_network_generation_and_filters() {
    use std::time::{Duration, Instant};
    let mut e = init();
    let mut sink = Capture::default();
    let datagram = probe_frame(false, true, true, &quic_named("quic.example.org"));
    let at = Instant::now() + Duration::from_secs(6);
    let start = |e: &mut Engine| {
        e.process(&datagram, true, 1, &mut Capture::default());
        e.tick(at);
        let c = e.next_check(at).unwrap();
        assert!(e.register_http3(&c, 32100));
        c
    };
    let old = start(&mut e);
    e.reset("A".into());
    // Даже после сброса запросы закрывающегося исполнителя не становятся клиентскими.
    e.process(&datagram, true, 1, &mut sink);
    assert!(e.activity().is_empty());
    e.unregister_http3(&old, 32100);
    let new = start(&mut e);
    e.unregister_http3(&old, 32100);
    e.complete_check(
        old,
        CheckOutcome::Http3 {
            status: 200,
            body_bytes: 33,
        },
    );
    assert!(e.check_current(&new));
    e.process(&datagram, true, 1, &mut sink);
    assert!(e.activity().is_empty());
    assert_eq!(e.stats.h3_ok, 0);
    e.config.exclusions = Exclusions::parse("quic.example.org".into()).unwrap();
    assert!(!e.check_current(&new));
    e.complete_check(
        new,
        CheckOutcome::Http3 {
            status: 200,
            body_bytes: 33,
        },
    );
    assert_eq!(e.stats.h3_ok, 0);
    for host in ["quic.example.org", "r2.googlevideo.com", "intranet.local"] {
        e.process(
            &probe_frame(false, true, true, &quic_named(host)),
            true,
            1,
            &mut sink,
        );
        e.tick(at);
        assert!(e.next_check(at).is_none());
    }
}

#[test]
fn raw_alternative_is_limited_and_only_follows_a_sent_direct_hello() {
    use std::time::{Duration, Instant};
    for local in [true, false] {
        let mut e = init();
        fail_for_check(&mut e, 34, false);
        let at = Instant::now();
        let direct = e.next_check(at).unwrap();
        assert_eq!(direct.recipe(), Recipe::Direct);
        let failure = CheckOutcome::Raw(RawEvidence {
            syn_ack: true,
            sent: true,
            ack: false,
            tls: false,
            local,
        });
        e.complete_check(direct, failure);
        let next = at + Duration::from_secs(1);
        let Some(alternative) = e.next_check(next) else {
            assert!(local);
            continue;
        };
        assert!(!local);
        assert!(alternative.recipe().is_synthesized());
        e.complete_check(alternative, failure);
        fail_for_check(&mut e, 34, false);
        assert!(e.next_check(next + Duration::from_secs(2)).is_none());
        assert_eq!(e.stats.raw_started, 2);
        assert!(e.config.catalog.rows.is_empty());
    }
}

#[test]
fn field_trace_is_opt_in_relative_and_scoped() {
    let mut e = init();
    let mut cap = Capture::default();
    let p = frame(false, true, 443, false, HELLO);
    e.process(&p, true, 5, &mut cap);
    assert!(e.field_trace().is_empty());
    e.reset("B".into());
    e.enable_field_trace();
    let mut syn = frame(false, true, 443, false, &[]);
    syn[33] = 2;
    syn[24..28].copy_from_slice(&(u32::MAX - 31).to_be_bytes());
    e.process(&syn, true, 5, &mut cap);
    assert!(e.field_trace().is_empty());
    e.process(&p, true, 5, &mut cap);
    e.process(&p, true, 5, &mut cap);
    e.process(
        &frame(false, false, 443, false, &server()),
        false,
        5,
        &mut cap,
    );
    let rows = e.field_trace();
    assert_eq!(rows.len(), 4);
    assert_eq!(rows[0][2], 2);
    assert_eq!(rows[0][7], 0);
    assert_eq!(rows[1][7], 1);
    assert_ne!(rows[2][5] & 256, 0);
    assert_eq!(rows[3][4], 0);
    assert_eq!(rows[3][7], 0);
    assert_eq!(rows[3][8], 1032);
    e.reset("C".into());
    assert!(e.field_trace().is_empty());
    let mut other = p.clone();
    let i = other.windows(11).position(|w| w == b"youtube.com").unwrap();
    other[i..i + 11].copy_from_slice(b"example.org");
    e.process(&other, true, 5, &mut cap);
    assert!(e.field_trace().is_empty());
}
