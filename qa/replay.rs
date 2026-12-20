// Передаём данные адаптеру Windows в памяти и сравниваем принятые решения.
// Образцы и приёмник Capture совпадают с используемыми в Windows.
include!("flows.rs");

#[test]
fn parity_video_tls_cold_warm_and_reloaded_catalog() {
    for v6 in [false, true] {
        let mut engine = init();
        let mut sink = Capture::default();
        let mut reset = frame(v6, false, 443, false, &[]);
        reset[if v6 { 53 } else { 33 }] = 4;
        let reply = frame(v6, false, 443, false, &server());
        let first = frame(
            v6,
            true,
            443,
            false,
            &hello_modern("rr1---sn-abc.c.youtube.com", false),
        );
        let next = frame(
            v6,
            true,
            443,
            false,
            &hello_modern("r2---sn-abc.googlevideo.com", false),
        );
        engine.process(&first, true, 1, &mut sink);
        assert_eq!(engine.latest()[0].recipe, Recipe::Middle);
        engine.process(&reset, false, 1, &mut sink);
        engine.process(&first, true, 1, &mut sink);
        assert_eq!(engine.latest()[0].recipe, Recipe::Reverse);
        engine.process(&reply, false, 1, &mut sink);
        assert_eq!(engine.config.catalog.rows.len(), 1);
        let before = serde_json::to_vec(&engine.config).unwrap();
        for reload in [false, true] {
            if reload {
                engine.config = serde_json::from_slice(&before).unwrap();
                engine.config.catalog.prune(now());
            }
            engine.reset("A".into());
            engine.process(&next, true, 1, &mut sink);
            let trial = engine.latest().pop().unwrap();
            assert_eq!(trial.recipe, Recipe::Reverse);
            assert_eq!(trial.execution.unwrap().source, PlanSource::Sibling);
            assert!(!trial.warm);
            engine.process(&frame(v6, false, 443, false, &[]), false, 1, &mut sink);
            assert_eq!(engine.stats.ack, 1);
            assert_eq!(engine.config.catalog.rows.len(), 1);
            engine.process(&reply, false, 1, &mut sink);
            assert_eq!(engine.config.catalog.rows.len(), 2);
            assert_eq!(engine.stats.application, 0);
            engine.process(&next, true, 1, &mut sink);
            assert_eq!(
                engine.latest()[0].execution.as_ref().unwrap().source,
                PlanSource::Exact
            );
            assert_eq!(engine.stats.cached, 1);
        }
    }
}

#[test]
fn parity_signaling() {
    use r2o_core::tls;
    let mut cases = 0;
    for port in (1..=u16::MAX)
        .filter(|p| tls::is_discord_rtc_websocket_port(*p) || [2047, 2054, 4443, 8444].contains(p))
    {
        for host in [
            "ams1.discord.media",
            "AMS1.DISCORD.MEDIA",
            "discord.media",
            "notdiscord.media",
            "ams1.discord.media.example",
            "example.org",
        ] {
            let client = hello_named(host);
            let name = &client[tls::complete_sni(&client).unwrap()];
            let rtc = tls::is_discord_rtc_websocket(name, port);
            for v6 in [false, true] {
                let mut e = init();
                let mut sink = Capture::default();
                let packet = frame(v6, true, port, false, &client);
                e.process(&packet, true, 1, &mut sink);
                assert_eq!(e.stats.rtc_hello == 1, rtc, "{host}:{port}");
                assert_eq!(
                    !e.activity().is_empty(),
                    port == 443 || rtc,
                    "{host}:{port}"
                );
                if !rtc && port != 443 {
                    assert_eq!(sink.0, [packet]);
                }
                assert!(e.config.catalog.rows.is_empty());
                cases += 1;
            }
        }
    }
    println!("TLS signaling decisions: {cases}");
}

#[test]
fn parity_voice_requests() {
    use r2o_core::stun;
    let mut cases = 0;
    let request = discovery(false);
    let mut bodies = vec![
        request.to_vec(),
        discovery(true).to_vec(),
        stun::binding_request([7; 12]).to_vec(),
        request[..73].to_vec(),
        vec![0; 74],
    ];
    for pos in 0..request.len() {
        let mut changed = request;
        changed[pos] ^= 1;
        bodies.push(changed.to_vec());
    }
    for port in [443, 49999, 50000, 50099, 50100, 65535] {
        for body in &bodies {
            let voice = stun::is_discord_voice_request(body, port);
            for v6 in [false, true] {
                let mut e = init();
                let mut sink = Capture::default();
                let packet = frame(v6, true, port, true, body);
                e.process(&packet, true, 1, &mut sink);
                assert_eq!(e.stats.voice_requests == 1, voice, "UDP {port}, {body:?}");
                assert_eq!(sink.0.last(), Some(&packet));
                assert!(e.config.catalog.rows.is_empty());
                cases += 1;
            }
        }
    }
    println!("UDP classification decisions: {cases}");
}

#[test]
fn parity_http_completion() {
    use r2o_core::http_response::HttpResponseParser;
    let mut cases = 0;
    for response in [
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
        "HTTP/1.1 204 No Content\r\n\r\n",
        "HTTP/1.1 302 Found\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 22\r\n\r\nshort",
    ] {
        for end in 1..=response.len() {
            let data = &response.as_bytes()[..end];
            let mut r = HttpResponseParser::new(false);
            r.feed(data, false);
            let complete = r.is_complete() && !r.is_invalid() && (200..400).contains(&r.status());
            for v6 in [false, true] {
                let mut e = init();
                let mut sink = Capture::default();
                let req = b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n";
                e.process(&frame(v6, true, 80, false, req), true, 1, &mut sink);
                e.process(&frame(v6, false, 80, false, data), false, 1, &mut sink);
                assert_eq!(e.stats.application == 1, complete, "{data:?}");
                assert_eq!(!e.config.catalog.rows.is_empty(), complete);
                cases += 1;
            }
        }
    }
    println!("HTTP completion decisions: {cases}");
}

#[test]
fn parity_http_retransmit_and_order() {
    use r2o_core::http_response::HttpResponseParser;
    let mut cases = 0;
    for text in [
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
        "HTTP/1.1 204 No Content\r\n\r\n",
        "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\nshort",
        "HTTP/1.0 200 OK\r\n\r\nhello",
    ] {
        let data = text.as_bytes();
        let mut reference = HttpResponseParser::new(false);
        reference.feed(data, true);
        let success = reference.is_complete()
            && !reference.is_invalid()
            && (200..400).contains(&reference.status());
        for split in 1..data.len() {
            for v6 in [false, true] {
                let offset = if v6 { 40 } else { 20 };
                let req = frame(
                    v6,
                    true,
                    80,
                    false,
                    b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n",
                );
                let left = frame(v6, false, 80, false, &data[..split]);
                let mut right = frame(v6, false, 80, false, &data[split..]);
                right[offset + 4..offset + 8].copy_from_slice(&(44 + split as u32).to_be_bytes());
                right[offset + 13] |= 1;
                for (first, last) in [(&left, &right), (&right, &left)] {
                    let mut e = init();
                    let mut sink = Capture::default();
                    e.process(&req, true, 1, &mut sink);
                    e.process(first, false, 1, &mut sink);
                    e.process(&req, true, 1, &mut sink);
                    e.process(first, false, 1, &mut sink);
                    e.process(last, false, 1, &mut sink);
                    assert_eq!(e.stats.application, u64::from(success), "{split} {text}");
                    assert_eq!(e.config.catalog.rows.len(), usize::from(success));
                    assert_eq!(e.stats.ack, 1);
                    assert_eq!(e.live_stats().active, 0);
                    assert_eq!(e.stats.retries, 1);
                    assert_eq!(sink.0.len(), 5);
                    cases += 1;
                }
            }
        }
    }
    println!("HTTP с повтором запроса и перестановкой сегментов: {cases}");
}

#[test]
fn parity_meta_products() {
    use r2o_core::meta;
    let mut cases = 0;
    for name in [
        "www.facebook.com",
        "edge-chat.facebook.com",
        "cdninstagram.com",
        "web.whatsapp.com",
        "messenger.com",
        "threads.net",
        "oculus.xx.fbcdn.net",
        "www.meta.com",
        "cdn.fbcdn.net",
        "facebook.com.example",
        "notinstagram.com",
    ] {
        let product = meta::product(name);
        for v6 in [false, true] {
            for disabled in 0..=meta::PRODUCTS.len() {
                let mut e = init();
                let mut sink = Capture::default();
                e.meta_config(Command::MetaOn);
                if disabled < meta::PRODUCTS.len() {
                    e.meta_config(Command::MetaProduct(disabled as u8, false));
                }
                let hello = hello_named(&name.to_ascii_uppercase());
                e.process(&frame(v6, true, 443, false, &hello), true, 1, &mut sink);
                let actual = e.protection();
                assert_eq!(actual.len(), meta::PRODUCTS.len());
                for (i, &id) in meta::PRODUCTS.iter().enumerate() {
                    assert_eq!(
                        actual[i].seen,
                        usize::from(Some(id) == product && i != disabled),
                        "{name} {id}"
                    );
                }
                cases += 1;
            }
        }
    }
    println!("Meta product decisions: {cases}");
}

#[test]
fn parity_quic_initial() {
    let mut cases = 0;
    for initial in [
        include_bytes!("fixtures/quic_v1_initial.bin").as_slice(),
        include_bytes!("fixtures/quic_v2_initial.bin").as_slice(),
        include_bytes!("fixtures/quic_v1_initial_no_sni.bin").as_slice(),
    ] {
        let expected = quic::initial_client_hello_sni(initial);
        for v6 in [false, true] {
            let mut e = init();
            let mut sink = Capture::default();
            let frame = frame(v6, true, 443, true, initial);
            e.process(&frame, true, 1, &mut sink);
            assert_eq!(sink.0.len(), 1);
            let sent = &sink.0[0];
            let payload = PacketView::parse(sent)
                .unwrap()
                .udp_payload_range(sent)
                .unwrap();
            assert_eq!(quic::initial_client_hello_sni(&sent[payload]), expected);
            let rows = e.activity();
            if let Some(name) = expected.as_ref() {
                assert_eq!(rows.len(), 1);
                assert_eq!(rows[0].host.as_bytes(), name.as_slice());
            } else {
                assert_eq!(sent, &frame);
                assert!(rows.is_empty());
            }
            assert!(e.config.catalog.rows.is_empty());
            cases += 1;
        }
    }
    println!("QUIC Initial decisions: {cases}");
}

// Сценарий voice_flow_reply_check_is_scoped_to_the_same_client_port из
// r2o-controller a663b28. Оба потока используют один сервер и одинаковый SSRC.
#[test]
fn parity_voice_reply_matches_the_local_port() {
    for v6 in [false, true] {
        let mut engine = init();
        let mut sink = Capture::default();
        let packet = |port: u16, out: bool, payload: &[u8]| {
            let mut p = frame(v6, out, 50004, true, payload);
            let off = PacketView::parse(&p).unwrap().l4_offset + if out { 0 } else { 2 };
            p[off..off + 2].copy_from_slice(&port.to_be_bytes());
            p
        };
        for port in [51000, 51001] {
            engine.process(&packet(port, true, &discovery(false)), true, 1, &mut sink);
        }
        assert_eq!(
            (engine.stats.voice_requests, engine.stats.voice_stun),
            (2, 2)
        );
        engine.process(&packet(51000, false, &discovery(true)), false, 1, &mut sink);
        assert_eq!(engine.stats.voice_replies, 1);
        assert_eq!(engine.stats.voice_stage, 1);
        for out in [false, true] {
            for seq in 1..=3 {
                let mut rtp = [0; 16];
                rtp[0] = 128;
                rtp[1] = 111;
                rtp[3] = seq;
                rtp[11] = 9;
                engine.process(&packet(51001, out, &rtp), out, 1, &mut sink);
            }
        }
        assert_eq!(engine.stats.voice, 0);
        assert!(engine.config.catalog.rows.is_empty());
        engine.process(&packet(51001, false, &discovery(true)), false, 1, &mut sink);
        assert_eq!(
            (engine.stats.voice_replies, engine.stats.voice_stage),
            (2, 2)
        );
    }
}
