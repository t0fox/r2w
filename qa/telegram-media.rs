// Локальный стенд на основе r2o-telegram/src/cf_h2/tests.rs, 8c91218, AGPL-3.0-only.
// Каждый из трёх запросов получает свой блок. Порядок ответов HTTP/2 произвольный.
#[tokio::test]
async fn relay_media_local_roundtrip() {
    for proto in [
        ProtoTag::Abridged,
        ProtoTag::Intermediate,
        ProtoTag::PaddedIntermediate,
    ] {
        // В окно 128 КиБ помещается заголовок 24 байта и целое число блоков по 16 байт.
        const MEDIA_BLOCK: usize = 128 * 1024 - 8;
        let ready_to_send = Arc::new(tokio::sync::Barrier::new(MAX_REQUESTS));
        let cert = rcgen::generate_simple_self_signed(vec!["zone.example".into()]).unwrap();
        let der = rustls_pki_types::CertificateDer::from(cert.serialize_der().unwrap());
        let key = rustls_pki_types::PrivatePkcs8KeyDer::from(cert.serialize_private_key_der());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(der.clone()).unwrap();
        let mut server_config = rustls::ServerConfig::builder_with_provider(tls_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![der], key.into())
            .unwrap();
        server_config.alpn_protocols = vec![b"h2".to_vec()];
        let mut client_config = rustls::ClientConfig::builder_with_provider(tls_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client_config.alpn_protocols = vec![b"h2".to_vec()];
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let tls = tokio_rustls::TlsAcceptor::from(Arc::new(server_config))
                .accept(tcp)
                .await
                .unwrap();
            assert_eq!(tls.get_ref().1.server_name(), Some("zone.example"));
            let mut conn = h2::server::handshake(tls).await.unwrap();
            let mut number = 0;
            while let Some(request) = conn.accept().await {
                let (request, mut reply) = request.unwrap();
                assert_eq!(request.method(), http::Method::POST);
                assert_eq!(request.uri().path(), "/api");
                assert_eq!(request.uri().authority().unwrap(), "kws4.zone.example");
                number += 1;
                let ready_to_send = Arc::clone(&ready_to_send);
                tokio::spawn(async move {
                    let mut body = request.into_body();
                    let mut data = Vec::new();
                    while let Some(chunk) = body.data().await {
                        let chunk = chunk.unwrap();
                        body.flow_control().release_capacity(chunk.len()).unwrap();
                        data.extend_from_slice(&chunk);
                    }
                    if number == 1 {
                        let response = response_for(&data);
                        let head = http::Response::builder()
                            .header("content-length", response.len())
                            .body(())
                            .unwrap();
                        let mut stream = reply.send_response(head, false).unwrap();
                        stream.send_data(response, true).unwrap();
                    } else {
                        assert_eq!(data.len(), MEDIA_BLOCK);
                        assert!(data.iter().all(|v| *v == data[0]));
                        assert!((1..=3).contains(&data[0]));
                        let head = http::Response::builder()
                            .header("content-length", MEDIA_BLOCK)
                            .body(())
                            .unwrap();
                        let mut stream = reply.send_response(head, false).unwrap();
                        stream.reserve_capacity(MEDIA_BLOCK);
                        poll_fn(|cx| stream.poll_capacity(cx))
                            .await
                            .unwrap()
                            .unwrap();
                        assert!(
                            stream.capacity() >= MEDIA_BLOCK,
                            "окно {} меньше блока медиа {MEDIA_BLOCK}",
                            stream.capacity()
                        );
                        // Ни один запрос не отправляет DATA, пока все три не получили кредит.
                        ready_to_send.wait().await;
                        stream
                            .send_data(Bytes::from(vec![data[0] + 10; MEDIA_BLOCK]), true)
                            .unwrap();
                    }
                });
            }
        });
        let budget = Arc::new(MemoryBudget::new(16 * 1024 * 1024));
        let buffers = Some(Arc::clone(&budget));
        let permit = CONNECTIONS.try_acquire().unwrap();
        let window = reserve_media_window(&buffers).unwrap();
        let tcp = TcpStream::connect(addr).await.unwrap();
        let (client, _) = open(
            tcp,
            "kws4.zone.example",
            "zone.example",
            tokio::time::Instant::now() + SETUP_TIMEOUT,
            buffers,
            permit,
            window,
            Arc::new(client_config),
        )
        .await
        .unwrap();

        let (activity, session) = super::super::policy::relay_fixture();
        let mut route = LiveRoute::admit(&Pool::default(), 4).unwrap();
        let cipher = |i: u8| tg_ws_proxy_rs::crypto::make_cipher(&[i; 32], &[i + 1; 16]);
        let mut input = Vec::new();
        let mut output = Vec::new();
        for n in 1..=3u8 {
            input.extend(response_header(MEDIA_BLOCK, proto));
            input.extend(vec![n; MEDIA_BLOCK]);
        }
        cipher(1).apply_keystream(&mut input);
        let relay = client.relay_with_ciphers(
            (input.as_slice(), &mut output),
            (cipher(1), cipher(3)),
            proto,
            &mut route,
            &session,
        );
        tokio::time::timeout(Duration::from_secs(8), relay)
            .await
            .unwrap()
            .unwrap();
        cipher(3).apply_keystream(&mut output);
        let mut blocks = Vec::new();
        for packet in output.chunks(MEDIA_BLOCK + 4) {
            assert_eq!(packet[..4], response_header(MEDIA_BLOCK, proto));
            assert_eq!(packet[4..], vec![packet[4]; MEDIA_BLOCK]);
            blocks.push(packet[4]);
        }
        blocks.sort_unstable();
        assert_eq!(blocks, vec![11, 12, 13]);
        let stats = activity.snapshot(true);
        assert_eq!(
            (stats.active, stats.cf_h2, stats.confirmed, stats.media),
            (1, 1, 1, 1)
        );
        assert_eq!(stats.sent, 3 * MEDIA_BLOCK as u64);
        assert_eq!(stats.received, output.len() as u64);
        let runtime = stats.runtime.as_ref().unwrap();
        assert_eq!(
            (
                runtime.active_connections,
                runtime.mtproto_success,
                runtime.client_response_latency_samples
            ),
            (1, 1, 1)
        );
        assert_eq!(runtime.ttfb["dc4:cf-h2"].count, 1);
        assert!(runtime.active_sessions[0].first_response_ms.is_some());
        assert_eq!(
            runtime.active_sessions[0].bytes_from_upstreams,
            stats.received
        );
        drop(session);
        let closed = activity.snapshot(true);
        let runtime = closed.runtime.as_ref().unwrap();
        assert_eq!(
            (runtime.active_connections, runtime.mtproto_success),
            (0, 1)
        );
        assert!(runtime.active_sessions.is_empty());
        assert_eq!(
            (closed.active, closed.cf_h2, closed.confirmed, closed.media),
            (0, 0, 0, 0)
        );
        tokio::time::timeout(SETUP_TIMEOUT, async {
            while budget.used() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        server.abort();
        println!(
            "Кадрирование {:?}, отправлено {}, получено {}, подтверждений {}, после закрытия {}, память {}",
            proto,
            stats.sent,
            stats.received,
            stats.confirmed,
            closed.active,
            budget.used()
        );
    }
}
