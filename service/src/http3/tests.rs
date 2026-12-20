use super::*;
use http::Response;
use quinn::crypto::rustls::QuicServerConfig;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};

const HOST: &str = "probe.example";

fn local() -> UdpSocket {
    UdpSocket::bind("127.0.0.1:0").unwrap()
}

fn server(alpn: &[u8]) -> (Endpoint, RootCertStore) {
    let cert = rcgen::generate_simple_self_signed(vec![HOST.into()]).unwrap();
    let der = CertificateDer::from(cert.serialize_der().unwrap());
    let key = PrivatePkcs8KeyDer::from(cert.serialize_private_key_der());
    let mut roots = RootCertStore::empty();
    roots.add(der.clone()).unwrap();
    let mut tls = rustls::ServerConfig::builder_with_provider(tls_provider())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der], key.into())
        .unwrap();
    tls.alpn_protocols = vec![alpn.to_vec()];
    let crypto = QuicServerConfig::try_from(tls).unwrap();
    let config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    (
        Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap(),
        roots,
    )
}

async fn loopback(response: Response<()>, body: Bytes) -> Result<Reply, Failure> {
    sequence(TIME_LIMIT, |_| Some((response.clone(), body.clone())))
        .await
        .result
}

async fn sequence(
    limit: Duration,
    mut answer: impl FnMut(u32) -> Option<(Response<()>, Bytes)>,
) -> Report {
    let (endpoint, roots) = server(b"h3");
    let socket = local();
    let source = socket.local_addr().unwrap();
    let target = endpoint.local_addr().unwrap();
    let mut calls = 0;
    let send = async {
        let conn = endpoint.accept().await.unwrap().await.unwrap();
        assert_eq!(conn.remote_address(), source);
        let hello = conn
            .handshake_data()
            .unwrap()
            .downcast::<HandshakeData>()
            .unwrap();
        assert_eq!(hello.server_name.as_deref(), Some(HOST));
        assert_eq!(hello.protocol.as_deref(), Some(&b"h3"[..]));
        let mut server =
            h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(conn.clone()))
                .await
                .unwrap();
        loop {
            let resolver = server.accept().await.unwrap().unwrap();
            let (req, mut stream) = resolver.resolve_request().await.unwrap();
            assert_eq!(stream.id().into_inner(), u64::from(calls) * 4);
            calls += 1;
            assert!(calls <= budget::MAX_REQUESTS);
            assert_eq!(req.method(), http::Method::GET);
            assert_eq!(req.uri(), "https://probe.example/");
            assert_eq!(req.headers().len(), 2);
            assert_eq!(req.headers()[header::RANGE], "bytes=0-262143");
            assert_eq!(req.headers()[header::ACCEPT_ENCODING], "identity");
            assert!(stream.recv_data().await.unwrap().is_none());
            let Some((response, body)) = answer(calls) else {
                std::future::pending::<()>().await;
                unreachable!();
            };
            let early = Response::builder().status(103).body(()).unwrap();
            stream.send_response(early).await.unwrap();
            stream.send_response(response).await.unwrap();
            if !body.is_empty() {
                stream.send_data(body).await.unwrap();
            }
            let mut trailers = http::HeaderMap::new();
            trailers.insert("x-test", "end".parse().unwrap());
            stream.send_trailers(trailers).await.unwrap();
            stream.finish().await.unwrap();
        }
    };
    let report = tokio::select! {
        biased;
        result = exchange(socket, target, HOST, roots, limit) => result,
        _ = send => unreachable!(),
    };
    assert_eq!(calls, report.requests);
    report
}

#[tokio::test]
async fn verifies_tls_and_reads_through_trailers_on_the_supplied_socket() {
    let response = Response::builder()
        .header(header::CONTENT_LENGTH, 2)
        .body(())
        .unwrap();
    assert_eq!(
        loopback(response, Bytes::from_static(b"ok")).await,
        Ok(Reply {
            status: 200,
            body_bytes: 2
        })
    );
}

#[tokio::test]
async fn reports_http_rejection_or_redirect_without_following_it() {
    for status in [302, 403, 404] {
        let response = Response::builder()
            .status(status)
            .header(header::LOCATION, "https://other.example/")
            .body(())
            .unwrap();
        assert_eq!(
            loopback(response, Bytes::new()).await,
            Ok(Reply {
                status,
                body_bytes: 0
            })
        );
    }
}

#[tokio::test]
async fn incomplete_first_response_keeps_http_status_but_no_completed_bytes() {
    let report = sequence(TIME_LIMIT, |n| {
        assert_eq!(n, 1);
        let head = Response::builder()
            .status(403)
            .header(header::CONTENT_LENGTH, 10)
            .body(())
            .unwrap();
        Some((head, Bytes::from_static(b"denied")))
    })
    .await;
    assert_eq!(report.result, Err(Failure::Protocol));
    assert_eq!(report.first_status, Some(403));
    assert_eq!(report.last_completed_status, None);
    assert_eq!((report.body_bytes, report.completed_bytes), (6, 0));
    assert_eq!((report.completed, report.requests), (0, 1));
}

#[tokio::test]
async fn short_body_cannot_confirm_an_advertised_large_response() {
    for length in [3, BODY_LIMIT + 1] {
        let response = Response::builder()
            .header(header::CONTENT_LENGTH, length)
            .body(())
            .unwrap();
        assert_eq!(
            loopback(response, Bytes::from_static(b"hi")).await,
            Err(Failure::Protocol)
        );
    }
}

#[tokio::test]
async fn complete_large_response_keeps_its_full_result_after_the_threshold() {
    let len = 128 * 1024;
    let report = sequence(TIME_LIMIT, |n| {
        assert_eq!(n, 1, "one large response was enough");
        Some((Response::new(()), Bytes::from(vec![0; len])))
    })
    .await;
    assert_eq!(
        report.result,
        Ok(Reply {
            status: 200,
            body_bytes: len as u64
        })
    );
    assert!(report.budget_passed);
    assert_eq!(report.requests, 1);
    assert_eq!(report.completed, 1);
}

#[tokio::test]
async fn body_limit_only_preserves_confirmed_progress_for_eligible_statuses() {
    let data = Bytes::from(vec![0; BODY_LIMIT as usize + 4096]);
    for status in [200, 302, 403, 503] {
        let response = Response::builder()
            .status(status)
            .header(header::CONTENT_LENGTH, data.len())
            .body(())
            .unwrap();
        let result = loopback(response, data.clone()).await;
        match (status, result) {
            (
                200 | 302,
                Err(Failure::Progress {
                    status: code,
                    body_bytes,
                }),
            ) => {
                assert_eq!(code, status);
                assert!((1..=BODY_LIMIT).contains(&body_bytes));
            }
            (403 | 503, Err(Failure::Limit)) => (),
            _ => panic!("unexpected outcome for {status}: {result:?}"),
        }
    }
}

#[tokio::test]
async fn rejects_another_name_untrusted_root_and_h2_only() {
    for (alpn, host, trust) in [
        (b"h3", "other.example", true),
        (b"h3", HOST, false),
        (b"h2", HOST, true),
    ] {
        let (endpoint, mut roots) = server(alpn);
        if !trust {
            roots = RootCertStore::empty();
        }
        let target = endpoint.local_addr().unwrap();
        let serve = async {
            let _handshake = endpoint.accept().await.unwrap().await;
            std::future::pending::<()>().await;
        };
        let result = tokio::select! {
            result = exchange(local(), target, host, roots, TIME_LIMIT) => result,
            _ = serve => unreachable!(),
        };
        assert_eq!(result.result, Err(Failure::Handshake));
        assert_eq!(result.requests, 0);
    }
}

#[tokio::test]
async fn silent_udp_endpoint_cannot_extend_the_deadline() {
    let silent = local();
    let result = exchange(
        local(),
        silent.local_addr().unwrap(),
        HOST,
        RootCertStore::empty(),
        Duration::from_millis(50),
    )
    .await;
    assert_eq!(result.result, Err(Failure::Timeout));
    assert_eq!(result.requests, 0);
}

#[tokio::test]
async fn production_entry_rejects_nonpublic_targets_and_malformed_authority() {
    for addr in [
        "127.0.0.1:443",
        "[::1]:443",
        "192.168.1.1:443",
        "203.0.113.1:443",
        "1.1.1.1:8080",
    ] {
        assert_eq!(
            probe(local(), addr.parse().unwrap(), HOST).await.result,
            Err(Failure::Local)
        );
    }
    for host in [
        "localhost",
        "1.2.3.4",
        "https://probe.example",
        "probe.example:443",
        "probe.example/path",
        "user@probe.example",
        "*.example.org",
        ".example.org",
    ] {
        assert!(matches!(request(host), Err(Failure::Local)));
    }
}

#[test]
fn ambiguous_lengths_cannot_confirm_a_complete_response() {
    let uncached = Response::builder().status(304).body(()).unwrap();
    assert_eq!(expected_length(&uncached), Err(Failure::Protocol));
    for value in ["", "+2", "2,3", "-1", "unknown"] {
        let response = Response::builder()
            .header(header::CONTENT_LENGTH, value)
            .body(())
            .unwrap();
        assert_eq!(expected_length(&response), Err(Failure::Protocol));
    }
    let repeated = Response::builder()
        .header(header::CONTENT_LENGTH, 2)
        .header(header::CONTENT_LENGTH, 2)
        .body(())
        .unwrap();
    assert_eq!(expected_length(&repeated), Err(Failure::Protocol));
}

#[tokio::test]
async fn verifies_206_against_the_requested_range_even_without_content_length() {
    let range = |value| {
        Response::builder()
            .status(206)
            .header(header::CONTENT_RANGE, value)
            .body(())
            .unwrap()
    };
    let data = Bytes::from_static(b"ok");
    assert_eq!(
        expected_length(&range("bytes 0-262143/*")),
        Ok(Some(BODY_LIMIT))
    );
    assert_eq!(
        loopback(range("bytes 0-1/2"), data.clone()).await,
        Ok(Reply {
            status: 206,
            body_bytes: 2
        })
    );
    assert_eq!(
        loopback(range("bytes 0-2/3"), data).await,
        Err(Failure::Protocol)
    );
    for raw in [
        "bytes 1-2/3",
        "bytes 0-3/2",
        "bytes 0-262144/*",
        "bytes 0-1/four",
    ] {
        assert_eq!(expected_length(&range(raw)), Err(Failure::Protocol));
    }
}

#[tokio::test]
async fn cancellation_closes_the_active_session_before_response_headers() {
    let (endpoint, roots) = server(b"h3");
    let target = endpoint.local_addr().unwrap();
    let mut client = Box::pin(exchange(local(), target, HOST, roots, TIME_LIMIT));
    let accept = async {
        let conn = endpoint.accept().await.unwrap().await.unwrap();
        let mut server =
            h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(conn.clone()))
                .await
                .unwrap();
        let resolver = server.accept().await.unwrap().unwrap();
        let (_request, stream) = resolver.resolve_request().await.unwrap();
        (conn, server, stream)
    };
    let (conn, _server, _stream) = tokio::select! {
        result = &mut client => panic!("unexpected early result: {result:?}"),
        accepted = accept => accepted,
    };
    drop(client);
    let reason = tokio::time::timeout(TIME_LIMIT, conn.closed())
        .await
        .unwrap();
    assert!(matches!(
        reason,
        quinn::ConnectionError::ApplicationClosed(_)
    ));
}

#[tokio::test]
async fn short_gets_share_one_connection_but_keep_their_own_lengths() {
    let report = sequence(TIME_LIMIT, |n| {
        let head = Response::builder()
            .header(header::CONTENT_LENGTH, n)
            .body(())
            .unwrap();
        Some((head, Bytes::from(vec![0; n as usize])))
    })
    .await;
    assert!((2..=budget::MAX_REQUESTS).contains(&report.requests));
    assert_eq!(report.completed, report.requests);
    assert!(report.budget_passed);
    assert!((50..=320).contains(&report.datagrams));
    let n = u64::from(report.completed);
    assert_eq!(report.first_status, Some(200));
    assert_eq!(
        report.result,
        Ok(Reply {
            status: 200,
            body_bytes: n
        })
    );
    assert_eq!(report.body_bytes, n * (n + 1) / 2);
    assert_eq!(report.completed_bytes, report.body_bytes);
    assert!(report.app_bytes > report.body_bytes);
}

#[tokio::test]
async fn headers_advance_the_series_without_inventing_body_bytes() {
    let report = sequence(TIME_LIMIT, |_| {
        Some((
            Response::builder().status(204).body(()).unwrap(),
            Bytes::new(),
        ))
    })
    .await;
    assert_eq!(
        report.result,
        Ok(Reply {
            status: 204,
            body_bytes: 0
        })
    );
    assert!(report.completed > 1 && report.budget_passed);
    assert!(report.app_bytes > 0);
    assert_eq!(report.body_bytes, 0);
}

#[tokio::test]
async fn rejection_on_second_stream_stops_at_once_and_preserves_first() {
    let report = sequence(TIME_LIMIT, |n| {
        let status = match n {
            1 => 200,
            2 => 451,
            _ => panic!("unexpected request after HTTP error"),
        };
        Some((
            Response::builder().status(status).body(()).unwrap(),
            Bytes::from_static(b"ab"),
        ))
    })
    .await;
    assert_eq!(report.first_status, Some(200));
    assert_eq!(
        report.result,
        Ok(Reply {
            status: 451,
            body_bytes: 2
        })
    );
    assert_eq!((report.completed, report.requests), (2, 2));
    assert_eq!(report.body_bytes, 4);
    assert_eq!(report.completed_bytes, 4);
    assert_eq!(report.last_completed_status, Some(451));
    assert!(!report.budget_passed);
}

#[tokio::test]
async fn incomplete_repeat_never_counts_as_a_second_success() {
    let report = sequence(TIME_LIMIT, |n| {
        assert!(n <= 2);
        let head = Response::builder()
            .status(if n == 1 { 200 } else { 451 })
            .header(header::CONTENT_LENGTH, n + 1)
            .body(())
            .unwrap();
        Some((head, Bytes::from_static(b"ab")))
    })
    .await;
    assert_eq!(report.first_status, Some(200));
    assert_eq!(report.result, Err(Failure::Protocol));
    assert_eq!((report.completed, report.requests), (1, 2));
    assert_eq!(report.last_completed_status, Some(200));
    assert_eq!(report.completed_bytes, 2);
    assert_eq!(report.body_bytes, 4);
    assert!(!report.budget_passed);
}

#[tokio::test]
async fn second_request_silence_uses_the_same_deadline() {
    let report = sequence(Duration::from_millis(750), |n| {
        (n == 1).then(|| (Response::new(()), Bytes::from_static(b"ok")))
    })
    .await;
    assert_eq!(report.first_status, Some(200));
    assert_eq!(report.result, Err(Failure::Timeout));
    assert_eq!((report.completed, report.requests), (1, 2));
    assert_eq!(report.completed_bytes, 2);
    assert_eq!(report.body_bytes, 2);
    assert!(!report.budget_passed);
}

#[tokio::test]
async fn retry_after_prevents_another_get() {
    let report = sequence(TIME_LIMIT, |n| {
        assert_eq!(n, 1);
        let response = Response::builder()
            .status(302)
            .header(header::RETRY_AFTER, 60)
            .body(())
            .unwrap();
        Some((response, Bytes::new()))
    })
    .await;
    assert_eq!((report.completed, report.requests), (1, 1));
    assert_eq!(
        report.result,
        Ok(Reply {
            status: 302,
            body_bytes: 0
        })
    );
    assert!(!report.budget_passed);
}
