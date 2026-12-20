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
    let (endpoint, roots) = server(b"h3");
    let socket = local();
    let source = socket.local_addr().unwrap();
    let target = endpoint.local_addr().unwrap();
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
        let resolver = server.accept().await.unwrap().unwrap();
        let (req, mut stream) = resolver.resolve_request().await.unwrap();
        assert_eq!(req.method(), http::Method::GET);
        assert_eq!(req.uri(), "https://probe.example/");
        assert_eq!(req.headers().len(), 2);
        assert_eq!(req.headers()[header::RANGE], "bytes=0-262143");
        assert_eq!(req.headers()[header::ACCEPT_ENCODING], "identity");
        assert!(stream.recv_data().await.unwrap().is_none());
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
        // Не закрываем соединение до чтения трейлеров клиентом.
        conn.closed().await
    };
    tokio::select! {
        biased;
        result = exchange(socket, target, HOST, roots, TIME_LIMIT) => result,
        reason = send => panic!("unexpected close before result: {reason:?}"),
    }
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
    assert_eq!(
        loopback(Response::new(()), Bytes::from(vec![0; len])).await,
        Ok(Reply {
            status: 200,
            body_bytes: len as u64
        })
    );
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
        assert_eq!(result, Err(Failure::Handshake));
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
    assert_eq!(result, Err(Failure::Timeout));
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
            probe(local(), addr.parse().unwrap(), HOST).await,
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
