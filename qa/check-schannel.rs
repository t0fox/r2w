// Для запуска добавьте этот фрагмент в service/src/checks/tests.rs отдельной копии.
// Доверие к разовому сертификату получает только тестовый клиент.
#[test]
fn local_schannel_followup() {
    use std::io::Write;
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let der = cert.serialize_der().unwrap();
    let root = native_tls::Certificate::from_der(&der).unwrap();
    let connector = native_tls::TlsConnector::builder()
        .add_root_certificate(root)
        .build()
        .unwrap();
    let key = rustls_pki_types::PrivatePkcs8KeyDer::from(cert.serialize_private_key_der());
    // Для локального сервера берём тот же поставщик ring, что и у HTTP/2 в службе.
    #[allow(deprecated)]
    let server = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der.into()], key.into())
        .unwrap(),
    );
    for addr in ["127.0.0.1:0", "[::1]:0"] {
        for name in ["localhost", "another.invalid", "отмена"] {
            let stop = Arc::new(Control::default());
            let listener = TcpListener::bind(addr).unwrap();
            let dst = listener.local_addr().unwrap();
            let peer = server.clone();
            let cancel = stop.clone();
            let handle = thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                if name == "отмена" {
                    let mut record = [0; 5];
                    stream.read_exact(&mut record).unwrap();
                    assert_eq!(record[0], 22);
                    thread::sleep(Duration::from_millis(100));
                    cancel.cancel();
                    let _ = stream.read_to_end(&mut Vec::new());
                } else {
                    let mut conn = rustls::ServerConnection::new(peer).unwrap();
                    let mut remote = rustls::Stream::new(&mut conn, &mut stream);
                    if name == "localhost" {
                        remote.write_all(b"ok").unwrap();
                        remote.flush().unwrap();
                    } else {
                        let _ = remote.read(&mut [0]);
                    }
                }
            });
            let duration = Duration::from_secs(3);
            let socket = Socket::new(
                socket2::Domain::for_address(dst),
                socket2::Type::STREAM,
                None,
            )
            .unwrap();
            let s = Stream::connect(socket, &dst.into(), &stop, duration).unwrap();
            let start = Instant::now();
            let result = connector.connect(
                if name == "отмена" {
                    "localhost"
                } else {
                    name
                },
                Stream::new(s, &stop, duration),
            );
            match name {
                "localhost" => {
                    let mut stream = result.unwrap();
                    let mut message = [0; 2];
                    stream.read_exact(&mut message).unwrap();
                    assert_eq!(&message, b"ok");
                }
                "отмена" => {
                    assert!(
                        result.is_err()
                            && stop.stopped()
                            && start.elapsed() < Duration::from_secs(2)
                    );
                }
                _ => assert!(result.is_err() && !stop.stopped()),
            }
            eprintln!("Schannel {addr} {name} {:?}", start.elapsed());

            handle.join().unwrap();
        }
    }
}
