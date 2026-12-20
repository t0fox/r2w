use super::*;
use crate::network::interruptible::Stream;
use socket2::Socket;
use std::io::{self, Read};
use std::net::TcpListener;

#[path = "../../../engine/tests/common/mod.rs"]
mod packets;

// Наблюдаемые адреса используются только как идентификаторы в записи.
// Тестовый исполнитель открывает соединение исключительно через loopback.
fn pending(n: u8) -> Arc<Mutex<Engine>> {
    struct Sink;
    impl engine::PacketIo for Sink {
        fn send(&mut self, _: &[u8]) -> io::Result<()> {
            Ok(())
        }
    }
    let mut e = Engine::default();
    e.reset("A".into());
    let mut hello = include_bytes!("../../../engine/tests/fixtures/client.bin").to_vec();
    for i in 1..=n {
        hello[151..162].copy_from_slice(format!("n{i:02}.example").as_bytes());
        let addr = [93, 184, 216, i];
        let mut req = packets::frame(false, true, 443, false, &hello);
        req[16..20].copy_from_slice(&addr);
        let mut rst = packets::frame(false, false, 443, false, &[]);
        rst[12..16].copy_from_slice(&addr);
        rst[33] = 4;
        e.process(&req, true, 1, &mut Sink);
        e.process(&rst, false, 1, &mut Sink);
    }
    assert_eq!(e.live_stats().pending_checks, usize::from(n));
    Arc::new(Mutex::new(e))
}

fn controlled(_: &Mutex<Engine>, job: &Check, stop: &Control) -> network::CheckReport {
    let success = CheckOutcome::Raw(engine::RawEvidence {
        syn_ack: true,
        sent: true,
        ack: true,
        tls: true,
        local: false,
    });
    if job.target.host == "n01.example" {
        return (success, None);
    }
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let socket = Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
    let socket = Stream::connect(
        socket,
        &server.local_addr().unwrap().into(),
        stop,
        Duration::from_secs(3),
    )
    .unwrap();
    let _peer = server.accept().unwrap();
    let mut socket = Stream::new(socket, stop, Duration::from_secs(5));
    stop.waiting.store(true, Ordering::Release);
    assert_eq!(
        socket.read(&mut [0]).unwrap_err().kind(),
        io::ErrorKind::ConnectionAborted
    );
    // Проверяем, что даже поздний положительный ответ не попадёт в новую сеть.
    (success, None)
}

fn wait_until(mut condition: impl FnMut() -> bool) {
    let start = Instant::now();
    while !condition() {
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "Задача не отреагировала на отмену"
        );
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn workers_finish_in_any_order_and_cancel_sockets_on_network_change() {
    let engine = pending(2);
    let mut workers = Workers::default();
    let at = Instant::now();
    workers.poll_with(&engine, true, at, controlled);
    assert_eq!(workers.0.len(), 2);
    wait_until(|| {
        workers.0[0].control.waiting.load(Ordering::Acquire) && workers.0[1].handle.is_finished()
    });
    workers.poll_with(&engine, true, Instant::now(), controlled);
    assert_eq!(workers.0.len(), 1);
    {
        let mut e = engine.lock().unwrap();
        assert_eq!(e.stats.probe_ok, 1);
        assert!(e.config.catalog.rows.is_empty());
        assert_eq!(e.live_stats().running_checks, 1);
        e.reset("A".into());
    }
    wait_until(|| {
        workers.poll_with(&engine, true, Instant::now(), controlled);
        workers.0.is_empty()
    });
    let e = engine.lock().unwrap();
    assert_eq!(e.live_stats().pending_checks, 0);
    assert_eq!(e.stats.probe_ok, 0);
}

#[test]
fn stopping_joins_both_workers_without_waiting_for_server_timeout() {
    let engine = pending(3);
    let mut workers = Workers::default();
    workers.poll_with(&engine, true, Instant::now(), controlled);
    wait_until(|| {
        workers
            .0
            .iter()
            .all(|w| w.control.waiting.load(Ordering::Acquire))
    });
    let at = Instant::now();
    workers.shutdown(&engine);
    eprintln!("Остановка двух проверок за {:?}", at.elapsed());
    assert!(at.elapsed() < Duration::from_secs(2));
    assert!(workers.0.is_empty());
    let e = engine.lock().unwrap();
    assert_eq!(e.live_stats().running_checks, 0);
    assert_eq!(e.stats.probe_ok + e.stats.probe_fail, 0);
}

#[test]
fn resource_readings_use_kernel_time_including_idle() {
    let reading = resources();
    let (busy, total) = reading.cpu.unwrap();
    let (total_kb, free) = reading.memory_kb.unwrap();
    assert!(busy <= total && total > 0);
    assert!(free <= total_kb && total_kb > 0);
}
