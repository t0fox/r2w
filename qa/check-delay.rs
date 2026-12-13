// Скопируйте в engine/tests/check_delay.rs каждой сравниваемой версии.
// cargo test --release -p r2w-engine --test check_delay -- wait_for_independent_endpoint --exact --nocapture
// Оба сигнала передаются в памяти. Задержку первого ответа создаёт локальный сокет.
include!("flows.rs");

// Передаём запись только в движок с приёмником в памяти. Сокеты не открываются.
fn fail_for_delay(e: &mut Engine, n: u8, v6: bool) {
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
fn wait_for_independent_endpoint() {
    use std::{
        io::{Read, Write},
        net::{TcpListener, TcpStream},
        thread,
        time::{Duration, Instant},
    };
    let mut e = init();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut reply, _) = listener.accept().unwrap();
    let start = Instant::now();
    e.tick(start);
    fail_for_delay(&mut e, 1, false);
    let mut active = Some(e.next_check(Instant::now()).unwrap());
    assert_eq!(active.as_ref().unwrap().target.host, "node1.example.org");
    let server = thread::spawn(move || {
        thread::sleep(Duration::from_millis(1200));
        reply.write_all(&[1]).unwrap();
    });
    let worker = thread::spawn(move || {
        socket.read_exact(&mut [0]).unwrap();
    });
    thread::sleep(Duration::from_millis(40));
    let before = Instant::now();
    fail_for_delay(&mut e, 2, true);
    let elapsed = loop {
        if worker.is_finished()
            && let Some(c) = active.take()
        {
            e.finish_check(c, None);
        }
        if let Some(c) = e.next_check(Instant::now()) {
            let delay = before.elapsed();
            assert_eq!(c.target.host, "node2.example.org");
            e.finish_check(c, None);
            break delay;
        }
        assert!(start.elapsed() < Duration::from_secs(3));
        thread::sleep(Duration::from_millis(40));
    };
    server.join().unwrap();
    worker.join().unwrap();
    if let Some(c) = active {
        e.finish_check(c, None);
    }
    assert_eq!(e.stats.probe_unknown, 2);
    eprintln!("delay_us={}", elapsed.as_micros());
}
