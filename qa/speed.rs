// Для запуска скопируйте этот файл в engine/tests в каждой отдельной копии.
// Время подбора заканчивается при возврате первого пакета в приёмник.
// Время обмена включает разбор ответа TLS, запись результата и обновление каталога.
// Оба интервала измеряются без сети, ожидания сервера и включения драйвера.
include!("flows.rs");

#[test]
fn measure_client_path() {
    use std::time::Instant;
    let mut measurements: [Vec<u64>; 4] = Default::default();
    let packets = [false, true].map(|v6| {
        (
            frame(v6, true, 443, false, HELLO),
            frame(v6, false, 443, false, &server()),
        )
    });
    let mut sink = Capture::default();
    for index in 0..21_000 {
        let mut engine = init();
        let (request, response) = &packets[index % packets.len()];
        for pass in 0..2 {
            sink.0.clear();
            let start = Instant::now();
            engine.process(request, true, 5, &mut sink);
            let dispatch = start.elapsed();
            engine.process(response, false, 5, &mut sink);
            let end = start.elapsed();
            assert_eq!(sink.0.len(), 3);
            assert_eq!(engine.stats.protocol, pass as u64 + 1);
            assert_eq!(engine.stats.cached, pass as u64);
            assert_eq!(engine.config.catalog.rows.len(), 1);
            if index >= 1000 {
                measurements[2 * pass].push(dispatch.as_nanos() as u64);
                measurements[2 * pass + 1].push(end.as_nanos() as u64);
            }
        }
    }
    for (label, samples) in ["cold_dispatch", "cold_round", "warm_dispatch", "warm_round"]
        .into_iter()
        .zip(&mut measurements)
    {
        samples.sort_unstable();
        println!(
            "{label} n={} p50_ns={} p95_ns={}",
            samples.len(),
            samples[samples.len() / 2],
            samples[samples.len() * 95 / 100]
        );
    }
}
