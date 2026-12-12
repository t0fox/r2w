// Скопировать в engine/tests/catalog_speed.rs в двух сравниваемых деревьях.
// Замер включает определение доменной группы и выбор кандидата для нового адреса.
include!("flows.rs");

#[test]
fn populated_catalog_dispatch() {
    use std::time::Instant;
    let mut sink = Capture::default();
    let mut e = init();
    let payload = hello_named("app.example.co.uk");
    let request = frame(false, true, 443, false, &payload);
    e.process(&request, true, 1, &mut sink);
    e.process(&frame(false, false, 443, false, &server()), false, 1, &mut sink);
    let sample = e.config.catalog.rows[0].clone();
    for (count, shared) in [(64, false), (64, true), (512, false), (512, true), (683, true), (2048, true)] {
        e.config.catalog.experience.clear();
        e.config.catalog.rows = (0..count).map(|i| {
            let mut row = sample.clone();
            row.target.host = if shared { format!("group-{i}.example.co.uk") } else { format!("group-{i}.other.org") };
            row
        }).collect();
        let mut times = Vec::new();
        for n in 0..1100 {
            e.reset("A".into());
            sink.0.clear();
            let start = Instant::now();
            e.process(&request, true, 1, &mut sink);
            let ns = start.elapsed().as_nanos();
            assert_eq!(e.stats.cached,0);
            assert_eq!(e.live_stats().active,1);
            if n >= 100 { times.push(ns); }
        }
        times.sort_unstable();
        println!("rows={count} shared={shared} p50_ns={} p95_ns={}",times[500],times[950]);
    }
}
