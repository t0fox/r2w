// Скопировать вместе с flows.rs в engine/tests двух сравниваемых деревьев.
// Основной цикл включает выбор и отправку в локальный приёмник без сети.
include!("flows.rs");

#[test]
fn domain_selection_timings() {
    use serde_json::json;
    use std::time::Instant;
    let mut sink = Capture::default();
    let mut e = init();
    let request = frame(false, true, 443, false, &hello_named("app.example.co.uk"));
    e.process(&request, true, 1, &mut sink);
    e.process(
        &frame(false, false, 443, false, &server()),
        false,
        1,
        &mut sink,
    );
    let sample = e.config.catalog.rows[0].clone();
    let t = &sample.target;
    assert_eq!(t.endpoint.to_string(), "0.0.0.2:443");
    assert_eq!(t.profile, 1);
    let mut cluster = 0x811c_9dc5_u32;
    for byte in [0, 0, 0, b't', b'l', b's', t.shape, t.profile] {
        cluster = (cluster ^ u32::from(byte)).wrapping_mul(0x0100_0193);
    }
    let mut original = e.config.catalog.clone();
    original.experience.clear();
    for count in [64, 683, 2048] {
        original.rows = (0..count)
            .map(|i| {
                let mut row = sample.clone();
                row.target.host = format!("node{i}.example.co.uk");
                row
            })
            .collect();
        for case in ["empty", "match", "other", "unrelated"] {
            let other_request = frame(false, true, 443, false, &hello_named("app.another.org"));
            let input_frame = if case == "unrelated" {
                &other_request
            } else {
                &request
            };
            let mut input = serde_json::to_value(&original).unwrap();
            if case != "empty" {
                let name = if case == "match" {
                    "node0.example.co.uk"
                } else {
                    "node0.other.org"
                };
                input["domain_state"] = json!({"observations": [{
                    "name": name, "plan_id": sample.report.plan_id, "scope":{
                        "network": t.network, "interface": t.interface, "backend": t.backend,
                        "port":443, "prefix":false
                    },
                    "family":4,"transport":6,"shape":t.shape,"client_profile":t.profile,
                    "cluster_id":cluster,"probe_path":"/","evidence":1,"source":3,
                    "verified_by":2,"at":sample.at,"last_success":sample.at
                }]});
            }
            e.config.catalog = serde_json::from_value(input).unwrap();
            let supports_groups = serde_json::to_value(e.live_stats())
                .unwrap()
                .get("group_trials")
                .is_some();
            let mut samples = Vec::new();
            for index in 0..1100 {
                e.reset("A".into());
                sink.0.clear();
                let start = Instant::now();
                e.process(input_frame, true, 1, &mut sink);
                let elapsed = start.elapsed().as_nanos();
                assert_eq!(e.stats.cached, 0);
                assert_eq!(e.latest()[0].recipe, sample.recipe);
                assert_eq!(e.config.catalog.rows.len(), count);
                assert_eq!(
                    e.stats.family_trials,
                    u64::from(case != "unrelated" && (case != "match" || !supports_groups))
                );
                if index >= 100 {
                    samples.push(elapsed);
                }
            }
            let stats = serde_json::to_value(e.live_stats()).unwrap();
            let groups = stats["group_trials"].as_u64().unwrap_or_default();
            assert_eq!(groups, u64::from(case == "match" && supports_groups));
            if let Some(trials) = stats["own_trials"].as_u64() {
                assert_eq!(trials, u64::from(case == "unrelated"));
            }
            samples.sort_unstable();
            println!(
                "rows={count} case={case} groups={groups} p50_ns={} p95_ns={}",
                samples[500], samples[950]
            );
        }
    }
}
