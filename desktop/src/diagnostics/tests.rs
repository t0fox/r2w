use super::*;

#[test]
fn export_keeps_measurements_without_hosts_or_queued_targets() {
    let mut snapshot = Snapshot::default();
    snapshot.geneva = Some("hidden-rule.example.org hidden-strategy".into());
    snapshot.geneva_error = "hidden-parse-error".into();
    snapshot.telegram_proxy =
        engine::ProxyDomains::parse("own", "hidden-proxy.example.org").unwrap();
    snapshot.telegram_workers = engine::Workers::parse("hidden-worker.example.org").unwrap();
    snapshot
        .domain_state
        .observations
        .push(engine::domain_state::DomainObservation {
            name: "hidden-group.example.org".into(),
            ..Default::default()
        });
    snapshot.path_checks.push(engine::CheckStatus {
        target: engine::Target {
            network: "hidden-network".into(),
            interface: 17,
            backend: 1,
            endpoint: "192.0.2.7:443".parse().unwrap(),
            host: "hidden-check.example.org".into(),
            transport: 6,
            shape: 1,
            profile: 1,
            prefix: false,
        },
        wait_ms: 10,
        elapsed_ms: None,
        cancelled: false,
        promoted: false,
    });
    snapshot.telegram_activity.last_dial_error = "hidden-connection".into();
    snapshot.telegram_activity.runtime = Some(engine::TelegramRuntime {
        accepted_connections: 9,
        client_response_latency_p50_us: 321000,
        active_sessions: vec![engine::TelegramSession {
            upstream_host: "hidden-server.example.org".into(),
            edge_ip: Some("2001:db8::17".parse().unwrap()),
            ..Default::default()
        }],
        recent_sessions: vec![engine::TelegramSession {
            upstream_host: "hidden-recent.example.org".into(),
            ..Default::default()
        }],
        ..Default::default()
    });
    let json = serde_json::to_string(&sanitized(&snapshot, true)).unwrap();
    for token in ["hidden-", "192.0.2.7", "2001:db8"] {
        assert!(!json.contains(token));
    }
    let decoded: Snapshot = serde_json::from_str(&json).unwrap();
    assert!(decoded.geneva.is_none() && decoded.geneva_error.is_empty());
    assert_eq!(decoded.path_checks[0].wait_ms, 10);
    assert_eq!(
        decoded.path_checks[0].target.endpoint.to_string(),
        "0.0.0.0:443"
    );
    let r = decoded.telegram_activity.runtime.unwrap();
    assert_eq!(
        (r.accepted_connections, r.client_response_latency_p50_us),
        (9, 321000)
    );
    assert!(r.active_sessions.is_empty() && r.recent_sessions.is_empty());
}

fn binding(at: u64) -> engine::Binding {
    engine::Binding {
        target: Target {
            network: "hidden-net".into(),
            endpoint: "[2001:db8::17%369]:443".parse().unwrap(),
            interface: 17,
            backend: 1,
            host: "hidden-target".into(),
            transport: 6,
            shape: 1,
            profile: 1,
            prefix: false,
        },
        recipe: engine::Recipe::Direct,
        evidence: engine::Evidence::Protocol,
        report: engine::BindingReport {
            box_id: "box-0123abcd".into(),
            plan_id: "f".repeat(32),
            ..Default::default()
        },
        at,
        ms: 14,
    }
}

#[test]
fn anonymized_connections_retain_only_exact_correlations_and_refresh_together() {
    let t = binding(1).target;
    let row = Observation {
        execution: Some(engine::Execution {
            network: t.network.clone(),
            interface: t.interface,
            profile: t.profile,
            backend: t.backend,
            prefix: t.prefix,
            source: engine::PlanSource::FirstSyn,
            picked: None,
            saved: None,
        }),
        id: 11,
        at: 1,
        attempt: 1,
        ms: 5001,
        warm: false,
        acked: false,
        host: t.host.clone(),
        endpoint: t.endpoint,
        transport: t.transport,
        shape: t.shape,
        recipe: engine::Recipe::Direct,
        stage: "timeout".into(),
    };
    let mut second = row.clone();
    second.id += 1;
    second.acked = true;
    let mut snapshot = Snapshot {
        version: engine::VERSION.into(),
        activity: vec![Observation {
            id: 13,
            stage: "pending".into(),
            ..row.clone()
        }],
        outcomes: vec![second.clone(), row.clone()],
        path_checks: vec![engine::CheckStatus {
            target: t,
            wait_ms: 10,
            elapsed_ms: None,
            cancelled: false,
            promoted: true,
        }],
        ..Default::default()
    };
    let mut other = second.clone();
    other.execution.as_mut().unwrap().profile = 2;
    snapshot.outcomes.extend([
        other.clone(),
        other,
        Observation {
            host: "hidden-different".into(),
            ..row.clone()
        },
        Observation {
            endpoint: "[2001:db8::19]:443".parse().unwrap(),
            ..row.clone()
        },
        Observation {
            execution: None,
            ..row.clone()
        },
        Observation {
            transport: 17,
            ..row.clone()
        },
        Observation {
            stage: "incomplete".into(),
            ..row.clone()
        },
        Observation {
            stage: "http_error".into(),
            ..row.clone()
        },
        Observation {
            stage: "reset".into(),
            ..row.clone()
        },
        Observation {
            stage: "alert".into(),
            ..row.clone()
        },
    ]);
    let mut report = Report::capture(&snapshot, 111, true, &VecDeque::new(), None);
    let data = report.encode().unwrap();
    let text = std::str::from_utf8(&data).unwrap();
    assert!(!text.contains("hidden-") && !text.contains("2001:db8") && !text.contains("%369"));
    let json: serde_json::Value = serde_json::from_slice(&data).unwrap();
    let values = &json["connections"];
    assert_eq!(json["versions_match"], true);
    assert_eq!(values["activity"], serde_json::json!([1]));
    assert_eq!(values["path_checks"], serde_json::json!([1]));
    assert_eq!(
        values["outcomes"],
        serde_json::json!([1, 1, 2, 2, 3, 4, null, 5, 1, 1, 1, 1])
    );
    assert_eq!(values["repeated_tcp_timeout_targets"], 1);
    assert_eq!(values["tcp_timeouts_after_ack"], 3);
    assert_eq!(values["tcp_timeouts_without_ack"], 4);
    for key in ["tcp_incomplete", "http_errors", "tcp_resets", "tcp_alerts"] {
        assert_eq!(values[key], 1);
    }
    let (tx, rx) = mpsc::channel();
    tx.send(Snapshot {
        version: "9999.1.1".into(),
        ..Default::default()
    })
    .unwrap();
    report.refresh(Instant::now() + WAIT, rx);
    assert_eq!(report.versions_match, Some(false));
    assert_eq!(
        serde_json::to_value(&report.connections).unwrap()["outcomes"],
        serde_json::json!([])
    );
    assert_eq!(report.connections.repeated_tcp_timeout_targets, 0);
    assert_eq!(versions_match(""), None);
}

#[test]
fn probe_queue_and_counters_follow_the_refreshed_snapshot_without_identifying_targets() {
    let mut s = Snapshot::default();
    for (transport, elapsed_ms, cancelled) in [
        (6, Some(127), false),
        (17, None, false),
        (17, Some(22), true),
    ] {
        let mut target = binding(1).target;
        target.transport = transport;
        target.shape = if transport == 17 { 3 } else { 1 };
        s.path_checks.push(engine::CheckStatus {
            target,
            wait_ms: 50,
            elapsed_ms,
            cancelled,
            promoted: elapsed_ms.is_none(),
        });
    }
    let m = &mut s.stats;
    m.raw_started = 12;
    m.raw_sent = 10;
    m.raw_ack = 9;
    m.raw_tls = 5;
    m.raw_verified = 4;
    m.syn_started = 41;
    m.syn_checked = 37;
    m.syn_applied = 19;
    m.syn_verified = 12;
    m.syn_expired = 4;
    m.syn_deferred = 3;
    m.geneva_applied = 9;
    m.geneva_skipped = 4;
    m.geneva_replies = 5;
    m.synthesized = 27;
    m.h3_started = 13;
    m.h3_completed = 4;
    m.h3_ok = 3;
    m.h3_http_error = 1;
    m.h3_last_status = Some(403);
    m.h3_bytes = 32768;
    m.h3_progress = 2;
    m.h3_progress_status = Some(206);
    m.h3_partial_bytes = 81000;
    m.h3_unknown = 6;
    m.h3_dns = 1;
    m.h3_limit = 2;
    m.h3_local = 3;
    m.h3_series = 2;
    m.h3_first_status = Some(200);
    m.h3_requests = 17;
    m.h3_responses = 8;
    m.h3_datagrams = 618;
    m.h3_series_bytes = 145000;
    m.h3_app_bytes = 148976;
    m.h3_budget_passed = 3;
    let mut report = Report::capture(&Snapshot::default(), 0, false, &VecDeque::new(), None);
    let (tx, rx) = mpsc::channel();
    tx.send(s).unwrap();
    report.refresh(Instant::now() + WAIT, rx);
    let bytes = report.encode().unwrap();
    for token in ["hidden-", "%369", "2001:db8"] {
        assert!(!std::str::from_utf8(&bytes).unwrap().contains(token));
    }
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        json["probe_queue"],
        serde_json::json!({
            "raw_tls":{"waiting":0,"running":1,"cancelled":0},
            "http3":{"waiting":1,"running":0,"cancelled":1}
        })
    );
    let decoded: Snapshot = serde_json::from_slice(&bytes).unwrap();
    let m = decoded.stats;
    assert_eq!(
        (m.raw_sent, m.raw_ack, m.raw_tls, m.raw_verified),
        (10, 9, 5, 4)
    );
    assert_eq!(
        (
            m.syn_started,
            m.syn_checked,
            m.syn_applied,
            m.syn_verified,
            m.syn_expired,
            m.syn_deferred
        ),
        (41, 37, 19, 12, 4, 3)
    );
    assert_eq!(
        (m.geneva_applied, m.geneva_skipped, m.geneva_replies),
        (9, 4, 5)
    );
    assert_eq!(
        (m.h3_series, m.h3_requests, m.h3_responses, m.h3_datagrams),
        (2, 17, 8, 618)
    );
    assert_eq!(
        (m.h3_series_bytes, m.h3_app_bytes, m.h3_budget_passed),
        (145000, 148976, 3)
    );
    assert_eq!((m.synthesized, m.h3_ok, m.h3_http_error), (27, 3, 1));
    assert_eq!((m.h3_last_status, m.h3_bytes), (Some(403), 32768));
    assert_eq!(m.h3_first_status, Some(200));
    assert_eq!(
        (m.h3_progress, m.h3_progress_status, m.h3_partial_bytes),
        (2, Some(206), 81000)
    );
    assert_eq!(
        (m.h3_unknown, m.h3_dns, m.h3_limit, m.h3_local),
        (6, 1, 2, 3)
    );
    let queued = &decoded.path_checks[1];
    assert_eq!(queued.target.transport, 17);
    assert!(queued.target.host.is_empty() && queued.promoted);
}

#[test]
fn separate_ack_from_application_and_keep_only_typed_data() {
    let mut s = Snapshot {
        version: "0.1.45".into(),
        network: "hidden-network".into(),
        error: "hidden-path".into(),
        log: vec!["hidden-log".into()],
        catalog: vec![binding(10)],
        ..Default::default()
    };
    s.stats.client_tls.last = Some("hidden-note".into());
    s.telegram_activity.runtime = Some(engine::TelegramRuntime {
        last_success_route: "hidden-route".into(),
        sessions_by_route: [("dc2:cf-h2".into(), 5), ("dc1:hidden-key".into(), 7)].into(),
        ..Default::default()
    });
    let event = Observation {
        id: 1,
        at: 2,
        attempt: 1,
        ms: 18,
        warm: false,
        acked: true,
        execution: Some(engine::Execution {
            network: "hidden-net".into(),
            interface: 4,
            profile: 1,
            backend: 1,
            prefix: false,
            source: engine::PlanSource::Exact,
            picked: Some(engine::PlanRef {
                box_id: "hidden-box".into(),
                plan_id: "hidden-plan".into(),
            }),
            saved: None,
        }),
        stage: "ACK".into(),
        recipe: engine::Recipe::Direct,
        host: "hidden-target".into(),
        endpoint: s.catalog[0].target.endpoint,
        transport: 6,
        shape: 1,
    };
    s.activity.push(event.clone());
    s.outcomes.push(Observation {
        stage: "http_error".into(),
        ..event
    });
    for (stage, transport, host) in [
        ("protocol", 6, "hidden-cache.googlevideo.com"),
        ("protocol", 17, "hidden-cache.googlevideo.com"),
        ("quic-denied", 17, "hidden-cache.c.youtube.com"),
        ("timeout", 6, "hidden-cache.googlevideo.com."),
        ("timeout", 6, "hidden-googlevideo.com"),
    ] {
        s.outcomes.push(Observation {
            stage: stage.into(),
            transport,
            host: host.into(),
            ..s.activity[0].clone()
        });
    }
    let mut report = Report::capture(&s, 111, true, &VecDeque::new(), None);
    let bytes = report.encode().unwrap();
    let json = std::str::from_utf8(&bytes).unwrap();
    for token in ["hidden-", "%369", "2001:db8"] {
        assert!(!json.contains(token));
    }
    let summary = &serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["video"];
    assert_eq!(
        summary,
        &serde_json::json!({"active":0, "outcomes":4, "tls_replies":1, "quic_denied":1, "timeouts":1})
    );
    let decoded: Snapshot = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(decoded.catalog[0].target.endpoint.to_string(), "[::]:443");
    assert_eq!(decoded.catalog[0].report.box_id, "box-0123abcd");
    assert_eq!(decoded.activity[0].stage, "ACK");
    assert_eq!(decoded.outcomes[0].stage, "http_error");
    assert_eq!(decoded.stats.application, 0);
    assert_eq!(
        decoded.telegram_activity.runtime.unwrap().sessions_by_route["dc2:cf-h2"],
        5
    );
}

#[test]
fn full_history_and_catalog_keep_latest_rows_in_a_valid_file() {
    let s = Snapshot {
        catalog: (0..4096).map(binding).collect(),
        ..Default::default()
    };
    let history = (0..5760)
        .map(|at| Point {
            at,
            panel: 10485760,
            engine: 22000123,
            gui: Some(0.1234),
            ..Default::default()
        })
        .collect();
    let recent = [Point {
        at: 5760,
        ..Default::default()
    }]
    .into();
    let mut report = Report::capture(&s, 123, true, &recent, Some(&history));
    let bytes = report.encode().unwrap();
    assert!(bytes.len() <= MAX_BYTES);
    // В старой реализации половина привязок могла пропасть, даже если
    // в конце оставались десятки КиБ свободного места.
    assert!(MAX_BYTES - bytes.len() < 1024);
    let saved: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let rows = saved["catalog"].as_array().unwrap();
    let points = saved["resources"].as_array().unwrap();
    assert_eq!(rows[0]["at"], 4095);
    assert_eq!(points[0]["at"], 5760);
    assert_eq!(
        saved["report_budget"]["omitted_bindings"],
        4096 - rows.len()
    );
    assert_eq!(
        saved["report_budget"]["omitted_samples"],
        5761 - points.len()
    );
    let again: serde_json::Value = serde_json::from_slice(&report.encode().unwrap()).unwrap();
    assert_eq!(again["report_budget"], saved["report_budget"]);
    assert_eq!(
        Report::capture(&s, 123, true, &recent, None)
            .resources
            .len(),
        1
    );
}

#[test]
fn missed_refresh_uses_cached_counters_without_an_old_catalog() {
    let mut s = Snapshot {
        catalog: vec![binding(99)],
        ..Default::default()
    };
    s.stats.timeouts = 7;
    let mut report = Report::capture(&s, 123, false, &VecDeque::new(), None);
    let (tx, rx) = mpsc::channel();
    report.refresh(Instant::now(), rx);
    assert_eq!(report.refresh, "timeout");
    assert!(report.used_fallback());
    assert_eq!(report.captured_at_ms, 123);
    assert!(report.snapshot.catalog.is_empty());
    assert_eq!(report.snapshot.stats.timeouts, 7);
    assert!(tx.send(Snapshot::default()).is_err());
    let (tx, rx) = mpsc::channel();
    tx.send(s).unwrap();
    report.refresh(Instant::now() + WAIT, rx);
    assert_eq!(report.refresh, "ok");
    assert!(!report.used_fallback());
    assert!(report.catalog_current);
    assert_eq!(report.snapshot.catalog.len(), 1);
}

#[test]
fn disconnected_worker_keeps_last_snapshot_and_file_is_never_replaced() {
    let dir = std::env::temp_dir();
    let path = dir.join(format!(
        "r2w-export-{}-{}.json",
        std::process::id(),
        now_ms()
    ));
    let mut report = Report::capture(&Snapshot::default(), 121, true, &VecDeque::new(), None);
    let (tx, rx) = mpsc::channel();
    drop(tx);
    report.refresh(Instant::now() + WAIT, rx);
    assert!(report.used_fallback());
    report.save(&path).unwrap();
    let first = std::fs::read(&path).unwrap();
    report.captured_at_ms = 122;
    let err = report.save(&path).unwrap_err();
    let last = std::fs::read(&path).unwrap();
    std::fs::remove_file(path).unwrap();
    assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(first, last);
    let json: serde_json::Value = serde_json::from_slice(&last).unwrap();
    assert_eq!(json["refresh"], "unavailable");
    assert_eq!(json["captured_at_ms"], 121);
}
