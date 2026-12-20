//! Сценарии WssFeedback из r2o-telegram/src/upstream.rs (af00613, AGPL-3.0-only).
use super::{tests::edge, *};
use tokio::time::advance;

fn feedback() -> (Arc<Activity>, Session) {
    let activity = Arc::<Activity>::default();
    let session = Session::new(activity.clone(), edge(), false);
    session.start(ProtoTag::Intermediate, None);
    WsObserver::upload(&session, 44);
    (activity, session)
}

fn response() -> [u8; 44] {
    let mut packet = [1; 44];
    packet[..4].copy_from_slice(&40u32.to_le_bytes());
    packet
}

#[tokio::test(start_paused = true)]
async fn malformed_frame_uses_only_completed_writes_and_real_downloads_for_progress() {
    let (a, s) = feedback();
    WsObserver::download(&s, &[0; 4]);
    let stalled = s.wait_for_stall();
    tokio::pin!(stalled);
    for _ in 0..5 {
        advance(Duration::from_secs(8)).await;
        s.sent(4096);
        assert!(futures_util::poll!(&mut stalled).is_pending());
    }
    advance(Duration::from_secs(9)).await;
    WsObserver::download(&s, &[1; 4]);
    assert!(futures_util::poll!(&mut stalled).is_pending());
    advance(Duration::from_secs(9)).await;
    WsObserver::upload(&s, 44);
    s.sent(0);
    WsObserver::download(&s, &[]);
    advance(Duration::from_secs(1)).await;
    assert!(futures_util::poll!(&mut stalled).is_ready());
    WsObserver::finished(&s, BridgeEnd::Stalled);
    let status = a.snapshot(true);
    assert_eq!(
        (status.sent, status.confirmed, status.stalls),
        (20480, 0, 1)
    );
    let runtime = status.runtime.unwrap();
    assert_eq!(runtime.mtproto_success, 0);
    assert_eq!(runtime.recent_sessions[0].end, "no_byte_progress");
}

#[tokio::test(start_paused = true)]
async fn split_quick_ack_waits_only_if_there_is_an_outstanding_media_request() {
    let (a, s) = feedback();
    let mut packet = response().to_vec();
    packet.extend([1, 0]);
    WsObserver::download(&s, &packet);
    WsObserver::download(&s, &[0, 128]);
    advance(Duration::from_secs(30)).await;
    let stalled = s.wait_for_stall();
    tokio::pin!(stalled);
    assert!(futures_util::poll!(&mut stalled).is_pending());
    WsObserver::upload(&s, 44);
    WsObserver::download(&s, &[1, 0]);
    WsObserver::download(&s, &[0, 128]);
    advance(MEDIA_RESPONSE_TIMEOUT).await;
    assert!(futures_util::poll!(&mut stalled).is_ready());
    assert_eq!(a.snapshot(true).runtime.unwrap().mtproto_success, 1);
}

#[tokio::test(start_paused = true)]
async fn idle_eof_never_excuses_an_incomplete_reply_or_read_error() {
    for case in [
        "idle", "first", "recent", "upload", "partial", "invalid", "read",
    ] {
        let (a, s) = feedback();
        s.sent(44);
        if case != "first" {
            WsObserver::download(&s, &response());
        }
        advance(Duration::from_secs(125)).await;
        match case {
            "recent" => s.client_write_resumed(),
            "upload" => WsObserver::upload(&s, 44),
            "partial" => WsObserver::download(&s, &response()[..8]),
            "invalid" => WsObserver::download(&s, &[0; 4]),
            _ => {}
        }
        advance(Duration::from_secs(if case == "recent" { 89 } else { 125 })).await;
        let reason = if case == "read" {
            BridgeEnd::UpstreamReadError
        } else {
            BridgeEnd::UpstreamEof
        };
        WsObserver::finished(&s, reason);
        let result = a.snapshot(true);
        assert_eq!(result.failures, u64::from(case != "idle"), "{case}");
        assert_eq!(a.available(&edge()), case == "idle", "{case}");
        let session = &result.runtime.unwrap().recent_sessions[0];
        assert_eq!(session.end == "upstream_idle_eof", case == "idle", "{case}");
    }
}

#[tokio::test(start_paused = true)]
async fn unsuccessful_attempts_are_not_selected_routes_in_history() {
    let a = Arc::<Activity>::default();
    let client = Connection::begin(&a, 4, false);
    client.connecting(Transport::Worker);
    client.connecting(Transport::Proxy);
    let active = a.snapshot(true).runtime.unwrap();
    assert_eq!(active.active_sessions[0].transport, "CFProxy");
    client.end("no_route");
    drop(client);

    let done = a.snapshot(true).runtime.unwrap();
    let record = &done.recent_sessions[0];
    assert_eq!(record.attempts, ["CFWorker", "CFProxy"]);
    assert_eq!(record.end, "no_route");
    assert!(record.transport.is_empty() && !record.connected);
    assert_eq!(done.mtproto_success, 0);

    // Установленный мост без ответа MTProto всё равно имеет транспорт.
    let s = Session::new(a.clone(), edge(), false);
    s.start(ProtoTag::Intermediate, None);
    WsObserver::finished(&s, BridgeEnd::Stalled);
    let done = a.snapshot(true).runtime.unwrap();
    let record = &done.recent_sessions[0];
    assert!(record.connected && !record.transport.is_empty());
    assert!(record.first_response_ms.is_none());
}

#[tokio::test(start_paused = true)]
async fn history_is_bounded_and_keeps_attempts_without_addresses_or_probe_sessions() {
    let a = Arc::<Activity>::default();
    for _ in 0..engine::TG_HISTORY_LIMIT + 3 {
        let client = Connection::begin(&a, 4, true);
        client.connecting(Transport::Worker);
        advance(Duration::from_millis(100)).await;
        client.connecting(Transport::Proxy);
        let s = Session::for_client(a.clone(), edge(), Some(&client));
        drop(client);
        s.start(ProtoTag::Intermediate, None);
        advance(Duration::from_millis(250)).await;
        s.socket_error(&std::io::Error::from_raw_os_error(10054));
        s.close_code(1001);
        WsObserver::finished(&s, BridgeEnd::ClientReadError);
    }
    let probe = Session::new(a.clone(), edge(), true);
    probe.start(ProtoTag::Intermediate, None);
    WsObserver::finished(&probe, BridgeEnd::UpstreamSendError);
    assert!(a.snapshot(false).runtime.is_none());
    let result = a.snapshot(true).runtime.unwrap();
    assert_eq!(result.mtproto_failure, 0);
    assert!(result.active_sessions.is_empty());
    assert_eq!(result.recent_sessions.len(), engine::TG_HISTORY_LIMIT);
    let last = &result.recent_sessions[0];
    assert_eq!(last.id, engine::TG_HISTORY_LIMIT as u64 + 3);
    assert_eq!(last.end, "client_read_error");
    assert_eq!(last.duration_ms, 350);
    assert_eq!(last.socket_errno, Some(10054));
    assert_eq!(last.ws_close_code, Some(1001));
    assert_eq!(last.attempts, ["CFWorker", "CFProxy"]);
    assert!(last.upstream_host.is_empty() && last.edge_ip.is_none());
}

#[tokio::test(start_paused = true)]
async fn only_429_pauses_the_entire_zone_and_a_real_response_clears_the_pause() {
    let a = Arc::<Activity>::default();
    let sibling = Edge {
        name: "kws2.example.org".into(),
        dc: 2,
        ..edge()
    };
    a.rejected_upgrade(
        &edge(),
        &WsConnectResult::Failed("HTTP 503 from server".into()),
    );
    assert!(a.available(&sibling));
    a.rejected_upgrade(
        &edge(),
        &WsConnectResult::Failed("HTTP 429 from server".into()),
    );
    assert!(!a.available(&sibling));
    assert!(a.available(&Edge {
        name: "kws2.other.org".into(),
        ..sibling.clone()
    }));
    let active = Session::new(a.clone(), edge(), false);
    active.start(ProtoTag::Intermediate, None);
    WsObserver::upload(&active, 44);
    WsObserver::download(&active, &response());
    assert!(a.available(&sibling));
    assert_eq!(a.snapshot(true).dial_failures, 2);
}

#[tokio::test(start_paused = true)]
async fn live_confirmation_only_reorders_current_dns_answers_in_matching_scope() {
    let (a, s) = feedback();
    let candidates = |media: bool, name: &str| {
        let mut list = vec!["192.0.2.2:443".to_string(), edge().endpoint.to_string()];
        a.order_addresses(Transport::Proxy, 4, media, name, &mut list);
        list
    };
    let original = candidates(true, &edge().name);
    WsObserver::download(&s, &response());
    assert_eq!(
        candidates(true, &edge().name)[0],
        edge().endpoint.to_string()
    );
    assert_eq!(candidates(false, &edge().name), original);
    assert_eq!(candidates(true, "kws4.example.org"), original);
    let mut changed = vec!["192.0.2.9:443".into()];
    a.order_addresses(Transport::Proxy, 4, true, &edge().name, &mut changed);
    assert_eq!(changed, ["192.0.2.9:443"]);
    advance(CF_EDGE_PREFERENCE_TTL).await;
    assert_eq!(candidates(true, &edge().name), original);
    let second = Session::new(a.clone(), edge(), false);
    second.start(ProtoTag::Intermediate, None);
    WsObserver::upload(&second, 44);
    WsObserver::download(&second, &response());
    a.pause(&edge());
    assert_eq!(candidates(true, &edge().name), original);
}
