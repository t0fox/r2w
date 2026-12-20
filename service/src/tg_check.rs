//! Адаптировано из r2o-telegram/src/dc_discovery.rs и diagnostics.rs, AGPL-3.0.
//! Посылаем новый req_pq_multi без авторизации через свой SOCKS по фиксированной карте DC.
//! Диагностика не обращается к сеансу пользователя или данным аккаунта.
use engine::DcCheck;
use futures_util::{StreamExt, stream};
use std::{
    io,
    net::Ipv4Addr,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tg_ws_proxy_rs::{
    config,
    crypto::{self, ProtoTag},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpSocket,
    sync::mpsc,
};

pub type Results = Arc<Mutex<Vec<DcCheck>>>;

// Как в r2o-telegram/src/diagnostics.rs, прогресс публикуется для каждого
// маршрута независимо от соседних DC и второго класса трафика.
const MAX_PARALLEL_ROUTES: usize = 3;
const CHECK_TIMEOUT: Duration = Duration::from_secs(13);

fn routes() -> impl Iterator<Item = (u8, bool)> {
    engine::TELEGRAM_DCS
        .into_iter()
        .flat_map(|dc| [(dc, false), (dc, true)])
}

pub(super) fn pending() -> Vec<DcCheck> {
    routes()
        .map(|(dc, media)| DcCheck {
            via: String::new(),
            dc,
            media,
            stage: "pending".into(),
            ms: 0,
        })
        .collect()
}

async fn run_checks<F: Future<Output = DcCheck>>(report: &Results, check: impl Fn(u8, bool) -> F) {
    stream::iter(routes().enumerate())
        .for_each_concurrent(MAX_PARALLEL_ROUTES, |(index, (dc, media))| {
            let result = check(dc, media);
            async move {
                let result = result.await;
                report.lock().unwrap()[index] = result;
            }
        })
        .await;
}

pub(crate) fn plain_probe_request() -> io::Result<([u8; 16], [u8; 40])> {
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).map_err(|_| io::ErrorKind::Other)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?;
    let id = (now.as_secs() << 32) | (((u64::from(now.subsec_nanos()) << 32) / 1_000_000_000) & !3);
    let mut request = [0u8; 40];
    request[8..16].copy_from_slice(&id.to_le_bytes());
    request[16..20].copy_from_slice(&20u32.to_le_bytes());
    request[20..24].copy_from_slice(&0xbe7e8ef1u32.to_le_bytes());
    request[24..].copy_from_slice(&nonce);
    Ok((nonce, request))
}

pub(crate) fn validate(data: &[u8], nonce: [u8; 16]) -> bool {
    if data.len() < 76 || data[..8] != [0; 8] {
        return false;
    }
    let id = i64::from_le_bytes(data[8..16].try_into().unwrap());
    let body = u32::from_le_bytes(data[16..20].try_into().unwrap()) as usize;
    if id <= 0
        || id & 3 != 1
        || body != data.len() - 20
        || data[20..24] != 0x05162463u32.to_le_bytes()
        || data[24..40] != nonce
    {
        return false;
    }
    let n = usize::from(data[56]);
    if !(1..=8).contains(&n) {
        return false;
    }
    let vector = (57 + n).next_multiple_of(4);
    if data[vector..vector + 4] != 0x1cb5c415u32.to_le_bytes() {
        return false;
    }
    let count = u32::from_le_bytes(data[vector + 4..vector + 8].try_into().unwrap()) as usize;
    (1..=64).contains(&count) && data.len() == vector + 8 + 8 * count
}

// Первые адреса отрицательных DC из карты SOCKS5 в tg-ws-proxy-rs.
// Для DC203 отдельного адреса медиа в этой карте нет.
pub(crate) fn dc_address(dc: u32, media: bool) -> Option<Ipv4Addr> {
    if media {
        let octets = match dc {
            1 => [149, 154, 175, 52],
            2 => [149, 154, 167, 151],
            3 => [149, 154, 175, 102],
            4 => [149, 154, 164, 250],
            5 => [91, 108, 56, 102],
            _ => return None,
        };
        return Some(octets.into());
    }
    config::default_dc_ip(dc)?.parse().ok()
}

async fn exchange(
    port: u16,
    via: &mut String,
    dc: u8,
    media: bool,
    activity: &crate::telegram::policy::Activity,
) -> io::Result<bool> {
    let dst = dc_address(u32::from(dc), media)
        .or_else(|| dc_address(u32::from(dc), false))
        .ok_or(io::ErrorKind::InvalidInput)?;
    let client = TcpSocket::new_v4()?;
    client.bind((Ipv4Addr::LOCALHOST, 0).into())?;
    // Отмечаем точный локальный сокет до начала соединения. Отмена снимает отметку.
    let _probe = activity.probe(client.local_addr()?, dc, media, via);
    client_exchange(client, port, dst, dc, media).await
}

async fn client_exchange(
    client: TcpSocket,
    port: u16,
    dst: Ipv4Addr,
    dc: u8,
    media: bool,
) -> io::Result<bool> {
    let mut socket = client.connect((Ipv4Addr::LOCALHOST, port).into()).await?;
    socket.write_all(&[5, 1, 0]).await?;
    let mut method = [0; 2];
    socket.read_exact(&mut method).await?;
    if method != [5, 0] {
        return Ok(false);
    }
    let mut connect = [5, 1, 0, 1, 0, 0, 0, 0, 1, 187];
    connect[4..8].copy_from_slice(&dst.octets());
    socket.write_all(&connect).await?;
    let mut reply = [0; 10];
    socket.read_exact(&mut reply).await?;
    if reply[..4] != [5, 0, 0, 1] {
        return Ok(false);
    }

    let index = if media { -i16::from(dc) } else { i16::from(dc) };
    let init = crypto::generate_relay_init(ProtoTag::Intermediate, index);
    let (mut send, mut receive) = crypto::build_raw_ciphers(&init);
    let (nonce, packet) = plain_probe_request()?;
    let mut request = [0u8; 44];
    request[..4].copy_from_slice(&40u32.to_le_bytes());
    request[4..].copy_from_slice(&packet);
    crypto::apply_keystream(&mut send, &mut request);
    socket.write_all(&init).await?;
    socket.write_all(&request).await?;
    let mut size = [0; 4];
    socket.read_exact(&mut size).await?;
    crypto::apply_keystream(&mut receive, &mut size);
    let n = u32::from_le_bytes(size) as usize;
    if !(76..=588).contains(&n) {
        return Ok(false);
    }
    let mut data = vec![0; n];
    socket.read_exact(&mut data).await?;
    crypto::apply_keystream(&mut receive, &mut data);
    Ok(validate(&data, nonce))
}

pub async fn listen(
    mut work: mpsc::Receiver<std::sync::Arc<Vec<String>>>,
    report: Results,
    activity: Arc<crate::telegram::policy::Activity>,
) {
    let activity = activity.as_ref();
    while let Some(_scope) = work.recv().await {
        // Без отделённых задач. Остановка сервера отменяет и активные проверки.
        run_checks(&report, |dc, media| async move {
            let started = Instant::now();
            let mut via = String::new();
            let result = tokio::time::timeout(
                CHECK_TIMEOUT,
                exchange(11443, &mut via, dc, media, activity),
            )
            .await;
            DcCheck {
                via,
                dc,
                media,
                stage: match result {
                    Ok(Ok(true)) => "ok",
                    Err(_) => "timeout",
                    Ok(Ok(false)) => "invalid",
                    Ok(Err(_)) => "unavailable",
                }
                .into(),
                ms: started.elapsed().as_millis() as u64,
            }
        })
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn slow_chat_does_not_hide_media_or_block_later_dcs() {
        let report = Arc::new(Mutex::new(pending()));
        let checks = run_checks(&report, |dc, media| async move {
            let slow = dc == 1 && !media;
            if slow {
                tokio::time::sleep(CHECK_TIMEOUT).await;
            }
            DcCheck {
                dc,
                media,
                via: "test".into(),
                stage: if slow { "timeout" } else { "ok" }.into(),
                ms: 0,
            }
        });
        tokio::pin!(checks);
        assert!(futures_util::poll!(&mut checks).is_pending());
        {
            let rows = report.lock().unwrap();
            assert_eq!(rows.len(), 12);
            assert_eq!(rows[0].stage, "pending");
            assert!(rows[1..].iter().all(|r| r.stage == "ok"));
            assert!(rows.iter().map(|r| (r.dc, r.media)).eq(routes()));
        }
        checks.await;
        assert_eq!(report.lock().unwrap()[0].stage, "timeout");
    }

    #[tokio::test(start_paused = true)]
    async fn route_checks_use_four_waves_of_three_on_full_timeout() {
        let report = Arc::new(Mutex::new(pending()));
        let started = tokio::time::Instant::now();
        run_checks(&report, |dc, media| async move {
            tokio::time::sleep(CHECK_TIMEOUT).await;
            DcCheck {
                dc,
                media,
                via: String::new(),
                stage: "timeout".into(),
                ms: 13000,
            }
        })
        .await;
        assert_eq!(started.elapsed(), CHECK_TIMEOUT * 4);
        let rows = report.lock().unwrap();
        assert!(rows.iter().all(|r| r.stage == "timeout"));
        assert!(rows.iter().map(|r| (r.dc, r.media)).eq(routes()));
    }

    #[tokio::test]
    #[ignore = "Требуется доступ к Telegram через CFProxy"]
    async fn live_cfproxy_without_direct_connections() {
        use tg_ws_proxy_rs::{config::Config, server};
        let mut cfg = Config::embedded_defaults().with_defaults();
        let routes = crate::telegram::Routes::from(&engine::Config {
            telegram_no_tcp: true,
            ..Default::default()
        });
        let policy = Arc::new(crate::telegram::policy::Policy::new(&cfg, &routes));
        cfg.router = Some(policy.clone());
        cfg.host = Some("127.0.0.1".into());
        cfg.port = 0;
        cfg.socks_enabled = true;
        cfg.socks_host = Ipv4Addr::LOCALHOST.into();
        cfg.socks_port = 0;
        cfg.pool_size = 0;
        cfg.no_outbound_proxy = true;
        cfg.skip_tls_verify = false;
        let (ready, port) = tokio::sync::oneshot::channel();
        let (done, stop) = tokio::sync::oneshot::channel();
        let service = tokio::spawn(server::run_with_listen(
            cfg,
            async {
                let _ = stop.await;
            },
            move |info| {
                let _ = ready.send(info.socks_addr.unwrap().port());
            },
        ));
        let port = tokio::time::timeout(Duration::from_secs(8), port)
            .await
            .unwrap()
            .unwrap();
        let mut ok = 0;
        for dc in engine::TELEGRAM_DCS {
            let probe = async |media| {
                let mut via = String::new();
                let result = tokio::time::timeout(
                    Duration::from_secs(13),
                    exchange(port, &mut via, dc, media, &policy.activity),
                )
                .await;
                if matches!(result, Ok(Ok(true))) {
                    assert!(via == "CFProxy" || (via == "HTTP/2" && media && dc <= 5));
                    eprintln!("DC{dc} медиа={media} через {via}");
                }
                result
            };
            let started = Instant::now();
            let (chat, media) = tokio::join!(probe(false), probe(true));
            eprintln!(
                "DC{dc} сообщения {chat:?} медиа {media:?} {} мс",
                started.elapsed().as_millis()
            );
            ok += usize::from(matches!(chat, Ok(Ok(true))))
                + usize::from(matches!(media, Ok(Ok(true))));
        }
        let stats = policy.activity.snapshot(true);
        let runtime = stats.runtime.as_ref().unwrap();
        assert_eq!(
            (
                runtime.accepted_connections,
                runtime.mtproto_success,
                runtime.client_response_latency_samples
            ),
            (0, 0, 0)
        );
        assert!(runtime.active_sessions.is_empty() && runtime.ttfb.is_empty());
        assert_eq!(
            (
                stats.active,
                stats.confirmed,
                stats.failures,
                stats.dial_failures
            ),
            (0, 0, 0, 0)
        );
        assert_eq!(ok, 12, "Проверка всех ответов CFProxy");

        // Обычные сокеты клиента вне списка проверок. Используем тот же
        // обмен без авторизации, чтобы сверить счётчики и повторный вход.
        for round in 1..=2 {
            let client = async |media| {
                let socket = TcpSocket::new_v4().unwrap();
                socket.bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
                let dst = dc_address(4, media).unwrap();
                tokio::time::timeout(
                    Duration::from_secs(13),
                    client_exchange(socket, port, dst, 4, media),
                )
                .await
                .unwrap()
                .unwrap()
            };
            assert_eq!(tokio::join!(client(false), client(true)), (true, true));
            let finished = tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    let stats = policy.activity.snapshot(true);
                    if stats.active == 0 && stats.runtime.as_ref().unwrap().active_connections == 0
                    {
                        break stats;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
            let counters = finished.runtime.unwrap();
            assert_eq!(counters.accepted_connections, 2 * round);
            assert_eq!(counters.mtproto_success, 2 * round);
            assert_eq!(counters.client_response_latency_samples as u64, 2 * round);
            assert_eq!(counters.sessions_by_route.values().sum::<u64>(), 2 * round);
            assert!(counters.active_sessions.is_empty() && finished.confirmed == 0);
            assert!(counters.client_response_latency_p50_us > 0);
            eprintln!(
                "Клиент DC4, круг {round} · {}",
                serde_json::to_string(&counters).unwrap()
            );
        }
        let _ = done.send(());
        service.await.unwrap().unwrap();
    }
    #[test]
    fn socks_and_worker_use_distinct_media_addresses() {
        for dc in 1..=5 {
            let chat = dc_address(dc, false).unwrap();
            let media = dc_address(dc, true).unwrap();
            assert_ne!(chat, media);
            let path = tg_ws_proxy_rs::ws_client::cf_worker_path(&media.to_string(), dc, true);
            assert_eq!(path, format!("/apiws?dst={media}&dc={dc}&media=1"));
        }
        assert!(dc_address(203, true).is_none());
    }

    #[test]
    fn only_a_matching_complete_res_pq_counts() {
        let mut d = vec![0; 76];
        d[8] = 5;
        d[16] = 56;
        d[20..24].copy_from_slice(&0x05162463u32.to_le_bytes());
        d[24..40].fill(3);
        d[56..58].copy_from_slice(&[1, 5]);
        d[60..64].copy_from_slice(&0x1cb5c415u32.to_le_bytes());
        d[64] = 1;
        d[68] = 1;
        assert!(validate(&d, [3; 16]));
        assert!(!validate(&d, [4; 16]));
        for size in 0..76 {
            assert!(!validate(&d[..size], [3; 16]));
        }
        for pos in [0, 8, 16, 20, 24, 56, 60, 64] {
            d[pos] ^= 127;
            assert!(!validate(&d, [3; 16]));
            d[pos] ^= 127;
        }
    }
}
