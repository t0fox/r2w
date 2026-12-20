//! Представление счётчиков r2o-panel и маршрутов локального прокси.
use super::{D, Item, Metric, head, link, metric, ms, row, sync};
use engine::{TelegramActivity, TelegramRuntime};

fn bytes(n: u64) -> String {
    let mut value = n as f64;
    let mut unit = "Б";
    for next in ["КБ", "МБ", "ГБ"] {
        if value < 1024.0 {
            break;
        }
        value /= 1024.0;
        unit = next;
    }
    let text = format!("{value:.1}");
    format!("{} {unit}", text.trim_end_matches(".0").replace('.', ","))
}

fn latency(stats: &TelegramRuntime) -> String {
    if stats.client_response_latency_samples > 0 {
        let rounded = |us: u64| us / 1000 + u64::from(us % 1000 >= 500);
        return format!(
            "{} / {} мс",
            rounded(stats.client_response_latency_p50_us),
            rounded(stats.client_response_latency_p95_us)
        );
    }
    let mut samples = stats.ttfb.values().filter(|s| s.count > 0);
    match (samples.next(), samples.next()) {
        (Some(t), None) => format!("{} / {} мс", t.p50_ms, t.p95_ms),
        _ => "—".into(),
    }
}

fn label(route: &str) -> &str {
    match route {
        "cf-worker" => "CFWorker",
        "cf-h2" => "HTTP/2",
        "cf-proxy" => "CFProxy",
        "direct-wss" => "Прямой WSS",
        _ => route,
    }
}

pub(super) fn route_stats(a: &TelegramActivity, name: &str) -> (usize, u64) {
    let Some(s) = &a.runtime else { return (0, 0) };
    let connecting = s
        .active_sessions
        .iter()
        .filter(|x| !x.connected && x.transport == name)
        .count();
    let replies = s
        .sessions_by_route
        .iter()
        .filter_map(|(key, n)| {
            let (_, route) = key.split_once(':')?;
            (label(route) == name).then_some(*n)
        })
        .sum();
    (connecting, replies)
}

pub(super) fn counters(d: &D, a: &TelegramActivity) -> Vec<Metric> {
    let stats = a.runtime.as_ref();
    let active = stats.map_or(a.active, |s| s.active_connections);
    sync(
        d.get_tg_clients(),
        vec![
            metric("Сессии", active, 1, ""),
            metric("MTProto", a.confirmed, 3, ""),
            metric("Медиа", a.media, 5, ""),
            metric("Сбои", a.failures, 2, ""),
        ],
        |m| d.set_tg_clients(m),
    );
    let unavailable = || "—".to_owned();
    let total =
        |f: fn(&TelegramRuntime) -> u64| stats.map_or_else(unavailable, |s| f(s).to_string());
    vec![
        metric("Сессии", active, 1, ""),
        metric("Подключения", total(|s| s.accepted_connections), 5, ""),
        metric("Ответы MTProto", total(|s| s.mtproto_success), 3, ""),
        metric(
            "Ошибки",
            total(|s| s.mtproto_failure),
            if stats.is_some_and(|s| s.mtproto_failure > 0) {
                4
            } else {
                0
            },
            "",
        ),
        metric(
            "Трафик ↑ / ↓",
            format!("{} / {}", bytes(a.sent), bytes(a.received)),
            1,
            "",
        ),
        metric(
            "Задержка p50 / p95",
            stats.map_or_else(unavailable, latency),
            1,
            "",
        ),
    ]
}

fn end_label(reason: &str) -> (&'static str, i32) {
    match reason {
        "client_closed" => ("Клиент отключился", 0),
        "upstream_idle_eof" | "idle" => ("Завершено после простоя", 0),
        "upstream_closed" => ("Сервер закрыл соединение", 0),
        "cancelled" => ("Отменено", 0),
        "client_read_error" | "client_write_error" | "client" => ("Ошибка клиента", 2),
        "no_route" => ("Нет маршрута", 4),
        "tcp_cooldown" => ("Пауза TCP после сбоя", 2),
        "tcp_timeout" => ("Тайм-аут TCP", 4),
        "tcp_failed" => ("Ошибка TCP", 4),
        "upstream_read_error" => ("Ошибка чтения", 4),
        "upstream_send_error" => ("Ошибка отправки", 4),
        "no_byte_progress" => ("Нет обмена WSS", 4),
        "incomplete_response" => ("Ответ прерван", 4),
        "first_response" => ("Нет ответа MTProto", 4),
        "media_response" => ("Медиа остановились", 4),
        "response_headers" => ("Тайм-аут заголовков", 4),
        "response_body" => ("Тайм-аут загрузки", 4),
        "post" => ("Тайм-аут HTTP/2", 4),
        "http" => ("Ошибка HTTP/2", 4),
        "mtproto" => ("Ошибка MTProto", 4),
        "memory" | "capacity" => ("Достигнут лимит", 2),
        "task_failed" => ("Ошибка передачи", 4),
        _ => ("Завершено", 0),
    }
}

fn history(rows: &mut Vec<Item>, stats: &TelegramRuntime) {
    if stats.recent_sessions.is_empty() {
        return;
    }
    rows.push(head(
        "Завершённые сеансы",
        format!("Последние {}", stats.recent_sessions.len()),
    ));
    for session in &stats.recent_sessions {
        let (reason, tone) = end_label(&session.end);
        let kind = if session.is_media {
            "Медиа"
        } else {
            "Чат"
        };
        let mut note = vec![format!("{} мс", session.duration_ms)];
        if let Some(code) = session.ws_close_code {
            note.push(format!("WS {code}"));
        }
        if let Some(code) = session.socket_errno {
            note.push(format!("Сокет {code}"));
        }
        if let Some(ms) = session.first_response_ms {
            note.push(format!("MTProto {ms} мс"));
        }
        note.push(format!(
            "↑ {}  ↓ {}",
            bytes(session.bytes_from_clients),
            bytes(session.bytes_from_upstreams)
        ));
        if session.attempts.len() > 1 {
            note.push(format!("Попытки {}", session.attempts.join(" → ")));
        }
        rows.push(row(
            format!(
                "#{} · DC{} · {kind} · {}",
                session.id, session.dc, session.transport
            ),
            reason,
            note.join(" · "),
            tone,
        ));
    }
}

pub(super) fn details(rows: &mut Vec<Item>, a: &TelegramActivity, open: bool) {
    let Some(stats) = a.runtime.as_ref() else {
        return;
    };
    let n = stats.active_sessions.len();
    let visible = if n < stats.active_connections {
        format!("Показано {n} из {}", stats.active_connections)
    } else {
        format!("Сейчас {}", stats.active_connections)
    };
    rows.push(link(row(
        if open {"Скрыть подробности маршрутов"} else {"Подробнее о маршрутах"},
        visible,
        format!("Сейчас с ответом MTProto {} · Медиа {} · За время работы прокси получено ответов {}",a.confirmed,a.media,stats.mtproto_success),
        1,
    ),"tg-details"));
    if !open {
        return;
    }
    for s in stats.active_sessions.iter().rev() {
        let kind = if s.is_media { "Медиа" } else { "Чат" };
        let stage = if let Some(latency) = s.first_response_ms {
            format!("Ответ MTProto · {latency} мс")
        } else if s.connected {
            "Транспорт подключён".into()
        } else {
            "Подключение…".into()
        };
        let mut note = vec![
            s.wire.clone(),
            s.upstream_host.clone(),
            s.edge_ip.map_or_else(String::new, |ip| ip.to_string()),
        ];
        if s.connected {
            note.push(format!(
                "↑ {}  ↓ {}",
                bytes(s.bytes_from_clients),
                bytes(s.bytes_from_upstreams)
            ));
        }
        note.retain(|v| !v.is_empty());
        rows.push(row(
            format!(
                "{kind} · DC{} · {}",
                s.dc,
                if s.transport.is_empty() {
                    "Выбор маршрута"
                } else {
                    &s.transport
                }
            ),
            stage,
            note.join(" · "),
            if s.first_response_ms.is_some() { 3 } else { 2 },
        ));
    }
    timings(rows, stats);
    history(rows, stats);
}

fn timings(rows: &mut Vec<Item>, stats: &TelegramRuntime) {
    if stats.client_response_latency_samples == 0 {
        rows.push(row(
            "До первого ответа MTProto",
            "Нет измерений",
            "Проверки дата-центров не входят в статистику клиента.",
            0,
        ));
        return;
    }
    let last = stats.client_response_latency_last_us;
    rows.push(row(
        "От начала подбора до ответа",
        latency(stats),
        format!(
            "p50 / p95 · Измерений {} · Последний ответ за {} мс · {} · DC{}",
            stats.client_response_latency_samples,
            (last / 1000) + u64::from(last % 1000 >= 500),
            stats.last_success_route,
            stats.last_success_dc
        ),
        1,
    ));
    rows.push(head("От первой отправки до ответа", "p50 / p95 / p99"));
    for (key, t) in &stats.ttfb {
        let Some((dc, route)) = key.split_once(':') else {
            continue;
        };
        let count = stats
            .sessions_by_route
            .get(key)
            .copied()
            .unwrap_or(t.count as u64);
        rows.push(row(
            format!("{} · {}", dc.to_uppercase(), label(route)),
            format!("{} / {} / {}", t.p50_ms, t.p95_ms, ms(Some(t.p99_ms))),
            format!("Ответов за запуск {count} · В выборке {}", t.count),
            1,
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn failed_attempts_are_visible_without_a_latency_sample_only_when_expanded() {
        let mut stats = TelegramRuntime::default();
        stats.recent_sessions.push(engine::TelegramSession {
            id: 8,
            dc: 3,
            is_media: true,
            transport: "CFProxy".into(),
            attempts: vec!["CFWorker".into(), "CFProxy".into()],
            end: "first_response".into(),
            ws_close_code: Some(1001),
            socket_errno: Some(10054),
            ..Default::default()
        });
        let activity = TelegramActivity {
            runtime: Some(stats),
            ..Default::default()
        };
        let mut rows = vec![];
        details(&mut rows, &activity, false);
        assert_eq!(rows.len(), 1);
        details(&mut rows, &activity, true);
        let last = rows.last().unwrap();
        assert!(last.label.contains("DC3"));
        assert_eq!(last.value, "Нет ответа MTProto");
        for expected in ["1001", "10054", "CFWorker → CFProxy"] {
            assert!(last.note.contains(expected));
        }
    }
    #[test]
    fn latency_rounding_and_fallback_require_unambiguous_samples() {
        let mut s = TelegramRuntime::default();
        assert_eq!(latency(&s), "—");
        let p = engine::TelegramPercentiles {
            count: 1,
            p50_ms: 43,
            p95_ms: 43,
            p99_ms: 43,
        };
        s.ttfb.insert("dc4:cf-h2".into(), p.clone());
        assert_eq!(latency(&s), "43 / 43 мс");
        s.ttfb.insert("dc2:cf-proxy".into(), p);
        assert_eq!(latency(&s), "—");
        s.client_response_latency_samples = 2;
        s.client_response_latency_p50_us = 23499;
        s.client_response_latency_p95_us = 94500;
        assert_eq!(latency(&s), "23 / 95 мс");
        assert_eq!(bytes(3 * 1024 * 1024 * 1024), "3 ГБ");
        assert_eq!(bytes(1536), "1,5 КБ");
    }
}
