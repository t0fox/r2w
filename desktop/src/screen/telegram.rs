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

// Карта объединяет DC203 с DC2 и два варианта CFProxy на одной линии,
// как telegram-flow.js (R2O e34cb8a). В сводке сохраняем исходные счётчики.
pub(crate) fn dc(number: u32) -> Option<usize> {
    match number {
        203 => Some(1),
        1..=5 => Some(number as usize - 1),
        _ => None,
    }
}

pub(crate) fn lane(transport: &str, cf: bool) -> Option<usize> {
    match (cf, label(transport)) {
        (true, "CFWorker") | (false, "Прямой WSS") => Some(0),
        (true, "CFProxy" | "HTTP/2") | (false, "Прямой TCP") => Some(1),
        _ => None,
    }
}

pub(super) fn diagram(d: &D, snapshot: &engine::Snapshot) {
    let a = &snapshot.telegram_activity;
    let cf = snapshot.telegram_cf;
    let stats = a.runtime.as_ref();
    let sessions = stats.map_or(&[][..], |s| s.active_sessions.as_slice());
    let total = stats.map_or(a.active, |s| s.active_connections);
    let sample = format!(
        "{}{}",
        sessions.len(),
        if sessions.len() < total { "+" } else { "" }
    );
    sync(
        d.get_telegram_client(),
        vec![
            metric(
                "Принято",
                stats.map_or(0, |s| s.accepted_connections),
                0,
                "",
            ),
            metric("Медиа", a.media, 0, ""),
            metric("В выборке", sample, 0, ""),
        ],
        |m| d.set_telegram_client(m),
    );
    let ack = stats.and_then(|s| {
        Some(format!(
            "Ответ DC{} · {} мс",
            dc(s.last_success_dc)? + 1,
            s.last_success_latency_ms
        ))
    });
    d.set_telegram_ack(ack.unwrap_or_else(|| "Нет ответов".into()).into());
    d.set_telegram_gates(if sessions.iter().any(|s| s.first_response_ms.is_some()) {
        5
    } else if sessions
        .iter()
        .any(|s| s.connected && s.transport != "Прямой TCP")
    {
        4
    } else if sessions.iter().any(|s| s.connected) {
        2
    } else {
        0
    });
    let names = if cf {
        ["Cloudflare Worker", "Прокси Cloudflare"]
    } else {
        ["Прямой WSS", "Прямой TCP"]
    };
    let mut lanes = Vec::new();
    for (i, name) in names.into_iter().enumerate() {
        let list = sessions
            .iter()
            .filter(|s| lane(&s.transport, cf) == Some(i));
        let confirmed = list
            .clone()
            .filter(|s| s.first_response_ms.is_some())
            .count();
        let pending = list.clone().count() - confirmed;
        let h2 = confirmed + pending > 0 && list.clone().all(|s| s.transport == "HTTP/2");
        let text = if h2 {
            "Прокси Cloudflare по HTTP/2"
        } else {
            name
        };
        let (status, tone) = if confirmed > 0 {
            ("активен", 3)
        } else if pending > 0 {
            ("подключение", 1)
        } else {
            ("резерв", 0)
        };
        let detail = match (confirmed, pending) {
            (0, 0) => "нет сессий".into(),
            (0, n) => format!("ожидается ответ {n}"),
            (n, 0) => format!("подтверждено {n}"),
            (n, p) => format!("подтверждено {n} · ожидают {p}"),
        };
        lanes.push(row(text, status, detail, tone));
    }
    sync(d.get_telegram_lanes(), lanes, |m| d.set_telegram_lanes(m));

    let mut history = [0_u64; 5];
    if let Some(stats) = stats {
        for (key, count) in &stats.sessions_by_route {
            let Some(number) = key
                .strip_prefix("dc")
                .and_then(|s| s.split_once(':'))
                .and_then(|(id, _)| id.parse().ok())
                .and_then(dc)
            else {
                continue;
            };
            history[number] = history[number].saturating_add(*count);
        }
    }
    let centers = history
        .into_iter()
        .enumerate()
        .map(|(i, previous)| {
            let list = sessions.iter().filter(|s| dc(s.dc) == Some(i));
            let active = list.clone().count();
            let media = list.clone().filter(|s| s.is_media).count();
            let confirmed = list.filter(|s| s.first_response_ms.is_some()).count();
            let note = if active == 0 {
                if previous > 0 {
                    format!("За запуск · {previous}")
                } else {
                    "Нет сессий".into()
                }
            } else {
                match (media, confirmed) {
                    (0, 0) => "Ожидается ответ".into(),
                    (0, n) => format!("✓ {n}"),
                    (m, 0) => format!("Медиа {m}"),
                    (m, n) => format!("Медиа {m} · ✓ {n}"),
                }
            };
            row(
                format!("DC{}", i + 1),
                if active == 0 {
                    "—".into()
                } else {
                    active.to_string()
                },
                note,
                if confirmed > 0 {
                    3
                } else if active > 0 {
                    1
                } else {
                    0
                },
            )
        })
        .collect();
    sync(d.get_telegram_dcs(), centers, |m| d.set_telegram_dcs(m));

    let caption = if !snapshot.telegram {
        "Локальный прокси выключен".to_owned()
    } else if total == 0 {
        "Нет активных соединений".into()
    } else if let Some(session) = sessions.first() {
        let description = if sessions.iter().any(|s| s.transport != session.transport) {
            "Сессии используют разные маршруты".to_owned()
        } else if let Some(i) = lane(&session.transport, cf) {
            format!("Выбран маршрут {}", names[i])
        } else if session.transport.is_empty() {
            "Маршрут определяется".into()
        } else {
            format!("Выбран маршрут {}", session.transport)
        };
        let center = if sessions.iter().all(|s| dc(s.dc) == dc(session.dc)) {
            dc(session.dc).map_or_else(|| "DC неизвестен".to_owned(), |id| format!("DC{}", id + 1))
        } else {
            "Несколько DC".into()
        };
        format!("{description} · {center}")
    } else {
        "Активные соединения есть, маршрут пока не определён".into()
    };
    d.set_telegram_caption(caption.into());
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
        let mut title = format!("#{} · DC{} · {kind}", session.id, session.dc);
        if !session.transport.is_empty() {
            title.push_str(" · ");
            title.push_str(&session.transport);
        }
        if session.attempts.len() == 1 && session.transport.is_empty() {
            note.push(format!("Попытка {}", session.attempts[0]));
        } else if session.attempts.len() > 1 {
            note.push(format!("Попытки {}", session.attempts.join(" → ")));
        }
        rows.push(row(title, reason, note.join(" · "), tone));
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
    fn no_route_keeps_the_only_attempt_out_of_the_selected_transport() {
        let mut stats = TelegramRuntime::default();
        stats.recent_sessions.push(engine::TelegramSession {
            id: 8,
            dc: 3,
            attempts: vec!["CFWorker".into()],
            end: "no_route".into(),
            ..Default::default()
        });
        let mut rows = vec![];
        history(&mut rows, &stats);
        let last = rows.last().unwrap();
        assert_eq!(last.label, "#8 · DC3 · Чат");
        assert_eq!(last.value, "Нет маршрута");
        assert!(last.note.contains("Попытка CFWorker"));
    }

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
