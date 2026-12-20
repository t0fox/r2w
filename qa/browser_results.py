"""Приёмка матрицы Chrome по уже собранным данным. Не открывает сеть."""
from collections import Counter


def cold_start(read):
    """На одноразовом стенде фиксируем очистку до возобновления перехвата."""
    def command(name, enabled):
        reply = read(name)
        if (reply["running"] is not True or reply["enabled"] is not enabled
                or reply["desired"] is not enabled or reply["error"]):
            raise RuntimeError(f"Служба не подтвердила {name}")
        return reply

    command("--disable", False)
    cleared = command("--clear", False)
    if (cleared["catalog"] != [] or cleared["boxes"] != [] or cleared["experience"] != []
            or cleared.get("prior_plans") or cleared.get("domain_state")):
        raise RuntimeError("Каталог не пуст после единственной очистки")
    # Фоновые соединения Windows могут попасть в каталог уже при включении.
    # Их счётчик публикуем отдельно. Повторный сброс изменил бы эксперимент.
    command("--enable", True)
    return cleared


def advanced(sample):
    return (isinstance(sample, dict) and 4 <= sample["progress_s"] <= 8
            and sample["decoded_frames"] > 30 and sample["height"] > 0)


def evaluate(row):
    """Статус HTTP, проверка посетителя и ошибка браузера могут появиться вместе."""
    host = row["domain"]
    documents = row.get("documents", [])
    # При ERR_HTTP_RESPONSE_CODE_FAILURE page.goto не возвращает Response.
    # Переход через JS может заменить исходный документ уже после page.goto.
    status = documents[-1][1] if documents else row.get("http")
    if status is not None and (type(status) is not int or not 100 <= status <= 599):
        raise ValueError(f"{host}: недопустимый статус HTTP")
    final = row.get("final_host") or (documents[-1][0] if documents else None)
    challenge = bool(row.get("challenge") or row.get("prompts"))
    login = bool(row.get("login_prompt"))
    error = row.get("error", "").lower()
    if challenge:
        reason = "challenge"
    elif status in (401, 407):
        reason = "auth"
    elif status is not None and not 200 <= status < 300:
        reason = f"http_{status}"
    elif "err_name_not_resolved" in error or "err_dns_" in error:
        reason = "dns_error"
    elif "timeout" in error or "timed_out" in error:
        reason = "timeout"
    elif error:
        reason = "browser_error"
    elif status is None:
        reason = "no_response"
    elif final and final != host and not final.endswith("." + host):
        reason = "other_host"
    elif host == "youtube.com":
        # Нужен прогресс кадров и времени и до, и после перемотки вне буфера.
        played = (row["playback"] and row.get("initial_playback") and advanced(row)
                  and row.get("seek_s", 0) > 0 and advanced(row.get("seek")))
        reason = "ok" if played else "playback_unconfirmed"
    else:
        # Ссылка «Войти» встречается и на полностью доступной публичной странице.
        visible = row["text_length"] > 0 and row["internal_links"] > 0 and row["loaded_images"] > 0
        reason = "ok" if visible else ("login_prompt" if login else "page_unconfirmed")
    return dict(result=reason, http=status, challenge=challenge, login_prompt=login,
                browser_error=bool(error))


def matrix(rounds, domains):
    """Один голос на сайт и проход. Контрольные заходы никогда не дают голос."""
    if len(rounds) != 3:
        raise ValueError("Нужны три полных прохода Chrome")
    votes = {host: [] for host in domains}
    for batch in rounds:
        if len(batch) != len(votes) or {r["domain"] for r in batch} != votes.keys():
            raise ValueError("Пропуск, повтор или неизвестный сайт в матрице")
        for row in batch:
            votes[row["domain"]].append(evaluate(row))
    sites = {}
    for host, rows in votes.items():
        successes = sum(r["result"] == "ok" for r in rows)
        sites[host] = dict(evidence="playback_and_seek" if host == "youtube.com" else "public_page",
                           successes=successes, accepted=successes >= 2, attempts=rows)
    return dict(rounds=3, required=2, sites=sites)


def controls(rows, domains):
    expected = {(host, mode) for host in domains for mode in (False, True)}
    if (len(rows) != len(expected) or any(type(r["enabled"]) is not bool for r in rows)
            or {(r["domain"], r["enabled"]) for r in rows} != expected):
        raise ValueError("Нужны парные контрольные измерения с R2W и без него")
    result = {host: {} for host in domains}
    for row in rows:
        result[row["domain"]]["on" if row["enabled"] else "off"] = evaluate(row)
    return result


def markdown(report):
    def label(attempt):
        return attempt["result"] if attempt else "—"

    text = ["## Chrome · требуется 2 из 3", "",
            "Для YouTube проверяется воспроизведение до и после перемотки. "
            "Для остальных сайтов проверяется публичная страница. Контроль в зачёт не входит.",
            "", "| Сайт | Успехи | Принято | Остальные исходы | Без R2W | С R2W |",
            "| --- | --- | --- | --- | --- | --- |"]
    for host, entry in report["sites"].items():
        pair = report["controls"].get(host, {})
        counts = Counter(label(r) for r in entry["attempts"] if label(r) != "ok")
        failures = ", ".join(f"{key} × {n}" for key, n in counts.items()) or "—"
        text.append(f"| {host} | {entry['successes']}/3 | {'да' if entry['accepted'] else 'нет'} "
                    f"| {failures} | {label(pair.get('off'))} | {label(pair.get('on'))} |")
    text.extend(["", "Сбор сетевых показателей после Chrome — " + report["network_measurement"], ""])
    return "\n".join(text)


def probe_window(read, clock, sleep, timeout=16):
    """Ограниченный замер через IPC. В очереди вместе живут ручные и фоновые проверки."""
    deadline = clock() + timeout
    before = read("--status")
    state = before
    requested = False
    while True:
        if not state["enabled"]:
            raise RuntimeError("Обработка отключена во время измерения")
        if state["network_epoch"] != before["network_epoch"]:
            return before, state, "network_changed"
        pending = state["stats"]["pending_checks"]  # включает running_checks
        if type(pending) is not int or pending < 0:
            raise ValueError("Недопустимый размер очереди")
        busy = state["probe"] == "Проверка…"
        remaining = deadline - clock()
        if remaining <= 0:
            return before, state, "deadline" if requested else "queue_busy"
        if not busy and not pending:
            if requested:
                if not state["probe"]:
                    raise ValueError("Нет результата ручной проверки")
                return before, state, "complete"
            before = state
            requested = True
            state = read("--probe")
        else:
            sleep(min(0.25, remaining))
            if clock() < deadline:
                state = read("--status")


def probe_counters(stats):
    counters = {k: v for k, v in stats.items() if k.startswith(("raw_", "h3_", "syn_", "geneva_"))}
    for key, value in counters.items():
        if key.endswith("_status"):
            if value is not None and (type(value) is not int or not 100 <= value <= 599):
                raise ValueError(f"Недопустимый статус HTTP/3 {key}")
        elif type(value) is not int or value < 0:
            raise ValueError(f"Недопустимый счётчик {key}")
    assert counters["raw_verified"] <= min(counters[k] for k in
        ("raw_started", "raw_sent", "raw_syn_ack", "raw_ack", "raw_tls"))
    assert counters["h3_completed"] <= counters["h3_responses"] <= counters["h3_requests"]
    assert counters["h3_series"] * 2 <= counters["h3_requests"] <= 27 * counters["h3_started"]
    assert counters["h3_budget_passed"] <= counters["h3_started"]
    assert counters["h3_bytes"] + counters["h3_partial_bytes"] <= counters["h3_series_bytes"]
    assert counters["h3_series_bytes"] <= 262144 * counters["h3_started"]
    assert counters["h3_ok"] + counters["h3_http_error"] == counters["h3_completed"]
    assert counters["h3_unknown"] == sum(counters[k] for k in ("h3_dns", "h3_limit", "h3_local"))
    assert sum(counters[k] for k in ("h3_completed", "h3_progress", "h3_unknown",
                                    "h3_failed", "h3_timeout")) <= counters["h3_started"]
    if counters["h3_completed"] == counters["h3_started"]:
        # Завершились все серии, неполных тел нет. Сумма включает предыдущие GET.
        assert counters["h3_bytes"] == counters["h3_series_bytes"]
    return counters


def probe_report(before, state, measurement):
    stats = state["stats"]
    counters = probe_counters(stats)
    # Глобальные счётчики сохраняются для сопоставления с предыдущими сборками.
    # В дельту окна не входят Chrome и curl. Фоновые задания внутри окна
    # неотличимы от ручного HTTP/3, выделять результат одного GET по ним нельзя.
    complete = measurement == "complete"
    delta = None
    if complete:
        delta = {k: v - before["stats"][k] for k, v in counters.items()
                 if not k.endswith("_status")}
        if any(value < 0 for value in delta.values()):
            raise ValueError("Сброс счётчиков во время измерения")
    return dict(measurement=measurement, complete=complete, pending_checks=stats["pending_checks"],
                result=state["probe"] if complete else None, counters=counters,
                counter_scope="service_total", synthesized=stats["synthesized"],
                window_including_background=delta)
