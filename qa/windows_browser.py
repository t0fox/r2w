"""Измерения публичных страниц в отдельных сеансах Chrome на одноразовой Windows с включённым R2W и пустым каталогом. Вход в учётные записи, прохождение проверок и отправка форм исключены."""
import argparse
import json
import os
import pathlib
import subprocess
import time
from urllib.parse import urlparse

from playwright.sync_api import sync_playwright, Error
from browser_results import advanced, cold_start, matrix, probe_report, probe_window

SERVICE = pathlib.Path(os.environ["ProgramFiles"]) / "R2W Desktop" / "app" / "r2w-service.exe"
OUT = pathlib.Path("build/browser.json")
URLS = {
    "youtube.com": "https://www.youtube.com/watch?v=aqz-KE-bpKQ",
    "discord.com": "https://discord.com/",
    "x.com": "https://x.com/",
    "rutracker.org": "https://rutracker.org/",
    "rutor.info": "https://rutor.info/",
    "nnmclub.to": "https://nnmclub.to/",
}


def read_service(command):
    return json.loads(subprocess.check_output([str(SERVICE), command], timeout=15))


def summary(obj):
    return {"count": len(obj["catalog"]), "stats": obj["stats"],
            "working_set": obj["memory"], "cpu": obj["cpu"]}


def snapshot():
    obj = read_service("--status")
    if not obj["enabled"]:
        raise RuntimeError("Enable R2W before measuring")
    return summary(obj)


def measure_probe(last_round):
    # После матрицы Chrome проверяем тот же IPC, что использует кнопка панели.
    # Из снимка не публикуем каталог, адреса и журнал службы.
    def read(command):
        return json.loads(subprocess.check_output([str(SERVICE), command], timeout=10))

    # Отдельный контроль системного TLS после фиксации всех результатов Chrome.
    # Не используем перенаправления, данные сеанса или URL из ответов сервера.
    control = None
    for row in reversed(last_round):
        if row.get("http") == 200 and not row.get("challenge", False):
            result = subprocess.run(["curl.exe", "-q", "--http1.1", "--head", "--silent",
                                     "--connect-timeout", "3", "--max-time", "5", "-o", "NUL",
                                     "-w", "%{response_code}", URLS[row["domain"]]],
                                    stdout=subprocess.PIPE, timeout=8)
            control = {"domain": row["domain"], "curl": result.returncode,
                       "http": result.stdout.decode("ascii").strip()}
            break
    report = probe_report(*probe_window(read, time.monotonic, time.sleep))
    return dict(tcp_control=control, **report)


def check_playback(page, row):
    # Стартовый буфер может проигрываться даже при недоступном следующем узле.
    # После перемотки измеряем только кадры, показанные уже на новом участке.
    def segment():
        read = """() => {
            const v = document.querySelector("video.html5-main-video");
            if (!v || v.error || v.seeking || v.paused ||
                document.querySelector('.ad-showing')) return null;
            const q = v.getVideoPlaybackQuality();
            const t = v.currentTime;
            const ranges = Array.from({length: v.buffered.length}, (_,i) =>
                [v.buffered.start(i), v.buffered.end(i)]);
            const end = ranges.find(([a,b]) => a <= t && t <= b)?.[1];
            return {time:t, frames:q.totalVideoFrames-q.droppedVideoFrames,
                    height:v.videoHeight, ahead:end ? end-t : 0};
        }"""
        before = page.evaluate(read)
        page.wait_for_timeout(5500)
        after = page.evaluate(read)
        if not before or not after:
            return dict(progress_s=0, decoded_frames=0, height=0, ahead_s=0)
        return dict(progress_s=round(after["time"] - before["time"], 2),
                    decoded_frames=after["frames"] - before["frames"],
                    height=after["height"], ahead_s=round(after["ahead"], 2))

    row.update(segment())
    row["initial_playback"] = advanced(row)
    if not row["initial_playback"]:
        return
    target = page.evaluate("""() => {
        const v = document.querySelector('video.html5-main-video');
        if (!v || !Number.isFinite(v.duration) || v.duration < 60) return null;
        for (const fraction of [.48, .82, .25]) {
            const t = v.duration * fraction;
            if (Array.from({length: v.buffered.length}, (_,i) =>
                v.buffered.start(i) <= t && t <= v.buffered.end(i)).some(Boolean)) continue;
            v.currentTime = t;
            return t;
        }
        return null;
    }""")
    if target is None:
        row["seek"] = "Нет участка вне буфера"
        return
    row["seek_s"] = round(target, 2)
    row["seek"] = "Ожидание данных"
    start = time.monotonic()
    page.wait_for_function("""t => {
        const v = document.querySelector('video.html5-main-video');
        return v && !v.seeking && !v.paused && v.readyState >= 3 &&
               v.currentTime > t + .25 && v.currentTime < t + 10 &&
               !document.querySelector('.ad-showing');
    }""", arg=target, timeout=22000)
    row["seek_wait_ms"] = round(1000 * (time.monotonic() - start))
    row["seek"] = segment()
    row["playback"] = advanced(row["seek"])


def media_report(page):
    # Считаем фактические данные браузера. Подписанные URL, заголовки
    # и содержимое ответов в отчёт не записываются.
    from urllib.parse import urlsplit
    media = {}
    responses = {}
    session = page.context.new_cdp_session(page)
    session.send("Network.enable")

    def request(event):
        key = event["requestId"]
        responses.pop(key, None)
        url = urlsplit(event["request"]["url"])
        if not (url.hostname or "").endswith(".googlevideo.com") or url.path != "/videoplayback":
            return
        site = media.setdefault(url.hostname, dict(requests=0, protocols={}, failures={}, statuses={},
                                                   bytes=0, completed=0, short_200=0))
        site["requests"] += 1
        responses[key] = dict(site=site, status=0, size=0)

    def count(event, field, value):
        stream = responses.get(event["requestId"])
        if stream is not None:
            counter = stream["site"][field]
            counter[value] = counter.get(value, 0) + 1

    def response(event):
        data = event["response"]
        if event["requestId"] in responses:
            responses[event["requestId"]]["status"] = data["status"]
        count(event, "statuses", str(data["status"]))
        count(event, "protocols", data.get("protocol", "?"))

    def payload(event):
        stream = responses.get(event["requestId"])
        if stream is not None:
            stream["size"] += event["dataLength"]
            stream["site"]["bytes"] += event["dataLength"]

    def complete(event):
        if "errorText" in event:
            count(event, "failures", event["errorText"])
        stream = responses.pop(event["requestId"], None)
        if stream is not None and "errorText" not in event:
            stream["site"]["completed"] += 1
            # Маленький ответ может быть служебным. Это счётчик, не критерий отказа.
            if stream["status"] == 200 and stream["size"] < 512:
                stream["site"]["short_200"] += 1

    session.on("Network.requestWillBeSent", request)
    session.on("Network.responseReceived", response)
    session.on("Network.dataReceived", payload)
    session.on("Network.loadingFinished", complete)
    session.on("Network.loadingFailed", complete)
    return media


def measure(page, name, url):
    clock = time.monotonic
    start = clock()
    row = {"domain": name, "http": None, "documents": []}

    def record(response):
        if response.request.resource_type == "document" and response.frame == page.main_frame:
            row["documents"].append([urlparse(response.url).hostname, response.status])

    page.on("response", record)
    if name == "youtube.com":
        row.update(playback=False, media=media_report(page))
    try:
        response = page.goto(url, wait_until="domcontentloaded", timeout=25000)
        row["dom_ms"] = round(1000 * (clock() - start))
        if response:
            row["http"] = response.status
        page.wait_for_timeout(1750)
        row["title"] = page.title()[:90]
        text = page.locator("body").inner_text(timeout=3000).strip()
        row["text_length"] = len(text)
        # HTML и статус транспорта отделены от появления доступных элементов страницы.
        row.update(page.evaluate("""() => {
            const nav = performance.getEntriesByType('navigation')[0];
            const visible = s => [...document.querySelectorAll(s)].filter(n =>
                n.getClientRects().length && getComputedStyle(n).visibility === 'visible');
            const links = visible('a[href]').filter(n => n.innerText.trim() &&
                n.origin === location.origin && n.pathname !== location.pathname);
            return {
                protocol: nav?.nextHopProtocol,
                connect_ms: nav ? Math.round(nav.connectEnd - nav.connectStart) : null,
                first_byte_ms: nav ? Math.round(nav.responseStart) : null,
                internal_links: new Set(links.map(a => a.pathname)).size,
                controls: visible('button:not(:disabled),input:not(:disabled),[role=button]').length,
                loaded_images: visible('img').filter(i => i.complete && i.naturalWidth > 0).length,
                http3_resources: performance.getEntriesByType('resource')
                    .filter(r => r.nextHopProtocol?.startsWith('h3')).length
            };
        }"""))
        flags = ["captcha", "just a moment", "verify you are human", "access denied",
                 "not a bot", "not a robot", "unusual traffic", "before you continue",
                 "подтвердите", "вы не робот", "проверка браузера"]
        row["challenge"] = any(marker in (row["title"] + " " + text).lower() for marker in flags)
        row["login_prompt"] = any(marker in text.lower() for marker in
                                  ["sign in", "log in", "войти", "авторизаци"])
        if name == "youtube.com":
            if row["challenge"]:
                return row
            page.wait_for_selector("video.html5-main-video", state="attached", timeout=7000)
            page.evaluate("""() => {
                const v = document.querySelector('video.html5-main-video');
                v.muted = true;
                v.play().catch(()=>{});
            }""")
            page.wait_for_function("""() => {
                const v = document.querySelector('video.html5-main-video');
                return v && v.videoWidth > 0 && !v.paused && v.currentTime > 0 &&
                  !document.querySelector('.ad-showing') && v.duration > 500;
            }""", timeout=13000)
            row["first_frame_observed_ms"] = round((clock() - start) * 1000)
            check_playback(page, row)
    except Error as error:
        row["error"] = str(error).splitlines()[0][:130]
    return row


if __name__ == "__main__":
    OUT.parent.mkdir(exist_ok=True)
    parser = argparse.ArgumentParser()
    parser.add_argument("--cold-start", action="store_true",
                        help="На одноразовой Windows CI отключить службу, очистить каталог и включить обработку")
    args = parser.parse_args()
    if args.cold_start and os.getenv("GITHUB_ACTIONS") != "true":
        parser.error("--cold-start предназначен для одноразовой Windows CI")
    start = summary(cold_start(read_service)) if args.cold_start else snapshot()
    if start["count"] != 0:
        raise RuntimeError("Перед первым проходом Chrome каталог должен быть пуст")
    results = {"start": start, "rounds": [], "before_browser": snapshot()}
    print("После очистки", start["count"], "до запуска Chrome", results["before_browser"]["count"], flush=True)
    OUT.write_text(json.dumps(results, indent=2), encoding="utf-8")
    with sync_playwright() as pw:
        for index in range(3):
            current = []
            for name, url in URLS.items():
                browser = pw.chromium.launch(channel="chrome", headless=True)
                try:
                    page = browser.new_page(accept_downloads=False)
                    row = measure(page, name, url)
                finally:
                    browser.close()
                row["service"] = snapshot()
                current.append(row)
                print(index + 1, {k: v for k, v in row.items() if k != "service"}, flush=True)
                OUT.write_text(json.dumps({**results, "partial": current}, indent=2), encoding="utf-8")
            results["rounds"].append(current)
            OUT.write_text(json.dumps(results, indent=2), encoding="utf-8")
    results["acceptance"] = matrix(results["rounds"], URLS)
    OUT.write_text(json.dumps(results, indent=2), encoding="utf-8")
    results["network_check"] = measure_probe(results["rounds"][-1])
    if not results["network_check"]["complete"]:
        print("::warning::Сетевые измерения не завершены · " + results["network_check"]["measurement"])
    print("Network check", results["network_check"], flush=True)
    OUT.write_text(json.dumps(results, indent=2), encoding="utf-8")
