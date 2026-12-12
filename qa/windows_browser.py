"""Измерения публичных страниц в отдельных сеансах Chrome на одноразовой Windows с включённым R2W и пустым каталогом. Вход в учётные записи, прохождение проверок и отправка форм исключены."""
import json
import os
import pathlib
import subprocess
import time

from playwright.sync_api import sync_playwright, Error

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


def snapshot():
    obj = json.loads(subprocess.check_output([str(SERVICE), "--status"]))
    if not obj["enabled"]:
        raise RuntimeError("Enable R2W before measuring")
    return {"count": len(obj["catalog"]), "stats": obj["stats"],
            "working_set": obj["memory"], "cpu": obj["cpu"]}


def measure(page, name, url):
    clock = time.monotonic
    start = clock()
    row = {"domain": name, "http": None}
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
            row["playback"] = False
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
            read = """() => {
              const v = document.querySelector('video.html5-main-video');
              return [v.currentTime,v.getVideoPlaybackQuality().totalVideoFrames,v.videoHeight]
            }"""
            before = page.evaluate(read)
            page.wait_for_timeout(5500)
            after = page.evaluate(read)
            row.update(progress_s=round(after[0] - before[0], 2),
                       decoded_frames=after[1]-before[1], height=after[2])
            row["playback"] = row["progress_s"] >= 4 and row["decoded_frames"] > 30
    except Error as error:
        row["error"] = str(error).splitlines()[0][:130]
    return row


if __name__ == "__main__":
    OUT.parent.mkdir(exist_ok=True)
    results = {"start": snapshot(), "rounds": []}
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
