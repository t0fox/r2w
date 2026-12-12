"""One direct run and one enabled run on the same clean test VM.
Use only with the isolated Windows job. The original state is restored on exit.
"""
from pathlib import Path
from urllib.parse import urlparse
import json
import subprocess
from windows_browser import SERVICE, URLS, Error, sync_playwright, measure


def switch(enabled):
    result = json.loads(subprocess.check_output([str(SERVICE), "--enable" if enabled else "--disable"]))
    if result["enabled"] != enabled:
        raise RuntimeError(result["error"])


def inspect_page(page, name, url):
    hops = []

    def record(response):
        if response.request.resource_type == "document" and response.frame == page.main_frame:
            hops.append([urlparse(response.url).hostname, response.status])

    page.on("response", record)
    info = measure(page, name, url)
    info["documents"] = hops
    try:
        info.update(page.evaluate("""() => ({
            state: document.readyState,
            final_host: location.hostname,
            text_chars: document.body?.innerText.length ?? 0,
            title: document.title.slice(0,90),
            links: document.links.length,
            prompts: ['not a bot','verify you are human','before you continue','captcha','not a robot','unusual traffic','вы не робот','подтвердите']
              .filter(x => document.body?.innerText.toLowerCase().includes(x)),
            video_frames: document.querySelector('video')?.getVideoPlaybackQuality()?.totalVideoFrames || 0
        })"""))
    except Error:
        info["state"] = "unavailable"
    return info


if __name__ == "__main__":
    initial = json.loads(subprocess.check_output([str(SERVICE), "--status"]))["enabled"]
    summary = []
    try:
        with sync_playwright() as pw:
            for enabled in (False, True):
                switch(enabled)
                for name in ("youtube.com", "x.com", "rutracker.org"):
                    browser = pw.chromium.launch(channel="chrome", headless=True)
                    try:
                        page = browser.new_page(accept_downloads=False)
                        info = inspect_page(page, name, URLS[name])
                        summary.append(dict(enabled=enabled, **info))
                        print(summary[-1], flush=True)
                    finally:
                        browser.close()
    finally:
        switch(initial)
    path = Path("build/compare.json")
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
