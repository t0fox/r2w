"""Прямой прогон и прогон с R2W на одной чистой виртуальной машине Windows. Исходное состояние восстанавливается при выходе."""
from pathlib import Path
import json
import os
import subprocess
from browser_results import controls, markdown, matrix
from windows_browser import OUT, SERVICE, URLS, Error, sync_playwright, measure

CONTROL = ("youtube.com", "x.com", "rutracker.org")


def switch(enabled):
    result = json.loads(subprocess.check_output([str(SERVICE), "--enable" if enabled else "--disable"]))
    if result["enabled"] != enabled:
        raise RuntimeError(result["error"])


def inspect_page(page, name, url):
    info = measure(page, name, url)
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
                for name in CONTROL:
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
    comparison = controls(summary, CONTROL)
    browser = json.loads(OUT.read_bytes()) if OUT.exists() else {}
    if "acceptance" in browser or os.getenv("GITHUB_ACTIONS"):
        if browser.get("acceptance") != matrix(browser["rounds"], URLS):
            raise ValueError("Итоги Chrome расходятся с измерениями")
        report = dict(browser["acceptance"], controls=comparison,
                      network_measurement=browser["network_check"]["measurement"])
        path.with_name("acceptance.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
        table = markdown(report)
        print(table)
        if "GITHUB_STEP_SUMMARY" in os.environ:
            with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as file:
                file.write(table)
