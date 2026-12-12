"""Два канала. Только подписанные Ed25519 файлы разрешены в /latest/."""
from html import escape
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile

import release as r

ROOT = Path("website/dist/pages")
PIN = Path("website/preview.json")
STAGE = Path("site-preview")
BUNDLE = "R2W.sigstore.json"
PREDICATE = r.SITE + "/preview/v1"
NAMES = (r.PORTABLE, r.EXE, r.SOURCE, "SHA256SUMS")


def preview(releases):
    pin = json.loads(PIN.read_bytes())
    if pin is None:
        return None, None
    r.require(re.fullmatch(r"v\d+\.\d+\.\d+-preview\.\d+", pin["tag"])
              and r.HEX.fullmatch(pin["commit"]) and type(pin["run"]) is int
              and set(pin["sha256"]) == set(NAMES), "Invalid preview pin")
    matches = [item for page in releases for item in page
               if item["tag_name"] == pin["tag"] and not item["draft"] and item["published_at"]]
    if not matches:
        return None, None
    r.require(len(matches) == 1, "Ambiguous preview")
    item = matches[0]
    for name in NAMES:
        assets = [a for a in item["assets"] if a["name"] == name]
        r.require(len(assets) == 1 and assets[0]["state"] == "uploaded"
                  and assets[0]["digest"] == "sha256:" + pin["sha256"][name],
                  "Unexpected GitHub asset: " + name)
    return pin, item


def check_files(folder, pin):
    for name in NAMES:
        path = folder / name
        r.require(not path.is_symlink() and r.sha(path.read_bytes()) == pin["sha256"][name],
                  "Preview digest mismatch: " + name)
    sums = "".join(f'{pin["sha256"][name]}  {name}\n' for name in NAMES[:-1])
    r.require((folder / "SHA256SUMS").read_bytes() == sums.encode(), "Bad preview sums")


def prepare():
    releases, stable = r.latest()
    if stable:
        return
    pin, item = preview(releases)
    if not item:
        return
    run = r.api(f'actions/runs/{pin["run"]}')
    r.require(run["head_sha"] == pin["commit"] and run["conclusion"] == "success"
              and run["head_branch"] == "main" and run["event"] == "push"
              and run["path"] == ".github/workflows/windows.yml"
              and run["head_repository"]["full_name"] == r.REPO, "Unexpected Windows CI")
    STAGE.mkdir()
    r.download_assets(item, STAGE, NAMES)
    check_files(STAGE, pin)
    Path("preview-predicate.json").write_bytes(r.encode({
        "release": item["html_url"], "windows_build": run["html_url"],
        "commit": pin["commit"], "sha256": pin["sha256"]
    }))
    with open(os.environ["GITHUB_OUTPUT"], "a") as out:
        print("sign=true", file=out)


def verify_bundle(folder, commit):
    for name in NAMES:
        r.command("gh", "attestation", "verify", str(folder / name),
                  "--bundle", str(folder / BUNDLE), "--repo", r.REPO,
                  "--signer-workflow", r.REPO + "/.github/workflows/pages.yml",
                  "--source-ref", "refs/heads/main", "--source-digest", commit,
                  "--predicate-type", PREDICATE)


def render(root, manifest):
    # Рабочая ссылка сразу в HTML. JSON используется при обновлении открытой страницы.
    (root / "release.json").write_bytes(r.encode(manifest))
    path = root / "index.html"
    html = path.read_text(encoding="utf-8")
    tag = manifest["release_id"]
    test = manifest.get("channel") == "preview"
    prefix = f"./downloads/{tag}/" if test else f"https://github.com/{r.REPO}/releases/download/{tag}/"
    version = ("Тестовая " if test else "v") + manifest["version"]
    size = f'{manifest["portable_size"]/1048576:.1f}'.replace(".", ",")
    for old, new in [
        ('id="download" aria-disabled="true"', f'id="download" href="{escape(prefix)}R2W.exe" download="R2W.exe"'),
        ("<small>Скоро</small>", "<small>.exe</small>"),
        ("Готовим первый подписанный выпуск", escape(f"{version} · {size} МБ")),
        ('id="mirror" hidden', f'id="mirror" href="https://github.com/{r.REPO}/releases/download/{escape(tag)}/R2W.exe"')
    ]:
        r.require(html.count(old) == 1, "Unexpected download template")
        html = html.replace(old, new)
    if not test:
        html = html.replace('id="mirror" href=', 'id="mirror" hidden href=')
    path.write_text(html, encoding="utf-8")


def build(root):
    releases, current = r.latest()
    if current:
        with tempfile.TemporaryDirectory() as work:
            source = Path(work)
            r.download_assets(current, source, r.FILES)
            manifest = r.audit(source)
            r.require(manifest["release_id"] == current["tag_name"]
                      and manifest["product"] == "io.github.t0fox.r2w"
                      and manifest["target"] == "x86_64-pc-windows-msvc", "Unexpected signed product")
            shutil.copytree(source, root / "latest")
            render(root, manifest)
        return
    r.require(not (root / "latest").exists(), "Unverified download directory")
    pin, item = preview(releases)
    if not item:
        (root / "release.json").write_bytes(b"null")
        return
    check_files(STAGE, pin)
    verify_bundle(STAGE, os.environ["GITHUB_SHA"])
    dest = root / "downloads" / pin["tag"]
    dest.mkdir(parents=True)
    for name in (*NAMES, BUNDLE):
        shutil.copyfile(STAGE / name, dest / name)
    render(root, {
        "channel": "preview", "release_id": pin["tag"], "date": item["published_at"],
        "version": pin["tag"][1:].split("-")[0], "notes": pin["notes"],
        "portable_size": (dest / r.PORTABLE).stat().st_size,
        "portable_sha256": pin["sha256"][r.PORTABLE]
    })
    return item["id"]


def mark_latest(release_id):
    # GitHub не назначает Latest выпускам с флагом prerelease. Канал
    # автообновлений определяется подписанным каталогом, а не этой меткой.
    r.confirm_head(os.environ["GITHUB_SHA"])
    releases, stable = r.latest()
    if stable:
        return
    pin, item = preview(releases)
    r.require(item and str(item["id"]) == release_id, "Published preview changed")
    r.require(len(item["assets"]) == len(NAMES), "Unexpected preview files")
    if item["prerelease"] or r.api("releases/latest")["id"] != item["id"]:
        r.api(f'releases/{item["id"]}', "--method", "PATCH",
              "-F", "prerelease=false", "-f", "make_latest=true")
    current = r.api("releases/latest")
    r.require(current["id"] == item["id"] and current["tag_name"] == pin["tag"]
              and not current["prerelease"], "GitHub latest mismatch")
    print("GitHub Latest", current["tag_name"])


if __name__ == "__main__":
    if sys.argv[1:] == ["prepare"]:
        prepare()
    elif sys.argv[1:] == ["mark-latest"]:
        mark_latest(os.environ["VERIFIED_RELEASE_ID"])
    else:
        release_id = build(ROOT)
        if release_id and "GITHUB_OUTPUT" in os.environ:
            with open(os.environ["GITHUB_OUTPUT"], "a") as out:
                print(f"manual_release={release_id}", file=out)
