"""Явный выпуск preview из проверенных результатов Windows и упаковки.
Стабильный каталог Ed25519 этим путём не создаётся и не обновляется.
"""
import io
import json
import os
from pathlib import Path
import re
import tempfile
import zipfile

import release as r

NAMES = (r.PORTABLE, r.EXE, r.SOURCE, "SHA256SUMS")
BUNDLE = "R2W.sigstore.json"


def requested(pin, releases):
    # Обычное обновление сайта, ручной перезапуск Pages и отзыв версии
    # не должны публиковать её заново.
    tag = pin["tag"]
    if (type(pin.get("package_run")) is not int or pin["package_run"] <= 0
            or os.getenv("GITHUB_EVENT_NAME") != "push"
            or os.getenv("GITHUB_REF") != "refs/heads/main"
            or os.getenv("GITHUB_REPOSITORY") != r.REPO
            or r.git("log", "-1", "--format=%s") != f"release(preview): {tag}"):
        return False
    r.confirm_head(os.environ["GITHUB_SHA"])
    def version(name):
        return tuple(map(int, re.findall(r"\d+", name)))
    for page in releases:
        for item in page:
            name = item["tag_name"]
            if name == tag and same_draft(item, pin):
                continue
            if re.fullmatch(r"v\d+\.\d+\.\d+-preview\.\d+", name):
                r.require(version(name) < version(tag), "Preview already exists or is older")
    r.require(not r.api("git/matching-refs/tags/" + tag), "Preview tag already exists")
    return True


def same_draft(item, pin):
    return (item["draft"] and item["tag_name"] == pin["tag"]
            and item.get("target_commitish") == pin["commit"]
            and item.get("author", {}).get("login") == "github-actions[bot]"
            and item.get("body", "").strip() == release_body(pin).strip())


def stage_package(pin, folder):
    # Сверяем источник и попытку, в том числе оба smoke-теста на Windows.
    commit = pin["commit"]
    info, setup = r.ci(commit)
    other, portable = r.ci(commit, portable=True)
    r.require(info == other and info["run_id"] == pin["run"], "Windows build changed")
    path = f'actions/runs/{pin["package_run"]}'
    run = r.api(path)
    r.require(run["id"] == pin["package_run"] and run["head_sha"] == commit
              and run["event"] == "push" and run["head_branch"] == "main"
              and run["path"] == ".github/workflows/release.yml"
              and run["repository"]["full_name"] == run["head_repository"]["full_name"] == r.REPO
              and run["conclusion"] == "success", "Unexpected package run")
    name = f'r2w-release-inputs-{run["id"]}-a{run["run_attempt"]}'
    items = [a for page in r.pages(path + "/artifacts") for a in page["artifacts"] if a["name"] == name]
    r.require(len(items) == 1 and not items[0]["expired"], "Missing or ambiguous package")
    item = items[0]
    archive = r.api(f'actions/artifacts/{item["id"]}/zip', raw=True)
    r.require(item["digest"] == "sha256:" + r.sha(archive), "Package digest mismatch")
    with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
        def read(key):
            entries = [e for e in bundle.infolist() if e.filename == key]
            r.require(len(entries) == 1 and 0 < entries[0].file_size <= 32*1024*1024,
                      "Unexpected file in package: " + key)
            return bundle.read(entries[0])
        plan = json.loads(read("report/plan.json"))
        manifest = json.loads(read("release/r2w.json"))
        r.require(plan["head"] == commit and plan["ci"] == info
                  and plan["digest"] == setup["digest"] and plan["portable_digest"] == portable["digest"],
                  "Package does not match Windows archives")
        r.require(manifest["sha"] == commit and manifest["version"] == pin["tag"][1:].split("-")[0]
                  and manifest["product"] == "io.github.t0fox.r2w"
                  and manifest["target"] == "x86_64-pc-windows-msvc", "Unexpected preview build")
        for key, field in [(r.PORTABLE, "portable_sha256"), (r.EXE, "sha256"), (r.SOURCE, "source_sha256")]:
            data = read("release/" + key)
            r.require(r.sha(data) == manifest[field] == pin["sha256"][key], "Wrong package file: " + key)
            (folder/key).write_bytes(data)
    # Отдельный список для preview, без файлов каталога обновлений.
    (folder/"SHA256SUMS").write_bytes(sums(pin))


def sums(pin):
    return "".join(f'{pin["sha256"][name]}  {name}\n' for name in NAMES[:-1]).encode()


def release_body(pin):
    tag = pin["tag"]
    version = tag[1:].split("-")[0]
    repo = f'https://github.com/{r.REPO}'
    base = f'{repo}/releases/download/{tag}'
    return (f'**[Скачать R2W.exe]({base}/{r.PORTABLE})** · [Установщик]({base}/{r.EXE})\n\n'
            + pin["notes"] + "\n\n"
            + f'[Изменения и ограничения]({repo}/blob/{os.environ["GITHUB_SHA"]}/docs/release-{version}.md) · '
            + f'[Проверка Windows]({repo}/actions/runs/{pin["run"]}) · '
            + f'[Подпись Sigstore]({base}/{BUNDLE}) · [SHA-256]({base}/SHA256SUMS)\n\n'
            + f'SHA-256 R2W.exe `{pin["sha256"][r.PORTABLE]}`\n')


def publish(pin, proof_digest, check_files, releases):
    # Запускается только после проверки подписи, развёртывания и проверки
    # публичной страницы. В GitHub отправляем именно опубликованные байты.
    tag, head = pin["tag"], os.environ["GITHUB_SHA"]
    with tempfile.TemporaryDirectory() as work:
        folder = Path(work)
        expected = dict(pin["sha256"], **{BUNDLE: proof_digest})
        for name in expected:
            url = f'{r.SITE}/downloads/{tag}/{name}?verify={head}'
            data = r.command("curl", "--fail", "--silent", "--show-error", "--max-time", "40",
                             "--retry", "3", "--retry-all-errors", url)
            (folder/name).write_bytes(data)
        check_files(folder, pin)
        r.require(r.sha((folder/BUNDLE).read_bytes()) == proof_digest, "Public proof changed")
        r.confirm_head(head)
        form = dict(name=f'R2W Desktop {tag[1:].split("-")[0]} · Preview', tag_name=tag,
                    target_commitish=pin["commit"], draft=True, prerelease=True, body=release_body(pin))
        previous = [d for page in releases for d in page if same_draft(d, pin)]
        r.require(len(previous) <= 1, "Ambiguous draft")
        draft = previous[0] if previous else r.api("releases", "--method", "POST", "--input", "-", data=r.encode(form))
        rid = draft["id"]
        r.require(draft["draft"] and draft["tag_name"] == tag
                  and draft["target_commitish"] == pin["commit"], "Wrong release draft")
        # После сбоя можно дозагрузить только отсутствующие файлы своего
        # черновика. Никогда не заменяем вложения или опубликованные теги.
        missing = dict(expected)
        for a in draft["assets"]:
            r.require(a["state"] == "uploaded" and a["name"] in missing
                      and a["digest"] == "sha256:" + missing.pop(a["name"]), "Conflicting draft asset")
        if missing:
            r.command("gh", "release", "upload", tag, *(str(folder/name) for name in missing), "--repo", r.REPO)
        draft = r.api(f"releases/{rid}")
        r.require(draft["draft"] and draft["tag_name"] == tag and draft["target_commitish"] == pin["commit"]
                  and len(draft["assets"]) == len(expected)
                  and {a["name"]: a["digest"] for a in draft["assets"] if a["state"] == "uploaded"}
                  == {k: "sha256:" + v for k, v in expected.items()}, "Wrong draft assets")
        saved = folder/"saved"
        saved.mkdir()
        r.download_assets(draft, saved, expected)
        check_files(saved, pin)
        r.require(r.sha((saved/BUNDLE).read_bytes()) == proof_digest, "Draft proof changed")
        r.confirm_head(head)
        r.require(not r.latest()[1], "Signed channel started")
        r.require(not r.api("git/matching-refs/tags/" + tag), "Tag appeared during publication")
        r.api(f"releases/{rid}", "--method", "PATCH", "-F", "draft=false",
              "-F", "prerelease=false", "-f", "make_latest=true")
        r.require(r.api("git/ref/tags/" + tag)["object"]["sha"] == pin["commit"], "Published tag mismatch")
        return rid
