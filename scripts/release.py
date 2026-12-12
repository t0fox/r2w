"""Публикация неизменённой сборки после проверки Windows CI по docs/release.md."""
import base64
import datetime as dt
import hashlib
import importlib.util
import io
import json
import lzma
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
import zipfile

from release_retention import RELEASE_TAG, catalog_candidates, prune_candidates

spec = importlib.util.spec_from_file_location('changelog', Path(__file__).with_name('release-changelog.py'))
changelog = importlib.util.module_from_spec(spec)
spec.loader.exec_module(changelog)

REPO = "t0fox/r2w"
SITE = "https://t0fox.github.io/r2w"
LEGACY_SITE = "https://r2w.generousgleam8.chatgpt.site"
EXE = "R2W-Desktop-x64.exe"
PORTABLE = "R2W.exe"
SOURCE = "r2w-source.tar.xz"
PUBLIC = Path("desktop/release-public.pem")
OUT = Path("dist/release")
REPORT = Path("dist/report")
SIGNED = ("r2w.json", "catalog.json", "SHA256SUMS")
FILES = {PORTABLE, EXE, SOURCE, *SIGNED, *(s + ".sig" for s in SIGNED)}
HEX = re.compile("[0-9a-f]{40}")
INPUTS = (".", ":(exclude)README.md", ":(exclude)docs/*.md", ":(exclude)docs/*.png",
          ":(exclude)docs/results", ":(exclude)scripts", ":(exclude)website", ":(exclude)qa",
          ":(exclude).changes", ":(exclude).github/workflows/release.yml", ":(exclude).github/workflows/pages.yml")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def command(*args, data=None):
    return subprocess.check_output(args, input=data)


def git(*args):
    return command("git", *args).decode().strip()


def api(path, *args, data=None, raw=False):
    result = command("gh", "api", f"repos/{REPO}/{path}", *args, data=data)
    return result if raw or not result else json.loads(result)


def pages(path):
    return api(path + ("&" if "?" in path else "?") + "per_page=100", "--paginate", "--slurp")


def build_sha(head, requested=""):
    require(HEX.fullmatch(head), "Invalid release SHA")
    candidate = requested or git("log", "-1", "--format=%H", head, "--", *INPUTS)
    require(HEX.fullmatch(candidate), "Expected full build SHA")
    git("merge-base", "--is-ancestor", candidate, head)
    require(not git("diff", "--name-only", candidate, head, "--", *INPUTS),
            "Application or Windows workflow changed since this build")
    return candidate


class PendingBuild(ValueError):
    pass


def choose_run(runs, commit):
    candidates = [r for r in runs if r["head_sha"] == commit and r["head_branch"] == "main"
                  and r["event"] in ("push", "workflow_dispatch")
                  and r["path"] == ".github/workflows/windows.yml"
                  and (r.get("head_repository") or {}).get("full_name") == REPO
                  and r["repository"]["full_name"] == REPO]
    require(candidates, "No main Windows build. Run Windows Desktop on main first")
    current = max(candidates, key=lambda r: r["run_number"])
    if current["status"] != "completed":
        raise PendingBuild(f'Waiting for Windows build {current["id"]} ({current["status"]})')
    require(current["conclusion"] == "success",
            "The newest Windows build has not succeeded")
    return current


def select_artifact(run, jobs, artifacts, portable=False):
    rid, attempt, commit = run["id"], run["run_attempt"], run["head_sha"]
    builds = [j for j in jobs if j["run_id"] == rid and j["run_attempt"] == attempt
              and j["name"] == "release" and j["head_sha"] == commit]
    require(len(builds) == 1 and builds[0]["conclusion"] == "success"
            and any(s["name"] == "Install, check IPC, update and remove" and s["conclusion"] == "success"
                    for s in builds[0]["steps"]), "Missing successful Windows smoke test")
    if portable:
        require(any(s["name"] == "Open standalone EXE, enable, exit and recover catalog without installation"
                    and s["conclusion"] == "success" for s in builds[0]["steps"]),
                "Missing standalone Windows smoke test")
    prefix = "r2w-portable" if portable else "r2w-bin"
    name = f"{prefix}-{commit}-x64-a{attempt}"
    matches = [a for a in artifacts if a["name"] == name]
    require(len(matches) == 1, "Missing or ambiguous Windows archive")
    item = matches[0]
    origin = item["workflow_run"]
    require(not item["expired"] and origin["id"] == rid and origin["head_sha"] == commit
            and origin["head_branch"] == "main"
            and origin["repository_id"] == origin["head_repository_id"] == run["repository"]["id"]
            and re.fullmatch("sha256:[0-9a-f]{64}", item["digest"] or ""), "Bad artifact provenance")
    return item


def ci(commit, wait=False, portable=False):
    # Windows может собираться 45 минут, затем до 25 минут идут проверки.
    # Оставляем ещё пять минут на запуск заданий и обновление статуса.
    deadline = time.monotonic() + 75 * 60
    while True:
        runs = pages(f"actions/workflows/windows.yml/runs?head_sha={commit}")
        try:
            run = choose_run([r for p in runs for r in p["workflow_runs"]], commit)
            break
        except PendingBuild as pending:
            if not wait or time.monotonic() >= deadline:
                raise
            print(pending, flush=True)
            time.sleep(20)
    path = f'actions/runs/{run["id"]}'
    jobs = pages(path + '/jobs?filter=all')
    artifacts = pages(path + '/artifacts')
    item = select_artifact(run, [j for p in jobs for j in p["jobs"]],
                           [a for p in artifacts for a in p["artifacts"]], portable=portable)
    return {"repo": REPO, "feed": SITE + "/latest", "sha": commit, "run_id": run["id"],
            "run_number": run["run_number"], "attempt": run["run_attempt"]}, item


def extract(archive, digest, info, version):
    require("sha256:" + sha(archive) == digest, "GitHub artifact digest mismatch")
    with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
        require(sorted(bundle.namelist()) == sorted([EXE, "r2w.json", "build-info.json"])
                and all(0 < e.file_size <= 32*1024*1024 for e in bundle.infolist()), "Unexpected CI files")
        binary = bundle.read(EXE)
        expected = {"version": version, "sha256": sha(binary)}
        require(json.loads(bundle.read("build-info.json")) == dict(info, **expected),
                "CI metadata mismatch")
        manifest = dict(expected, product="io.github.t0fox.r2w", target="x86_64-pc-windows-msvc")
        require(json.loads(bundle.read("r2w.json")) == manifest, "Binary or platform mismatch")
        return binary, manifest


def extract_portable(archive, digest):
    require("sha256:" + sha(archive) == digest, "Bad portable artifact digest")
    with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
        require(bundle.namelist() == [PORTABLE]
                and 0 < bundle.getinfo(PORTABLE).file_size <= 32*1024*1024,
                "Unexpected portable files")
        data = bundle.read(PORTABLE)
        require(data.startswith(b"MZ"), "Not a Windows executable")
        return data


def sources(commit):
    # Экспортируем разрешённые файлы непосредственно из проверенного дерева Git.
    # Обычные шаблоны Git охватывают вложенные пути, включая отчёты в docs/results/.
    archive = command("git", "archive", "--format=tar", "--prefix=r2w-source/", commit, "--",
                      "Cargo.toml", "Cargo.lock", ".cargo/config.toml", "desktop", "engine",
                      "service", "packaging", "tests", "LICENSE", "THIRD_PARTY_NOTICES.md",
                      ":(glob)docs/*.txt", "docs/build.md")
    return lzma.compress(archive)


def verify(path, public=PUBLIC):
    command("openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", public,
            "-in", path, "-sigfile", str(path) + ".sig")


def sign(directory, pem=None):
    with tempfile.TemporaryDirectory() as work:
        key, public = Path(work)/"key.pem", Path(work)/"public.pem"
        if pem is None:
            command("openssl", "genpkey", "-algorithm", "Ed25519", "-out", key)
        else:
            require(pem.strip(), "Set R2W_ED25519_PRIVATE_KEY in r2w-signing")
            key.touch(mode=0o600)
            key.write_text(pem.strip()+"\n")
        command("openssl", "pkey", "-in", key, "-pubout", "-out", public)
        if pem is not None:
            require(public.read_text().strip() == PUBLIC.read_text().strip(), "Signing key mismatch")
        for filename in SIGNED:
            path = directory/filename
            command("openssl", "pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", path,
                    "-out", str(path)+".sig")
            verify(path, public)
        audit(directory, public)
        return public.read_bytes()


def audit(directory, public=PUBLIC):
    require({p.name for p in directory.iterdir()} == FILES, "Incomplete release")
    for name in SIGNED:
        verify(directory/name, public)
    manifest = json.loads((directory/"r2w.json").read_bytes())
    for name, prefix in [(EXE, ""), (PORTABLE, "portable_"), (SOURCE, "source_")]:
        data = (directory/name).read_bytes()
        require(sha(data) == manifest[prefix+"sha256"] and len(data) == manifest[prefix+"size"],
                "Asset differs from signed manifest")
    require((directory/"SHA256SUMS").read_bytes() == sums(directory), "Checksum mismatch")
    catalog = json.loads((directory/"catalog.json").read_bytes())
    require(catalog["releases"][0] == manifest and catalog["format"] == 1,
            "Catalog does not match the release")
    return manifest


def sums(directory):
    return "".join(f"{sha((directory/f).read_bytes())}  {f}\n"
                   for f in [PORTABLE, EXE, SOURCE, "r2w.json", "catalog.json"]).encode()


def latest():
    releases = pages("releases")
    stable = [r for p in releases for r in p if not r["draft"] and not r["prerelease"]]
    # GitHub может отметить предварительную версию как Latest. У неё нет
    # метаданных обновления. При наличии подписанной серии проверяем,
    # что Latest указывает на эту серию, и сверяем её каталог перед выпуском.
    if all(re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+-preview\.[0-9]+", item["tag_name"])
           for item in stable):
        return releases, None
    current = api("releases/latest")
    require(RELEASE_TAG.fullmatch(current["tag_name"]), "Unmanaged latest release")
    return releases, current


def download_assets(release, directory, names):
    selected = [a for a in release["assets"] if a["name"] in names]
    require(sorted(a["name"] for a in selected) == sorted(names), "Missing release assets")
    for a in selected:
        data = api(f'releases/assets/{a["id"]}', "-H", "Accept: application/octet-stream", raw=True)
        (directory/a["name"]).write_bytes(data)


def previous_catalog(releases, current, version):
    if not current:
        return []
    with tempfile.TemporaryDirectory() as work:
        directory = Path(work)
        download_assets(current, directory, {"catalog.json", "catalog.json.sig"})
        verify(directory/"catalog.json")
        catalog = json.loads((directory/"catalog.json").read_bytes())
    old = catalog["releases"]
    require(catalog["format"] == 1 and old[0]["release_id"] == current["tag_name"],
            "Previous catalog mismatch")
    require(tuple(map(int,version.split("."))) > tuple(map(int,old[0]["version"].split("."))),
            "Run Windows Desktop for a higher version, or retry only the mirror")
    keep = catalog_candidates(releases, current["tag_name"])
    return [r for r in old if r["release_id"] in keep][:14]


def package():
    head = os.environ["GITHUB_SHA"]
    commit = build_sha(head, os.getenv("REQUESTED_BUILD_SHA"))
    info, item = ci(commit, wait=True)
    archive = api(f'actions/artifacts/{item["id"]}/zip', raw=True)
    version = tomllib.loads(git("show", commit+":Cargo.toml"))["workspace"]["package"]["version"]
    require(version.endswith(".0"), "Version must be major.minor.0")
    version = version[:-1] + str(info["run_number"])
    binary, manifest = extract(archive, item["digest"], info, version)
    other_info, standalone = ci(commit, portable=True)
    require(other_info == info, "Portable and installed editions came from different runs")
    data = api(f'actions/artifacts/{standalone["id"]}/zip', raw=True)
    portable = extract_portable(data, standalone["digest"])
    manifest.update(portable_sha256=sha(portable), portable_size=len(portable))
    source = sources(commit)
    releases, previous = latest()
    base = previous["tag_name"] if previous else ""
    old = previous_catalog(releases, previous, version)
    override = os.getenv("CHANGELOG_BASE")
    require(not override or (os.getenv("DRY_RUN") == "true" and RELEASE_TAG.fullmatch(override)),
            "changelog_base is validation-only")
    OUT.mkdir(parents=True)
    REPORT.mkdir(parents=True)
    os.environ["CHANGELOG_ARTIFACT_DIR"] = str(REPORT)
    changelog.main("generate", override or base, head)
    notes = (REPORT/"notes.md").read_text().strip()
    date = dt.datetime.fromtimestamp(int(git("show", "-s", "--format=%ct", commit)), dt.timezone.utc)
    tag = f'r2w-{date:%Y%m%d-%H%M}-{commit[:7]}-{info["run_id"]}'
    manifest.update(release_id=tag, sha=commit, date=date.isoformat(), size=len(binary),
                    source_sha256=sha(source), source_size=len(source), notes=notes)
    if len(encode(manifest)) > 4096 and not os.getenv("MANUAL_NOTES"):
        manifest["notes"] = changelog.compact_notes(notes, 3000)
    require(len(encode(manifest)) <= 4096, "Shorten notes to fit a 4096-byte signed update")
    (OUT/PORTABLE).write_bytes(portable)
    (OUT/EXE).write_bytes(binary)
    (OUT/SOURCE).write_bytes(source)
    (OUT/"r2w.json").write_bytes(encode(manifest))
    (OUT/"catalog.json").write_bytes(encode({"format":1, "releases":[manifest,*old]}))
    (OUT/"SHA256SUMS").write_bytes(sums(OUT))
    (REPORT/"plan.json").write_bytes(encode(dict(head=head, base=base, ci=info, digest=item["digest"], portable_digest=standalone["digest"])))
    with tempfile.TemporaryDirectory() as work:
        scratch = Path(work)/"release"
        shutil.copytree(OUT, scratch)
        ephemeral = Path(work)/"test-public.pem"
        ephemeral.write_bytes(sign(scratch))
        command("node", "scripts/check-site-delivery.mjs", scratch, ephemeral)
        print("Verified installer, source and update feed in an isolated Worker")
    require(ci(commit, portable=True) == (info, standalone), "Portable CI changed")
    require(ci(commit) == (info, item), "Windows CI changed during verification")
    print(f"Verified R2W Desktop {version} · {tag} · {manifest['sha256']}")


def confirm_head(head):
    require(head == os.environ["GITHUB_SHA"] == api("git/ref/heads/main")["object"]["sha"],
            "main moved. Restart from its latest commit")


def production_sign():
    key = os.environ.pop("R2W_ED25519_PRIVATE_KEY", "")
    require((REPORT/"plan.json").is_file(), "No validated package")
    sign(OUT, key)


def preflight():
    plan = json.loads((REPORT/"plan.json").read_bytes())
    confirm_head(plan["head"])
    info, item = ci(build_sha(plan["head"], plan["ci"]["sha"]))
    require(info == plan["ci"] and item["digest"] == plan["digest"], "Windows CI changed")
    standalone_info, standalone = ci(info["sha"], portable=True)
    require(standalone_info == info and standalone["digest"] == plan["portable_digest"],
            "Portable artifact changed")
    _, current = latest()
    require((current["tag_name"] if current else "") == plan["base"], "Latest release changed")
    return plan


def publish():
    plan = preflight()
    manifest = audit(OUT)
    tag = manifest["release_id"]
    require(RELEASE_TAG.fullmatch(tag) and manifest["sha"] == plan["ci"]["sha"], "Tag mismatch")
    date = dt.datetime.fromisoformat(manifest["date"]).astimezone(dt.timezone(dt.timedelta(hours=3)))
    title = f'R2W Desktop {manifest["version"]} · {date:%d.%m.%Y} ({manifest["sha"][:7]})'
    base = f"https://github.com/{REPO}/releases/download/{tag}"
    body = (f"**[Скачать R2W.exe без установки]({base}/{PORTABLE})** · "
            f"[Установщик со службой]({base}/{EXE})\n\n"
            f"SHA-256 R2W.exe `{manifest['portable_sha256']}`\n\n"
            + (REPORT/"release-body.md").read_text())
    body += f'\n[Скачать для Windows 11 x64]({SITE}/)\n\nSHA-256 установщика `{manifest["sha256"]}`\n'
    form = dict(name=title, tag_name=tag, target_commitish=plan["head"], draft=True,
                prerelease=False, body=body)
    require(not git("tag", "--list", tag), "Tag exists")
    draft = api("releases", "--method", "POST", "--input", "-", data=encode(form))
    rid = draft["id"]
    for name in sorted(FILES):
        url = f"https://uploads.github.com/repos/{REPO}/releases/{rid}/assets?name={name}"
        # Данные авторизации передаём только при загрузке на GitHub, вне аргументов процесса.
        auth = 'header = "Authorization: Bearer ' + os.environ["GH_TOKEN"] + '"\n'
        command("curl", "--config", "-", "--fail", "--silent", "--show-error", "--max-time", "180",
                "-H", "Content-Type: application/octet-stream", "--data-binary", "@"+str(OUT/name),
                url, data=auth.encode())
    release = api(f"releases/{rid}")
    require(release["draft"] and release["tag_name"] == tag
            and {a["name"] for a in release["assets"]} == FILES, "Bad draft assets")
    with tempfile.TemporaryDirectory() as work:
        directory = Path(work)
        download_assets(release, directory, FILES)
        audit(directory)
        require(all((OUT/f).read_bytes() == (directory/f).read_bytes() for f in FILES),
                "GitHub draft did not round-trip")
    confirm_head(plan["head"])
    api(f"releases/{rid}", "--method", "PATCH", "-F", "draft=false", "-f", "make_latest=true")
    require(api("releases/latest")["id"] == rid, "GitHub latest mismatch")
    print("Published", tag)


def mirror():
    _, current = latest()
    require(current, "No published release")
    with tempfile.TemporaryDirectory() as work:
        directory = Path(work)
        download_assets(current, directory, FILES)
        m = audit(directory)
        require(current["tag_name"] == m["release_id"], "Wrong release identity")
        curl = ["curl", "--max-time", "90", "--fail", "--silent", "--show-error"]
        # Обновление Pages идёт асинхронно. До удаления старых выпусков
        # сверяем байты всех файлов, включая канал настольного клиента.
        for file in ("release.json", "latest/r2w.json", "latest/r2w.json.sig",
                     "latest/"+EXE, "latest/"+PORTABLE, "latest/"+SOURCE):
            local = "r2w.json" if file == "release.json" else file.split("/")[-1]
            for attempt in range(10):
                try:
                    data = command(*curl, f'{SITE}/{file}?v={m["release_id"]}-{attempt}')
                    if data == (directory/local).read_bytes():
                        break
                except subprocess.CalledProcessError:
                    pass
                time.sleep(6)
            else:
                raise ValueError(f"Pages did not deliver the verified file {file}")
        # Сохраняем исходный адрес для старых установок.
        # Новый сайт и клиент обновления не используют это дополнительное зеркало.
        headers = []
        for name, file in (("manifest","r2w.json"), ("signature","r2w.json.sig")):
            headers.extend(["-H","X-R2W-"+name+": "+base64.b64encode((directory/file).read_bytes()).decode()])
        packet = directory/"upload.bin"
        packet.write_bytes((directory/EXE).read_bytes()+(directory/SOURCE).read_bytes())
        try:
            require(command(*curl, *headers, "-H", "Content-Type: application/octet-stream",
                            "--data-binary", "@"+str(packet), LEGACY_SITE+"/api/publish") == b"OK",
                    "Legacy mirror rejected the release")
            require(command(*curl, LEGACY_SITE+"/latest/r2w.json") == (directory/"r2w.json").read_bytes(),
                    "Legacy manifest mismatch")
        except (ValueError, subprocess.CalledProcessError):
            print("::warning::Older clients may need a manual upgrade from GitHub Releases")
        OUT.mkdir(exist_ok=True, parents=True)
        for file in FILES:
            shutil.copyfile(directory/file, OUT/file)
        print("Verified downloads", SITE, m["version"])


def cleanup():
    manifest = audit(OUT)
    releases, current = latest()
    tag = manifest["release_id"]
    require(current and current["tag_name"] == tag, "Release changed before cleanup")
    catalog = json.loads((OUT/"catalog.json").read_bytes())
    for rid, old in prune_candidates(releases, tag, catalog):
        # Совпадения имени недостаточно для удаления другого выпуска.
        release = api(f"releases/{rid}")
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            download_assets(release, folder, {"r2w.json", "r2w.json.sig"})
            verify(folder/"r2w.json")
            data = json.loads((folder/"r2w.json").read_bytes())
            require(data["release_id"] == old and data["product"] == "io.github.t0fox.r2w"
                    and release["tag_name"] == old and not release["draft"] and not release["prerelease"],
                    "Unmanaged old release")
        api(f"releases/{rid}", "--method", "DELETE")
        api(f"git/refs/tags/{old}", "--method", "DELETE")


if __name__ == "__main__":
    require(os.environ.get("GITHUB_REPOSITORY") == REPO, "Run this workflow in t0fox/r2w")
    mode = sys.argv[1]
    if mode != "package":
        require(os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
                and os.environ.get("GITHUB_REF") == "refs/heads/main"
                and os.environ.get("DRY_RUN") == "false", "Manual publication from main only")
    {"package":package, "preflight":preflight, "sign":production_sign,
     "publish":publish, "mirror":mirror, "cleanup":cleanup}[mode]()
