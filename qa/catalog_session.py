"""Проверка загрузки каталога в отдельном процессе R2W и передачи в панель."""
from pathlib import Path
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

from verify_portable import verify

root = Path(__file__).resolve().parents[1]
build = root / "build"
exe = Path(sys.argv[1]).resolve(strict=True)
fixture = Path(sys.argv[2]).resolve(strict=True)
verified = verify(root, exe)
data = json.loads(fixture.read_bytes())
state = dict(enabled=False, telegram=False,
             catalog=dict(rows=data["catalog"], boxes=data["boxes"], experience=data["experience"]))
assert len(state["catalog"]["rows"]) == 683 and len(state["catalog"]["boxes"]) == 1
with tempfile.TemporaryDirectory(dir=build, prefix="catalog-session-") as work:
    folder = Path(work)
    # Отдельная копия не меняет дерево исходников, службу и настройки пользователя.
    for name in ("engine", "desktop", "service"):
        shutil.copytree(root / name, folder / name)
    for name in ("Cargo.toml", "Cargo.lock"):
        shutil.copyfile(root / name, folder / name)
    shutil.copyfile(root / "qa/catalog-session.rs", folder / "engine/tests/catalog_session.rs")
    session = folder / "session"
    session.mkdir()
    for name in ("r2w-engine.exe", "WinDivert.dll"):
        shutil.copyfile(build / name, session / name)
        expected = "r2w-service.exe" if name == "r2w-engine.exe" else name
        assert hashlib.sha256((session / name).read_bytes()).hexdigest() == verified["embedded"][expected]
    (session / "state.json").write_text(json.dumps(state), encoding="utf-8")
    subprocess.run(["cargo", "test", "--locked", "--offline", "--release", "--target",
                    "x86_64-pc-windows-msvc", "--manifest-path", folder / "Cargo.toml",
                    "-p", "r2w-engine", "--test", "catalog_session", "--", "--nocapture"],
                   cwd=root, env=dict(os.environ, QA_CATALOG_DIR=str(session),
                                      CARGO_TARGET_DIR=str(folder / "target")), check=True)
    for n in (1, 2):
        shot = session / f"render-{n}"
        snapshot = session / f"snapshot-{n}.json"
        subprocess.run([exe, "--ui-test", shot, snapshot, "default"], cwd=session,
                       timeout=60, check=True, creationflags=subprocess.CREATE_NO_WINDOW)
        family = json.loads((shot / "family.json").read_bytes())
        assert [r[2] for r in family if r[0].startswith("fold:family:")] == ["1 домен"], family
        assert any(r[0].startswith("plan:") and r[1].startswith("Коробка 1") for r in family), family
        info = json.loads((shot / "filters.json").read_bytes())
        assert info["distribution"] == [["box-без-приметы", 683, 6]], info
        assert info["rechecks"] == 25 and info["addresses"] == 2, info
        assert (shot / "history-merged.png").is_file()
        if n == 1:
            shutil.copyfile(shot / "history-merged.png", build / "history-merged.png")
        rows = json.loads(snapshot.read_bytes())["experience"]
        merged = [r for r in rows if r.get("merged_from")]
        assert len(merged) == 16
        assert all(r["merged_from"] != r["owner"]["plan_id"] for r in merged)
        if n == 1:
            restored = rows
        else:
            assert restored == rows
        if len(sys.argv) > 3:
            subprocess.run(["node", root / "qa/compare_plans.mjs", sys.argv[3], session,
                            snapshot, shot], timeout=30, check=True)
        print(f"Цикл {n}, проверено отображение в Slint", info["distribution"],
              "обновлённых ссылок в истории", len(merged))
    shot = session / "series"
    subprocess.run([exe, "--ui-test", shot, session / "owners-history.json", "series"],
                   cwd=session, timeout=30, check=True, creationflags=subprocess.CREATE_NO_WINDOW)
    shutil.copyfile(shot / "history-owners.png", build / "history-owners.png")
    print("Смена плана и возврат, 2 перезапуска, две серии, раздельные замеры и переходы из истории")
    for family in (4, 6):
        shot = session / f"owners-{family}"
        snapshot = session / f"owners-{family}.json"
        subprocess.run([exe, "--ui-test", shot, snapshot, "default"], cwd=session,
                       timeout=60, check=True, creationflags=subprocess.CREATE_NO_WINDOW)
        info = json.loads((shot / "filters.json").read_bytes())
        distribution = info["distribution"]
        assert len(distribution) == 3, info
        expected = json.loads(snapshot.read_bytes())
        counts = {b["id"]: [0, len(b["plans"])] for b in expected["boxes"]}
        for row in expected["catalog"]:
            counts[row["report"]["box_id"]][0] += 1
        assert {box: [targets, plans] for box, targets, plans in distribution} == counts, info
        assert sorted(row[1] for row in distribution) == [1, 2, 2], info
        print(f"IPv{family}, распределение после перезапуска и передачи в Slint", distribution)
