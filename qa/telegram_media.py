"""Проверка всего пути медиа Telegram на локальном TLS-сервере без аккаунта и внешней сети."""
from pathlib import Path
import os
import shutil
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
build = root / "build"
build.mkdir(exist_ok=True)
with tempfile.TemporaryDirectory(dir=build, prefix="media-h2-") as work:
    folder = Path(work)
    for name in ("engine", "desktop", "service", "tests", "qa"):
        shutil.copytree(root / name, folder / name, ignore=shutil.ignore_patterns("__pycache__"))
    for name in ("Cargo.toml", "Cargo.lock"):
        shutil.copyfile(root / name, folder / name)

    # В рабочем дереве конструктор сеанса остаётся закрытым. Изолированная
    # копия получает тестовую точку входа без доступа к настройкам Windows.
    module = folder / "service/src/telegram"
    with (module / "policy.rs").open("a", encoding="utf-8") as policy:
        policy.write("""
#[cfg(test)]
pub(super) fn relay_fixture() -> (Arc<Activity>, Session) {
    let a = Arc::<Activity>::default();
    let s = Session::new(a.clone(), Edge {
        path: Transport::MediaH2, dc: 4, media: true, name: "zone.example".into(),
        endpoint: "127.0.0.1:443".parse().unwrap(),
    }, false);
    s.activate(None);
    (a, s)
}
""")
    with (module / "cf_h2/tests.rs").open("a", encoding="utf-8") as tests:
        tests.write('\ninclude!("../../../../qa/telegram-media.rs");\n')
    # У изменённой службы то же имя тестового EXE, что и у обычной сборки.
    # Отдельный каталог исключает повторное использование чужого стенда.
    env = dict(os.environ, CARGO_TARGET_DIR=str(folder / "target"))
    proc = subprocess.run(
        ["cargo", "test", "--locked", "--release", "--offline",
         "--target", "x86_64-pc-windows-msvc", "--manifest-path", folder / "Cargo.toml",
         "-p", "r2w-service", "--", "relay_media_local_roundtrip", "--nocapture"],
        cwd=root, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        encoding="utf-8", errors="replace", timeout=600)
    print(proc.stdout, end="")
    proc.check_returncode()
    if "1 passed; 0 failed" not in proc.stdout or proc.stdout.count("Кадрирование ") != 3:
        raise RuntimeError("Нужны три полных обмена через HTTP/2")
