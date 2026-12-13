"""Временные файлы portable и потеря владельца на Windows без UAC и запуска драйвера."""
from pathlib import Path
import ctypes
from ctypes import wintypes
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

root = Path(__file__).resolve().parents[1]
build = root / "build"
kernel = ctypes.WinDLL("kernel32", use_last_error=True)
kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel.OpenProcess.restype = wintypes.HANDLE
kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
kernel.CloseHandle.argtypes = [wintypes.HANDLE]


def compile_fixture(directory):
    for name in ("engine", "service", "desktop"):
        shutil.copytree(root / name, directory / name)
    (directory / "docs").mkdir()
    shutil.copyfile(root / "docs/public-suffix-list.txt", directory / "docs/public-suffix-list.txt")
    for name in ("Cargo.lock", "Cargo.toml"):
        shutil.copyfile(root / name, directory / name)
    (directory / "build").mkdir()
    for name in ("r2w-engine.exe", "WinDivert.dll", "WinDivert64.sys", "WinDivert-LICENSE.txt"):
        shutil.copyfile(build / name, directory / "build" / name)
    src = directory / "desktop/src"
    with (src / "portable.rs").open("a", encoding="utf-8") as file:
        file.write("\n" + (root / "qa/portable-fixture.rs").read_text(encoding="utf-8"))
    with (src / "portable/cleanup.rs").open("a", encoding="utf-8") as file:
        file.write("""
impl Guard {
    pub(super) fn helper_pid(&self) -> u32 { self.waiter.as_ref().unwrap().id() }
}
""")
    with (directory / "desktop/Cargo.toml").open("a", encoding="utf-8") as file:
        file.write('\n[[bin]]\nname = "portable-fixture"\npath = "src/main.rs"\n')
    (src / "main.rs").write_text("""
#![windows_subsystem = "windows"]
#![allow(dead_code)]
mod portable;
fn main() -> std::io::Result<()> {
    let mode = std::env::args().nth(1).unwrap();
    if mode == "--portable-cleanup" { return portable::cleanup::watch(); }
    portable::cleanup::retry();
    if mode == "retry" { return Ok(()) }
    portable::fixture(&mode)
}
""", encoding="utf-8")
    target = "x86_64-pc-windows-msvc"
    subprocess.run(["cargo", "build", "--offline", "--locked", "--release", "--target", target,
                    "--features", "portable", "-p", "r2w-desktop", "--bin", "portable-fixture"],
                   cwd=directory, env=dict(os.environ, CARGO_TARGET_DIR=str(root / "target")), check=True)
    shutil.copyfile(root / "target" / target / "release/portable-fixture.exe", directory / "R2W.exe")


def wait_until(condition, seconds=10):
    until = time.monotonic() + seconds
    while not condition():
        if time.monotonic() > until:
            raise TimeoutError("Не дождались условия на стенде")
        time.sleep(0.025)


def measure_waiter(exe, directory, env, key):
    # В поставляемой панели измеряем только процесс ожидания конца канала.
    def sample(child):
        handle = wintypes.HANDLE(int(child._handle))
        values = [ctypes.c_uint64() for _ in range(4)]
        assert kernel.GetProcessTimes(handle, *(ctypes.byref(v) for v in values))
        fields = (ctypes.c_size_t * 11)()
        assert kernel.K32GetProcessMemoryInfo(handle, ctypes.byref(fields), ctypes.sizeof(fields))
        return (values[2].value + values[3].value) / 10000, fields[2], fields[9]

    with subprocess.Popen([exe, "--portable-cleanup"], cwd=directory, env=env, stdin=subprocess.PIPE) as child:
        child.stdin.write(key.encode("ascii"))
        child.stdin.flush()
        time.sleep(0.3)
        assert child.poll() is None
        before = sample(child)
        start = time.perf_counter()
        time.sleep(2)
        cpu, ws, private = sample(child)
        elapsed = (time.perf_counter() - start) * 1000
        child.stdin.close()
        assert child.wait(12) == 0
    return dict(cpuMs=cpu-before[0], elapsedMs=round(elapsed, 2), workingSet=ws, privateBytes=private)


def run(directory, binary):
    temp = directory / "tmp"
    temp.mkdir()
    exe = directory / "R2W.exe"
    release = directory / "R2W-release.exe"
    shutil.copyfile(binary, release)
    env = dict(os.environ, TEMP=str(temp), TMP=str(temp))
    data = directory / "R2W.data"
    data.mkdir()
    results = []
    for mode in ("stop", "crash", "bootstrap", "locked", "replaced", "linked", "delayed"):
        ready = directory / "ready.json"
        ready.unlink(missing_ok=True)
        finish = directory / "finish"
        finish.unlink(missing_ok=True)
        app = subprocess.Popen([exe, mode], cwd=directory, env=env)
        handles = []
        lock = None
        try:
            wait_until(lambda: ready.exists() or app.poll() is not None, 15)
            assert app.poll() is None, (mode, app.returncode)
            name, pid, helper = json.loads(ready.read_bytes())
            folder = Path(name)
            assert folder.parent == temp and folder.name.startswith(f"R2W-{app.pid}-")
            journal = data / f"pending-{folder.name}.json"
            assert journal.is_file()
            for process in (pid, helper):
                handle = kernel.OpenProcess(0x00100000, False, process)
                assert handle and kernel.WaitForSingleObject(handle, 0) == 258
                handles.append(handle)
            # Другой экземпляр не должен убирать действующий сеанс.
            subprocess.run([exe, "retry"], cwd=directory, env=env, check=True, timeout=10)
            assert journal.is_file() and (folder / "R2W-Engine.exe").is_file()
            driver = folder / "WinDivert64.sys"
            if mode in ("locked", "replaced", "linked"):
                lock = driver.open("rb")
            elif mode == "delayed":
                lock = (folder / "WinDivert.dll").open("rb")
            elif mode == "crash":
                (folder / "foreign.txt").write_text("keep")
            start = time.perf_counter()
            if mode == "stop":
                finish.touch()
            else:
                app.kill()
            app.wait(10)
            assert kernel.WaitForSingleObject(handles[0], 10000) == 0
            if mode == "delayed":
                time.sleep(0.3)
                assert journal.is_file() and kernel.WaitForSingleObject(handles[1], 0) == 258
                lock.close()
                lock = None
            assert kernel.WaitForSingleObject(handles[1], 12000) == 0
            elapsed = round(1000 * (time.perf_counter() - start), 2)
            pending = sorted(f.name for f in folder.iterdir()) if folder.exists() else []
            expected = ["WinDivert64.sys"] if lock else ["foreign.txt"] if mode == "crash" else []
            print(mode, pending, elapsed, flush=True)
            assert pending == expected
            assert journal.exists() == bool(lock)
            if mode != "bootstrap":
                state = json.loads((data / "state.json").read_bytes())
                assert not state["enabled"] and not state["telegram_cf"]
            if mode == "crash":
                assert (folder / "foreign.txt").read_text() == "keep"
            measurement = None
            if lock:
                lock.close()
                if mode == "replaced":
                    # Новый файл с тем же именем и размером не принадлежит сеансу.
                    driver.rename(folder / "old.sys")
                    shutil.copyfile(folder / "old.sys", driver)
                elif mode == "linked":
                    os.link(driver, folder / "another.sys")
                if mode == "locked":
                    measurement = measure_waiter(release, directory, env, folder.name)
                else:
                    subprocess.run([exe, "retry"], cwd=directory, env=env, check=True, timeout=10)
                assert not journal.exists()
                if mode == "replaced":
                    assert driver.is_file() and (folder / "old.sys").is_file()
                elif mode == "linked":
                    assert driver.is_file() and (folder / "another.sys").is_file()
                else:
                    assert not folder.exists()
            results.append(dict(mode=mode, pending=pending, exitMs=elapsed, waiter=measurement))
        finally:
            if app.poll() is None:
                app.kill()
                app.wait(10)
            if lock:
                lock.close()
            for handle in handles:
                kernel.CloseHandle(handle)
    return results


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir=build, prefix="portable-qa-") as work:
        path = Path(work).resolve()
        compile_fixture(path)
        binary = Path(sys.argv[1]) if len(sys.argv) > 1 else build / "portable/R2W.exe"
        report = run(path, binary.resolve(strict=True))
        (build / "cleanup.json").write_text(json.dumps(report, indent=2)+"\n", encoding="utf-8")
