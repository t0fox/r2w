"""Проверка переименования папок установщиком NSIS без установки и повышения прав."""
import ctypes
from ctypes import wintypes as w
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time


root = Path(__file__).resolve().parents[1]
compiler = Path(sys.argv[1]).resolve(strict=True)
api = ctypes.WinDLL("kernel32", use_last_error=True)
api.CreateFileW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID, w.DWORD, w.DWORD, w.HANDLE]
api.CreateFileW.restype = w.HANDLE
api.CloseHandle.argtypes = [w.HANDLE]


def check(folder, mode):
    dest = folder / mode
    dest.mkdir()
    setup = shutil.copyfile(folder / "check.exe", dest / "check.exe")
    stage, app = dest / "stage", dest / "app"
    stage.mkdir()
    (stage / "sample").write_bytes(b"new")
    if mode == "occupied":
        app.mkdir()
        (app / "sample").write_bytes(b"old")
    lock = None
    try:
        if mode in ("transient", "locked"):
            # Разрешаем чтение и запись, но не удаление и переименование.
            lock = api.CreateFileW(str(stage), 0x80000000, 3, None, 3, 0x02000000, None)
            if lock == w.HANDLE(-1).value:
                lock = None
                raise ctypes.WinError(ctypes.get_last_error())
        with subprocess.Popen([setup], cwd=dest) as proc:
            end = time.monotonic() + 10
            while not (dest / "ready").exists() and time.monotonic() < end and proc.poll() is None:
                time.sleep(0.01)
            assert (dest / "ready").exists()
            if mode == "transient":
                time.sleep(0.35)
                assert proc.poll() is None and not app.exists()
                assert api.CloseHandle(lock)
                lock = None
            rc = proc.wait(timeout=10)
    finally:
        if lock is not None:
            api.CloseHandle(lock)
    if mode in ("locked", "occupied"):
        assert rc == 50 and (stage / "sample").read_bytes() == b"new", (mode, rc)
        if mode == "occupied":
            assert (app / "sample").read_bytes() == b"old"
        else:
            assert not app.exists()
    else:
        assert rc == 0 and not stage.exists() and (app / "sample").read_bytes() == b"new", (mode, rc)
    print(mode, rc)


with tempfile.TemporaryDirectory(prefix="r2w-rename-") as temp:
    directory = Path(temp)
    shutil.copyfile(root / "packaging/rename.nsh", directory / "rename.nsh")
    (directory / "check.nsi").write_text(r'''
Unicode true
!include "LogicLib.nsh"
!include "rename.nsh"
Name "R2W"
OutFile "check.exe"
RequestExecutionLevel user
SilentInstall silent
Section
  FileOpen $0 "$EXEDIR\ready" w
  FileClose $0
  !insertmacro RenameFolder "$EXEDIR\stage" "$EXEDIR\app" failed
  Goto done
  failed:
  SetErrorLevel 50
  done:
SectionEnd
''', encoding="utf-8")
    subprocess.run([compiler, "/V2", "/INPUTCHARSET", "UTF8", "check.nsi"], cwd=directory, check=True)
    for mode in ("free", "transient", "locked", "occupied"):
        check(directory, mode)
