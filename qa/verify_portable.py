"""Побайтовая сверка содержимого portable EXE с файлами этой же сборки."""

import hashlib
import json
from pathlib import Path
import sys


def verify(root, executable):
    build = root / "build"
    inputs = [
        root / "target/x86_64-pc-windows-msvc/release/r2w-service.exe",
        build / "WinDivert.dll",
        build / "WinDivert64.sys",
        build / "WinDivert-LICENSE.txt",
        root / "docs/public-suffix-list.txt",
    ]
    exe = executable.read_bytes()
    embedded = {}
    for path in inputs:
        data = path.read_bytes()
        if not data or exe.count(data) != 1:
            raise ValueError(f"{executable.name} должен содержать одну копию {path.name} из текущей сборки")
        embedded[path.name] = hashlib.sha256(data).hexdigest()
    return dict(sha256=hashlib.sha256(exe).hexdigest(), bytes=len(exe), embedded=embedded)


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    executable = Path(sys.argv[1]) if len(sys.argv) > 1 else root / "build/portable/R2W.exe"
    result = verify(root, executable)
    report = root / "build/portable-embedded.json"
    report.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"Проверены служба, DLL, SYS и лицензии. SHA-256 {result['sha256']}")
