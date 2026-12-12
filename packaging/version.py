"""Задаёт версию в чистой копии CI. Повторный запуск в архиве исходников воспроизводит версию."""
from pathlib import Path
import argparse
import re
import tomllib

PACKAGES = ("r2w-desktop", "r2w-service", "r2w-engine")


def release_version(root, number):
    base = tomllib.loads((root / "Cargo.toml").read_text())["workspace"]["package"]["version"]
    if not re.fullmatch(r"\d+\.\d+\.0", base) or not 1 <= number <= 65535:
        raise ValueError("Expected major.minor.0 and a nonzero Windows build number up to 65535")
    return base[:-1] + str(number)


def stamp(root, number):
    version = release_version(root, number)
    old = version.rsplit(".", 1)[0] + ".0"
    lock = (root / "Cargo.lock").read_text()
    for name in PACKAGES:
        target = f'name = "{name}"\nversion = "{old}"'
        if lock.count(target) != 1:
            raise ValueError(f"Cargo.lock mismatch for {name}")
        lock = lock.replace(target, target.replace(old, version))
    output = {"Cargo.lock": lock}
    for path, pattern, count in (("Cargo.toml", f'version = "{old}"', 1),
                                 ("desktop/tauri.conf.json", f'"version": "{old}"', 1),
                                 ("packaging/setup.nsi", old, 1)):
        data = (root / path).read_text(encoding="utf-8")
        if data.count(pattern) != count:
            raise ValueError(f"Unexpected version in {path}")
        output[path] = data.replace(pattern, pattern.replace(old, version))
    for path, content in output.items():
        (root / path).write_text(content, encoding="utf-8", newline="\n")
    return version


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("number", type=int)
    args = parser.parse_args()
    print(stamp(Path.cwd(), args.number))
