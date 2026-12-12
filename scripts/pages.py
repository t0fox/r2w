"""Публикация только проверенного канала выпусков и статического сайта."""
from pathlib import Path
import tempfile
import shutil

import release as r


def build(root):
    _, current = r.latest()
    if not current:
        r.require(not (root / "latest").exists(), "Unverified download directory")
        (root / "release.json").write_bytes(b"null")
        print("Waiting for the first signed R2W release")
        return
    with tempfile.TemporaryDirectory() as work:
        source = Path(work)
        r.download_assets(current, source, r.FILES)
        manifest = r.audit(source)
        r.require(manifest["release_id"] == current["tag_name"]
                  and manifest["product"] == "io.github.t0fox.r2w"
                  and manifest["target"] == "x86_64-pc-windows-msvc", "Unexpected signed product")
        shutil.copytree(source, root / "latest")
        shutil.copyfile(source / "r2w.json", root / "release.json")
        print("Verified", manifest["release_id"])


if __name__ == "__main__":
    build(Path("website/dist/pages"))
