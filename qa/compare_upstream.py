"""Check the upstream revision, imports and supported panel fragments locally.

Usage: python qa/compare_upstream.py ../r2o
The reference checkout may be on another branch. Only Git blobs at the locked
revision are consulted. This is a source consistency check, not an E2E test.
"""
import argparse
import subprocess
import tomllib
from pathlib import Path

root = Path(__file__).resolve().parents[1]
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument("upstream",type=Path)
args = parser.parse_args()

def load(path):
    return tomllib.loads((root / path).read_text(encoding="utf-8"))
core = load("engine/Cargo.toml")["dependencies"]["r2o-core"]
tg = load("service/Cargo.toml")["dependencies"]["tg-ws-proxy-rs"]
assert core == tg
rev = core["rev"]
for pkg in ("r2o-core", "tg-ws-proxy-rs"):
    (dep,) = [p for p in load("Cargo.lock")["package"] if p["name"] == pkg]
    assert dep["source"] == f"git+{core['git']}?rev={rev}#{rev}"


def source(name):
    return subprocess.check_output(["git", "-C", args.upstream, "show", rev + ":" + name]).decode()


def fragment(name, start, end):
    s = source(name)
    return s[s.index(start):s.index(end, s.index(start))].strip()

def check(name, code):
    assert code in (root / name).read_text(encoding="utf-8"), f"Upstream mismatch: {name}"
    print(f"{name} matches {rev[:7]} ({len(code.encode())} bytes)")

check("engine/src/meta-ranges.txt", source("router/files/meta-ranges.txt"))
check("engine/src/path/rtp.rs", fragment("crates/r2o-datapath/src/r2o_voice.rs",
      "#[derive(Default)]\nstruct RtpSequenceProgress", "/// Ждёт валидный Discovery-ответ"))
check("desktop/ui/cpu-history.js", fragment("crates/r2o-panel/assets/panel.js",
      "App.prototype.renderCpuHistory =", "App.prototype.renderDiscoveryMetrics ="))
check("desktop/ui/upstream.css", fragment("crates/r2o-panel/assets/panel.css",
      ".cpu-history {", ".discovery-cpu-details {"))
check("desktop/ui/gsap.js", source("crates/r2o-panel/assets/gsap.js"))
