#!/usr/bin/env bash
# Сравниваем пакеты в копии без сети, драйвера, интерфейса и прав администратора.
set -euo pipefail
upstream=$(realpath "${1:?Pass the path to the R2O Git repository}")
cd "$(dirname "$0")/.."
python3 qa/compare_upstream.py "$upstream"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
cp -R Cargo.toml Cargo.lock engine service desktop "$work/"
cp qa/replay.rs "$work/engine/tests/replay.rs"
rev=$(python3 -c 'import tomllib; print(tomllib.load(open("engine/Cargo.toml","rb"))["dependencies"]["r2o-core"]["rev"])')
for fixture in quic_v2_initial.bin quic_v1_initial_no_sni.bin; do
    git -C "$upstream" show "$rev:crates/r2o-core/tests/fixtures/$fixture" > "$work/engine/tests/fixtures/$fixture"
done
python3 qa/replay.catalog.py "$upstream" "$work"
cargo test --locked --manifest-path "$work/Cargo.toml" -p r2w-engine --test replay --test catalog_replay --test groups_replay -- parity_ --nocapture --test-threads=1
# Компилируем только проверенные функции стоимости из той же ревизии.
# Не выполняем код из рабочей копии или изменяемой ветки R2O.
git -C "$upstream" show "$rev:crates/r2o-controller/src/discovery/outcomes.rs" > "$work/outcomes.rs"
python3 - "$work" <<'PY'
from pathlib import Path
import sys
work = Path(sys.argv[1])
s = (work / "outcomes.rs").read_text()
def section(start, end):
    begin = s.index(start)
    return s[begin:s.index(end, begin)]
parts = [
    section("const DAY:", "const SAVE_INTERVAL:"),
    section("pub(super) const REPEATED_EVIDENCE_RANK:", ";") + ";",
    "impl Entry {",
    section("fn record_cost(", "pub struct Outcomes {"),
    section("fn fresh(at: u64, now:", "impl Outcomes {"),
]
(work / "engine/src/upstream_cost.rs").write_text("\n".join(parts))
PY
cat qa/learning.rs >> "$work/engine/src/learning.rs"
cargo test --locked --manifest-path "$work/Cargo.toml" -p r2w-engine --lib -- parity_ --nocapture --test-threads=1
