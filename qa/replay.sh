#!/usr/bin/env bash
# Run offline packet comparisons in a copy. No network driver, GUI or root.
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
cargo test --locked --manifest-path "$work/Cargo.toml" -p r2w-engine --test replay -- parity_ --nocapture --test-threads=1
