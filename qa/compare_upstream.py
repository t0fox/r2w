"""Сверка R2O без изменения рабочих копий. Дополнительное сравнение только читает деревья Git.

python3 qa/compare_upstream.py ../r2o [--against origin/main]"""
import argparse
import hashlib
import re
import subprocess
import sys
import tomllib
from pathlib import Path

root = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("upstream", type=Path)
parser.add_argument("--against", help="additional R2O commit or local ref to compare to the pin")
args = parser.parse_args()


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def git(*command):
    return subprocess.check_output(["git", "-C", args.upstream, *command])


def load(path):
    return tomllib.loads((root / path).read_text(encoding="utf-8"))


core = load("engine/Cargo.toml")["dependencies"]["r2o-core"]
tg = load("service/Cargo.toml")["dependencies"]["tg-ws-proxy-rs"]
require(core == tg, "Engine and Telegram use different revisions")
rev = core["rev"]
require(core["git"] == "https://github.com/t0fox/r2o" and re.fullmatch("[0-9a-f]{40}", rev),
        "Expected an immutable t0fox/r2o revision")
lock = load("Cargo.lock")
for pkg in ("r2o-core", "tg-ws-proxy-rs"):
    sources = [p.get("source") for p in lock["package"] if p["name"] == pkg]
    require(sources == [f"git+{core['git']}?rev={rev}#{rev}"], f"Check Cargo.lock for {pkg}")


def source(name):
    return git("show", rev + ":" + name)


def fragment(name, start, end):
    s = source(name).decode()
    i = s.index(start)
    return s[i:s.index(end, i)].strip()


def check(name, code):
    require(code in (root / name).read_text(encoding="utf-8"), f"Upstream mismatch: {name}")
    print(f"{name} matches {rev[:7]} ({len(code.encode())} bytes)")


def verify_file(name, original):
    require((root / name).read_bytes() == source(original), f"File differs: {name} vs {original}")


verify_file("engine/src/psl_rules.txt", "crates/r2o-controller/data/psl_rules.txt")
verify_file("docs/public-suffix-list.txt", "docs/licenses/public-suffix-list.txt")
check("engine/src/domain.rs", fragment("crates/r2o-controller/src/domain.rs",
      "//! Проверка доменных имён", "/// Проверить, совпадает ли").replace("../data/psl_rules.txt", "psl_rules.txt"))
verify_file("engine/src/meta-ranges.txt", "router/files/meta-ranges.txt")
verify_file("engine/tests/fixtures/client.bin",
            "crates/r2o-controller/tests/fixtures/legacy-youtube-c.bin")
verify_file("engine/tests/fixtures/quic_v1_initial.bin",
            "crates/r2o-core/tests/fixtures/quic_v1_initial.bin")
verify_file("desktop/release-public.pem", "crates/r2o-manager/release-public.pem")
assets = "crates/r2o-panel/assets/"
verify_file("desktop/slint/assets/favicon.svg", assets + "favicon.svg")
# R2O поставляет WebP, в Slint остаётся PNG с теми же пикселями RGBA.
# Обе суммы фиксируют сверенную пару без установки декодеров в Windows CI.
require(hashlib.sha256(source(assets + "meta-marks.webp")).hexdigest()
        == "06060a5362dc2b3b5a79c286286feb1fc7005ebd61b4d32c56669836c57b2110", "Verify updated WebP")
require(hashlib.sha256((root / "desktop/slint/assets/meta-marks.png").read_bytes()).hexdigest()
        == "a1ea7b8ee1aa920f01e36fb0f2aa333625d3417903e3375df46203854c0dbbf4", "Verify updated PNG")
for font in ("manrope", "plexmono", "unbounded"):
    name = f"OFL-{font}.txt"
    verify_file("desktop/slint/assets/" + name, assets + "fonts/" + name)
html = source(assets + "index.html").decode()
for svg in (root / "desktop/slint/assets").glob("*.svg"):
    if svg.stem == "favicon":
        continue
    body = svg.read_text(encoding="utf-8").split(">", 1)[1].split("</svg>")[0]
    require(f'<symbol id="i-{svg.stem}" viewBox="0 0 24 24">{body}</symbol>' in html, f"Icon differs: {svg.name}")
verify_file("engine/src/r2o_volume.rs", "crates/r2o-controller/src/r2o_volume.rs")
verify_file("service/src/telegram/mtproto_response_observer.tsv",
            "crates/r2o-telegram/tests/fixtures/mtproto_response_observer.tsv")
print(f"Verified imported files and Slint icons at {rev}")

check("engine/src/protector.rs", fragment("crates/r2o-telegram/src/meta_edge.rs",
      "pub const META_HOSTS", "/// Возвращает точное"))
check("service/src/telegram/policy.rs", fragment("crates/r2o-telegram/src/default_domains.rs",
      "static FALLBACK_ENCODED:", "/// Расшифровать"))
# Для Worker используется туннель из общей зависимости. Сверяем путь с клиентом R2O.
worker_path = fragment("crates/r2o-telegram/src/ws_client.rs",
                       "pub fn cf_worker_path(", "\n}") + "\n}"
# Windows SOCKS использует адрес Worker только для распознанного DC.
worker_path = worker_path.replace('    if dc == 0 {\n        return format!("/apiws?dst={dst}");\n    }\n', '')
require(worker_path in source("vendor/tg-ws-proxy-rs/src/ws_client.rs").decode(),
        "Различается путь CFWorker в R2O и tg-ws-proxy-rs")
check("service/src/telegram/policy.rs", fragment("crates/r2o-telegram/src/ws_client.rs",
      "pub fn cf_ws_domains(", "pub(crate) async fn connect_cf_domain_with_outbound_opts("))
check("service/src/telegram/policy.rs", fragment("crates/r2o-telegram/src/ws_client.rs",
      "type CandidateFuture", "/// Суффикс медиасервера"))
check("service/src/telegram/policy.rs", fragment("crates/r2o-telegram/src/routing.rs",
      "fn media_dial_budget(", "fn pool_index(").replace("crate::cf_h2::", "cf_h2::"))
check("service/src/telegram/policy.rs", fragment("crates/r2o-telegram/src/upstream.rs",
      "fn bridge_end_label(", "fn local_proto("))
socks = source("vendor/tg-ws-proxy-rs/src/inbound/socks.rs").decode()
for dc in range(1, 6):
    octets = socks.split(f"(-{dc}, v4(", 1)[1].split(")", 1)[0]
    check("service/src/tg_check.rs", f"{dc} => [{octets}],")
# Проверяем обе формулы отдельно. У клиентской выборки и TTFB отличаются
# единицы измерения и правило округления индекса.
stats = "crates/r2o-telegram/src/stats.rs"
telemetry = "service/src/telegram/policy/telemetry.rs"
for name in ("MAX_COUNTER_KEYS", "MAX_TTFB_SAMPLES", "MAX_ACTIVE_ROUTE_SESSIONS", "CLIENT_LATENCY_SAMPLES"):
    check(telemetry, fragment(stats, f"const {name}:", ";") + ";")
check(telemetry, fragment(stats, "let percentile = |p: usize|", "let last_success_ms ="))
check(telemetry, fragment(stats, "fn percentile_stats(", "\n}").replace(
    "LatencyPercentiles", "TelegramPercentiles") + "\n}")
h2 = "crates/r2o-telegram/src/cf_h2.rs"
for begin, end in (("const MAX_PACKET:", "static CONNECTIONS:"),
                   ("fn reserve_media_window(", "pub(crate) async fn relay("),
                   ("fn no_first_response(", "#[cfg(test)]")):
    check("service/src/telegram/cf_h2.rs", fragment(h2, begin, end))
check("service/src/divert/pacing.rs",
      fragment("crates/r2o-datapath/src/scheduler.rs", "const MAX_SCHEDULED_PACKETS:", ";") + ";")
voice = "crates/r2o-datapath/src/r2o_voice.rs"
rtp = fragment(voice, "#[derive(Default)]\nstruct RtpSequenceProgress",
               "/// Ждёт валидный Discovery-ответ")
body = (root / "engine/src/path/rtp.rs").read_text(encoding="utf-8")
rtp = rtp.replace("// With RTCP multiplexing, RTP payload types 64–95 overlap RTCP packet types.",
                  "// При совмещении с RTCP типы нагрузки RTP 64–95 пересекаются с типами пакетов RTCP.")
require(body.split("\n", 2)[2].strip() == rtp, "RTP sequence tracker or parser differs")
check("engine/src/path/voice.rs",
      "const VOICE_RTP_PROOF_PACKETS: u8 = r2o_core::control::VOICE_RTP_PROOF_MIN_PACKETS;")
for const in ("const VOICE_SILENCE:", "const DISCOVERY_START_SILENCE:", "pub const VOICE_TRIAL_TTL:"):
    check("engine/src/path/voice.rs", fragment(voice, const, ";").removeprefix("pub ") + ";")
limit = fragment(voice, "const VOICE_TRIAL_LIMIT:", ";").replace("VOICE_TRIAL_LIMIT", "LIMIT")
check("engine/src/path/voice.rs", limit + ";")
client = "crates/r2o-controller/src/discovery/outcomes/client.rs"
check("engine/src/path/client_tls.rs", fragment(client, "impl ClientDiagnostics {", "pub fn applies_to_client_tls"))
for const, path in (("FLOW", "engine/src/path/client_tls.rs"), ("STRIKE", "engine/src/learning.rs")):
    for suffix in ("CAPACITY", "TTL"):
        check(path, fragment(client, f"const {const}_{suffix}:", ";") + ";")

controller = "crates/r2o-controller/src/main.rs"
for key, local in (("R2O_SYN_PROBE_SLOTS", "LIMIT"), ("R2O_SYN_PROBE_TTL", "TTL")):
    bound = fragment(controller, "const " + key + ":", ";")
    check("engine/src/path/early.rs", bound.replace(key, local).replace("std::time::", "") + ";")

outcomes = "crates/r2o-controller/src/discovery/outcomes.rs"
check("engine/src/learning.rs", fragment(outcomes, "fn record_cost(", "pub struct Outcomes {"))
check("engine/src/learning.rs", fragment(outcomes, "fn fresh(at: u64, now:", "impl Outcomes {"))

discovery = "crates/r2o-controller/src/discovery.rs"
check("engine/src/discovery.rs", fragment(discovery, "pub fn cdn_node_cluster(", "/// Only the automatic country list"))
check("engine/src/boxes.rs", fragment(discovery, "pub(crate) fn valid_plan_id(", "pub(crate) fn canonical_plan_text("))
check("engine/src/boxes.rs", fragment(discovery, "pub(crate) fn stable_plan_id(", "#[cfg(test)]"))
check("engine/src/boxes.rs", fragment(discovery, "fn r2o_box_fnv1a(", "fn r2o_is_volume_signal"))

catalog = "crates/r2o-controller/src/catalog.rs"
# Пропускаем только различия отступов, комментариев и видимости констант.
def group_source(code):
    lines = (s for s in code.splitlines() if not s.lstrip().startswith("//"))
    return "".join("\n".join(lines).replace("pub(super) const ", "const ").split())


groups = source("crates/r2o-controller/src/groups.rs").decode()
groups = groups.replace("use crate::catalog::", "use super::")
groups = groups.replace("youtube.com", "example.org").replace("R2O_GROUPS_DIFF_OUTPUT", "R2W_GROUPS_DIFF_OUTPUT")
local = (root / "engine/src/domain_state/groups.rs").read_text(encoding="utf-8")
require(group_source(local) == group_source(groups), "R2O domain groups or tests differ")
print(f"engine/src/domain_state/groups.rs matches {rev[:7]}")
check("engine/src/domain_state.rs", fragment(catalog, "pub fn cluster_id_for_endpoint(", "#[derive"))
check("engine/src/win.rs", fragment(catalog, "const MAX_CATALOG_BYTES: u64", ";")
      .replace("MAX_CATALOG_BYTES: u64", "STATE_LIMIT: usize") + ";")
check("engine/src/boxes.rs", fragment(catalog, "pub struct Fingerprint", "pub struct Plan {").rsplit("#[derive", 1)[0].strip())
check("engine/src/boxes.rs", fragment(catalog, "fn same_signal(", "fn validate_group_key("))
check("engine/src/boxes.rs", fragment(discovery, "fn volume_bucket(", "impl RankedOwnPlan {")
      .replace("crate::catalog::Fingerprint", "Fingerprint"))

subprocess.run([sys.executable, "-B", str(root / "qa/modules.py"), str(args.upstream), "--check"], check=True)
subprocess.run([sys.executable, "-B", str(root / "qa/test_browser_results.py"), "-v"], check=True)

if args.against:
    head = git("rev-parse", "--verify", "--end-of-options",
               args.against + "^{commit}").decode().strip()
    print(f"Comparing R2O inputs at {rev} and {head}")
    paths = ["Cargo.toml", "Cargo.lock", "crates/r2o-core", "crates/r2o-datapath",
             "crates/r2o-controller", "crates/r2o-telegram", "crates/r2o-manager",
             "vendor", "router/files/meta-ranges.txt", "crates/r2o-panel"]
    # Сравниваем два дерева R2O. Подключены только две указанные зависимости Cargo.
    # Совпадение дерева само по себе не доказывает соответствие функций Windows.
    different = []
    for path in paths:
        before = git("rev-parse", "--verify", rev + ":" + path).decode().strip()
        after = git("rev-parse", "--verify", head + ":" + path).decode().strip()
        print(f"{path}  {before}" + (" == latest" if before == after else f" -> {after}"))
        if before != after:
            different.append(path)
    if different:
        print(git("diff", "--name-status", rev, head, "--", *different).decode().strip())
        raise SystemExit("Review upstream changes in " + ", ".join(different))
