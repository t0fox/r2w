"""Сборка эталонов каталога, Geneva, синтеза и очереди из закреплённой ревизии для тестов."""
from pathlib import Path
import re
import subprocess
import sys
import tomllib

root = Path(__file__).resolve().parents[1]
upstream = Path(sys.argv[1])
tests = Path(sys.argv[2]).resolve() / "engine/tests"
if tests == (root / "engine/tests").resolve():
    raise SystemExit("Для проверки нужна отдельная копия исходников")
manifest = tomllib.loads((root / "engine/Cargo.toml").read_text(encoding="utf-8"))
rev = manifest["dependencies"]["r2o-core"]["rev"]


def blob(path):
    return subprocess.check_output(["git", "-C", upstream, "show", f"{rev}:crates/{path}"])


def source(name):
    return blob(f"r2o-controller/src/{name}.rs").decode()


def section(text, start, end):
    begin = text.index(start)
    return text[begin:text.index(end, begin)]


# Собираем компилятор R2O вместе с его проверкой допустимости программы,
# без загрузки NFQUEUE или привилегий. Корпус и эталонный ClientHello
# читаются из той же ревизии, что и общая библиотека r2o-core.
geneva = tests / "geneva_replay"
geneva.mkdir()
for name in ("geneva", "geneva_compile", "geneva_corpus", "geneva_library"):
    code = source(name).split("#[cfg(test)]\nmod tests {", 1)[0]
    (geneva / f"{name}.rs").write_text(code, encoding="utf-8", newline="\n")
engine = blob("r2o-datapath/src/engine.rs").decode()
capture = blob("r2o-datapath/src/capture.rs").decode()
runtime = [
    section(engine, "pub fn plan_fits_transport(", "/// Применить план без состояния потока."),
    *(section(engine, signature, "\n}") + "\n}" for signature in (
        "pub fn validate_runtime_plan(", "pub fn is_dns_tcp_split_plan(",
        "fn decide_tcp(", "fn tcp_actions_to_wire(")),
]
(geneva / "engine.rs").write_text("\n".join(runtime), encoding="utf-8", newline="\n")
timestamp = section(capture, "pub fn tcp_timestamp_option_present(", "\n}") + "\n}\n"
(geneva / "capture.rs").write_text(timestamp, encoding="utf-8", newline="\n")
(geneva / "clienthello_in.bin").write_bytes(blob("r2o-controller/tests/fixtures/geneva/clienthello_in.bin"))
(tests / "geneva_replay.rs").write_bytes((root / "qa/replay.geneva.rs").read_bytes())


# Два независимых способа построения одного TCP-плана. Эталон R2O также
# вычисляет абсолютные позиции разрезов для конкретной записи ClientHello.
tcp_order = source("tcp_order")
with (tests / "replay.rs").open("x", encoding="utf-8", newline="\n") as out:
    out.write((root / "qa/replay.rs").read_text(encoding="utf-8"))
    out.write("\nmod synthesis {\n")
    out.write((root / "qa/replay.synthesis.rs").read_text(encoding="utf-8"))
    out.write("\nmod upstream {\n")
    out.write("\n".join([
        "use std::{fmt::Write, net::SocketAddr};",
        "use r2o_core::plan::{TCP_ORDER_EXEC, TCP_ORDER_MAX_PARTS, WIRE_BATCH_MAX};",
        section(tcp_order, "const MULTICUT_MAX_CUTS:", "impl MultiCutOrder {"),
        "impl MultiCutOrder {",
        section(tcp_order, "    pub fn new(pace:", "    pub fn pace_us("),
        section(tcp_order, "    pub fn materialize(", "impl Serialize for MultiCutOrder"),
        section(tcp_order, "fn anchor_position(", "\n}") + "\n}",
        "}}\n",
    ]))


# Эталон получает те же программы и ключи привязок, что и каталог Windows.
# Временный модуль не включает ввод-вывод и сетевую часть контроллера.
catalog = source("catalog")
discovery = source("discovery")
live = source("live")
reference = [
    "mod r2o_fallback {",
    section(source("r2o_fallback"), "pub fn tried_key(", "const FIXED_SEQOVL_LENGTHS"),
    "}",
    "mod discovery {",
    section(discovery, "const ZERO_ID_DIRECTIVE:", "fn zero_id_offset("),
    "pub(crate) mod outcomes {",
    section(source("discovery/outcomes"), "pub fn plan_key(", "pub fn target_key("),
    "}}",
    section(catalog, "impl Plan {", "#[derive"),
    section(catalog, "fn binding_merge_key(", "fn merge_binding("),
    # Проверяем разрешение ссылок из истории после объединения. Берём обе
    # ветви выбора из recipes_json вместе с проверкой исходного текста.
    "use discovery::outcomes::{plan_key, program_key};",
    "struct PanelPlan<'a> { text: &'a str }",
    "impl PanelPlan<'_> {",
    section(live, "    fn matches_program(", "\n}\n"),
    "}",
    "fn history_owner(record: &BoxRecord, snapshot: HistoryKeys) -> Option<&str> {",
    "let mut plans = HashMap::new();",
    "let mut by_program = HashMap::<u64, Option<u64>>::new();",
    "for plan in &record.plans {",
    "let key = plan_key(&plan.id);",
    section(live, "                by_program\n                    .entry(program_key(&plan.text))", "\n            }"),
    "plans.insert(key, plan); }",
    section(live, "    let owner_key = |plan, program|", "\n"),
    section(live, "            let key = if plans.contains_key(&snapshot.plan)", "            let mut plan ="),
    "plans.get(&key).filter(|plan| PanelPlan { text: &plan.text }.matches_program(snapshot.program)).map(|plan| plan.id.as_str())",
    "}",
]
with (tests / "catalog_replay.rs").open("x", encoding="utf-8", newline="\n") as out:
    out.write((root / "qa/replay.catalog.rs").read_text(encoding="utf-8"))
    out.write("\n".join(reference))

# Обе реализации получают одинаковые последовательности событий. Время в
# эталоне оставляем в секундах, чтобы исключить разницу представления дат.
records = section(catalog, "#[derive(Clone, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]\n#[serde(default)]\npub struct GroupKey {", "pub struct NetworkWhitelist {")
records = records.rsplit("#[derive", 1)[0].replace('    #[serde(with = "timestamp")]\n', '')
errors = section(catalog, "#[derive(Debug)]\npub struct CatalogError", "impl fmt::Display")
original = [
    '#[path = "../src/domain.rs"] mod domain;',
    "mod catalog {",
    "use serde::{Deserialize, Serialize};",
    "fn is_zero<T: Default + PartialEq>(v: &T) -> bool { *v == T::default() }",
    records, errors,
    "}",
    "mod groups {",
    source("groups").split("#[cfg(test)]\nmod tests {", 1)[0],
    "}",
]
with (tests / "groups_replay.rs").open("x", encoding="utf-8", newline="\n") as out:
    out.write((root / "qa/replay.groups.rs").read_text(encoding="utf-8"))
    out.write("\n".join(original))

# Проверяем изменение коробок на последовательностях уже разобранных
# событий. Фрагменты выбора, переноса, записи и перепроверки взяты из Git.
# Входы — правильные имена и программы для TLS без пользовательских исключений.
# Работа с файлами, генератор программ и обращения к сети здесь не нужны.

def record(text, name):
    item = section(text, "pub struct " + name + " {", "\n}") + "\n}"
    # В памяти эталон хранит исходные числа, формат дат проверяется отдельно.
    return "#[derive(Default, Debug)]\n" + re.sub(r"#\[serde\(.*?\)\]", "", item, flags=re.S)


selection = section(discovery, "    let compatible_boxes: Vec<usize>", "    let compiled = crate::plan_text::compile_plan(&plan_text)?;")
save = section(discovery[discovery.index("    let compatible_boxes: Vec<usize>"):],
               "    let box_index = if let Some(index) = catalog", "    if learn_group &&")
signature = section(discovery, "fn add_measured_binding_with_fingerprint_in_box_learn(", "    if target.is_excluded()")
signature = signature.replace("fn add_measured_binding_with_fingerprint_in_box_learn(", "pub fn save(")
outcomes = source("discovery/outcomes")
binding_reference = [
    "#[allow(dead_code)] mod reference {",
    "use std::{net::IpAddr, num::NonZeroU64, collections::{HashMap, HashSet, VecDeque}};",
    "use r2o_core::control::*;",
    "pub mod r2o_fallback {",
    section(source("r2o_fallback"), "pub fn tried_key(", "const FIXED_SEQOVL_LENGTHS:"),
    "}",
    "pub mod outcomes {",
    section(outcomes, "pub(super) const REPEATED_EVIDENCE_RANK:", ";") + ";",
    section(outcomes, "pub struct Ranking(", "pub fn target_key("),
    # На вход подаются уже рассчитанные оценки. Формула отдельно проверена в qa/learning.rs.
    "pub fn ranking(mut entries:Vec<(u64,u64,u32)>)-> Ranking {entries.sort_unstable();Ranking(entries)}",
    "}",
    "mod catalog {",
    "pub use crate::boxes::Fingerprint;",
    section(catalog, "pub(crate) const VOLUME_SLACK:", ";") + ";",
    "use std::collections::HashSet;",
    "use serde::{Deserialize, Serialize};",
    "fn is_zero<T: Default + PartialEq>(v: &T) -> bool { *v == T::default() }",
    records, errors,
    "#[derive(Default)] pub struct Catalog { pub boxes: Vec<BoxRecord>, pub domain_state: Option<DomainState> }",
    "impl Catalog {",
    *(section(catalog, signature, "\n    }") + "\n    }" for signature in (
        "    pub fn remove_excluded(", "    pub(crate) fn remove_excluded_with_ru(",
        "    pub fn prune_empty_boxes(",
        "    fn prune_unavailable_domain_groups(")),
    "}",
    section(catalog, "impl DomainState {", "\n    }").replace("crate::groups::", "super::groups::") + "\n    }\n}",
    *(record(catalog, name) for name in ("BoxRecord", "Plan", "Binding")),
    section(catalog, "pub fn binding_shape_fits(", "\n}") + "\n}",
    "}",
    "pub use catalog::*;",
    "mod groups { use super::catalog;",
    source("groups").split("#[cfg(test)]\nmod tests {", 1)[0],
    "}",
    "mod tcp_order { use r2o_core::control::{self, *};",
    section(source("tcp_order"), "pub fn valid_shape(", "\n}") + "\n}\n}",
    "fn excluded_endpoint(_: &str) -> bool { false }",
    "fn excluded_host(_: &str) -> bool { false }",
    "fn explicitly_excluded_host(_: &str) -> bool { false }",
    "fn explicitly_excluded(_: IpAddr) -> bool { false }",
    section(discovery, "pub fn cdn_node_cluster(", "\n}") + "\n}",
    record(discovery, "DiscoveryTarget"),
    record(discovery, "DirectClearBindingUpdate"),
    section(discovery, "impl DiscoveryTarget {", "    /// Временный TCP-опыт"),
    section(discovery, "    pub const fn tcp_profile(&self)", "\n    }") + "\n    }\n}",
    section(discovery, "fn volume_bucket(", "impl RankedOwnPlan {"),
    section(discovery, "pub fn own_first_bound_plan_id(", "#[derive(Clone, Copy, Debug, PartialEq, Eq)]\npub enum OwnFirstResultAction"),
    section(discovery, "const OWN_PLAN_BATCH:", "/// Select one batch"),
    section(discovery, "fn collect_own_plans(", "fn previously_offered_programs"),
    section(discovery, "impl RankedOwnPlan {", "/// C `EPHEMERAL_FROM`"),
    section(discovery, "pub fn binding_matches_tcp_profile(", "\n}") + "\n}",
    section(discovery, "pub(crate) fn r2o_clear_binding_matches(", "/// Сохранить измеренный план и соответствующую точную привязку имени."),
    section(discovery, "pub const R2O_INPUT_CLIENT:", "fn add_measured_binding_with_fingerprint_in_box_learn("),
    section(discovery, "const ZERO_ID_DIRECTIVE:", "const HEX_DIGITS:"),
    section(discovery, "pub(crate) fn stable_plan_id(", "\n#[cfg(test)]"),
    signature,
    "    assert!(!learn_group && target.host.ends_with(\".example.org\"));",
    "    let address_target = false;",
    "    let endpoint: std::net::SocketAddr = target.endpoint.parse().unwrap();",
    "    let canonical_text = canonical_plan_text(source_text)?;",
    selection,
    "    r2o_core::plan_text::compile_plan(&plan_text).unwrap();",
    save, "    Ok(plan_id)\n}",
    "}",
]
module = "\n".join(binding_reference).replace("crate::catalog::", "catalog::")
module = module.replace("crate::discovery::cdn_node_cluster", "super::cdn_node_cluster")
module = module.replace("crate::tcp_order::", "tcp_order::")
module = module.replace("crate::r2o_fallback::", "crate::bindings_replay::reference::r2o_fallback::")
module = module.replace("crate::plan_text::", "r2o_core::plan_text::")
with (tests.parent / "src/bindings_replay.rs").open("x", encoding="utf-8", newline="\n") as out:
    out.write((root / "qa/replay.bindings.rs").read_text(encoding="utf-8"))
    out.write(module)
with (tests.parent / "src/lib.rs").open("a", encoding="utf-8", newline="\n") as out:
    out.write("\n#[cfg(test)] mod bindings_replay;\n")

# Очередь и регулятор R2O работают на том же потоке событий, что и R2W.
queue = section(source("main"), "impl R2oDiscoveryQueue {", "\n}\n")
methods = (section(queue, "    fn enqueue_with_planned(", "    fn r2o_set_installed_groups(")
           + queue[queue.index("    fn r2o_expire("):])
methods = methods.replace("r2o_controller::discovery::DiscoveryTarget", "Target")
limits = source("r2o_resource_limit")
reference = [
    "impl Queue {", methods, "}",
    section(limits, "const R2O_DEFAULT_MEASUREMENT_LIMIT:", "pub(crate) fn limiter_thresholds"),
    section(limits, "#[derive(Clone, Copy, Debug, Default, Eq, Ord,", "#[derive(Clone, Copy)]\nstruct NfqueueSample"),
    "use r2o_core::cpu::{R2oCpuCoreCounters, R2oCpuCounters, r2o_cpu_delta};",
    section(limits, "#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]\npub struct R2oCpuCoreLoad", "#[cfg(target_os = \"linux\")]"),
    section(limits, "fn r2o_cpu_percent(", "fn r2o_meminfo_field("),
    section(limits, "struct R2oAdaptiveLimit {", "struct R2oGateState {"),
]
path = tests.parent / "src/path"
with (path / "followup/scheduler_reference.rs").open("x", encoding="utf-8", newline="\n") as out:
    out.write("\n".join(reference))
with (path / "followup/scheduler_replay.rs").open("x", encoding="utf-8", newline="\n") as out:
    out.write((root / "qa/replay.scheduler.rs").read_text(encoding="utf-8"))
with (path / "followup.rs").open("a", encoding="utf-8", newline="\n") as out:
    out.write("\n#[cfg(test)] mod scheduler_replay;\n")
