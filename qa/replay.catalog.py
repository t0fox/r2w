"""Сборка эталона объединения планов из закреплённой ревизии для тестов."""
from pathlib import Path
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


def source(name):
    path = f"{rev}:crates/r2o-controller/src/{name}.rs"
    return subprocess.check_output(["git", "-C", upstream, "show", path]).decode()


def section(text, start, end):
    begin = text.index(start)
    return text[begin:text.index(end, begin)]


# Эталон получает те же программы и ключи привязок, что и каталог Windows.
# Временный модуль не включает ввод-вывод и сетевую часть контроллера.
catalog = source("catalog")
discovery = source("discovery")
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
