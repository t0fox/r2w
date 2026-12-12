#!/usr/bin/env python3
"""Подготовить заметки подписанного выпуска на CI-раннере."""

import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys

from release_notes import load_release_notes, load_reset_fragments


NO_CHANGES = "- Изменений с предыдущего выпуска нет."
INTERNAL_ONLY = "- Обновили внутренние инструменты проекта."
INTERNAL_COMMIT = re.compile(r"^(?:(?:ci|docs|style|test)(?:\(|!:|:)|[a-z]+\((?:release|changelog|ci|build)\)!?:)")
PRODUCT_PATHS = (".", ":(exclude).github", ":(exclude).changes", ":(exclude)AGENTS.md",
                 ":(exclude)scripts/*release*", ":(exclude)scripts/*changelog*",
                 ":(exclude)docs", ":(exclude)qa", ":(exclude)website", ":(exclude)README.md",
                 ":(exclude).gitignore", ":(exclude)tests")
COMPONENTS = {
    "desktop": "Приложение Windows", "portable": "Установка и обновление",
    "voice": "Discovery и подключения",
    "discovery": "Discovery и подключения", "catalog": "Каталог стратегий",
    "telegram": "Telegram", "tg": "Telegram", "meta": "Telegram", "panel": "Панель R2W", "ui": "Панель R2W",
    "keenetic": "Keenetic", "openwrt": "OpenWrt", "dns": "DNS",
    "datapath": "Обработка трафика", "engine": "Обработка трафика", "nfqueue": "Обработка трафика",
    "firewall": "Маршрутизация и firewall", "route": "Маршрутизация и firewall",
    "installer": "Установка и обновление", "install": "Установка и обновление",
    "update": "Установка и обновление", "controller": "Контроллер",
}
FULL_NOTES_NOTICE = "Полное описание всех изменений доступно на странице этого выпуска в GitHub Releases."


def git(*args):
    return subprocess.check_output(["git", *args], encoding="utf-8", errors="replace")


class ReleaseHistoryReset(ValueError):
    def __init__(self, base):
        super().__init__("коммиты выпуска принадлежат разным историям")
        self.base = base


def release_range(base_tag, head):
    if not base_tag.startswith("r2w-") or not re.fullmatch(r"[0-9a-f]{40}", head):
        raise ValueError("некорректный тег или коммит выпуска")
    base = git("rev-parse", "--verify", f"refs/tags/{base_tag}^{{commit}}").strip()
    ancestry = subprocess.run(["git", "merge-base", "--is-ancestor", base, head])
    if ancestry.returncode == 1:
        common = subprocess.run(["git", "merge-base", base, head], stdout=subprocess.DEVNULL)
        if common.returncode == 1:
            raise ReleaseHistoryReset(base)
        common.check_returncode()
        raise ValueError("предыдущий опубликованный выпуск отсутствует в истории коммита")
    ancestry.check_returncode()
    return f"{base}..{head}"


def collect_changes(revisions):
    """Сохранить привязку заметок к исходным коммитам."""
    changes, skipped = [], []
    history = git("log", "--reverse", "--format=%H%x00%s%x1e", revisions)
    for record in history.split("\x1e"):
        if not record.strip():
            continue
        sha, subject = record.strip().split("\0", 1)
        if INTERNAL_COMMIT.match(subject):
            skipped.append({"sha": sha, "subject": subject, "reason": "internal-commit"})
            continue
        files = git("diff-tree", "--root", "--no-commit-id", "--name-only", "-r", sha,
                    "--", *PRODUCT_PATHS).splitlines()
        if not files:
            skipped.append({"sha": sha, "subject": subject, "reason": "no-product-diff"})
            continue
        # У повторяющихся заголовков сохраняются SHA всех исходных коммитов.
        if changes and changes[-1]["subject"] == subject:
            change = changes[-1]
            change["commits"].append(sha)
            continue
        scoped = re.match(r"^[a-z]+\(([^)]+)\)!?:", subject)
        scope = scoped[1] if scoped else "r2o"
        changes.append({"id": sha[:12], "commits": [sha], "subject": subject,
                        "component": COMPONENTS.get(scope, "Другие изменения")})
    return changes, skipped


def validate_manifest_notes(notes):
    if len(notes.encode("utf-8")) > 4096 or "\0" in notes:
        raise ValueError("заметки выпуска должны занимать не более 4096 байт без нулевого байта")


def render_body(changes, summaries):
    if set(summaries) != {change["id"] for change in changes}:
        raise ValueError("не все исходные изменения представлены в описании")
    groups = {}
    for change in changes:
        lines = groups.setdefault(change["component"], [])
        for line in summaries[change["id"]]:
            lines.append(line)
    return "\n\n".join(f"### {component}\n\n" + "\n".join(lines) for component, lines in groups.items())


def compact_notes(body, limit=4096):
    """Сократить заметки для подписанного манифеста, сохранив полное тело выпуска."""
    if len(body.encode("utf-8")) <= limit:
        validate_manifest_notes(body)
        return body
    groups = []
    for line in body.splitlines():
        if line.startswith("### "):
            groups.append([line, []])
        elif line.startswith("- "):
            if not groups:
                groups.append(["", []])
            groups[-1][1].append(line)
    selected = [[] for _ in groups]
    footer = "\n\n" + FULL_NOTES_NOTICE

    def render():
        return "\n\n".join((heading + "\n\n" if heading else "") + "\n".join(lines)
                            for (heading, _), lines in zip(groups, selected) if lines) + footer

    # Сначала берём по одному пункту из каждой группы.
    for index in range(max((len(lines) for _, lines in groups), default=0)):
        for group, (_, lines) in enumerate(groups):
            if index < len(lines):
                selected[group].append(lines[index])
                if len(render().encode("utf-8")) > limit:
                    selected[group].pop()
    notes = render().strip()
    validate_manifest_notes(notes)
    return notes


def git_note(change):
    subject = re.sub(r"[\x00-\x1f\x7f]", " ", change["subject"])
    subject = subject.replace("<", "&lt;").replace(">", "&gt;")
    subject = re.sub(r"[\\`*\[\]_]", lambda match: "\\" + match[0], subject)
    return [f"- {subject.rstrip('.')} ({change['commits'][0][:7]})."]


def result(body, source, coverage=None):
    return {"notes": compact_notes(body), "body": body, "source": source, "coverage": coverage or {}}


def report_fragment_error(message):
    print(f"Пропущен фрагмент заметок: {message}", file=sys.stderr)


def generate_after_history_reset(base, head):
    revisions = f"{base}..{head}"
    if not git("diff", "--name-only", revisions).strip():
        return result(NO_CHANGES, "empty-diff")
    if not git("diff", "--name-only", revisions, "--", *PRODUCT_PATHS).strip():
        return result(INTERNAL_ONLY, "internal-only")
    source = "release-note-after-history-reset"
    changes, summaries = [], {}
    for path, fragment in load_reset_fragments(base, head):
        lines = [f"- {note}" for note in fragment["notes"]]
        summaries[path] = lines
        changes.append({"id": path, "commits": [head], "subject": path,
                        "component": fragment["component"], "source": source,
                        "notes": lines, "fragments": [path]})
    if not changes:
        raise ValueError("для первого выпуска после смены истории нужны новые фрагменты или ручные заметки")
    body = render_body(changes, summaries)
    return result(body, source, coverage={"range": revisions, "changes": changes})


def generate(notes, base_tag, head):
    if notes:
        validate_manifest_notes(notes)
        return result(notes, "manual")

    try:
        revisions = release_range(base_tag, head) if base_tag else head
    except ReleaseHistoryReset as reset:
        return generate_after_history_reset(reset.base, head)
    if base_tag and not git("diff", "--name-only", revisions).strip():
        return result(NO_CHANGES, "empty-diff")
    changes, skipped = collect_changes(revisions)
    coverage = {"range": revisions, "skipped": skipped, "changes": []}
    if not changes:
        return result(INTERNAL_ONLY, "internal-only", coverage=coverage)
    try:
        summaries, fragments = load_release_notes(revisions, head, changes, on_fragment_error=report_fragment_error)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"Проверенные заметки недоступны, использую резерв: {error}", file=sys.stderr)
        summaries, fragments = {}, {}
    sources = {}
    for change in changes:
        change_id = change["id"]
        if change_id in summaries:
            sources[change_id] = "release-note"
        else:
            summaries[change_id] = git_note(change)
            sources[change_id] = "git"
    body = render_body(changes, summaries)
    for change in changes:
        coverage["changes"].append({"id": change["id"], "commits": change["commits"],
                                    "subject": change["subject"], "component": change["component"],
                                    "source": sources[change["id"]], "notes": summaries[change["id"]],
                                    "fragments": fragments.get(change["id"], [])})
    source = "+".join(dict.fromkeys(sources.values()))
    return result(body, source, coverage)


def apply_notes(manifest, notes):
    validate_manifest_notes(notes)
    data = json.loads(manifest.read_text(encoding="utf-8"))
    data["notes"] = notes
    manifest.write_text(json.dumps(data, ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")


def main(command, *args):
    if command == "generate":
        generated = generate(os.environ.get("MANUAL_NOTES", ""), *args)
        delimiter = f"r2w-notes-{secrets.token_hex(16)}"
        with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
            output.write(f"source={generated['source']}\n")
            for key in ("notes", "body"):
                output.write(f"{key}<<{delimiter}\n{generated[key]}\n{delimiter}\n")
        with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as summary:
            summary.write(f"## Заметки выпуска ({generated['source']})\n\n{generated['body']}\n")
            summary.write("\n### Проверка покрытия\n\n")
            for change in generated["coverage"].get("changes", []):
                summary.write(f"- {', '.join(sha[:7] for sha in change['commits'])}: "
                              f"{len(change['notes'])} пункт(а), {change['source']}\n")
        artifact = os.environ.get("CHANGELOG_ARTIFACT_DIR")
        if artifact:
            directory = Path(artifact)
            directory.mkdir(parents=True, exist_ok=True)
            for key, filename in (("notes", "notes.md"), ("body", "release-body.md")):
                (directory / filename).write_text(generated[key] + "\n", encoding="utf-8")
            (directory / "coverage.json").write_text(json.dumps(generated["coverage"], ensure_ascii=False, indent=2)
                                                     + "\n", encoding="utf-8")
    elif command == "apply":
        apply_notes(Path(args[0]), os.environ["NOTES"])
    else:
        raise ValueError(f"неизвестная команда: {command}")


if __name__ == "__main__":
    try:
        main(*sys.argv[1:])
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(f"Changelog выпуска не подготовлен: {error}")
