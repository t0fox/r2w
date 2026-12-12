#!/usr/bin/env python3
"""Регрессии полноты описания, границ выпуска и резервного режима."""

import importlib.util
from contextlib import chdir, contextmanager
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location("changelog", Path(__file__).with_name("release-changelog.py"))
changelog = importlib.util.module_from_spec(spec)
spec.loader.exec_module(changelog)

EXAMPLE = "- Исправили подключение к Telegram."


def change(number, component="Discovery"):
    sha = f"{number:012x}" + "0" * 28
    return {
        "id": sha[:12], "commits": [sha], "subject": f"fix(discovery): change {number}",
        "component": component,
    }


@contextmanager
def repository():
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)

        def git(*args):
            return subprocess.check_output(["git", "-C", directory, "-c", "user.name=R2O",
                                            "-c", "user.email=r2o@example.invalid", *args], text=True)

        def commit(subject, filename="src/change.rs", content=None):
            path = root / filename
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content if content is not None else subject + "\n", encoding="utf-8")
            git("add", filename)
            git("commit", "-qm", subject)
            return git("rev-parse", "HEAD").strip()

        git("init", "-qb", "main")
        commit("initial state")
        git("tag", "r2w-published")
        with chdir(directory):
            yield git, commit


class ChangelogTests(unittest.TestCase):
    def test_manual_notes_bypass_history_and_tools(self):
        notes = "Ручное описание\n\nВторая строка."
        with patch.object(changelog, "git", side_effect=AssertionError("git не нужен")):
            result = changelog.generate(notes, "", "")
        self.assertEqual(result["notes"], notes)
        self.assertEqual(result["body"], notes)
        self.assertEqual(result["source"], "manual")

    def test_history_reset_uses_only_new_reviewed_fragments(self):
        component = "Discovery и подключения"
        previous = "Исправили старое подключение."
        new = "Исправили новое подключение."
        edited = "Обновили старую запись."
        backfill = "Уточнили старое изменение."
        with repository() as (git, commit):
            def fragment(line, **extra):
                return json.dumps({"component": component, "notes": [line], **extra}, ensure_ascii=False)

            old = commit("old notes", ".changes/old.json", fragment(previous))
            git("tag", "--force", "r2w-published", old)
            commit("changed old path", ".changes/old.json", fragment(edited))
            commit("new notes", ".changes/new.json", fragment(new))
            commit("backfill", ".changes/backfill.json", fragment(backfill, commit=old))
            commit("new behavior")
            new_root = git("commit-tree", git("rev-parse", "HEAD^{tree}").strip(), "-m", "new root").strip()
            output = changelog.generate("", "r2w-published", new_root)

        self.assertEqual(output["source"], "release-note-after-history-reset")
        self.assertEqual(output["body"], f"### {component}\n\n- {new}")
        self.assertEqual(output["coverage"]["changes"][0]["fragments"], [".changes/new.json"])

    def test_history_reset_does_not_accept_a_diverging_branch(self):
        with repository() as (git, commit):
            common = git("rev-parse", "HEAD").strip()
            published = commit("new release")
            git("tag", "--force", "r2w-published", published)
            git("switch", "--detach", common)
            divergent = commit("other change")
            with self.assertRaisesRegex(ValueError, "отсутствует в истории коммита"):
                changelog.release_range("r2w-published", divergent)

    def test_r2w_scopes_keep_reviewed_windows_notes(self):
        names = {"desktop": "Приложение Windows", "voice": "Discovery и подключения",
                 "discovery": "Discovery и подключения", "portable": "Установка и обновление"}
        with repository() as (git, commit):
            for scope, name in names.items():
                commit(f"feat({scope}): change for {scope}", f"src/{scope}.rs")
                subject = git("rev-parse", "HEAD").strip()
                fragment = {"component": name, "notes": [f"Проверили компонент {scope}."], "commit": subject}
                commit("docs: note", f".changes/{scope}.json", json.dumps(fragment, ensure_ascii=False))
            output = changelog.generate("", "r2w-published", git("rev-parse", "HEAD").strip())
        for scope in names:
            self.assertIn(f"Проверили компонент {scope}.", output["body"])

    def test_collection_preserves_more_than_forty_commits_and_four_components(self):
        scopes = ("discovery", "catalog", "telegram", "panel", "keenetic", "dns")
        with repository() as (git, commit):
            expected = {commit(f"feat({scopes[number % len(scopes)]}): independent change {number}",
                               f"src/change-{number}.rs") for number in range(45)}
            revisions = changelog.release_range("r2w-published", git("rev-parse", "HEAD").strip())
            changes, skipped = changelog.collect_changes(revisions)
        self.assertEqual({sha for item in changes for sha in item["commits"]}, expected)
        self.assertGreater(len({item["component"] for item in changes}), 4)
        self.assertFalse(skipped)

    def test_repeated_subject_keeps_both_source_changes(self):
        with repository() as (git, commit):
            subject = "feat(discovery): verify measured TCP segment order over HTTPS"
            first = commit(subject, "src/https.rs", "fn first_implementation() {}\n")
            second = commit(subject, "src/endpoint.rs", "fn second_endpoint_check() {}\n")
            revisions = changelog.release_range("r2w-published", git("rev-parse", "HEAD").strip())
            changes, _ = changelog.collect_changes(revisions)
        self.assertEqual({sha for item in changes for sha in item["commits"]}, {first, second})
        self.assertEqual(len(changes), 1)

    def test_release_tooling_does_not_replace_product_changes(self):
        with repository() as (git, commit):
            commit("feat(release): generate Russian changelogs locally", "scripts/release-changelog.py")
            product_sha = commit("fix(panel): report aggregate CPU separately", "src/panel.rs")
            revisions = changelog.release_range("r2w-published", git("rev-parse", "HEAD").strip())
            changes, skipped = changelog.collect_changes(revisions)
        self.assertEqual({sha for item in changes for sha in item["commits"]}, {product_sha})
        self.assertTrue(skipped)

    def test_compact_notes_fit_utf8_limit_without_cutting_a_bullet(self):
        bullets = [f"- Исправили независимую ошибку {number}: " + "обработку ответа сервера " * 8 + "."
                   for number in range(20)]
        body = "### Discovery\n\n" + "\n".join(bullets)
        self.assertGreater(len(body.encode("utf-8")), 4096)
        compact = changelog.compact_notes(body)
        changelog.validate_manifest_notes(compact)
        self.assertLessEqual(len(compact.encode("utf-8")), 4096)
        self.assertIn("полн", compact.lower())
        retained = [line for line in compact.splitlines() if line.startswith("- ")]
        self.assertTrue(retained)
        self.assertTrue(all(line in bullets for line in retained))
        self.assertEqual(changelog.compact_notes(EXAMPLE), EXAMPLE)

    def test_internal_only_release_does_not_read_fragments(self):
        with (patch.object(changelog, "release_range", return_value="old..new"),
              patch.object(changelog, "git", return_value="scripts/release-changelog.py"),
              patch.object(changelog, "collect_changes", return_value=([], [{"subject": "fix(release): notes"}])),
              patch.object(changelog, "load_release_notes", side_effect=AssertionError("фрагменты не нужны"))):
            result = changelog.generate("", "r2w-old", "0" * 40)
        self.assertEqual(result["notes"], changelog.INTERNAL_ONLY)
        self.assertEqual(result["source"], "internal-only")

    def test_empty_diff_does_not_collect_commits(self):
        with (patch.object(changelog, "release_range", return_value="old..new"),
              patch.object(changelog, "git", return_value=""),
              patch.object(changelog, "collect_changes", side_effect=AssertionError("нет изменений"))):
            result = changelog.generate("", "r2w-old", "0" * 40)
        self.assertEqual(result["notes"], changelog.NO_CHANGES)
        self.assertEqual(result["source"], "empty-diff")

    def test_manifest_update_preserves_fields_and_rejects_oversized_utf8(self):
        original = {"release_id": "r2w-test", "notes": "", "assets": {"mipsel": {"bytes": 64}}}
        with tempfile.TemporaryDirectory() as directory:
            manifest = Path(directory) / "latest.json"
            manifest.write_text(json.dumps(original), encoding="utf-8")
            changelog.apply_notes(manifest, EXAMPLE)
            expected = original | {"notes": EXAMPLE}
            self.assertEqual(json.loads(manifest.read_bytes()), expected)
            for invalid in ("я" * 2049, "текст\0с нулевым байтом"):
                with self.subTest(invalid=invalid[:30]), self.assertRaises(ValueError):
                    changelog.apply_notes(manifest, invalid)
                self.assertEqual(json.loads(manifest.read_bytes()), expected)

    def test_reviewed_fragments_supply_exact_full_body_without_git_fallback(self):
        changes = [change(number) for number in range(1, 4)]
        reviewed = {item["id"]: [
            f"- Исправили отдельный случай {index}-{number}: " + "проверку ответа сервера " * 8 + "."
            for number in range(4)] for index, item in enumerate(changes)}
        provenance = {item["id"]: [f".changes/reviewed-{index}.json"]
                      for index, item in enumerate(changes)}
        expected = "### Discovery\n\n" + "\n".join(line for lines in reviewed.values() for line in lines)
        self.assertGreater(len(expected.encode("utf-8")), 4096)
        with (
            patch.object(changelog, "release_range", return_value="old..new"),
            patch.object(changelog, "git", return_value="src/change.rs"),
            patch.object(changelog, "collect_changes", return_value=(changes, [])),
            patch.object(changelog, "load_release_notes", return_value=(reviewed, provenance)) as fragments,
            patch.object(changelog, "git_note", side_effect=AssertionError("резерв не нужен")),
        ):
            result = changelog.generate("", "r2w-old", "0" * 40)
        fragments.assert_called_once_with("old..new", "0" * 40, changes, on_fragment_error=changelog.report_fragment_error)
        self.assertEqual(result["body"], expected)
        self.assertEqual(result["source"], "release-note")
        changelog.validate_manifest_notes(result["notes"])
        self.assertIn("полн", result["notes"].lower())
        for item in result["coverage"]["changes"]:
            self.assertEqual(item["fragments"], provenance[item["id"]])
            self.assertEqual(item["source"], "release-note")

    def test_partial_fragments_and_git_keep_every_source_commit(self):
        with repository() as (git, commit):
            reviewed = commit("fix(panel): restore a control", "src/panel.rs")
            missing = commit("feat(dns): record **answers** <b>", "src/dns.rs")
            notes = ["Исправили переключатель панели.", "Добавили сообщение об ошибке."]
            commit("docs: add reviewed release note", ".changes/panel.json", json.dumps({
                "commit": reviewed, "component": "Веб-панель", "notes": notes,
            }, ensure_ascii=False))
            commit("docs: add mismatched note", ".changes/invalid.json", json.dumps({
                "commit": missing, "component": "Веб-панель", "notes": ["Обновили DNS."],
            }, ensure_ascii=False))
            head = git("rev-parse", "HEAD").strip()
            with patch.object(changelog, "report_fragment_error") as warning:
                output = changelog.generate("", "r2w-published", head)

        warning.assert_called_once()
        self.assertIn(".changes/invalid.json", warning.call_args.args[0])
        self.assertEqual(output["source"], "release-note+git")
        entries = {item["commits"][0]: item for item in output["coverage"]["changes"]}
        self.assertEqual(set(entries), {reviewed, missing})
        self.assertEqual(entries[reviewed]["notes"], [f"- {note}" for note in notes])
        self.assertEqual(entries[reviewed]["fragments"], [".changes/panel.json"])
        self.assertEqual(entries[missing]["source"], "git")
        self.assertEqual(entries[missing]["notes"],
                         [r"- feat(dns): record \*\*answers\*\* &lt;b&gt;" + f" ({missing[:7]})."])
        self.assertIn(entries[missing]["notes"][0], output["body"])

    def test_malformed_fragments_fall_back_to_complete_source_list(self):
        changes = [change(1), change(2)]
        with (
            patch.object(changelog, "release_range", return_value="old..new"),
            patch.object(changelog, "git", return_value="src/change.rs"),
            patch.object(changelog, "collect_changes", return_value=(changes, [])),
            patch.object(changelog, "load_release_notes", side_effect=ValueError("некорректный фрагмент")),
        ):
            result = changelog.generate("", "r2w-old", "0" * 40)
        for item in changes:
            self.assertIn(item["subject"], result["body"])
        self.assertEqual(len(result["coverage"]["changes"]), len(changes))
        self.assertEqual(result["source"], "git")

    def test_published_tag_controls_range_even_with_newer_local_tag(self):
        with repository() as (git, commit):
            head = commit("feat(discovery): candidate release", content="candidate\n")
            git("tag", "r2w-candidate")
            revisions = changelog.release_range("r2w-published", head)
            changes, _ = changelog.collect_changes(revisions)
        self.assertEqual({sha for item in changes for sha in item["commits"]}, {head})
        self.assertNotIn("initial state", changes[0]["subject"])


if __name__ == "__main__":
    unittest.main()
