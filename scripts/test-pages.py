"""Проверка изоляции ручной загрузки и канала обновлений."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import pages as p

BASE = Path(__file__).resolve().parents[1] / "website"


class Downloads(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.out = root / "dist"
        self.out.mkdir()
        (self.out / "index.html").write_bytes((BASE / "src/index.html").read_bytes())
        self.stage = root / "in"
        self.stage.mkdir()
        tag = "v0.1.21-preview.1"
        digests = {}
        for name in p.NAMES[:-1]:
            data = name.encode()
            (self.stage / name).write_bytes(data)
            digests[name] = p.r.sha(data)
        sums = "".join(f"{h}  {n}\n" for n,h in digests.items()).encode()
        (self.stage / "SHA256SUMS").write_bytes(sums)
        digests["SHA256SUMS"] = p.r.sha(sums)
        pin = root / "pin.json"
        pin.write_bytes(p.r.encode(dict(tag=tag,sha256=digests,commit="a"*40,run=123,notes="Test")))
        self.item = dict(id=45,tag_name=tag,draft=False,prerelease=True,published_at="2026-12-12",
                         assets=[dict(name=n,digest="sha256:"+h,state="uploaded") for n,h in digests.items()])
        for mock in (patch.object(p, "PIN", pin), patch.object(p, "STAGE", self.stage),
                     patch.dict(os.environ, GITHUB_SHA="b"*40)):
            mock.start()
            self.addCleanup(mock.stop)
        latest = patch.object(p.r, "latest",return_value=([[self.item]],None))
        self.latest = latest.start()
        self.addCleanup(latest.stop)

    def pending(self):
        pin = dict(json.loads(p.PIN.read_bytes()), package_run=1234)
        p.PIN.write_bytes(p.r.encode(pin))
        self.latest.return_value = [[]], None
        env = patch.dict(os.environ, GITHUB_EVENT_NAME="push", GITHUB_REF="refs/heads/main",
                         GITHUB_REPOSITORY=p.r.REPO)
        env.start()
        self.addCleanup(env.stop)
        return pin

    def test_explicit_tag_and_fresh_head_required(self):
        pin = self.pending()
        subject = f'release(preview): {pin["tag"]}'
        with patch.object(p.r, "git", return_value="docs: new page") as git, \
                patch.object(p.r, "confirm_head") as head, patch.object(p.r, "api", return_value=[]) as api:
            self.assertEqual(p.preview([[]]), (None, None))
            git.return_value = subject
            for key, value in [("GITHUB_REF", "refs/heads/other"), ("GITHUB_EVENT_NAME", "workflow_dispatch"),
                               ("GITHUB_REPOSITORY", "fork/r2w")]:
                with patch.dict(os.environ, {key:value}):
                    self.assertEqual(p.preview([[]]), (None, None))
            head.assert_not_called()
            self.assertEqual(p.preview([[]]), (pin, None))
            head.assert_called_once_with("b"*40)
            with self.assertRaisesRegex(ValueError, "already exists"):
                p.preview([[dict(self.item, draft=True)]])
            with self.assertRaisesRegex(ValueError, "older"):
                p.preview([[dict(self.item, tag_name="v0.1.23-preview.1")]])
            api.return_value = [{"ref": "refs/tags/"+pin["tag"]}]
            with self.assertRaisesRegex(ValueError, "tag already exists"):
                p.preview([[]])
            head.side_effect = ValueError("main moved")
            with self.assertRaisesRegex(ValueError, "main moved"):
                p.preview([[]])

    def test_new_preview_needs_attestation_and_uses_verified_tag(self):
        pin = self.pending()
        (self.stage/p.BUNDLE).write_bytes(b"fixture")
        with patch.object(p.builds, "requested", return_value=True), \
                patch.object(p, "verify_bundle", side_effect=ValueError("Invalid bundle")) as proof, \
                patch.object(p.r, "git", return_value="2026-12-20"):
            with self.assertRaisesRegex(ValueError, "Invalid bundle"):
                p.build(self.out)
            self.assertFalse((self.out/"downloads").exists())
            proof.side_effect = None
            proof_hash = p.r.sha(b"fixture")
            release_id = pin["tag"] + "." + proof_hash
            self.assertEqual(p.build(self.out), release_id)
            proof.assert_called_with(self.stage, "b"*40)
            self.assertFalse((self.out/"latest").exists())
            with patch.object(p.r, "confirm_head"), patch.object(p.builds, "publish", return_value=45) as publish, \
                    patch.object(p.r, "api", return_value=dict(self.item, prerelease=False)):
                with self.assertRaisesRegex(ValueError, "preview changed"):
                    p.mark_latest("other")
                publish.assert_not_called()
                p.mark_latest(release_id)
                publish.assert_called_once_with(pin, proof_hash, p.check_files, [[]])

    def test_new_preview_checks_origin_digest_and_metadata(self):
        import io
        import zipfile
        pin = self.pending()
        info = dict(run_id=pin["run"], sha=pin["commit"], attempt=1)
        plan = dict(head=pin["commit"], ci=info, digest="first", portable_digest="second")
        manifest = dict(version="0.1.21", sha=pin["commit"], product="io.github.t0fox.r2w",
                        target="x86_64-pc-windows-msvc", sha256=pin["sha256"][p.r.EXE],
                        portable_sha256=pin["sha256"][p.r.PORTABLE], source_sha256=pin["sha256"][p.r.SOURCE])
        buf = io.BytesIO()
        with zipfile.ZipFile(buf,"w") as archive:
            for name in p.NAMES[:-1]:
                archive.writestr("release/" + name, (self.stage/name).read_bytes())
            archive.writestr("release/r2w.json", p.r.encode(manifest))
            archive.writestr("report/plan.json", p.r.encode(plan))
        data = buf.getvalue()
        item = dict(id=14, name="r2w-release-inputs-1234-a1", digest="sha256:"+p.r.sha(data), expired=False)
        repo = dict(full_name=p.r.REPO)
        run = dict(id=1234, head_sha=pin["commit"], event="push", head_branch="main", repository=repo,
                   head_repository=repo, path=".github/workflows/release.yml", conclusion="success", run_attempt=1)
        def api(path, **kwargs):
            self.assertIn(path, ("actions/runs/1234", "actions/artifacts/14/zip"))
            return data if kwargs.get("raw") else run
        def ci(commit, portable=False):
            return info, dict(digest="second" if portable else "first")
        with patch.object(p.r, "api", side_effect=api), patch.object(p.r, "ci", side_effect=ci), \
                patch.object(p.r, "pages", return_value=[dict(artifacts=[item])]):
            p.builds.stage_package(pin,self.out)
            p.check_files(self.out,pin)
            with self.assertRaisesRegex(ValueError, "Wrong package file"):
                p.builds.stage_package(dict(pin, sha256=dict(pin["sha256"], **{p.r.SOURCE:"0"*64})), self.out)
            with self.assertRaisesRegex(ValueError, "Unexpected preview build"):
                p.builds.stage_package(dict(pin,tag="v0.1.22-preview.1"),self.out)
            with self.assertRaisesRegex(ValueError, "Windows build changed"):
                p.builds.stage_package(dict(pin,run=122),self.out)
            item["digest"] = "sha256:" + "0"*64
            with self.assertRaisesRegex(ValueError,"digest mismatch"):
                p.builds.stage_package(pin,self.out)
            run["conclusion"] = "failure"
            with self.assertRaisesRegex(ValueError, "Unexpected package run"):
                p.builds.stage_package(pin,self.out)

    def test_draft_only_after_verification_and_publish_only_after_roundtrip(self):
        pin = self.pending()
        (self.stage/p.BUNDLE).write_bytes(b"fixture")
        proof_hash = p.r.sha(b"fixture")
        proof = dict(name=p.BUNDLE, state="uploaded", digest="sha256:"+proof_hash)
        draft = dict(self.item, draft=True, target_commitish=pin["commit"], assets=[*self.item["assets"],proof],
                     body=p.builds.release_body(pin),author=dict(login="github-actions[bot]"))
        def publish(releases=None):
            return p.builds.publish(pin,proof_hash,p.check_files,releases or [[]])
        def download(*args):
            if args[0] == "curl":
                name = args[-1].split("?")[0].split("/")[-1]
                return (self.stage/name).read_bytes()
            self.assertEqual(args[:4], ("gh", "release", "upload", pin["tag"]))
        def restore(item, folder, names):
            for name in names:
                (folder/name).write_bytes((self.stage/name).read_bytes())
        with patch.object(p.r,"confirm_head") as head, patch.object(p.r,"command",side_effect=download) as cmd, \
                patch.object(p.r,"api") as api, patch.object(p.r,"download_assets") as restore_assets:
            cmd.side_effect = None
            cmd.return_value = b"bad"
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                publish()
            api.assert_not_called()
            cmd.side_effect = download
            empty = dict(draft, assets=[])
            api.side_effect = [empty,dict(draft, assets=draft["assets"][:-1])]
            with self.assertRaisesRegex(ValueError,"Wrong draft assets"):
                publish()
            api.side_effect = [empty,draft]
            with self.assertRaises(FileNotFoundError):
                publish()
            self.assertTrue(all("PATCH" not in call.args for call in api.call_args_list))
            restore_assets.side_effect = restore
            api.side_effect = [empty,draft,[],None,dict(object=dict(sha=pin["commit"]))]
            self.assertEqual(publish(),45)
            head.assert_called_with("b"*40)
            self.assertIn("draft=false",api.call_args_list[-2].args)
            self.assertIn("make_latest=true",api.call_args_list[-2].args)

            api.side_effect = [draft,[],None,dict(object=dict(sha=pin["commit"]))]
            self.assertEqual(publish([[dict(draft, assets=draft["assets"][:-1])]]),45)
            self.assertEqual(Path(cmd.call_args.args[4]).name, p.BUNDLE)
            self.assertEqual(len(cmd.call_args.args),7)
            api.side_effect = [draft,[dict(ref="tags/unexpected")]]
            with self.assertRaisesRegex(ValueError, "Tag appeared"):
                publish([[draft]])
            proof["digest"] = "sha256:"+"0"*64
            with self.assertRaisesRegex(ValueError,"Conflicting draft asset"):
                publish([[draft]])

    def test_only_verified_manual_files(self):
        (self.stage / p.BUNDLE).write_bytes(b"fixture")
        with patch.object(p.r, "command") as verify:
            self.assertEqual(p.build(self.out), self.item["id"])
        self.assertEqual(verify.call_count,4)
        for args,_ in verify.call_args_list:
            self.assertIn("t0fox/r2w/.github/workflows/pages.yml",args)
            self.assertIn("b"*40,args)
            self.assertIn(p.PREDICATE,args)
        prefix = "downloads/"+self.item["tag_name"]+"/"
        self.assertEqual((self.out / prefix / "R2W.exe").read_bytes(),b"R2W.exe")
        self.assertFalse((self.out/"latest").exists())
        self.assertEqual(json.loads((self.out/"release.json").read_bytes())["channel"],"preview")
        html = (self.out/"index.html").read_text()
        self.assertIn('href="./'+prefix+'R2W.exe"',html)
        self.assertNotIn('aria-disabled="true"',html)
        self.assertNotIn('Скоро',html)

    def test_reject_bad_signature(self):
        with patch.object(p.r,"command",side_effect=ValueError("Invalid bundle")):
            with self.assertRaisesRegex(ValueError,"Invalid bundle"):
                p.build(self.out)
        self.assertFalse((self.out/"downloads").exists())

    def test_replaced_archive(self):
        (self.stage/p.r.SOURCE).write_bytes(b"wrong")
        with self.assertRaisesRegex(ValueError,"digest mismatch"):
            p.build(self.out)

    def test_replaced_asset_on_github(self):
        self.item["assets"][0]["digest"] = "sha256:" + "1"*64
        with self.assertRaisesRegex(ValueError,"Unexpected GitHub asset"):
            p.build(self.out)

    def test_withdrawn_release(self):
        self.item["draft"] = True
        p.build(self.out)
        self.assertEqual((self.out / "release.json").read_bytes(),b"null")
        self.assertFalse((self.out/"downloads").exists())

    def test_github_latest_matches_published_download(self):
        current = dict(self.item, prerelease=False)
        with patch.object(p.r, "confirm_head") as head, patch.object(
            p.r, "api", side_effect=[current, current]
        ) as api:
            p.mark_latest("45")
            head.assert_called_once_with("b"*40)
            self.assertEqual(api.call_args_list[0].args, (
                "releases/45", "--method", "PATCH", "-F", "prerelease=false", "-f", "make_latest=true"))
            api.assert_called_with("releases/latest")
        self.item["prerelease"] = False
        with patch.object(p.r, "confirm_head"), patch.object(p.r, "api", return_value=current) as api:
            p.mark_latest("45")
            self.assertTrue(all(c.args == ("releases/latest",) for c in api.call_args_list))
        (self.stage / p.BUNDLE).write_bytes(b"fixture")
        with patch.object(p.r, "command"):
            self.assertEqual(p.build(self.out), 45)
        self.assertFalse((self.out / "latest").exists())
        self.assertEqual(json.loads((self.out / "release.json").read_bytes())["channel"], "preview")

    def test_latest_advances_when_previous_preview_is_already_public(self):
        previous = dict(self.item, id=44, tag_name="v0.1.20-preview.1", prerelease=False)
        self.item["prerelease"] = False
        self.latest.return_value = [[self.item, previous]], None
        with patch.object(p.r, "confirm_head"), \
                patch.object(p.r, "api", side_effect=[previous, self.item, self.item]) as api:
            p.mark_latest("45")
            self.assertEqual(api.call_args_list[1].args, (
                "releases/45", "--method", "PATCH", "-F", "prerelease=false", "-f", "make_latest=true"))
            api.assert_called_with("releases/latest")

    def test_github_latest_skips_signed_channel(self):
        self.latest.return_value = [[self.item]], dict(tag_name="stable")
        with patch.object(p.r, "confirm_head"), patch.object(p.r, "api") as api:
            p.mark_latest("45")
            api.assert_not_called()

    def test_github_latest_rejects_replaced_or_withdrawn_preview(self):
        with patch.object(p.r, "confirm_head"), patch.object(p.r, "api") as api:
            with self.assertRaises(ValueError):
                p.mark_latest("46")
            self.item["draft"] = True
            with self.assertRaises(ValueError):
                p.mark_latest("45")
            self.item["draft"] = False
            self.item["assets"][0]["digest"] = "sha256:" + "0"*64
            with self.assertRaises(ValueError):
                p.mark_latest("45")
            api.assert_not_called()

    def test_github_latest_detects_incorrect_result(self):
        with patch.object(p.r, "confirm_head"), patch.object(
            p.r, "api", side_effect=[self.item, dict(self.item, id=44)]
        ):
            with self.assertRaisesRegex(ValueError, "latest mismatch"):
                p.mark_latest("45")

    def test_bad_stable_never_falls_back_to_preview(self):
        self.latest.return_value = [[self.item]], dict(tag_name="stable")
        with patch.object(p.r,"download_assets"), patch.object(p.r,"audit",side_effect=ValueError("No signature")):
            with self.assertRaisesRegex(ValueError,"No signature"):
                p.build(self.out)
        self.assertFalse((self.out/"downloads").exists())
        self.assertFalse((self.out/"latest").exists())

    def test_stable_wins(self):
        tag = "r2w-20261212-0000-abc1234-22"
        self.latest.return_value = [[self.item]], dict(tag_name=tag)
        manifest = dict(release_id=tag,version="0.1.22",product="io.github.t0fox.r2w",
                        target="x86_64-pc-windows-msvc",portable_size=123)
        with patch.object(p.r,"download_assets"), patch.object(p.r,"audit",return_value=manifest):
            self.assertIsNone(p.build(self.out))
        self.assertIn("releases/download/"+tag+"/R2W.exe",(self.out/"index.html").read_text())
        self.assertTrue((self.out/"latest").is_dir())
        self.assertFalse((self.out/"downloads").exists())


if __name__ == "__main__":
    unittest.main()
