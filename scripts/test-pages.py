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
