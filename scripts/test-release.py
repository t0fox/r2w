import io
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import release as r


class DesktopRelease(unittest.TestCase):
    def setUp(self):
        repo = {"id": 5, "full_name": r.REPO}
        self.commit = "d"*40
        self.run = dict(id=14, run_number=12, run_attempt=2, head_sha=self.commit, head_branch="main",
                        event="push", path=".github/workflows/windows.yml", head_repository=repo,
                        repository=repo, status="completed", conclusion="success")
        self.job = dict(run_id=14, run_attempt=2, name="release", head_sha=self.commit, conclusion="success",
                        steps=[dict(name="Install, check IPC, update and remove", conclusion="success")])
        self.item = dict(name=f"r2w-bin-{self.commit}-x64-a2", expired=False, digest="sha256:"+"a"*64,
                         workflow_run=dict(id=14, head_sha=self.commit, head_branch="main", repository_id=5,
                                           head_repository_id=5))

    def test_single_file_needs_its_own_smoke_and_archive(self):
        item = dict(self.item, name=self.item["name"].replace("r2w-bin-", "r2w-portable-"))
        with self.assertRaises(ValueError):
            r.select_artifact(self.run, [self.job], [item], portable=True)
        self.job["steps"].append(dict(name="Open standalone EXE, enable, exit and recover catalog without installation",
                                      conclusion="success"))
        self.assertEqual(item, r.select_artifact(self.run, [self.job], [item,self.item], portable=True))
        buf = io.BytesIO()
        with zipfile.ZipFile(buf,"w") as archive:
            archive.writestr(r.PORTABLE, b"MZtest")
        data=buf.getvalue()
        self.assertEqual(b"MZtest",r.extract_portable(data, "sha256:"+r.sha(data)))
        with self.assertRaises(ValueError):
            r.extract_portable(data, "sha256:"+"0"*64)
        with zipfile.ZipFile(buf,"a") as archive:
            archive.writestr("other.dll", b"unexpected")
        with self.assertRaises(ValueError):
            r.extract_portable(buf.getvalue(), "sha256:"+r.sha(buf.getvalue()))

    def test_require_newest_successful_main_build(self):
        self.assertEqual(self.run, r.choose_run([self.run], self.commit))
        for change in (dict(head_branch="dev"), dict(head_repository=None), dict(event="pull_request"),
                       dict(head_sha="0"*40), dict(path=".github/workflows/other.yml")):
            with self.assertRaises(ValueError):
                r.choose_run([dict(self.run, **change)], self.commit)
        with self.assertRaises(ValueError):
            r.choose_run([self.run, dict(self.run, run_number=13, conclusion="failure")], self.commit)

    def test_wait_for_smoke_and_cache_finalization(self):
        running = dict(self.run,status="in_progress",conclusion=None)
        with patch.object(r,"pages",side_effect=[
            [{"workflow_runs":[running]}], [{"workflow_runs":[self.run]}],
            [{"jobs":[self.job]}], [{"artifacts":[self.item]}]
        ]), patch.object(r.time,"sleep") as pause:
            info, artifact = r.ci(self.commit, wait=True)
            pause.assert_called_once_with(20)
            self.assertEqual(info["run_number"],12)
            self.assertEqual(artifact,self.item)
        with patch.object(r,"pages",return_value=[{"workflow_runs":[running]}]):
            with self.assertRaises(r.PendingBuild):
                r.ci(self.commit)

    def test_wait_for_cold_windows_build_is_bounded(self):
        running = {"workflow_runs": [dict(self.run, status="in_progress", conclusion=None)]}
        with patch.object(r, "pages", side_effect=[
            [running], [{"workflow_runs": [self.run]}],
            [{"jobs": [self.job]}], [{"artifacts": [self.item]}]
        ]), patch.object(r.time, "monotonic", side_effect=[0, 20 * 60]), patch.object(r.time, "sleep"):
            self.assertEqual(r.ci(self.commit, wait=True)[1], self.item)
        with patch.object(r, "pages", return_value=[running]), patch.object(
            r.time, "monotonic", side_effect=[0, 75 * 60]
        ), patch.object(r.time, "sleep") as pause:
            with self.assertRaises(r.PendingBuild):
                r.ci(self.commit, wait=True)
            pause.assert_not_called()

    def test_smoke_attempt_and_artifact(self):
        self.assertEqual(self.item,r.select_artifact(self.run, [self.job], [self.item]))
        for job in [dict(self.job,run_attempt=1), dict(self.job,steps=[]), dict(self.job,conclusion="failure")]:
            with self.assertRaises(ValueError):
                r.select_artifact(self.run,[job],[self.item])
        for files in [[],[self.item,self.item],[dict(self.item,expired=True)],[dict(self.item,digest=None)],
                      [dict(self.item,workflow_run=dict(self.item["workflow_run"],head_repository_id=9))]]:
            with self.assertRaises(ValueError):
                r.select_artifact(self.run,[self.job],files)

    def test_hash_and_embedded_version(self):
        payload=b"fixture"
        meta=dict(version="0.1.12",sha256=r.sha(payload))
        def create():
            out=io.BytesIO()
            with zipfile.ZipFile(out,"w") as archive:
                archive.writestr(r.EXE,payload)
                archive.writestr("build-info.json",r.encode(meta))
                archive.writestr("r2w.json",r.encode(dict(meta,product="io.github.t0fox.r2w",
                                                          target="x86_64-pc-windows-msvc")))
            return out.getvalue()
        data=create()
        digest="sha256:"+r.sha(data)
        self.assertEqual(payload,r.extract(data,digest,{},"0.1.12")[0])
        for bad in [(data,digest,{},"0.1.11"),(data+b"x",digest,{},"0.1.12"),
                    (data,digest,{"attempt":1},"0.1.12")]:
            with self.assertRaises(ValueError):
                r.extract(*bad)
        payload=b"changed"
        data=create()
        with self.assertRaises(ValueError):
            r.extract(data,"sha256:"+r.sha(data),{},"0.1.12")

    def test_unsigned_input_and_ephemeral_signatures(self):
        with tempfile.TemporaryDirectory() as work:
            folder=Path(work)
            for name in (r.SOURCE,r.EXE,r.PORTABLE):
                (folder/name).write_bytes(b"ok")
            m=dict(sha256=r.sha(b"ok"),portable_size=2,portable_sha256=r.sha(b"ok"),source_sha256=r.sha(b"ok"),size=2,source_size=2)
            (folder/"r2w.json").write_bytes(r.encode(m))
            (folder/"catalog.json").write_bytes(r.encode(dict(format=1,releases=[m])))
            (folder/"SHA256SUMS").write_bytes(r.sums(folder))
            with self.assertRaises(ValueError):
                r.sign(folder, "")
            r.sign(folder)
            self.assertEqual(set(p.name for p in folder.iterdir()),r.FILES)
            with self.assertRaises(subprocess.CalledProcessError):
                r.verify(folder/"r2w.json")
            (folder/r.PORTABLE).write_bytes(b"changed")
            with self.assertRaises(ValueError):
                r.sign(folder)
            (folder/r.PORTABLE).write_bytes(b"ok")
            (folder/r.EXE).write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError,"differs"):
                r.sign(folder)

    def test_source_has_licenses_without_history_or_reports(self):
        head=r.git("rev-parse","HEAD")
        with tarfile.open(fileobj=io.BytesIO(r.sources(head))) as archive:
            names=[n.removeprefix("r2w-source/") for n in archive.getnames()]
            for name in ["LICENSE","THIRD_PARTY_NOTICES.md","Cargo.lock","packaging/version.py",
                         "desktop/release-public.pem","docs/traffic-components-mit.txt",
                         "docs/r2o-prior-mit.txt","docs/tg-ws-proxy-MIT.txt"]:
                self.assertIn(name,names)
            self.assertFalse(any(n.startswith((".git","docs/results","website/","qa/")) for n in names))

    def test_github_preview_never_becomes_an_update(self):
        preview = dict(tag_name="v0.1.8-preview.1",draft=False,prerelease=False)
        with patch.object(r, "pages", return_value=[[preview]]), patch.object(r, "api") as api:
            self.assertEqual(r.latest(), ([[preview]], None))
            with self.assertRaisesRegex(ValueError, "No published release"):
                r.mirror()
            api.assert_not_called()

    def test_signed_series_requires_managed_latest(self):
        signed = dict(tag_name="r2w-20261212-1057-abcdef1-123",draft=False,prerelease=False)
        preview = dict(tag_name="v0.1.8-preview.1",draft=False,prerelease=False)
        with patch.object(r, "pages", return_value=[[signed,preview]]):
            with patch.object(r, "api", return_value=preview):
                with self.assertRaisesRegex(ValueError, "Unmanaged"):
                    r.latest()
            with patch.object(r, "api", return_value=signed):
                self.assertEqual(r.latest()[1],signed)

    def test_first_release(self):
        head=r.git("rev-parse","HEAD")
        self.assertEqual(r.previous_catalog([],None,"0.1.1"),[])
        self.assertIn("body",r.changelog.generate("", "", head))
        self.assertRegex(r.build_sha(head),r.HEX)
        with self.assertRaises(ValueError):
            r.build_sha(head,"-invalid")


if __name__=="__main__":
    unittest.main()
