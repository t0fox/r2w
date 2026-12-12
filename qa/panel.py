"""Проверка настоящего окна Slint на Windows с изолированным набором данных."""
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import time

root = Path(__file__).resolve().parents[1]
src = Path(sys.argv[1] if len(sys.argv) > 1 else root / "build/portable/R2W.exe").resolve(strict=True)
base = Path(tempfile.mkdtemp(dir=root / "build", prefix="native-"))
exe = Path(shutil.copyfile(src, base / "R2W.exe"))
data = base / "R2W.data"
data.mkdir()
now = int(time.time())
history = [dict(at=now - (5759-i)*15, system=5., engine=18000000+i*1024,
                panel=23000000+200*(i%77), gui=(i%99)/40, service=(i%31)/4) for i in range(5760)]
(data/"history.json").write_text(json.dumps(history), encoding="utf-8")


def binding(i):
    return dict(target=dict(host=f"node{i}.example{i%7}.org", endpoint=f"192.0.2.{1+i%244}:443" if i%2 else "[2001:db8::1]:443",
                            network="ethernet" if i%3 else "wifi", transport=6, shape=[1, 2, 6][i%3], profile=1+i%2, backend=1, interface=7),
                ms=20+i, recipe=["Header","Middle","Reverse"][i%5%3], at=now-1-i*95, evidence="Application" if i%4==1 else "Protocol")


catalog = [binding(i) for i in range(306)]
experience = [dict(target=b["target"], recipe=b["recipe"], successes=i+1, success_at=b["at"], average_ms=b["ms"],
                   rejected_at=now if i==1 else 0, average_probes=2, application=b["evidence"]=="Application")
              for i,b in enumerate(catalog[:64])]
activity = [dict(id=i, attempt=i%4+1, acked=bool(i%2), at=now-i, host=item["target"]["host"], endpoint=item["target"]["endpoint"],
                 transport=6, shape=1, recipe=item["recipe"], warm=bool(i%2), ms=item["ms"], stage="pending")
            for i,item in enumerate(catalog[:32])]
checks = [dict(dc=dc, media=media, stage="ok" if dc!=2 else "timeout", ms=dc*36)
          for dc in range(1,6) for media in (False,True)]
snapshot = dict(catalog_revision="fixture", network_epoch="1", process_times=None, version="0.1.0", running=True, enabled=True,
                desired=True, network="ethernet", error="", probe="", cpu=0.1, memory=34000000, catalog=catalog, experience=experience, activity=activity,
                outcomes=[dict(a, stage="protocol") for a in activity[:6]], stats=dict(active=32, application=19, applied=432, pending_checks=5,
                started=61, protocol=306, voice_stage=3, voice_in=62, voice_out=75, voice_recent=1), capacity=128, log=["1 Тест"],
                telegram=True, telegram_cf=True, telegram_status="SOCKS5 · 127.0.0.1:11443", telegram_activity=dict(active=3, confirmed=2,
                media=1, sent=514, received=1201000), dc_checks=checks, meta_enabled=True, protection=[])
fixture = base / "snapshot.json"
fixture.write_text(json.dumps(snapshot, ensure_ascii=False), encoding="utf-8")
runs = []
for size in ("normal", "small", "large"):
    shots = base / size
    result = subprocess.run([exe, "--ui-test", shots, fixture, size], cwd=base, timeout=60, stderr=subprocess.PIPE)
    assert result.returncode==0, (result.returncode, result.stderr.decode("utf8","replace"))
    records = json.loads((shots / "report.json").read_text())
    assert len(records) == 20
    unique = set()
    for rec in records:
        name = f'{rec["theme"]}-{rec["page"]}.png'
        img = (shots/name).read_bytes()
        assert img.startswith(b"\x89PNG") and len(img)>5000, name
        assert struct.unpack(">II",img[16:24])==(rec["width"],rec["height"])
        unique.add(hashlib.sha256(img).digest())
        assert rec["summary"][3]=="306" and rec["history"]==5760, rec
        if rec["page"]==1:
            assert rec["rows"]>=38, rec
        if rec["page"]==2:
            assert rec["summary"]==["7","2","6","306"] and rec["rows"]>=10, rec
        if rec["page"]==5:
            assert rec["rows"]==7, rec
    assert len(unique)==20
    for page in ("plans", "box-dark", "target-dark", "boxes-dark", "box-folded", "bindings", "experience"):
        assert (shots / (page+".png")).stat().st_size>5000
    for a,b in (("box-dark","box-folded"),("box-dark","target-dark"),("box-dark","plans")):
        assert (shots / f"{a}.png").read_bytes() != (shots / f"{b}.png").read_bytes(), (a,b)
    details = json.loads((shots / "catalog.json").read_text(encoding="utf-8"))
    assert details == dict(targets=204, first="node1.example1.org", wins="2", evidence="обмен прошёл",
                           protocol="TLS 1.2 с TCP-метками · IPv4", history=64, rejection=True), details
    runs.append([size,records[0]["width"],records[0]["height"]])
assert len(set(x[1] for x in runs))==3, runs
assert not (data/"state.json").exists()
assert not (data/"WebView2").exists()
result = dict(sha256=hashlib.sha256(exe.read_bytes()).hexdigest(),frames=60,catalog_frames=21,catalog=details,sizes=runs,bindings=len(catalog),history=len(history))
(root / "build/slint-test.json").write_text(json.dumps(result, indent=2, ensure_ascii=False)+"\n", encoding="utf-8")
print(base, result)
