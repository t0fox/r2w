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


def write_history():
    # Через 15 секунд первая точка выйдет за сутки. У каждого запуска свои
    # часы отсчёта, чтобы время отрисовки предыдущего окна не влияло на тест.
    end = int(time.time())
    history = [dict(at=end - (5759-i)*15, system=5., engine=18000000+i*1024,
                    panel=23000000+200*(i%77), gui=(i%99)/40, service=(i%31)/4) for i in range(5760)]
    (data/"history.json").write_text(json.dumps(history), encoding="utf-8")
    return history


def binding(i):
    return dict(target=dict(host=f"node{i}.example{i%7}.org", endpoint=f"192.0.2.{1+i%244}:443" if i%2 else "[2001:db8::1]:443",
                            network="ethernet" if i%3 else "wifi", transport=6, shape=[1, 2, 6][i%3], profile=1+i%2, backend=1, interface=7),
                ms=20+i, recipe=["Header","Middle","Reverse"][i%5%3], at=now-1-i*95, evidence="Application" if i%4==1 else "Protocol")


catalog = [binding(i) for i in range(306)]
# Одинаковые имя, адрес и план. Первая запись относится к другой сети,
# третья отличается от второй только профилем TCP.
catalog[0]["target"] = dict(catalog[1]["target"], network="wifi")
catalog[2]["target"] = dict(catalog[1]["target"], profile=1)
catalog[0]["recipe"] = catalog[2]["recipe"] = catalog[1]["recipe"]
experience = [dict(target=b["target"], recipe=b["recipe"], successes=i+1, success_at=b["at"], average_ms=b["ms"],
                   rejected_at=now if i==1 else 0, average_probes=2, application=b["evidence"]=="Application")
              for i,b in enumerate(catalog[:64])]
# В истории осталась цель без привязки, но с таким же планом у соседей.
experience[-1]["target"] = dict(experience[-1]["target"], host="expired.example.org")
activity = [dict(id=i, attempt=i%4+1, acked=bool(i%2), at=now-i, host=item["target"]["host"], endpoint=item["target"]["endpoint"],
                 transport=6, shape=1, recipe=item["recipe"], warm=bool(i%2), ms=item["ms"], stage="pending")
            for i,item in enumerate(catalog[:32])]
checks = [dict(dc=dc, media=media, stage="ok" if dc!=2 else "timeout", via="CFWorker" if media else "CFProxy", ms=dc*36 if dc<10 else 425)
          for dc in [1,2,3,4,5,203] for media in (False,True)]
snapshot = dict(catalog_revision="fixture", network_epoch="1", process_times=None, version="0.1.0", running=True, enabled=True,
                desired=True, network="ethernet", exclusions="", geneva="", error="", probe="", cpu=0.1, memory=34000000, catalog=catalog, experience=experience, activity=activity,
                outcomes=[dict(a, stage="protocol") for a in activity[:6]], stats=dict(active=32, application=19, applied=432, pending_checks=5,
                started=61, protocol=306, voice_stage=3, voice_in=62, voice_out=75, voice_recent=1), capacity=128, log=["1 Тест"],
                telegram=True, telegram_cf=True, telegram_workers=["demo.example.org"], telegram_status="SOCKS5 · 127.0.0.1:11443", telegram_activity=dict(active=3, confirmed=2,
                media=1, cf_worker=1, cf_h2=1, cf_proxy=1, dc203=1, dial_failures=4, sent=514, received=1201000,
                supports_monitor=True, runtime=dict(active_connections=4, accepted_connections=127, mtproto_success=118, mtproto_failure=3,
                             client_response_latency_samples=118, client_response_latency_last_us=254500,
                             client_response_latency_p50_us=23499, client_response_latency_p95_us=94500,
                             last_success_dc=4, last_success_route="HTTP/2", last_success_latency_ms=75,
                             sessions_by_route={"dc4:cf-h2": 18, "dc2:cf-worker": 98, "dc203:cf-proxy": 2},
                             ttfb={"dc4:cf-h2": dict(count=18, p50_ms=21, p95_ms=81, p99_ms=113),
                                   "dc2:cf-worker": dict(count=98, p50_ms=18, p95_ms=68, p99_ms=101),
                                   "dc203:cf-proxy": dict(count=2, p50_ms=47, p95_ms=47, p99_ms=47)},
                             active_sessions=[
                                 dict(id=14, dc=203, transport="CFProxy", connected=True, wire="wss/443", edge_ip="192.0.2.3"),
                                 dict(id=16, dc=2, transport="CFWorker", connected=True, first_response_ms=37, wire="wss/443",
                                      upstream_host="demo.example.org", edge_ip="192.0.2.4", bytes_from_clients=150, bytes_from_upstreams=2000),
                                 dict(id=18, dc=4, is_media=True, transport="HTTP/2", connected=True, first_response_ms=75, wire="h2/443",
                                      upstream_host="media.example.org", edge_ip="2001:db8::1", bytes_from_clients=364, bytes_from_upstreams=1199000),
                                 dict(id=19, dc=2, is_media=True, transport="CFProxy")
                             ])), dc_checks=checks, meta_enabled=True, protection=[])
fixture = base / "snapshot.json"
fixture.write_text(json.dumps(snapshot, ensure_ascii=False), encoding="utf-8")
# Перемещения в окне Slint должны менять нужный участок кадра. Смена
# расцветки логотипа пошла бы в зачёт при сравнении снимков целиком.
charts = base / "charts"
subprocess.run([exe, "--ui-test", charts, fixture, "charts"], cwd=base, timeout=45, check=True)
changed = json.loads((charts / "changes.json").read_bytes())
assert set(changed) == {"engine", "panel", "wave", "wave_hover", "globe", "globe_hover"}
assert min(changed.values()) > 20, changed
for part in ("overview", "cpu", "engine", "panel", "wave", "routes", "globe", "transport", "dc",
             "overview-light", "history", "routes-small"):
    assert (charts / (part + ".png")).stat().st_size > 5000
runs = []
for size in ("normal", "small", "large"):
    shots = base / size
    history = write_history()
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
            assert rec["summary"]==["0","2","6","306"] and rec["rows"]>=5, rec
        if rec["page"]==5:
            assert rec["rows"]==7, rec
    assert len(unique)==20
    for page in ("folded-overview-dark", "folded-overview-light", "update-preview-dark", "update-preview-light", "tg-runtime-dark", "tg-runtime-light", "exclusions-dark", "exclusions-light", "geneva-dark", "geneva-light", "exclude-ip", "worker-invalid", "worker-settings", "plans", "box-dark", "target-dark", "boxes-dark", "box-folded", "bindings", "experience", "box-filter"):
        assert (shots / (page+".png")).stat().st_size>5000
    for a,b in (("box-dark","box-folded"),("box-dark","target-dark"),("box-dark","plans")):
        assert (shots / f"{a}.png").read_bytes() != (shots / f"{b}.png").read_bytes(), (a,b)
    details = json.loads((shots / "catalog.json").read_text(encoding="utf-8"))
    assert details == dict(targets=204, first="node1.example1.org", wins="2", evidence="обмен прошёл",
                           protocol="TLS 1.2 с TCP-метками · IPv4", history=64, rejection=True, rechecking=False), details
    navigation = json.loads((shots / "navigation.json").read_text(encoding="utf-8"))
    assert navigation == dict(experience=["1","2","3","4"], search=["1","2","3"], expired=True, history="2"), navigation
    assert (shots / "family.png").stat().st_size>5000 and (shots / "search-end.png").stat().st_size>5000
    runs.append([size,records[0]["width"],records[0]["height"]])
assert len(set(x[1] for x in runs))==3, runs

# Проверяем смешанный каталог на прежней границе в 512 целей и отсутствие выдуманных счётчиков.
def mixed_binding(i):
    shape, transport, recipe = [
        (3, 17, "QuicSplit"), (5, 17, "VoiceBinding"), (7, 6, "Direct"), (1, 6, "Middle"),
        (6, 6, "Header"), (2, 6, "Reverse"), (1, 6, "Direct"),
    ][i % 7]
    item = binding(i)
    host = f"node-{i}.long-connection-name-{i}.example.org" if i % 7 else f"n{i}.example.org"
    address = f"[2001:db8::{i+1:x}]" if i % 2 else f"192.0.2.{1+i%240}"
    port = 50001 if shape == 5 else 80 if shape == 7 else 443
    item["target"].update(host="@discord-voice" if shape == 5 else host, endpoint=f"{address}:{port}",
                          network="ethernet", transport=transport, shape=shape, profile=1+(i//3)%2 if transport == 6 else 0)
    item.update(recipe=recipe, at=now-i*55, evidence="Application" if shape == 7 or (shape == 5 and i%2) else "Protocol")
    return item


maximum = base / "maximum.json"
maximum.write_text(json.dumps(dict(snapshot, catalog=[mixed_binding(i) for i in range(512)], experience=[])), encoding="utf-8")
shots = base / "maximum"
subprocess.run([exe, "--ui-test", shots, maximum, "normal"], cwd=base, timeout=60, check=True)
report = json.loads((shots / "report.json").read_text(encoding="utf-8"))
limit = json.loads((shots / "catalog.json").read_text(encoding="utf-8"))
assert report[2]["summary"][1:] == ["4", "8", "512"], report[2]
assert limit["targets"] == 37 and limit["history"] == 0 and limit["wins"] == "—", limit
assert limit["protocol"] == "QUIC · IPv4" and limit["evidence"] == "сервер ответил", limit
assert (shots / "box-dark.png").stat().st_size > 5000
filtered = json.loads((shots / "filters.json").read_text(encoding="utf-8"))
distribution = filtered.pop("distribution")
assert len({key for key, _, _ in distribution}) == 4, distribution
assert sorted((n, m) for key, n, m in distribution if key.startswith("auto-") and key != "auto-voice") == [(37, 1)] * 2
assert ["auto-voice", 73, 1] in distribution and ["box-без-приметы", 365, 5] in distribution, distribution
assert filtered == dict(summary="QUIC · IPv4", protocol="QUIC", rechecks=0, addresses=0,
                        matched=37, total=37, voice=37, voice_protocol=36, old=0, new=511, removed=True), filtered
filtered["distribution"] = distribution
assert (shots / "box-filter.png").stat().st_size > 5000

# Прежний план остаётся в коробке после смены программы у последней цели.
# В другой коробке остался только отпечаток, её тоже можно открыть.
def retained_plan(letter, recipe, wins):
    return dict(id=letter * 32, recipe=recipe, shape=1, added=now-120, successes=wins)


bound = binding(1)
bound["target"].update(shape=1)
bound["report"] = dict(box_id="box-00000001", plan_id="a"*32, first=now-120, confirmations=25)
first_box = dict(id="box-00000001", network="ethernet", interface=7, backend=1,
                 created=now-120, updated=now-1, fingerprint=dict(method=2, signals=[dict(kind="silent", seen=2)]),
                 plans=[retained_plan("a", "Middle", 3), retained_plan("b", "Header", 22)])
prior_box = dict(first_box, id="box-00000002", updated=now-110, plans=[retained_plan("c", "Reverse", 5)],
                 fingerprint=dict(method=2, signals=[dict(kind="rst", ttl=59, seen=1)]))
saved = base / "retained.json"
pending = [dict(target=binding(i)["target"], wait_ms=250*i, elapsed_ms=120 if i == 1 else None,
                promoted=i == 2, cancelled=False) for i in [1, 2, 5]]
for i, elapsed, cancelled in [(6, 74, False), (7, None, False), (8, 12, True)]:
    target = dict(binding(i)["target"], transport=17, shape=3, profile=0)
    pending.append(dict(target=target, wait_ms=50, elapsed_ms=elapsed, promoted=False, cancelled=cancelled))
probes = dict(snapshot["stats"], pending_checks=6, running_checks=3, check_limit=4, started=68,
              syn_started=87, syn_checked=79, syn_applied=61, syn_verified=54, syn_expired=8, syn_deferred=3,
              geneva_applied=21, geneva_skipped=3, geneva_replies=16,
              synthesized=17, raw_started=42, raw_syn_ack=40, raw_sent=39, raw_ack=35,
              raw_tls=26, raw_verified=23, raw_local=1, h3_started=26, h3_completed=11,
              h3_ok=8, h3_http_error=3, h3_timeout=4, h3_failed=1, h3_unknown=6,
              h3_dns=1, h3_limit=3, h3_local=2, h3_bytes=24576, h3_last_status=403,
              h3_progress=2, h3_partial_bytes=98304, h3_progress_status=206,
              h3_first_status=200, h3_series=4, h3_requests=33, h3_responses=19, h3_datagrams=586,
              h3_series_bytes=147456, h3_app_bytes=156672, h3_budget_passed=5)
run = dict(network="ethernet", interface=7, backend=1, profile=1, prefix=False, source="synthesized")
synthesized = dict(activity[0], recipe=dict(Synthesized=dict(anchor="start", order="mixed")), execution=run)
after_probe = dict(activity[1], execution=dict(run, source="probe"))
first_syn = dict(activity[2], execution=dict(run, source="first_syn"))
own_rule = dict(activity[3], recipe="Geneva", execution=dict(run, source="geneva"))
saved.write_text(json.dumps(dict(snapshot, catalog=[bound], boxes=[first_box, prior_box], experience=[],
                                activity=[synthesized, after_probe, first_syn, own_rule, *activity[4:]],
                                path_checks=pending, stats=probes)), encoding="utf-8")
shots = base / "retained"
subprocess.run([exe, "--ui-test", shots, saved, "default"], cwd=base, timeout=60, check=True)
saved_report = json.loads((shots / "report.json").read_text(encoding="utf-8"))
for image in ("direct-checks", "checks-QUIC", "checks-TLS", "synthesized"):
    assert (shots / f"{image}.png").stat().st_size > 5000
assert saved_report[2]["summary"] == ["0", "2", "3", "1"], saved_report[2]
assert json.loads((shots / "catalog.json").read_text(encoding="utf-8"))["wins"] == "25"
assert json.loads((shots / "filters.json").read_text(encoding="utf-8"))["distribution"] == [
    ["box-00000001", 1, 2], ["box-00000002", 0, 1]]
assert (shots / "stored-plan.png").stat().st_size > 5000

# Одна цель и та же программа сохранились в двух коробках. Отдельно
# открываем вторую строку, чтобы ссылка по имени не могла пройти проверку.
tentative = dict(bound, evidence="Protocol", at=now-110, report=dict(
    box_id=prior_box["id"], plan_id="c"*32, first=now-110, confirmations=1, level=2))
alternate = dict(prior_box, plans=[retained_plan("c", "Middle", 1)])


def observation(name, evidence, plan="a", family=4, profile=2):
    return dict(name=name, plan_id=plan*32, transport=6, shape=1, family=family,
                probe_path="/", client_profile=profile, evidence=evidence, at=now-20,
                scope=dict(network="ethernet", interface=7, backend=1, port=443),
                source=3 if evidence==1 else 0, last_success=now-20 if evidence & 3 else 0)


domain_state = dict(observations=[
    observation("node1.example1.org", 1), observation("media.example1.org", 1),
    observation("cdn.example1.org", 4), observation("chat.example1.org", 18, ""),
    observation("v6.example1.org", 1, "c", 6, 1)])
shared = base / "shared.json"
# Вторая коробка предложила план, а подтверждение осталось в первой.
context = dict(network="ethernet", interface=7, backend=1, profile=2, prefix=False, source="saved",
               picked=dict(box_id=alternate["id"], plan_id="c"*32),
               saved=dict(box_id=first_box["id"], plan_id="a"*32))
event = dict(activity[1], warm=False, stage="protocol", execution=context)
other = dict(event, id=32, execution=dict(context, network="wifi", source="standard", picked=None, saved=None))
shared.write_text(json.dumps(dict(snapshot, catalog=[bound, tentative], domain_state=domain_state,
                                  boxes=[first_box, alternate], experience=[], activity=[],
                                  outcomes=[event, other], stats=dict(active=0, applied=2, protocol=2,
                                                                    own_trials=1, own_replies=1))), encoding="utf-8")
shots = base / "shared"
subprocess.run([exe, "--ui-test", shots, shared, "execution"], cwd=base, timeout=60, check=True)
assert (shots / "execution.png").stat().st_size > 5000
assert json.loads((shots / "execution.json").read_bytes()) == [
    [alternate["id"], "c"*32], [first_box["id"], "a"*32]]
owners = json.loads((shots / "filters.json").read_bytes())["distribution"]
assert owners == [["box-00000001", 1, 2], ["box-00000002", 1, 1]], owners
assert (shots / "provisional.png").stat().st_size > 5000
assert json.loads((shots / "report.json").read_bytes())[2]["summary"] == ["1", "2", "3", "2"]
family = json.loads((shots / "family.json").read_bytes())
assert [r[2] for r in family if r[0] == "fold:family:example1.org"] == ["3 домена"], family
assert sorted(r[0].split("/", 1)[1] for r in family if r[0].startswith("plan:")) == [
    "box-00000001:" + "a"*32, "box-00000002:" + "c"*32], family
assert [r[1] for r in family if r[0].startswith("focus:")] == ["node1.example1.org"], family
assert [r[1:3] for r in family if r[1] in ("chat.example1.org", "cdn.example1.org")] == [
    ["cdn.example1.org", "Общий план не подошёл"], ["chat.example1.org", "Напрямую работает"]], family


def large_box(name, rows, expected_plans, records=None, **extra):
    fixture = base / f"{name}.json"
    state = dict(snapshot, catalog=rows, experience=records or [], **extra)
    fixture.write_text(json.dumps(state), encoding="utf-8")
    shots = base / name
    subprocess.run([exe, "--ui-test", shots, fixture, "default"], cwd=base, timeout=60, check=True)
    report = json.loads((shots / "report.json").read_text(encoding="utf-8"))
    filters = json.loads((shots / "filters.json").read_text(encoding="utf-8"))
    assert report[2]["summary"][1:] == ["1", str(expected_plans), "683"], report[2]
    assert filters["distribution"] == [["box-без-приметы", 683, expected_plans]], filters
    assert filters["matched"] == filters["total"] == 683, filters
    assert filters["new"] + filters["old"] == 682 and filters["removed"], filters
    assert (shots / "box-folded.png").stat().st_size > 5000
    return filters


# Сначала восстанавливаем коробку из старого снимка без записей планов.
large_rows = [binding(i) for i in range(683)]
for row in large_rows:
    row["target"].update(network="ethernet", shape=1)
large_filters = large_box("large-box", large_rows, 3)

# Затем передаём готовую коробку, как на снимке пользователя. Здесь проверяется
# отображение разных идентификаторов, один рецепт встречается несколько раз.
programs = {}
for i, row in enumerate(large_rows):
    n = i % 14
    plan_id = f"{n+1:032x}"
    recipe = ("Header", "Middle", "Reverse", "Direct")[n % 4]
    shape = (1, 2, 6)[n % 3]
    wins = i % 7 + 1
    row["target"]["shape"] = shape
    if i == 2:
        row["target"]["host"] = "2001:db8::1"
    if i == 3:
        row["target"]["host"] = "192.0.2.4"
    row["recipe"] = recipe
    row["report"] = dict(box_id="box-без-приметы", plan_id=plan_id, first=row["at"], confirmations=wins)
    if i < 25:
        row["report"]["recheck_since"] = now - 1
    if plan_id not in programs:
        programs[plan_id] = dict(id=plan_id, recipe=recipe, shape=shape, added=now-78000, successes=0)
    programs[plan_id]["successes"] += wins
layout_box = dict(id="box-без-приметы", network="ethernet", interface=7, backend=1,
                  created=now-78000, updated=now, plans=list(programs.values()))
# В каждой паре записей общие план и сеть, но разные цели. Старые успехи
# рецепта не входят в новую серию конкретного владельца.
records = []
for i, row in enumerate(large_rows[:28]):
    records.append(dict(target=row["target"], recipe=row["recipe"], successes=100+i,
                        success_at=row["at"], average_ms=42, average_probes=1, application=False,
                        owner=dict(box_id=layout_box["id"], plan_id=row["report"]["plan_id"]),
                        plan_successes=i+1, rejected_at=now if i == 1 else 0))
records[2].pop("owner")
records[2].pop("plan_successes")
records[3]["recipe"] = "Header"
layout = large_box("layout-14", large_rows, 14, records, boxes=[layout_box])
summaries = json.loads((base / "layout-14/plans.json").read_bytes())
assert len(summaries) == 14
first_plan = next(p["facts"] for p in summaries if p["id"] == f"{1:032x}")
assert "Повторные успехи · 14\n" in first_plan and "Записей в истории · 2\n" in first_plan
assert "Клиентское соединение" in first_plan and "порт 443" in first_plan
target = json.loads((base / "layout-14/catalog.json").read_text(encoding="utf-8"))
assert target["targets"] == 683 and target["first"] == "node0.example0.org", target
assert target["rechecking"] and target["evidence"] == "сервер ответил" and target["wins"] == "1", target
assert layout["rechecks"] == 25 and layout["addresses"] == 2, layout

# Имитация ответов службы проходит через настоящую очередь и окно Slint.
# Высота строки меняется при снятии перепроверки. Сравниваем верхнюю границу
# выделения на кадрах до и после обновления, а не оценочную высоту списка.
refresh_dir = base / "refresh"
subprocess.run([exe, "--ui-test", refresh_dir, base / "layout-14.json", "refresh"],
               cwd=base, timeout=60, check=True)
refresh = json.loads((refresh_dir / "refresh.json").read_bytes())
top, after = refresh.pop("highlight")
assert top is not None and after is not None and top > 0 and abs(after - top) <= 1, (top, after)
assert refresh == dict(initial=["overview"], refresh=["overview", "status"], repeat=["overview"],
                       shown=["872", 674, False, True, False], held=True, reopened=True,
                       history=["monitor"], recent=True, hidden=[0]*7, restored=["status"],
                       edit=["overview", "status"], draft=True, changed=["monitor"],
                       returned=["status"], palette=["status"], kept=True, position=3,
                       away=["overview", "monitor"], back=["monitor", "status"]), refresh
refresh.update(highlight=[top, after], sha256=hashlib.sha256(exe.read_bytes()).hexdigest())
(root / "build/catalog-refresh.json").write_text(json.dumps(refresh, indent=2)+"\n", encoding="utf-8")
print("Обновление каталога, положение строки", top, after, "полные запросы на других страницах", refresh["hidden"])
assert not (data/"state.json").exists()
assert not (data/"WebView2").exists()
# Цели семейства остаются привязками своей коробки. Отдельно проверяем
# исключения, границы контекста и выбор плана, у которого нет текущих целей.
def inspect_coverage(case, entries, expected, **options):
    source = base / ("coverage-" + case + ".json")
    folder = source.with_suffix("")
    state = dict(snapshot, catalog=entries, boxes=[first_box], domain_state=domain_state,
                 activity=[], outcomes=[], experience=[])
    state.update(options)
    source.write_text(json.dumps(state), encoding="utf-8")
    subprocess.run([exe, "--ui-test", folder, source, "coverage"], cwd=base, timeout=30, check=True)
    view = json.loads((folder / "coverage.json").read_bytes())
    assert view["total"] == len(entries), view
    assert view["plans"] == ["a"*32, "b"*32], view
    assert sorted(view["covered"]) == [[i, "example1.org"] for i in expected], (case, view)
    assert sorted(view["plain"]) == sorted(set(range(len(entries))) - set(expected)), (case, view)
    if expected:
        for shot in ("expanded", "search", "exact", "narrow"):
            assert (folder / (shot + ".png")).stat().st_size > 5000
    return view


def named(label, **fields):
    target = dict(bound["target"], host=label + ".example1.org")
    target.update(fields)
    return dict(bound, target=target)


members = [bound, named("media"), named("static")]
exceptions = [named("chat"), named("cdn")]
coverage = {
    "mixed": inspect_coverage("mixed", exceptions + members, [2, 3, 4]),
    "all": inspect_coverage("all", members, [0, 1, 2]),
    "offline": inspect_coverage("offline", members, [], running=False, enabled=False),
    "network": inspect_coverage("network", members, [], network="wifi"),
    "disabled": inspect_coverage("disabled", members, [], domain_state=dict(domain_state, disabled=True)),
    "scope": inspect_coverage("scope", [
        named("profile", profile=1), named("port", endpoint="192.0.2.2:8443"),
        named("v6", endpoint="[2001:db8::1]:443"), named("old", prefix=True),
        named("address", host="192.0.2.2"), named("different", host="notexample1.org"),
        dict(named("recheck"), report=dict(bound["report"], recheck_since=now-1)),
        dict(named("initial"), report=dict(bound["report"], level=2)),
        dict(named("other"), recipe="Header", report=dict(bound["report"], plan_id="b"*32)),
        named("valid"), named("ech", shape=6)], [9]),
}

result = dict(sha256=hashlib.sha256(exe.read_bytes()).hexdigest(),coverage=coverage,frames=60,worker_frames=3,worker_invalid_frames=3,catalog_frames=30,catalog=details,navigation=navigation,large_box=large_filters,synthetic_layout_14_ids=dict(rechecking=25,result=layout),maximum=limit,filters=filtered,sizes=runs,bindings=len(catalog),history=len(history))
result["chart_pixels"] = changed
(root / "build/slint-test.json").write_text(json.dumps(result, indent=2, ensure_ascii=False)+"\n", encoding="utf-8")
print(base, result)
if "--upstream" in sys.argv[2:]:
    upstream = Path(sys.argv[sys.argv.index("--upstream") + 1]).resolve(strict=True)
    subprocess.run(["node", root / "qa/compare_plans.mjs", upstream, base], check=True, timeout=30)
    check = subprocess.run(["node", root / "qa/compare_families.mjs", upstream, exe,
                            base / "coverage-mixed.json"], check=True, stdout=subprocess.PIPE,
                           cwd=root, encoding="utf-8", timeout=180)
    series = json.loads(check.stdout)
    assert sum(item["total"] for item in series) == 4096
    comparison = dict(sha256=result["sha256"], series=series)
    (root / "build/coverage-comparison.json").write_text(json.dumps(comparison) + "\n", encoding="utf-8")
    print("Семейства в Slint и R2O", series)
if "--session" in sys.argv[2:]:
    subprocess.run([sys.executable, "-B", "-X", "utf8", root / "qa/catalog_session.py",
                    exe, base / "layout-14.json", *([upstream] if "--upstream" in sys.argv[2:] else [])],
                   check=True, timeout=300)
    # Проверяем снимок после двух запусков движка с одной целью в двух коробках.
    picture = (root / "build/history-owners.png").read_bytes()
    assert picture.startswith(b"\x89PNG\r\n\x1a\n")
    assert int.from_bytes(picture[16:20], "big") >= 720
if "--scroll" in sys.argv[2:]:
    subprocess.run([sys.executable, "-B", root / "qa/scroll.py", exe, maximum], check=True, timeout=45)
