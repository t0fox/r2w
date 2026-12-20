"""Read the runner's report.jsonl or a JSON array of D1 rows. No network access."""
import argparse
import collections
import json
from pathlib import Path

SERVICES = {1:"googlevideo", 2:"YouTube", 3:"Discord Gateway", 4:"Discord RTC", 5:"Discord", 6:"IP Discovery"}
FLAGS = "FSRP.UWE"
STATS = "packets applied ack connected protocol application timeouts local_errors syn_started syn_verified tls_alerts h3_started h3_completed h3_timeout voice_requests voice_replies voice_timeouts voice_in voice_out voice_stage".split()

def describe(row):
    us, flow, service, transport, outbound, flags, size, seq, ack, ttl = row
    if service not in SERVICES or transport not in (6,17,262,273) or outbound not in (0,1):
        raise ValueError("Invalid trace")
    name = SERVICES[service]
    network = "IPv6" if transport > 255 else "IPv4"
    direction = "out" if outbound else "in "
    tcp = transport & 255 == 6
    marks = "".join(symbol for i,symbol in enumerate(FLAGS) if flags & (1<<i))
    detail = f"TCP [{marks}] seq {seq}" if tcp else "UDP"
    if tcp and flags & 16:
        detail += f" ack {ack}"
    if flags & 256:
        detail += " repeat?"
    return f"{us/1e6:10.6f}  #{flow:<5} {name:16} {direction} {network} {detail} len {size} ttl {ttl}"

def decode(rows):
    groups = collections.defaultdict(list)
    for r in rows:
        k = r['session'],r['build']
        if r['phase'] == 'check':
            continue
        v = r['metrics']
        if isinstance(v,str):
            v = json.loads(v)
        if not isinstance(v,list) or not all(type(x) is int and -1<=x<2**32 for x in v):
            raise ValueError("Invalid sample")
        groups[k].append((r['phase'],r['pass'],v))
    for (session,build), runs in groups.items():
        yield f"{session}  build {build[:12]}"
        for stage, index, values in sorted(runs):
            if stage in ("control","probe") and len(values) in (43,64):
                g,ws,ready,err,first,progress,stalls,loaded = values[:8]
                yield (f"{stage} {index}  Gateway={g} hello={ws}ms  YouTube ready={ready} error={err} "
                       f"first={first}ms played={progress}ms stalls={stalls} loaded={loaded}/1000")
                for i, label in enumerate(["Control/4","Discord/4","Discord/6","YouTube/4","YouTube/6"]):
                    rc,status,dns,tcp,tls,first_byte,total=values[8+7*i:15+7*i]
                    yield f"  {label} curl={rc} HTTP={status} DNS={dns} TCP={tcp} TLS={tls} first={first_byte}ms bytes={total}"
                if len(values)==64:
                    yield "  " + " ".join(f"{key}={n}" for key,n in zip(STATS,values[43:63]))
            if stage in ("failure","rollback"):
                yield f"{stage} {values}"
        for attempt in range(1,4):
            packets=[]
            for stage, index, values in runs:
                if stage=="trace" and index//100==attempt:
                    packets.extend(values[i:i+10] for i in range(0,len(values),10))
            if packets:
                yield f"Pass {attempt}, selected events, relative sequence numbers"
                for packet in sorted(packets):
                    yield describe(packet)

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("report",type=Path)
    raw=p.parse_args().report.read_text(encoding="utf-8-sig").strip()
    rows=json.loads(raw) if raw.startswith("[") else [json.loads(s) for s in raw.splitlines() if s]
    print("\n".join(decode(rows)))
