"""Try "changed" on your own Suricata eve.json: at random quiet moments it should stay silent, and it should find a planted new
connection. python tests/real_changed.py PROGRAM RECORDS [tries]"""
import json, os, random, subprocess, sys, tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta

program, records, tries = os.path.abspath(sys.argv[1]), sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 40
text = open(records, encoding="utf-8").read().splitlines()
rows = [json.loads(x) for x in text]
when = lambda e: datetime.strptime(e["timestamp"], "%Y-%m-%dT%H:%M:%S.%f%z")
devices = [ip for ip, n in Counter(e["dest_ip"] for e in rows if e.get("dest_ip", "").count(".") == 3).items() if n > 200]
first, span = when(rows[0]), (when(rows[-1]) - when(rows[0])).total_seconds()

def one(i, plant):
    x = random.Random(i)
    ip, t = x.choice(devices), first + timedelta(seconds=span * x.uniform(0.5, 0.9))
    port = 8022
    extra = [json.dumps({"timestamp": (t - timedelta(seconds=x.uniform(5, 900))).strftime("%Y-%m-%dT%H:%M:%S.%f+0000"), "event_type": "flow", "src_ip": x.choice([d for d in devices if d != ip]),
                         "src_port": 40000, "dest_ip": ip, "dest_port": port, "proto": "TCP"})] if plant else []
    with tempfile.TemporaryDirectory() as d:
        open(os.path.join(d, "a.log"), "w", encoding="utf-8").write("\n".join(text + extra))
        out = os.path.join(d, "o.json")
        p = subprocess.run([program, "changed", os.path.join(d, "a.log"), "--device", ip, "--when", t.strftime("%Y-%m-%dT%H:%M:%SZ"), "--json", out], capture_output=True, encoding="utf-8")
        assert p.returncode == 0, p.stderr
        c = json.load(open(out, encoding="utf-8"))["changes"]
    clear = [y for y in c if y["coincidence"] <= 0.05]
    return clear, next((k + 1 for k, y in enumerate(c) if y["line"] == len(text) + 1), None)

with ThreadPoolExecutor(6) as pool:
    q = list(pool.map(lambda i: one(i, False), range(tries)))
    names = Counter(y.get("name") or y["what"] for c, _ in q for y in c)
    print(f"quiet moments: something clear in {sum(bool(c) for c, _ in q)} of {tries}, {sum(len(c) for c, _ in q) / tries:.1f} each; mostly {names.most_common(8)}")
    p = [k for _, k in pool.map(lambda i: one(i, True), range(tries))]
    print(f"planted connection: first {sum(k == 1 for k in p)}, top three {sum(bool(k) and k <= 3 for k in p)}, not found {sum(k is None for k in p)} of {tries}")
