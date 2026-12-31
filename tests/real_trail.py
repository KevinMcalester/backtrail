"""Try the tracer on your own network's records, where nothing is known to be wrong: Suricata's eve.json, one event a line.

python tests/real.py PROGRAM RECORDS [tries]
Quiet moments: a random device and time. Blaming somebody is a false lead. Trails: three made-up connections are added at random,
and the start is known. The records stay on your computer.
"""
import json
import os
import random
import subprocess
import sys
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta


def run(program, d, name, device, t):
    out = os.path.join(d, name + ".json")
    p = subprocess.run([program, "trace", os.path.join(d, name + ".log"), "--device", device, "--when", t.strftime("%Y-%m-%dT%H:%M:%SZ"), "--json", out], capture_output=True, encoding="utf-8")
    return json.load(open(out)) if p.returncode == 0 else {"steps": [], "start": "", "ended_because": p.stderr[-100:]}


def main(program, records, tries):
    program, r = os.path.abspath(program), random.Random(1)
    text = open(records, encoding="utf-8").read().splitlines()
    rows = [json.loads(x) for x in text]
    when = lambda e: datetime.strptime(e["timestamp"], "%Y-%m-%dT%H:%M:%S.%f%z")
    busy = Counter(ip for e in rows for ip in (e.get("src_ip"), e.get("dest_ip")) if ip and ip.count(".") == 3)
    devices = [ip for ip, n in busy.items() if n > 200]
    first, last = when(rows[0]), when(rows[-1])
    span = (last - first).total_seconds()
    print(f"{len(rows)} records of {span / 3600:.1f} hours, {len(devices)} busy devices")
    with tempfile.TemporaryDirectory() as d, ThreadPoolExecutor(6) as pool:
        open(os.path.join(d, "q.log"), "w", encoding="utf-8").write("\n".join(text))

        def quiet(i):
            x = random.Random(i)
            name = f"q{i}"
            os.link(os.path.join(d, "q.log"), os.path.join(d, name + ".log"))
            return run(program, d, name, x.choice(devices), first + timedelta(seconds=span * x.uniform(0.2, 1)))
        blamed = [len(x["steps"]) > 1 for x in pool.map(quiet, range(tries))]
        print(f"quiet moments: blamed somebody in {sum(blamed)} of {tries}")

        for title, port in (("trails on a port not used here", 5985), ("trails on the busiest port", Counter(e.get("dest_port") for e in rows if e["event_type"] == "flow").most_common(3)[-1][0])):
            def trail(i):
                x = random.Random(i)
                path, t, extra = x.sample(devices, min(4, len(devices))), first + timedelta(seconds=span * x.uniform(0.2, 0.7)), []
                for a, b in zip(path, path[1:]):
                    extra.append(json.dumps({"timestamp": t.strftime("%Y-%m-%dT%H:%M:%S.%f+0000"), "event_type": "flow", "src_ip": a, "src_port": x.randrange(30000, 60000), "dest_ip": b, "dest_port": port, "proto": "TCP"}))
                    t += timedelta(seconds=x.uniform(20, 600))
                name = f"t{port}-{i}"
                open(os.path.join(d, name + ".log"), "w", encoding="utf-8").write("\n".join(text + extra))
                got = run(program, d, name, path[-1], t)
                seen = [s["device"] for s in got["steps"]]
                os.remove(os.path.join(d, name + ".log"))
                return "found the start" if got["start"] == path[0] else "stopped early, on the trail" if got["start"] in path else "wrong device" if seen else "error " + got["ended_because"]
            print(f"{title} ({port}): " + ", ".join(f"{k} {v}" for k, v in Counter(pool.map(trail, range(tries // 2))).most_common()))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 60)
