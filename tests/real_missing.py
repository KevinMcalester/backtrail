"""Look for holes in your own network's records: Suricata's eve.json, one event a line.

python tests/real_missing.py PROGRAM RECORDS [tries]
The records are shared out: one log for the sensor, and one for each of a few busy devices. First as they are, so what it claims
is false or a real silence. Then with a stretch cut out of one device's log. The records stay on your computer.
"""
import json, os, random, subprocess, sys, tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone


def main(program, records, tries):
    program = os.path.abspath(program)
    rows = [json.loads(x) for x in open(records, encoding="utf-8").read().splitlines()]
    when = lambda e: datetime.strptime(e["timestamp"], "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()
    rows = sorted(((when(e), e) for e in rows if e.get("src_ip")), key=lambda x: x[0])
    flows = [(t, e) for t, e in rows if e["event_type"] == "flow"]
    busy = [ip for ip, n in Counter(ip for _, e in flows for ip in (e["src_ip"], e["dest_ip"]) if ip.count(".") == 3).most_common(8) if n > 200]
    print(f"{len(rows)} records of {(rows[-1][0] - rows[0][0]) / 3600:.1f} hours, logs for {len(busy)} busy devices")
    own = {ip: [(t, json.dumps(e)) for t, e in flows if ip in (e["src_ip"], e["dest_ip"])] for ip in busy}
    at = lambda s: datetime.fromisoformat(s + "+00:00").replace(tzinfo=timezone.utc).timestamp()

    def ask(cut=None):
        with tempfile.TemporaryDirectory() as d:
            names = ["sensor.log"]
            open(os.path.join(d, "sensor.log"), "w", encoding="utf-8").write("\n".join(json.dumps(e) for _, e in flows))
            args = []
            for i, ip in enumerate(busy):
                names.append(f"dev{i}.log")
                args += ["--is", f"dev{i}.log={ip}"]
                open(os.path.join(d, names[-1]), "w", encoding="utf-8").write("\n".join(x for t, x in own[ip] if not (cut and cut[0] == i and cut[1] < t < cut[2])))
            p = subprocess.run([program, "missing", *names, *args, "--json", "o.json"], cwd=d, capture_output=True, encoding="utf-8")
            if p.returncode:
                sys.exit(p.stderr)
            o = json.load(open(os.path.join(d, "o.json"), encoding="utf-8"))
        claims = [(g["log"], at(g["from"]), at(g["to"]), g["others_quiet_too"]) for g in o["silences"]]
        return claims + [(m["missing_in"], at(m["from"]), at(m["to"]), False) for m in o["missing_lines"] if "from" in m]

    plain = ask()
    print(f"as they are: {len(plain)} claims", *(f"  {n}: {(b - a) / 60:.0f} min{', others quiet too' if q else ''}" for n, a, b, q in plain), sep="\n")

    def one(i):
        r = random.Random(i)
        k, long = r.randrange(len(busy)), (rows[-1][0] - rows[0][0]) * r.uniform(0.08, 0.2)
        a = r.uniform(rows[0][0] + 600, rows[-1][0] - long - 600)
        lost = sum(a < t < a + long for t, _ in own[busy[k]])
        got = [c for c in ask((k, a, a + long)) if c not in plain]
        hit = [c for c in got if c[0] == f"dev{k}.log" and c[1] < a + long and c[2] > a]
        return lost, bool(hit), len(got) - len(hit)
    with ThreadPoolExecutor(3) as pool:
        got = list(pool.map(one, range(tries)))
    for title, few in (("10 or more lines cut out", False), ("fewer than 10 lines cut out", True)):
        part = [g for g in got if (g[0] < 10) == few]
        print(f"{title}: found {sum(g[1] for g in part)} of {len(part)}")
    print(f"other claims meanwhile: {sum(g[2] for g in got)} in {tries} tries")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 20)
