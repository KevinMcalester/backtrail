"""Several made-up devices with clocks that are off by a known amount: how many end up in the right place?

python tests/clocks.py PROGRAM [tries]      Clocks may be off, run fast, or jump. Some pairs of logs share very little.
"""
import csv, json, os, random, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

T0 = 1_780_272_000


def world(seed):
    r = random.Random(seed)
    n, hours = r.randrange(3, 7), 8
    off = [0.0] + [r.uniform(-3000, 3000) for _ in range(n - 1)]
    jump = r.randrange(1, n) if r.random() < 0.3 else None
    at = T0 + r.uniform(2, 6) * 3600
    err = lambda d, t: off[d] + (300.0 if d == jump and t > at else 0.0)
    seen = [0.95] + [r.choice((0.1, 0.4, 0.8)) for _ in range(n - 1)]  # the first sees nearly everything, such as a firewall
    logs = [[] for _ in range(n)]
    ips = [f"10.0.3.{k}" for k in range(1, r.choice((8, 40)))]  # few addresses give accidental matches
    for _ in range(80 * hours):
        t = T0 + r.random() * hours * 3600
        text = f"{r.choice(ips)}:{r.randrange(1024, 65535)} user{r.randrange(12)}"
        for d in range(n):
            if r.random() < seen[d]:
                logs[d].append((t + r.random(), f"dev{d} saw {text}"))
    # two devices that meet the same odd address, always with the same pause between them: an accidental match
    if n > 3:
        a, b = r.sample(range(1, n), 2)
        t = T0 + r.uniform(1, 4) * 3600
        for k in range(r.randrange(7, 12)):
            t += r.uniform(15, 200)
            for d, u in ((a, t), (b, t + 305)):
                logs[d].append((u, f"dev{d} saw 10.0.4.{k + 1}:{2000 + k}"))
                logs[0].append((u + 0.3, f"dev0 saw 10.0.4.{k + 1}:{2000 + k} by dev{d} {r.randrange(10**6)}"))
    for d in range(n):
        logs[d] += [(T0 + r.random() * hours * 3600, f"dev{d} note {r.choice(ips)} job{r.randrange(500)}") for _ in range(300)]
    truth = [[t for t, _ in sorted(v)] for v in logs]
    out = [[datetime.fromtimestamp(t + err(d, t), timezone.utc).strftime("%Y-%m-%d %H:%M:%S ") + x for t, x in sorted(v)] for d, v in enumerate(logs)]
    return out, truth


def ask(program, seed):
    logs, truth = world(seed)
    with tempfile.TemporaryDirectory() as d:
        for n, v in enumerate(logs):
            open(os.path.join(d, f"dev{n}.log"), "w").write("\n".join(v))
        p = subprocess.run([program, "clocks", *[f"dev{n}.log" for n in range(len(logs))], "--trust", "dev0.log", "--json", "o.json", "--timeline", "m.csv"], cwd=d, capture_output=True, encoding="utf-8")
        if p.returncode:
            sys.exit(p.stderr)
        o = json.load(open(os.path.join(d, "o.json"), encoding="utf-8"))
        rows = list(csv.DictReader(open(os.path.join(d, "m.csv"), encoding="utf-8")))
    # how many devices have lines that land far from the truth, on the clock of the first one
    far = {}
    for x in rows:
        n = int(x["log"][3:-4])
        if n and x["placed"] == "yes":
            t = datetime.fromisoformat(x["corrected_utc"].replace("Z", "") + "+00:00").timestamp()
            far.setdefault(n, []).append(abs(t - truth[n][int(x["line"]) - 1]) > 10 + float(x["plus_minus_s"] or 0))
    o["far"] = sum(sum(v) > 0.05 * len(v) for v in far.values())
    return o, len(logs)


if __name__ == "__main__":
    program = os.path.abspath(sys.argv[1])
    tries = int(sys.argv[2]) if len(sys.argv) > 2 else 60
    if "-v" in sys.argv:
        print(json.dumps(ask(program, 1)[0], indent=1)[:2500])
        sys.exit()
    with ThreadPoolExecutor(6) as pool:
        got = list(pool.map(lambda s: ask(program, s), range(tries)))
    devices = sum(n - 1 for _, n in got)
    print(f"{devices} clocks to place, {sum(len(o['unplaced']) for o, _ in got)} left out, {sum(o['far'] for o, _ in got)} in the wrong place, {sum(len(o['contradictions']) for o, _ in got)} pairs dropped as contradicting")
