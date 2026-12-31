"""Several made-up devices with clocks that are off by a known amount: how many end up in the right place?

python tests/clocks.py PROGRAM [tries] [first case]      Clocks may be off, run fast, or jump. Some pairs of logs share very little.
In the other three kinds of cases, two logs match well at the wrong distance, one clock jumps forward or back, or two logs have nothing in common.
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
    return written(logs, err)


def written(logs, err):
    truth = [[t for t, _ in sorted(v)] for v in logs]
    out = [[datetime.fromtimestamp(t + err(d, t), timezone.utc).strftime("%Y-%m-%d %H:%M:%S ") + x for t, x in sorted(v)] for d, v in enumerate(logs)]
    return out, truth


def shared(r, logs, among, count, delay):
    for _ in range(count):
        t, what = T0 + r.random() * 8 * 3600, f"10.0.3.{r.randrange(1, 60)}:{r.randrange(1024, 65535)}"
        for d in among(r):
            logs[d].append((t + delay(r, d), f"dev{d} saw {what}"))


def liar(seed, jump=False):
    """Two logs share many things, but one writes them down much later. Or no such thing, but one clock jumps."""
    r = random.Random(seed)
    n = r.randrange(3, 8)
    off, seen = [0.0] + [r.uniform(-3000, 3000) for _ in range(n - 1)], [r.choice((0.3, 0.5, 0.8)) for _ in range(n)]
    who, at, size = r.randrange(1, n), T0 + r.uniform(2, 6) * 3600, r.choice((-1, 1)) * r.uniform(20, 1200)
    logs = [[(T0 + r.random() * 8 * 3600, f"dev{d} note job{r.randrange(500)}") for _ in range(100)] for d in range(n)]
    shared(r, logs, lambda r: [d for d in range(n) if r.random() < seen[d]], 800, lambda r, d: r.random())
    if not jump:
        a, b = r.sample(range(n), 2)
        late = r.uniform(60, 2000)
        shared(r, logs, lambda r: (a, b), r.randrange(100, 500), lambda r, d: late + r.random() if d == b else 0.0)
    return written(logs, lambda d, t: off[d] + (size if jump and d == who and t > at else 0.0))


def two_walls(seed):
    """Two firewalls that share nothing, and computers behind both. One computer matches one of them at the wrong distance."""
    r = random.Random(seed)
    n = r.randrange(5, 9)
    off, wrong, late = [0.0] + [r.uniform(-3000, 3000) for _ in range(n - 1)], r.randrange(2, n), r.uniform(60, 2000)
    logs = [[(T0 + r.random() * 8 * 3600, f"dev{d} note job{r.randrange(500)}") for _ in range(100)] for d in range(n)]
    for wall in (0, 1):
        for d in range(2, n):
            shared(r, logs, lambda r: (wall, d), r.randrange(60, 300), lambda r, x: 0.0 if x == wall else r.random() + (late if (wall, d) == (1, wrong) else 0.0))
    return written(logs, lambda d, t: off[d])


KINDS = {"two logs match at the wrong distance": liar, "one clock jumps": lambda seed: liar(seed, True), "two firewalls that share nothing": two_walls}


def ask(program, seed, make=world):
    logs, truth = make(seed)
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
    o["lines"], o["off"] = sum(map(len, far.values())), sum(map(sum, far.values()))
    o["far"] = sum(sum(v) > 0.05 * len(v) for v in far.values())
    return o, len(logs)


if __name__ == "__main__":
    program = os.path.abspath(sys.argv[1])
    tries = int(sys.argv[2]) if len(sys.argv) > 2 else 60
    if "-v" in sys.argv:
        print(json.dumps(ask(program, 1)[0], indent=1)[:2500])
        sys.exit()
    first = int(sys.argv[3]) if len(sys.argv) > 3 else 0
    for title, make in {"": world, **KINDS}.items():
        with ThreadPoolExecutor(4) as pool:
            got = list(pool.map(lambda s: ask(program, s, make), range(first, first + tries)))
        devices = sum(n - 1 for _, n in got)
        print(f"{title and title + ': '}{devices} clocks to place, {sum(len(o['unplaced']) for o, _ in got)} left out, {sum(o['far'] for o, _ in got)} in the wrong place, {sum(len(o['contradictions']) for o, _ in got)} pairs dropped as contradicting"
              f"; {sum(o['off'] for o, _ in got)} of {sum(o['lines'] for o, _ in got)} placed lines are wrong", flush=True)
