"""Made-up logs with a known hole in them.   python holes.py PROGRAM [tries]"""
import json, random, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

T0 = 1_780_272_000
KINDS = ("none", "silence", "ends", "begins", "cut", "nights", "nights and silence")


def stamp(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def world(seed, kind):
    """Three servers behind a firewall; one server's log gets the hole. Returns logs, the log with the hole, its begin and end."""
    r = random.Random(seed)
    nights = "nights" in kind
    end = T0 + (4 * 86400 if nights else 12 * 3600)
    logs = {"fw.log": []} | {f"srv-{n}.log": [] for n in (1, 2, 3)}
    t = T0
    burst = 1.0
    while (t := t + r.expovariate(burst / 20)) < end:
        if r.random() < 0.02:
            burst = r.choice((0.3, 1.0, 3.0))  # busy and calm times
        hour = (t - T0) / 3600 % 24
        if nights and (hour < 6 or hour > 20) and r.random() < 0.995:
            continue
        n, port, who = r.choice((1, 2, 3)), r.randrange(30000, 60000), f"10.0.1.{r.randrange(20, 60)}"
        logs["fw.log"].append((t, f"fw ACCEPT SRC={who} DST=10.0.0.{n} PROTO=TCP SPT={port} DPT=22"))
        logs[f"srv-{n}.log"].append((t + 0.1, f"srv{n} sshd[{r.randrange(300, 9999)}]: Connection from {who} port {port} on 10.0.0.{n} port 22"))
        if r.random() < 0.5:
            logs[f"srv-{n}.log"].append((t + r.uniform(1, 90), f"srv{n} app: saved document {r.randrange(9999)}"))
    log = f"srv-{r.randrange(1, 4)}.log"
    a = T0 + ((24 + r.uniform(8, 14)) * 3600 if nights else r.uniform(2, 7) * 3600)
    b = a + r.uniform(2, 4) * 3600
    if kind == "begins":
        a = T0
    if kind == "ends":
        b = end + 1
    if kind == "cut":  # only some lines are gone: the connections of two hours, not the rest
        logs[log] = [x for x in logs[log] if not (a < x[0] < b and "Connection" in x[1])]
    elif kind not in ("none", "nights"):
        logs[log] = [x for x in logs[log] if not a < x[0] < b]
    return {n: sorted(v) for n, v in logs.items()}, log, a, b


def ask(program, seed, kind):
    logs, log, a, b = world(seed, kind)
    with tempfile.TemporaryDirectory() as d:
        for n, v in logs.items():
            Path(d, n).write_text("".join(f"{stamp(t)} {x}\n" for t, x in v))
        p = subprocess.run([program, "missing", *logs, "--json", "o.json"], cwd=d, capture_output=True, text=True, encoding="utf-8")
        if p.returncode:
            return False, 0, p.stderr
        o = json.loads(Path(d, "o.json").read_text())
    at = lambda s: datetime.fromisoformat(s + "+00:00").timestamp()
    hit = lambda g: g["log"] == log and min(at(g["to"]), b) - max(at(g["from"]), a) > 0.7 * (b - a)
    if kind == "cut":
        good = any(m["missing_in"] == log for m in o["missing_lines"])
        return good, len(o["silences"]) + sum(m["missing_in"] != log for m in o["missing_lines"]), p.stdout
    hole = kind not in ("none", "nights")
    real = [g for g in o["silences"] if not g["others_quiet_too"]]
    lost = [m for m in o["missing_lines"]]
    found = any(map(hit, real)) or any(m["missing_in"] == log and "from" in m and at(m["from"]) > a - 600 and at(m["to"]) < b + 600 for m in lost)
    return found if hole else None, sum(not (hole and hit(g)) for g in real) + sum(not hole or m["missing_in"] != log for m in lost), p.stdout


if __name__ == "__main__":
    program, tries = str(Path(sys.argv[1]).resolve()), int(sys.argv[2]) if len(sys.argv) > 2 else 20
    for kind in KINDS:
        with ThreadPoolExecutor(6) as pool:
            got = list(pool.map(lambda s: ask(program, s, kind), range(500, 500 + tries)))
        found = "" if got[0][0] is None else f"hole found {sum(x[0] for x in got)}/{tries}, "
        print(f"{kind:20} {found}false claims {sum(x[1] for x in got)} in {tries}", flush=True)
        if "-v" in sys.argv:
            print(next((x[2][-2200:] for x in got if x[0] is False or x[1]), ""))
