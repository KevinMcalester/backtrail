"""What went on during a silence: planted changes must be told, ordinary ones not.   python gaps.py PROGRAM [tries]"""
import json, random, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from holes import stamp, world


def ask(program, seed, planted):
    logs, log, a, b = world(seed, "silence")
    r, n = random.Random(seed + 7), log[4]
    if planted:
        t = r.uniform(a + 600, b - 600)
        logs["fw.log"].append((t, f"fw ACCEPT SRC=10.0.0.{n} DST=10.0.9.9 PROTO=TCP SPT=40404 DPT=8443"))
        for k in range(3):
            logs[log].append((b + 30 + 60 * k, f"srv{n} cron[77]: job /opt/odd/new.sh started"))
    with tempfile.TemporaryDirectory() as d:
        for name, v in logs.items():
            Path(d, name).write_text("".join(f"{stamp(t)} {x}\n" for t, x in sorted(v)))
        p = subprocess.run([program, "missing", *logs, "--json", "o.json"], cwd=d, capture_output=True, text=True, encoding="utf-8")
        if p.returncode:
            raise SystemExit(p.stderr)
        said = [x for g in json.loads(Path(d, "o.json").read_text())["silences"] if g["log"] == log for x in g["around"]]
    during, after = any("10.0.9.9" in x for x in said), any("new.sh" in x or "cron" in x for x in said)
    return during, after, sum("10.0.9.9" not in x and "new.sh" not in x and "cron" not in x for x in said), said


if __name__ == "__main__":
    program, tries = str(Path(sys.argv[1]).resolve()), int(sys.argv[2]) if len(sys.argv) > 2 else 20
    for planted in (True, False):
        with ThreadPoolExecutor(6) as pool:
            got = list(pool.map(lambda s: ask(program, s, planted), range(700, 700 + tries)))
        found = f"connection told {sum(x[0] for x in got)}/{tries}, new lines told {sum(x[1] for x in got)}/{tries}, " if planted else ""
        print(f"{'planted' if planted else 'nothing planted':16} {found}other remarks {sum(x[2] for x in got)} in {tries}")
        if "-v" in sys.argv:
            print(*[y for x in got for y in x[3]][:12], sep="\n")
