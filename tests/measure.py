"""How often is the planted change found, and how far down the list? python tests/measure.py PROGRAM [cases of each kind] [first case]"""
import json
import os
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from world import KINDS, ME, stamp, world


def one(job):
    program, seed, kind, hours, odd = job
    files, at, answer = world(seed, kind, hours, odd)
    with tempfile.TemporaryDirectory() as d:
        for n, x in files.items():
            with open(os.path.join(d, n), "w", encoding="utf-8", newline="\n") as f:
                f.write("\n".join(x) + "\n")
        out = os.path.join(d, "o.json")
        p = subprocess.run([program, "changed", *(os.path.join(d, n) for n in files), "--is", f"pc9.log={ME}", "--trust", "firewall.log", "--device", ME, "--when", stamp(at), "--json", out],
                           capture_output=True, encoding="utf-8")
        if p.returncode:
            return kind, None, 0, p.stderr
        found = json.load(open(out, encoding="utf-8"))["changes"]
    before = [c for c in found if (c["what"] == "went_quiet") == (kind == "stopped") and c["seconds_from_problem"] <= 1]
    place = next((i + 1 for i, c in enumerate(before) if answer and c["log"] == answer[0] and answer[1] in files[c["log"]][c["line"] - 1]), None)
    return kind, place, sum(c["coincidence"] <= 0.05 for c in found), ""


if __name__ == "__main__":
    program = os.path.abspath(sys.argv[1])
    n, first = (int(x) for x in (sys.argv[2:] + ["40", "1"][len(sys.argv) - 2:]))
    for title, hours, odd in (("a day of logs", 24, 6), ("a week", 168, 6), ("a day, many harmless one-offs", 24, 40), ("only 6 hours", 6, 6)):
        print(title)
        with ThreadPoolExecutor(10) as pool:
            got = list(pool.map(one, [(program, first + i, k, hours, odd) for k in KINDS for i in range(n if hours < 100 else max(n // 4, 1))]))
        for k in KINDS:
            x = [g for g in got if g[0] == k]
            places = [g[1] for g in x if g[1]]
            errors = [g[3] for g in x if g[3]]
            said = "" if k == "none" else f"first {sum(p == 1 for p in places):3}, top three {sum(p <= 3 for p in places):3}, not found {len(x) - len(places):3}, "
            print(f"  {k:8} of {len(x):3}: {said}clear findings {sum(g[2] for g in x) / len(x):.1f} a case{' ERRORS ' + errors[0] if errors else ''}")
