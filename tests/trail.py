"""How often is the trail right, in made-up offices with a known answer?   python tests/trail.py PROGRAM [cases] [first case]"""
import json, os, subprocess, sys, tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from office import world

TESTS = {
    "1 step": dict(hops=1), "3 steps": dict(hops=3), "5 steps": dict(hops=5),
    "3 steps, up to 2 hours each": dict(hops=3, delay=(600, 7200), hours=16),
    "3 steps, logs miss a fifth": dict(hops=3, seen=0.8),
    "3 steps, many innocent one-offs": dict(hops=3, odd=40),
    "3 steps, on the port of the file server": dict(hops=3, port=445),
    "3 steps, a full day of logs": dict(hops=3, hours=24, odd=18),
    "nothing sent it, it just broke": dict(hops=1, cause=False),
}


def one(job):
    program, seed, kw = job
    files, own, ans = world(seed, **kw)
    with tempfile.TemporaryDirectory() as d:
        for n, lines in files.items():
            open(os.path.join(d, n), "w", encoding="utf-8").write("\n".join(lines) + "\n")
        p = subprocess.run([program, "trace", *files, "--problem", f"{ans['log']}:{ans['line']}", "--device", ans["device"], "--is", f"{ans['log']}={own[ans['log']]}" if ans["log"] in own else f"{ans['log']}={ans['device']}",
                            "--json", "o.json"], cwd=d, capture_output=True, encoding="utf-8")
        if p.returncode:
            return "clock unknown" if "clock" in p.stderr else "error " + p.stderr[-80:]
        o = json.load(open(os.path.join(d, "o.json"), encoding="utf-8"))
    got = [s["device"].split("(")[-1].strip(")") for s in o["steps"]]
    want = [str(x).split("(")[-1].strip(")") for x in ans["path"]]
    if got == want:
        return "right" if o["ended_because"] != "tie" else "right, said unsure"
    return ("stopped early, said unsure" if o["ended_because"] == "tie" else "stopped early") if got == want[:len(got)] else "wrong"


if __name__ == "__main__":
    program = os.path.abspath(sys.argv[1])
    n, first = (int(x) for x in (sys.argv[2:] + ["24", "1"][len(sys.argv) - 2:]))
    for name, kw in TESTS.items():
        with ThreadPoolExecutor(6) as pool:
            c = Counter(pool.map(one, [(program, s, kw) for s in range(first, first + n)]))
        print(f"{name:42}" + ", ".join(f"{k} {v}" for k, v in c.most_common()), flush=True)
