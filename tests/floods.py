"""Very busy made-up logs: are the clocks still found, and a stretch that was cut out of one log?

python tests/floods.py PROGRAM [tries] [first case] [records] [minutes]
A sensor sees every connection, and each of a few busy devices has a log of its own. The logs are Suricata records with the right time, or
text with clocks that are off. In a flood most connections come from two devices and go to one port; otherwise all are equally busy.
"""
import json, os, random, subprocess, sys, tempfile, time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

T0 = 1_780_272_000
KINDS = ("records, flood", "records, all busy", "text, flood", "text, all busy")


def world(seed, kind, count, minutes):
    """Returns the logs as (name, address, seconds ahead, [(true time, line)]), the sensor first, and what was cut out: (name, begin, end)."""
    r = random.Random(seed)
    end = T0 + minutes * 60
    ips = [f"10.0.1.{n}" for n in r.sample(range(1, 250), 30)]
    servers, noisy, ports = ips[:4], ips[4:6], (443, 53, 445, 80, 22, 8080)
    # programs take the next port each time, so the same ports come back again and again
    span = r.choice((500, 5000, 28000))
    begin = {ip: r.randrange(32768, 61000 - span) for ip in ips}
    nextport = {ip: begin[ip] + r.randrange(span) for ip in ips}
    calm = [(T0 + minutes * 60 * r.random(), r.uniform(5, 40)) for _ in range(3)]  # moments when the flood pauses
    flows, t = [], T0
    while len(flows) < count:
        t = T0 + r.random() * minutes * 60
        flood = "flood" in kind and r.random() < 0.85
        if flood and any(a < t < a + n for a, n in calm):
            continue
        src, dst, dport = (r.choice(noisy), servers[0], 80) if flood else (r.choice(ips), r.choice(servers), r.choice(ports))
        if src != dst:
            flows.append((t, src, dst, dport))
    flows.sort()
    busy = [ip for ip, _ in Counter(ip for _, a, b, _ in flows for ip in (a, b)).most_common(6)]
    logs = {ip: [] for ip in ["sensor", *busy]}
    iso = lambda t: datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+0000")
    for t, src, dst, dport in flows:
        nextport[src] = begin[src] + (nextport[src] - begin[src] + r.choice((1, 1, 1, 2, 3))) % span
        sport = nextport[src]
        if "records" in kind:
            size = r.choice((60, 120, 180, r.randrange(200, 90000)))
            line = json.dumps({"timestamp": iso(t), "flow_id": r.randrange(10**14, 10**15), "event_type": "flow", "src_ip": src, "src_port": sport, "dest_ip": dst, "dest_port": dport, "proto": "TCP",
                               "flow": {"pkts_toserver": r.randrange(1, 9), "bytes_toserver": size, "start": iso(t - r.expovariate(0.5)), "end": iso(t - 0.1), "age": 0, "state": "new", "reason": "timeout"}})
            for ip in {"sensor", src, dst} & logs.keys():
                logs[ip].append((t, line))
        else:
            logs["sensor"].append((t, f"fw ACCEPT SRC={src} DST={dst} PROTO=TCP SPT={sport} DPT={dport}"))
            if dst in logs:
                logs[dst].append((t + r.uniform(0, 0.4), f"host app[{r.randrange(300, 9999)}]: Connection from {src} port {sport} on {dst} port {dport}"))
            if src in logs:
                logs[src].append((t + r.uniform(0, 0.4), f"host kernel: OUT SRC={src} DST={dst} SPT={sport} DPT={dport}"))
    long = minutes * 60 * r.uniform(0.12, 0.2)
    cut, a = r.choice(busy), r.uniform(T0 + 60, end - long - 60)
    ahead = {ip: 0.0 if "records" in kind or ip == "sensor" else r.uniform(-3000, 3000) for ip in logs}
    names = {ip: ip if ip == "sensor" else f"dev{n}" for n, ip in enumerate(logs)}
    return [(names[ip] + ".log", ip, ahead[ip], sorted(v)) for ip, v in logs.items()], (names[cut] + ".log", a, a + long)


def ask(program, seed, kind, count, minutes, cut):
    logs, (hole, a, b) = world(seed, kind, count, minutes)
    if cut:
        logs = [(n, ip, off, [x for x in v if not (n == hole and a < x[0] < b)]) for n, ip, off, v in logs]
    stamp = lambda t: datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    at = lambda s: datetime.fromisoformat(s + "+00:00").timestamp()
    with tempfile.TemporaryDirectory() as d:
        for n, _, off, v in logs:
            with open(os.path.join(d, n), "w", encoding="utf-8", newline="\n") as f:
                f.writelines((x if "records" in kind else f"{stamp(t + off)} {x}") + "\n" for t, x in v)
        names = [x[0] for x in logs]
        run = lambda *args: subprocess.run([program, *args], cwd=d, capture_output=True, encoding="utf-8")
        t = time.time()
        p = run("missing", *names, *(x for n, ip, _, _ in logs[1:] for x in ("--is", f"{n}={ip}")), "--trust", "sensor.log", "--json", "m.json")
        t = time.time() - t
        q = run("clocks", *names, "--trust", "sensor.log", "--json", "c.json", "--timeline", "t.csv")
        if p.returncode or q.returncode:
            sys.exit(p.stderr + q.stderr)
        m, c = (json.load(open(os.path.join(d, x), encoding="utf-8")) for x in ("m.json", "c.json"))
        far = Counter()
        place = {n: k for k, n in enumerate(names)}
        for row in open(os.path.join(d, "t.csv"), encoding="utf-8").read().splitlines()[1:]:
            utc, pm, yes, n, line = row.split(",")[:5]
            if yes == "yes" and abs(at(utc) - logs[place[n]][3][int(line) - 1][0]) > 1.5 + float(pm):
                far[n] += 1
    claims = [(x["log"], at(x["from"]), at(x["to"])) for x in m["silences"] if not x["others_quiet_too"]]
    claims += [(x["missing_in"], at(x["from"]), at(x["to"])) for x in m["missing_lines"] if "from" in x]
    if any("from" not in x for x in m["missing_lines"]):
        claims += [(x["missing_in"], 0, 0) for x in m["missing_lines"] if "from" not in x and not (cut and x["missing_in"] == hole)]
    hit = [cut and x[0] == hole and min(x[2], b + 5) - max(x[1], a - 5) > 0.5 * (b - a) for x in claims]
    inside = [cut and x[0] == hole and a - 5 < x[1] and x[2] < b + 5 for x in claims]  # a part of the hole is no false claim either
    return len(logs) - 1, len(c["unplaced"]), len(far), any(hit), sum(not (h or i) for h, i in zip(hit, inside)), t


if __name__ == "__main__":
    program = os.path.abspath(sys.argv[1])
    tries, first, count, minutes = (int(x) for x in (sys.argv[2:] + ["6", "1", "27000", "12"][len(sys.argv) - 2:]))
    for kind in KINDS:
        with ThreadPoolExecutor(2) as pool:
            got = [list(pool.map(lambda s: ask(program, s, kind, count, minutes, cut), range(first, first + tries))) for cut in (False, True)]
        every = got[0] + got[1]
        print(f"{kind:18} {sum(x[0] for x in every)} clocks: {sum(x[1] for x in every)} left out, {sum(x[2] for x in every)} with wrong lines. "
              f"Hole found {sum(x[3] for x in got[1])} of {tries}, false claims {sum(x[4] for x in got[0])} without a hole, {sum(x[4] for x in got[1])} with one. {sum(x[5] for x in every) / len(every):.1f} s each", flush=True)
