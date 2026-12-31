"""A made-up office with a known answer: ordinary traffic, one problem that spread, and several logs on their own clocks."""
import random
from datetime import datetime, timezone

T0 = 1_780_000_000.0
SERVERS = {"files": ("10.0.0.10", 445), "web": ("10.0.0.11", 443), "mail": ("10.0.0.12", 993), "print": ("10.0.0.13", 631)}


def stamp(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def world(seed=1, hours=8, pcs=20, hops=3, seen=0.98, delay=(20, 900), odd=6, clocks=True, port=None, cause=True, spread=2):
    """Returns (files {name: [text lines]}, own {log: address}, answer).

    hops: devices the problem passed through before the one where it was noticed. odd: innocent one-off connections.
    seen: chance that a log writes a connection down. delay: seconds before a device passes it on.
    answer: {"path": addresses from the noticed device back to the start, "device":, "t": true time of the problem}
    """
    r = random.Random(seed)
    pc = [f"10.0.1.{i + 1}" for i in range(pcs)]
    span, conns = hours * 3600, []

    def connect(t, a, b, p):
        conns.append((t, a, r.randrange(20000, 65000), b, p))

    for a in pc:
        for ip, p in SERVERS.values():
            if r.random() < 0.8:
                for _ in range(r.randrange(3, 14)):
                    connect(T0 + r.random() * span, a, ip, p)
        if r.random() < 0.3:                                    # some people really do work PC to PC
            b = r.choice([x for x in pc if x != a])
            for _ in range(r.randrange(2, 6)):
                connect(T0 + r.random() * span, a, b, r.choice((22, 3389, 445)))
    for _ in range(odd):
        a, b = r.sample(pc, 2)
        connect(T0 + r.random() * span, a, b, r.choice((22, 3389, 445, 5900, 8080)))
    chain = r.sample(pc, hops + 1)
    p = port or r.choice((22, 445, 3389, 8080, 5985))
    t = T0 + span * r.uniform(0.35, 0.6)
    if cause:
        for a, b in zip(chain, chain[1:]):
            goes = [(t + r.uniform(0, 60), b)] + [(t + r.uniform(0, 120), x) for x in r.sample([x for x in pc if x not in chain], r.randrange(spread + 1))]
            for when, x in goes:
                connect(when, a, x, p)
            t = goes[0][0] + r.uniform(*delay)
    conns.sort()
    off = (lambda: r.choice((0.0, r.uniform(-3000, 3000)))) if clocks else (lambda: 0.0)
    files, own = {}, {}

    def write(name, fmt, keep):
        o = off()
        rows = [(w + r.random() + o, fmt(*c)) for w, *c in conns if keep(*c) and r.random() < seen]
        files[name] = rows, o
    write("firewall.log", lambda a, s, b, d: f"kernel: ACCEPT SRC={a} DST={b} PROTO=TCP SPT={s} DPT={d}", lambda *c: True)
    for n, (ip, d) in SERVERS.items():
        write(f"{n}.log", lambda a, s, b, d, n=n: f"{n} accepted connection from {a} port {s}", lambda a, s, b, d, ip=ip: b == ip)
        own[f"{n}.log"] = ip
    victim = chain[-1]
    for ip in {victim, *r.sample(pc, 4)}:
        name = f"pc-{ip.split('.')[-1]}.log"
        write(name, lambda a, s, b, d, ip=ip: f"opened {a}:{s} to {b}:{d}" if a == ip else f"accepted from {a} port {s}", lambda a, s, b, d, ip=ip: ip in (a, b))
        own[name] = ip
        rows, o = files[name]
        rows += [(T0 + r.random() * span + o, f"service job{r.randrange(9)} finished") for _ in range(60)]
    rows, o = files[f"pc-{victim.split('.')[-1]}.log"]
    rows.append((t + o, "ERROR application stopped answering"))
    out = {}
    for n, (rows, _) in files.items():
        out[n] = [f"{stamp(w)} {x}" for w, x in sorted(rows)]
    noticed = f"pc-{victim.split('.')[-1]}.log"
    line = next(i for i, x in enumerate(out[noticed], 1) if "ERROR" in x)
    return out, own, {"path": chain[::-1] if cause else [victim], "device": victim, "t": t, "log": noticed, "line": line}
