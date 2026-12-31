"""Made-up Hayabusa timelines with a known trail through several Windows computers.   python windows.py PROGRAM [tries]"""
import csv, io, json, random, re, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

T0 = 1_780_272_000
HEAD = ["Timestamp", "RuleTitle", "Level", "Computer", "Channel", "EventID", "RecordID", "Details", "ExtraFieldInfo", "RuleID"]


def stamp(t, hours=0):
    d = datetime.fromtimestamp(t, timezone(timedelta(hours=hours)))
    return d.strftime("%Y-%m-%d %H:%M:%S.") + f"{d.microsecond // 1000:03d} " + d.strftime("%z")[:3] + ":" + d.strftime("%z")[3:]


TIMES = {"european": "%d-%m-%Y %H:%M:%S.f z", "us-military": "%m-%d-%Y %H:%M:%S.f z", "us": "%m-%d-%Y %I:%M:%S.f %p z", "rfc-2822": "%a, %d %b %Y %H:%M:%S %z",
         "rfc-3339": "%Y-%m-%d %H:%M:%S.%fz", "iso-8601": "%Y-%m-%dT%H:%M:%S.%f0Z"}


def rewrite(text, kind, style):
    """The same timeline as another option of Hayabusa would write it, and the line each record is on."""
    def time(x):
        d = datetime.fromisoformat(x[:23] + x[24:]) + timedelta(days=20)  # past the 12th, so the day can be told from the month
        if style == "iso-8601":
            d = d.astimezone(timezone.utc)
        return d.strftime(TIMES[style].replace(".f", f".{d.microsecond // 1000:03d}").replace(" z", " " + x[-6:]).replace("%fz", "%f" + x[-6:]))
    if kind == "csv":
        rows = list(csv.reader(io.StringIO(text)))
        for x in rows[1:]:
            x[0] = time(x[0]) if style in TIMES else x[0]
            x[7:9] = [v.replace(" ¦ ", {"multiline": "\n", "tabs": "\t"}.get(style, " ¦ ")) for v in x[7:9]]
        f = io.StringIO()
        csv.writer(f, lineterminator="\n").writerows(rows)
        parts = [1 + sum(v.count("\n") for v in x) for x in rows]
        return f.getvalue(), [sum(parts[:n + 1]) for n in range(1, len(rows))]
    rows = [json.loads(x) for x in text.splitlines()]
    for x in rows:
        x["Timestamp"] = time(x["Timestamp"]) if style in TIMES else x["Timestamp"]
    if style in TIMES:
        return "\n".join(json.dumps(x, ensure_ascii=False) for x in rows), list(range(1, len(rows) + 1))
    parts = [json.dumps(x, ensure_ascii=False, indent=4) for x in rows]
    at = [1 + (style == "list")]
    for x in parts[:-1]:
        at.append(at[-1] + x.count("\n") + 1)
    return ("[\n" + ",\n".join(parts) + "\n]\n" if style == "list" else "\n".join(parts) + "\n"), at


def world(seed, hops=3, skew=1.0, firewall=False, doubles=True):
    r = random.Random(seed)
    pcs = {f"PC-{n:02d}": f"10.0.2.{n}" for n in range(10, 22)}
    servers = {"DC-01": "10.0.2.2", "FILES-01": "10.0.2.3"}
    ip = pcs | servers
    off = {c: r.uniform(-skew, skew) for c in ip}
    rec = {c: r.randrange(1000, 90000) for c in ip}
    rows, wall = [], []
    users = [f"user{n}" for n in range(12)]

    def put(t, c, title, level, channel, eid, details, extra=""):
        rows.append((t, c, title, level, channel, eid, details, extra))

    def logon(t, a, b, user, kind="3 - NETWORK", title="Logon (Network)"):
        sport = r.randrange(49200, 65000)
        # Windows sometimes writes no address, only the computer's name
        src = ip[a] if r.random() > 0.1 else "-"
        put(t + 0.05, b, title, "info", "Sec", 4624, f"Type: {kind} ¦ TgtUser: {user} ¦ SrcComp: {a} ¦ SrcIP: {src} ¦ LID: {hex(r.randrange(1 << 20, 1 << 30))}", f"IpPort: {sport} ¦ LogonProcessName: Kerberos")
        port = 3389 if "REMOTE" in kind else 445
        if firewall:
            wall.append((t, f"fw ACCEPT SRC={ip[a]} DST={ip[b]} PROTO=TCP SPT={sport} DPT={port}"))

    t = T0
    while (t := t + r.expovariate(1 / 20)) < T0 + 8 * 3600:
        c = r.choice(list(pcs))
        logon(t, c, r.choice(list(servers)), r.choice(users))
        if r.random() < 0.3:
            put(t + r.uniform(0.1, 60), c, "Proc Exec", "info", "Sysmon", 1, f"Cmdline: C:\\Apps\\{r.choice(('mail', 'sheet', 'notes'))}.exe ¦ User: {r.choice(users)} ¦ PID: {r.randrange(400, 20000)}")
        if r.random() < 0.02:
            a, b = r.sample(list(pcs), 2)
            logon(t, a, b, r.choice(users))
    trail = r.sample(list(pcs), hops + 1)
    t = T0 + r.uniform(4, 6) * 3600
    start = t
    for a, b in zip(trail, trail[1:]):
        t += r.uniform(120, 900)
        logon(t, a, b, "helpdesk", "10 - REMOTE INTERACTIVE", "Logon (RemoteInteractive (RDP))")
    t += r.uniform(30, 200)
    put(t, trail[-1], "Defender Alert (Severe)", "crit", "Defender", 1116, "Threat: Test-File ¦ Severity: Severe ¦ User: helpdesk ¦ Path: C:\\Temp\\test-file.txt")
    rows.sort(key=lambda x: x[0])
    out = []
    for t, c, title, level, channel, eid, details, extra in rows:
        rec[c] += r.randrange(1, 9)
        row = [t + off[c], title, level, c + ".office.example", channel, eid, rec[c], details, extra, f"{r.randrange(1 << 32):08x}"]
        out.append(row)
        if doubles and eid == 4624 and r.random() < 0.1:
            out.append(row[:1] + ["Second Rule On It"] + row[2:])
    out.sort(key=lambda x: x[0])
    problem = next(i for i, x in enumerate(out) if x[5] == 1116)
    return out, problem, trail, ip, wall


def silences(program, seed):
    """No hole was made here, so everything it says is a false claim or a real pause."""
    out, *_ = world(seed)
    with tempfile.TemporaryDirectory() as d:
        Path(d, "t.csv").write_text(table(out), encoding="utf-8")
        subprocess.run([program, "missing", "t.csv", "--json", "o.json"], cwd=d, capture_output=True, check=True)
        o = json.loads(Path(d, "o.json").read_text(encoding="utf-8"))
    return sum(not g["others_quiet_too"] for g in o["silences"]) + len(o["missing_lines"]) + len(o["said_so"])


def table(out, hours=0):
    f = io.StringIO()
    w = csv.writer(f, lineterminator="\n")
    w.writerow(HEAD)
    w.writerows([[stamp(x[0], hours)] + x[1:] for x in out])
    return f.getvalue()


def json_lines(out, hours=0):
    def one(x):
        d = dict(zip(HEAD, [stamp(x[0], hours)] + x[1:]))
        for k in ("Details", "ExtraFieldInfo"):
            d[k] = dict(p.split(": ", 1) for p in d[k].split(" ¦ ")) if d[k] else ""
        return json.dumps(d, ensure_ascii=False)
    return "\n".join(map(one, out)) + "\n"


def ask(program, seed, **k):
    kind, style = k.pop("kind", "csv"), k.pop("style", None)
    out, problem, trail, ip, wall = world(seed, **k)
    with tempfile.TemporaryDirectory() as d:
        name = f"timeline.{kind}"
        hours = seed % 5 - 2
        text, line = table(out, hours) if kind == "csv" else json_lines(out, hours), problem + (2 if kind == "csv" else 1)
        if style:
            text, at = rewrite(text, "csv" if kind == "csv" else "json", style)
            line = at[problem]
        Path(d, name).write_text(text, encoding="utf-8", newline="\n")
        files = [name]
        if wall:
            Path(d, "fw.log").write_text("".join(f"{stamp(t)} {x}\n" for t, x in sorted(wall)))
            files.append("fw.log")
        p = subprocess.run([program, "trace", *files, "--problem", f"{name}:{line}", "--json", "o.json"], cwd=d, capture_output=True, text=True, encoding="utf-8")
        if p.returncode:
            return "failed", p.stdout + p.stderr
        got = json.loads(Path(d, "o.json").read_text(encoding="utf-8"))["start"]
    who = re.search(r"PC-\d+|DC-\d+|FILES-\d+", got)
    who = who.group() if who else next((n for n, a in ip.items() if a == got), got)
    return ("right" if who == trail[0] else "early" if who in trail else "wrong"), f"{who} {trail}\n{p.stdout}"


def clocks(program, seed, skew=3600.0):
    """The clocks command with a firewall log to trust: differences it is sure of, right and wrong, with and without a second answer."""
    out, _, _, ip, wall = world(seed, skew=skew, firewall=True)
    r = random.Random(seed)
    off = {c: r.uniform(-skew, skew) for c in ip} | {"fw.log": 0.0}  # the first thing world() draws
    with tempfile.TemporaryDirectory() as d:
        Path(d, "t.csv").write_text(table(out), encoding="utf-8")
        Path(d, "fw.log").write_text("".join(f"{stamp(t)} {x}\n" for t, x in sorted(wall)))
        subprocess.run([program, "clocks", "t.csv", "fw.log", "--trust", "fw.log", "--json", "o.json"], cwd=d, capture_output=True, check=True)
        o = json.loads(Path(d, "o.json").read_text(encoding="utf-8"))
    said = [(abs(p["segments"][0]["b_minus_a_s"] - off[p["b"]] + off[p["a"]]) < 5, p["segments"][0]["next_best"] > 0) for p in o["pairs"] if p["status"] == "ok"]
    return len(o["own_evidence"]) == len(ip) + 1, said


if __name__ == "__main__":
    program, tries = str(Path(sys.argv[1]).resolve()), int(sys.argv[2]) if len(sys.argv) > 2 else 20
    for title, k in (("timeline alone, clocks within 1 s", {}), ("same, as JSON lines", {"kind": "jsonl"}), ("clocks up to 2 min apart", {"skew": 120.0}),
                     ("with a firewall log, clocks up to 1 h apart", {"skew": 3600.0, "firewall": True}), ("one step", {"hops": 1})):
        with ThreadPoolExecutor(6) as pool:
            got = list(pool.map(lambda s: ask(program, s, **dict(k)), range(100, 100 + tries)))
        print(f"{title:46}", {w: sum(x[0] == w for x in got) for w in ("right", "early", "wrong", "failed")}, flush=True)
        if "-v" in sys.argv:
            print(next((x[1][:3500] for x in got if x[0] != "right"), ""))
    with ThreadPoolExecutor(6) as pool:
        got = list(pool.map(lambda s: clocks(program, s), range(100, 100 + tries)))
    said = [x for g in got for x in g[1]]
    print(f"clocks: every computer its own log in {sum(g[0] for g in got)} of {tries}; differences right {sum(x[0] for x in said)}, wrong {sum(not x[0] for x in said)},",
          f"of those with a second answer {sum(not x[0] and x[1] for x in said)}", flush=True)
    for kind, styles in (("csv", [*TIMES, "multiline", "tabs"]), ("jsonl", list(TIMES)), ("json", ["spread", "list"])):
        for style in styles:
            with ThreadPoolExecutor(6) as pool:
                got = list(pool.map(lambda s: ask(program, s, kind=kind, style=style)[0], range(100, 105)))
            print(f"{f'as {kind}, {style} (5 tries)':46}", {w: got.count(w) for w in ("right", "early", "wrong", "failed")}, flush=True)
    with ThreadPoolExecutor(6) as pool:
        print(f"holes claimed in {tries} whole timelines:", sum(pool.map(lambda s: silences(program, s), range(100, 100 + tries))))
