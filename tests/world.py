"""A made-up device with ordinary logs and one planted change, so the right answer is known."""
import random
from datetime import datetime, timezone

T0 = 1_780_272_000  # 2026-06-01 00:00 UTC
KINDS = ("program", "account", "address", "port", "setting", "stopped", "none")
ME = "10.0.1.9"


def stamp(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def world(seed, kind, hours=24, odd=6, skew=True):
    """Returns the logs, the time of the problem, and (log, words of the planted line). `odd`: harmless one-off lines a day."""
    r = random.Random(seed)
    at = T0 + hours * 3600 * r.uniform(0.6, 0.85)
    end = T0 + hours * 3600
    mine, wall = [], []
    users = r.sample(["ana", "ben", "carla", "dev", "eli", "fay", "gus"], 4)
    pid = lambda: r.randrange(300, 60000)

    def steady(every, f, wobble=0.1, stop=None):
        t = T0 + r.random() * every
        while t < (stop or end):
            mine.append((t, f(t)))
            t += every * r.uniform(1 - wobble, 1 + wobble)

    def often(every, f, to):
        t = T0
        while (t := t + r.expovariate(1 / every)) < end:
            to.append((t, f(t)))

    went = at - r.uniform(60, 1500)
    steady(300, lambda t: f"pc9 backup[{pid()}]: copied {r.randrange(10, 999)} files in {r.randrange(1, 60)} s", stop=went if kind == "stopped" else None)
    steady(600, lambda t: f"pc9 CRON[{pid()}]: (root) CMD (run-parts /etc/cron.hourly)", 0.01)
    steady(900, lambda t: f"pc9 disk: free={r.randrange(200, 400)}GB temp={r.randrange(30, 45)}", 0.01)
    often(400, lambda t: f"pc9 sshd[{pid()}]: Accepted password for {r.choice(users)} from 10.0.1.{r.randrange(20, 26)} port {r.randrange(30000, 60000)} ssh2", mine)
    often(500, lambda t: f"pc9 app[812]: level=info user={r.choice(users)} action={r.choice(('open', 'save', 'close', 'print'))} doc={r.randrange(1, 9000)}", mine)
    often(1500, lambda t: f"pc9 kernel: usb {r.randrange(1, 5)}-{r.randrange(1, 3)}: device number {r.randrange(1, 99)} connected", mine)
    words = "sensor printer update cache session theme font locale index queue driver report volume battery".split()
    often(86400 / odd, lambda t: f"pc9 {r.choice(('kernel', 'app[812]', 'disk'))}: " + " ".join(r.sample(words, r.randrange(3, 7))) + r.choice(("", " done", " skipped", f" {r.randrange(99)}")), mine)
    for ip in [ME] + [f"10.0.1.{n}" for n in range(20, 40)]:
        often(300, lambda t: f"fw ACCEPT SRC={ip} DST={r.choice(('10.0.0.2', '10.0.0.3', '10.0.0.4'))} PROTO=TCP SPT={r.randrange(30000, 60000)} DPT={r.choice((443, 53, 445))}", wall)
    often(300, lambda t: f"fw ACCEPT SRC=10.0.1.{r.randrange(20, 26)} DST={ME} PROTO=TCP SPT={r.randrange(30000, 60000)} DPT=22", wall)
    # lines both sides write, so that their clocks can be compared
    steady(1200, lambda t: "", stop=T0)
    for _ in range(int(hours * 4)):
        t, port = T0 + r.random() * hours * 3600, r.randrange(30000, 60000)
        ip = f"10.0.1.{r.randrange(20, 26)}"
        mine.append((t, f"pc9 sshd[{pid()}]: Connection from {ip} port {port} on {ME} port 22"))
        wall.append((t + r.uniform(0, 0.3), f"fw ACCEPT SRC={ip} DST={ME} PROTO=TCP SPT={port} DPT=22"))

    when = at - r.uniform(5, 1800)
    plant = {
        "program": ("pc9.log", f"pc9 helper-sync[{pid()}]: started from /opt/tools/helper-sync"),
        "account": ("pc9.log", f"pc9 sshd[{pid()}]: Accepted password for olduser from 10.0.1.{r.randrange(20, 26)} port {r.randrange(30000, 60000)} ssh2"),
        "address": ("firewall.log", f"fw ACCEPT SRC={ME} DST=192.0.2.77 PROTO=TCP SPT={r.randrange(30000, 60000)} DPT=443"),
        "port": ("firewall.log", f"fw ACCEPT SRC=10.0.1.22 DST={ME} PROTO=TCP SPT={r.randrange(30000, 60000)} DPT=5985"),
        "setting": ("pc9.log", f"pc9 app[812]: level=debug user={users[0]} action=save doc={r.randrange(1, 9000)}"),
    }.get(kind)
    if plant:
        (mine if plant[0] == "pc9.log" else wall).append((when, plant[1]))
    off = r.uniform(-3000, 3000) if skew else 0.0
    files = {"pc9.log": [f"{stamp(t + off)} {x}" for t, x in sorted(mine)], "firewall.log": [f"{stamp(t)} {x}" for t, x in sorted(wall)]}
    answer = plant and (plant[0], plant[1])
    if kind == "stopped":
        answer = ("pc9.log", "backup[")
    return files, at, answer
