# backtrail

**Something went wrong on a network. Where did it start?**

You have logs from a firewall, some servers and a few computers. Their clocks disagree, and the trouble showed up on a device that may only be the last in a row. `backtrail` puts the logs on one clock, follows the problem back from device to device, and shows what was new where it started. You get the whole story on one page. When the logs can't answer, it says so.

One program, no dependencies, no setup. Your files are only read. Nothing is changed, and nothing is sent anywhere.

![backtrail follows a problem on one computer back through two others](demo/trail.gif)

(The logs are made up, and the output is slowed down so you can read it.)

## Try it

`pc-12` started acting up at line 36 of its own log.

```console
$ cd examples/office
$ backtrail *.log --problem pc-12.log:36 --device 10.0.1.12

Clocks
  pc-12.log: 42 min 33 s ahead, corrected
  ...
Working back from the problem

1. 10.0.1.12, 2026-05-29 00:09:03 (known to within 3.0 s)
   Most likely came from:
     2026-05-29 00:06:13  10.0.1.6 connected to 10.0.1.12 on port 8080
       2 min 50 s before; the only time in these logs; coincidence: about 1 in 673
...
Where it started
  10.0.1.9 is the earliest device these logs lead to. Nothing unusual reached it shortly before.

What changed on 10.0.1.9 around 2026-05-28 23:55:24
...
```

(Shortened.) There are two more cases to try: `examples/windows`, a Windows timeline, and `examples/hole`, where two hours of one log are missing. All of them are made up, and `answer.txt` holds the right answer.

## Commands

| Command | What it answers |
|---|---|
| `backtrail LOGS --problem NAME:LINE` | The whole case: clocks, trail, changes and gaps |
| `backtrail clocks LOGS` | Whose clock is wrong? Which of two lines came first? Can also write every line on one clock, for a spreadsheet (`--timeline`) or for [Timesketch](https://timesketch.org) (`--timesketch`) |
| `backtrail trace LOGS --problem NAME:LINE` | Which device did it start on? |
| `backtrail changed LOGS --device ADDRESS --when TIME` | What was new there: a program, an account, an address, a port, or something that went quiet? Compares settings folders too, with `--settings BEFORE AFTER` |
| `backtrail missing LOGS` | What can't these logs show? Silences and what went on meanwhile, lines only other logs have, cleared logs, skipped record numbers in Windows logs, and devices without a log |

Add `--report case.html` to the whole case to get it on one page, for someone who wasn't there ([example](examples/office/report.html)). Passwords it recognises are hidden, but read the page before you pass it on.

Each one explains its options with `--help`. It reads Suricata EVE and other JSON lines, Zeek, syslog, firewall logs, web server logs, CSV with a time column, and most text logs with a date.

### Windows

Hand over the events as JSON lines from NXLog, Winlogbeat or `evtx_dump`, or turn event logs into a timeline with [Hayabusa](https://github.com/Yamato-Security/hayabusa). Either way, alone or next to other logs:

```console
$ hayabusa dfir-timeline -d logs -o timeline.csv      # before version 4: csv-timeline
$ backtrail timeline.csv firewall.log --problem timeline.csv:1204 --report case.html
```

![A Windows timeline, traced back through four computers](demo/windows.gif)

Such a file holds many computers, and each has its own clock, so `backtrail` takes it apart into one log per computer. It reads Hayabusa's CSV and JSON lines, in all its layouts and time styles. If you can choose, use `--iso-8601`.

Windows writes down more than connections, and the trail uses it: which account signed in from where, which sign-in a program ran in, which program started it, and who installed the service behind it. With raw events this often leads straight to the right sign-in, without guessing.

### Is something missing?

![backtrail finds a stretch of more than two hours that was cut out of a log](demo/missing.gif)

## Install

**Linux and macOS.** This installs the program and its man page in `~/.local`, for you only, without sudo:

```console
$ curl -fsSLO https://raw.githubusercontent.com/KevinMcalester/backtrail/main/install.sh
$ less install.sh          # read it first
$ bash install.sh
$ man backtrail
```

It takes the ready-made build for your system and compares it with its checksum. In a copy of the code, with [Rust](https://rustup.rs) installed, it builds the program itself instead. `bash install.sh --remove` takes both away again.

**Windows.** Get the zip from the [releases page](https://github.com/KevinMcalester/backtrail/releases).

**From the code, anywhere.** `cargo build --release`, then use `target/release/backtrail`.

What it needs to run, build and test is in [DEPENDENCIES.md](DEPENDENCIES.md).

## How it works

1. **Clocks.** Lines in two logs that mention the same uncommon thing show how far apart the clocks are. ([whoseclock](https://github.com/KevinMcalester/whoseclock) is this part on its own.)
2. **Trail.** For every connection that reached the device before the problem, it works out the chance that something this rare came this soon before by accident. Regular traffic scores badly, a one-off just before scores well. The same account on both devices, or a program that ran in the very sign-in a connection opened, counts for it. If one candidate clearly stands out, it steps back to that device and starts again. If the best one is not quite unusual enough, it stops there and names it as a weak lead. In made-up tests about half of those were right.
3. **Changes.** It learns which kinds of lines a device normally writes and which values they hold, and lists what was new around that time, most unusual first.
4. **Holes.** A silence counts as unusual if it is far longer than that log's other pauses, or if other logs saw the device at work meanwhile. Quiet nights don't count. For each silence it also looks at what the device did meanwhile for the first time, and at what was new when its log came back.

## How often is it right?

These are for version 0.3.0. None of the cases below were used while building it, except where it says so.

**Real Windows logs.** 18 recorded cases from [Security Datasets](https://github.com/OTRF/Security-Datasets), a public collection, where one computer reached another: it named the right one in 14, stopped without a name in 3, and 1 had no usable line. It never named a wrong one. In a longer recording of four computers it led to the right one for both problems tried. In another, used while building it, it followed the problem through two computers to the program it began with. All of these come from small test labs, so if you try it on something bigger, please tell me how it went.

**Trail, recorded traffic.** Three recordings (half an hour to 3 hours) from a small private test office:

| | |
|---|---|
| 198 random moments when nothing was wrong | blamed nobody |
| 99 planted trails of three connections, on a port not used there | found the start in 68, stopped early but on the trail in 31 |
| 99 planted trails on a busy port | found the start in 22, stopped early but on the trail in 76, wrong device in 1 |

**Trail, made-up offices.** 360 cases with known answers: 291 right, 10 wrong, and the rest stopped early or could not be placed. When every step waited up to two hours, it found 27 of 40. In the 40 cases where nothing had sent the problem, it blamed nobody.

**Changes.** In made-up logs of a day, the planted change was at the top every time. The recordings above were also used to adjust this part, so expect a little less on others: in the one of 3 hours it was at the top in 12 of 20 tries, and at 20 quiet moments it said nothing. It needs that history: in recordings of an hour or less it found 6 of 40, and at 11 of 40 quiet moments it listed something that meant nothing.

**Holes.** The same three recordings: no false claims on the whole logs, and 34 of 35 stretches of ten or more lines cut out of a device's log were found. Two shorter ones were not. In a fourth recording, a flood test with 27,000 records in 12 minutes, it found 4 of 6, and it also pointed at 4 silences in the whole logs that I could not check. In made-up silences it told every planted connection and every new kind of line (20 of 20 each), with 3 remarks that meant nothing.

**Windows timelines.** Made-up ones, in Hayabusa's format: it found the start of all 20 trails, also with clocks 2 minutes apart. With a firewall log and clocks up to an hour apart it found 11 and stopped early in 9. It never named a wrong computer.

Try it on your own records with `tests/real_trail.py`, `tests/real_changed.py` and `tests/real_missing.py`.

## What it can't do

- It can't see what no log wrote down. A step through a device without logs, or a USB stick, ends the trail.
- Trails that wait for hours between steps stop early about a third of the time. Trails through a server that gets the same kind of connection all day mostly do. A trail that uses a different kind of connection at every step is also harder to follow.
- A person who types believable fake lines into a log without touching the clock will not be noticed.
- The clocks need logs that share something: an address, a port, a name.
- It gives leads to check, not proof. Don't accuse anyone because of it.

## Licence

Copyright (C) 2026 KevinMcalester

[AGPL-3.0-or-later](LICENSE). You may use, change and share it, also at work. If you pass on a changed version, or let others use one over a network, you have to share its source under the same licence. There is no warranty.
