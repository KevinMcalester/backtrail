//! backtrail clocks
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::Path;
use crate::clocks::matching::{Compared, WINDOW};
use crate::clocks::read::{self, Event, Log, Options};
use crate::clocks::solve::{Clocks, DELAY};
use crate::clocks::{amount, parallel, when};

const HELP: &str = "backtrail clocks: find out whose clock is wrong, from the logs alone.
Your log files are only read, never changed or sent anywhere.

usage: backtrail clocks [options] LOG LOG [LOG ...]      each LOG is a file, or NAME=FILE

  --first NAME:LINE NAME:LINE   which of two lines happened first?
  --timeline FILE.csv           write every line on one clock, with its uncertainty
  --json FILE.json              write the findings for other programs
  --trust NAME                  a log whose clock you know was right
  --late NAME=SECONDS           you know this log always writes things down this much late
  --delay SECONDS               how late a log may write something down (default 2)
  --tz HOURS                    time zone of lines that do not say one (default UTC)
  --year YEAR                   year for logs that do not say one (default: from the file date)
  --version, --help";

fn describe(r: &Compared, logs: &[Log], out: &mut String) {
    let (a, b) = (&logs[r.a].name, &logs[r.b].name);
    let _ = writeln!(out, "\n{a}  and  {b}");
    if !r.ok() {
        let _ = writeln!(out, "  Cannot tell: {}.", r.reason);
        return;
    }
    for s in &r.segments {
        let rel = if s.offset.abs() <= s.spread.max(0.5) {
            format!("about the same as {a}")
        } else {
            format!("{} {} {a}", amount(s.offset), if s.offset > 0.0 { "ahead of" } else { "behind" })
        };
        let span = if r.segments.len() > 1 { format!(" from {} to {}", when(s.start), when(s.end)) } else { String::new() };
        let _ = writeln!(out, "  {b} is {rel}{span}.");
        if s.drift != 0.0 {
            let _ = writeln!(out, "    It {} {:.1} s a day.", if s.drift > 0.0 { "gains" } else { "loses" }, s.drift.abs() * 86_400.0);
        }
        if s.offset.abs() > 1700.0 && (s.offset - (s.offset / 900.0).round_ties_even() * 900.0).abs() < 5.0 {
            let _ = writeln!(out, "    That is close to a whole time zone step, so check the time zone settings first.");
        }
        let _ = writeln!(out, "    {} separate moments agree; the next best explanation has {}.", s.moments, s.rival);
        for (x, y, w) in s.examples.iter().take(2) {
            let _ = writeln!(out, "    e.g. {a} line {} {}  =  {b} line {} {}  ({w})", x.line, &when(x.t)[11..], y.line, &when(y.t)[11..]);
        }
        for l in &s.late {
            let _ = match l.who {
                "" => writeln!(out, "    \"{}\" and \"{}\" lines sit {} away from the rest every time ({} moments): one log writes late, and it is not clear which. Added to the uncertainty.",
                    l.a, l.b, amount(l.shift), l.moments),
                who => writeln!(out, "    {} writes its \"{}\" lines about {} late ({} moments). Allowed for.",
                    if who == "a" { a } else { b }, if who == "a" { &l.a } else { &l.b }, amount(l.shift), l.moments),
            };
        }
    }
    if r.segments.windows(2).any(|w| {
        let t = (w[0].end + w[1].start) / 2.0;
        (w[1].at(t) - w[0].at(t)).abs() > WINDOW
    }) {
        let _ = writeln!(out, "  The difference changed part way: one of these two clocks was changed while logging.");
    }
}

fn summary(c: &Clocks, trusted: bool, out: &mut String) {
    let name = |n: usize| c.logs[n].name.as_str();
    let list = |v: &[usize]| v.iter().map(|&n| name(n)).collect::<Vec<_>>().join(", ");
    out.push_str("\nWhose clock is wrong?\n");
    if !c.conflicts.is_empty() {
        let mut p: Vec<(&str, &str)> = c.conflicts.iter().map(|p| (name(p.0), name(p.1))).collect();
        p.sort();
        let p: Vec<String> = p.iter().map(|p| format!("{}/{}", p.0, p.1)).collect();
        let _ = writeln!(out, "  Some pairs contradict each other, so they were not used: {}.", p.join(", "));
    }
    if trusted {
        let _ = writeln!(out, "  You told me to trust {}. Everything below is measured against it.", name(c.reference));
    } else if !c.agreeing.is_empty() {
        let _ = writeln!(out, "  {} agree with each other, so they are probably right.", list(&c.agreeing));
        out.push_str("  That is a vote, not proof: clocks can agree and all be wrong.\n");
    } else if c.own.iter().all(|o| o.corrected.is_empty()) {
        out.push_str("  The logs cannot say. They only show how far apart the clocks are.\n");
        out.push_str("  If you know one clock was right, name it with --trust.\n");
    }
    for (n, o) in c.own.iter().enumerate() {
        for (line, size, t) in o.corrected.iter().take(3) {
            let _ = writeln!(out, "  {} was wrong: at line {line} ({}) its own time service corrected it by {}.", name(n), when(*t), amount(*size));
        }
    }
    for x in c.changes() {
        let mut who: Vec<usize> = x.why.iter().map(|w| w.0).collect();
        who.dedup();
        if let ([n], (_, line, "back")) = (&who[..], x.why.first().copied().unwrap_or_default()) {
            let other = if *n == x.pair.0 { x.pair.1 } else { x.pair.0 };
            let _ = writeln!(out, "  {} is the one that changed by {} (not {}): its own times go back at line {line}.", name(*n), amount(x.size), name(other));
        } else if who.is_empty() {
            let _ = writeln!(out, "  {} or {} changed by {}, and neither log shows which.", name(x.pair.0), name(x.pair.1), amount(x.size));
        }
    }
    let mut servers: Vec<(&str, Vec<usize>)> = Vec::new();
    for (n, o) in c.own.iter().enumerate().filter(|x| !x.1.follows.is_empty()) {
        match servers.iter_mut().find(|s| s.0 == o.follows) {
            Some(s) => s.1.push(n),
            None => servers.push((&o.follows, vec![n])),
        }
    }
    for (server, who) in servers.iter().filter(|s| s.1.len() > 1) {
        let _ = writeln!(out, "  {} all follow the time server {server}, so together they count as one vote.", list(who));
    }
    for r in &c.joined {
        let s = &r.segments[0];
        let _ = writeln!(out, "  {} matched no single log well enough, but it does match the others together: {:+.1} s against {} ({} moments).",
            name(r.b), s.offset, name(c.reference), s.moments);
    }
    for n in (0..c.logs.len()).filter(|n| !c.paths.contains_key(n)) {
        let _ = writeln!(out, "  {}: could not be placed. Do not compare its times with the others.", name(n));
    }
    let mut rows = Vec::new();
    for (n, o) in c.own.iter().enumerate() {
        for (line, away) in o.strays.iter().take(5) {
            rows.push(format!("{} line {line} is dated {} {} than the lines around it.", name(n), amount(*away), if *away > 0.0 { "later" } else { "earlier" }));
        }
    }
    for x in c.odd.iter().take(5) {
        rows.push(format!("{} line {} and {} line {} share {}, {}, but are {} apart after correction.",
            name(x.a.0), x.a.1.line, name(x.b.0), x.b.1.line, x.words[..x.words.len().min(3)].join(", "), if x.strong { "found nowhere else" } else { "and have no partner at their own time" }, amount(x.gap)));
    }
    for r in c.unseen.iter().take(5) {
        rows.push(format!("{} has {} \"{}\" lines close together (line {} to {}) that {} never saw, while it saw {} of all {}.",
            name(r.log), r.lines.len(), r.kind, r.lines[0], r.lines[r.lines.len() - 1], name(r.by), r.seen, r.total));
    }
    if !rows.is_empty() {
        out.push_str("\nLines worth a look (late, merged from elsewhere, or changed by someone; this is not proof):\n");
        rows.iter().for_each(|r| out.push_str(&format!("  {r}\n")));
    }
}

fn text(s: &str) -> String {
    let mut o = String::from("\"");
    for u in s.encode_utf16() {
        match u {
            34 => o.push_str("\\\""),
            92 => o.push_str("\\\\"),
            10 => o.push_str("\\n"),
            13 => o.push_str("\\r"),
            9 => o.push_str("\\t"),
            32..=126 => o.push(u as u8 as char),
            _ => o.push_str(&format!("\\u{u:04x}")),
        }
    }
    o + "\""
}

fn num(x: f64) -> String {
    format!("{:?}", format!("{x:.3}").parse::<f64>().unwrap_or(0.0))
}

fn list(v: impl IntoIterator<Item = String>) -> String {
    format!("[{}]", v.into_iter().collect::<Vec<_>>().join(", "))
}

fn findings(c: &Clocks, trusted: bool) -> String {
    let name = |n: usize| text(&c.logs[n].name);
    let mut conflicts: Vec<_> = c.conflicts.iter().map(|p| (&c.logs[p.0].name, &c.logs[p.1].name)).collect();
    conflicts.sort();
    let own: Vec<String> = c.own.iter().enumerate().map(|(n, o)| format!(
        "{}: {{\"corrected_by_time_service\": {}, \"set_back\": {}, \"out_of_place\": {}, \"time_server\": {}}}", name(n),
        list(o.corrected.iter().map(|x| format!("[{}, {}]", x.0, num(x.1)))), list(o.steps.iter().map(|x| format!("[{}, {}]", x.0, num(x.1)))),
        list(o.strays.iter().map(|x| format!("[{}, {}]", x.0, num(x.1)))), text(&o.follows))).collect();
    let changes = c.changes().into_iter().map(|x| format!("{{\"a\": {}, \"b\": {}, \"seconds\": {}, \"seen_in\": {}}}", name(x.pair.0), name(x.pair.1),
        num(x.size), list(x.why.iter().map(|w| format!("[{}, {}, {}]", name(w.0), w.1, text(w.2))))));
    let odd = c.odd.iter().map(|x| format!("{{\"a\": {}, \"a_line\": {}, \"b\": {}, \"b_line\": {}, \"seconds\": {}}}", name(x.a.0), x.a.1.line, name(x.b.0), x.b.1.line, num(x.gap)));
    let pairs = c.results.iter().chain(&c.joined).map(|r| format!("\n    {{\"a\": {}, \"b\": {}, \"status\": \"{}\", \"reason\": {}, \"segments\": {}}}", name(r.a), name(r.b),
        if r.ok() { "ok" } else { "unknown" }, text(&r.reason), list(r.segments.iter().map(|s| format!(
            "{{\"b_minus_a_s\": {}, \"drift_s_per_day\": {}, \"from_utc\": \"{}\", \"to_utc\": \"{}\", \"spread_s\": {}, \"moments\": {}, \"next_best\": {}, \"late_kinds\": {}}}",
            num(s.offset), num(s.drift * 86_400.0), when(s.start), when(s.end), num(s.spread), s.moments, s.rival,
            list(s.late.iter().map(|l| format!("[{}, {}, {}, {}, {}]", text(&l.a), text(&l.b), num(l.shift), l.moments, text(l.who)))))))));
    let unseen = c.unseen.iter().map(|r| format!("{{\"log\": {}, \"by\": {}, \"kind\": {}, \"lines\": {}, \"of\": {}, \"seen\": {}}}", name(r.log), name(r.by), text(&r.kind),
        list(r.lines.iter().map(u32::to_string)), r.total, r.seen));
    format!("{{\n  \"reference\": {},\n  \"trusted_by_user\": {trusted},\n  \"agreeing\": {},\n  \"contradictions\": {},\n  \"unplaced\": {},\n  \"own_evidence\": {{{}}},\n  \"changes\": {},\n  \"odd_pairs\": {},\n  \"unseen\": {},\n  \"pairs\": {}\n}}\n",
        name(c.reference), list(c.agreeing.iter().map(|&n| name(n))), list(conflicts.iter().map(|p| format!("[{}, {}]", text(p.0), text(p.1)))),
        list((0..c.logs.len()).filter(|n| !c.paths.contains_key(n)).map(name)), own.join(", "), list(changes), list(odd), list(unseen), list(pairs))
}

fn timeline(c: &Clocks, path: &str, threads: usize) -> std::io::Result<()> {
    let numbers: Vec<usize> = (0..c.logs.len()).collect();
    let mut rows: Vec<(f64, Option<(f64, f64)>, usize, &Event)> = parallel(&numbers, threads, |&n| {
        c.logs[n].events.iter().map(|e| {
            let p = c.corrected(n, e.t);
            (p.map_or(e.t, |p| p.0), p, n, e)
        }).collect::<Vec<_>>()
    }).into_iter().flatten().collect();
    rows.sort_by(|x, y| x.0.total_cmp(&y.0));
    let cell = |s: &str| if s.contains([',', '"', '\n', '\r']) { format!("\"{}\"", s.replace('"', "\"\"")) } else { s.into() };
    let pieces: Vec<_> = rows.chunks(20_000).collect();
    let texts = parallel(&pieces, threads, |part| {
        let mut out = String::with_capacity(part.len() * 180);
        for (_, p, n, e) in part.iter() {
            let raw = String::from_utf8_lossy(e.raw);
            // a leading = + - @ would run as a formula when the file is opened in a spreadsheet
            let safe = if raw.starts_with(['=', '+', '-', '@', '\t', '\r']) { format!("'{raw}") } else { raw.into_owned() };
            let (at, pm, yes) = p.map_or((String::new(), String::new(), "no"), |p| (when(p.0), format!("{:.1}", p.1), "yes"));
            let _ = write!(out, "{at},{pm},{yes},{},{},{},{}\r\n", cell(&c.logs[*n].name), e.line, when(e.t), cell(&safe));
        }
        out
    });
    let mut f = std::fs::File::create(path)?;
    f.write_all(b"corrected_utc,plus_minus_s,placed,log,line,time_as_written_utc,text\r\n")?;
    texts.iter().try_for_each(|t| f.write_all(t.as_bytes()))
}

fn stop(why: &str) -> ! {
    eprintln!("backtrail: error: {why}");
    std::process::exit(2);
}

pub fn run(args: Vec<String>) {
    let (mut files, mut late) = (Vec::<String>::new(), Vec::<String>::new());
    let (mut trust, mut first, mut csv, mut json, mut year) = (None, None, None, None, None);
    let (mut delay, mut tz) = (DELAY, 0.0f64);
    let mut args = args.into_iter();
    while let Some(a) = args.next() {
        let (key, inline) = match a.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k.to_string(), Some(v.to_string())),
            _ => (a.clone(), None),
        };
        let mut next = || inline.clone().or_else(|| args.next()).unwrap_or_else(|| stop(&format!("{key} needs a value")));
        let number = |v: String| v.parse::<f64>().ok().filter(|x| x.is_finite()).unwrap_or_else(|| stop(&format!("{v} is not a number")));
        match key.as_str() {
            "--help" | "-h" => return println!("{HELP}"),
            "--version" => return println!("{}", env!("CARGO_PKG_VERSION")),
            "--trust" => trust = Some(next()),
            "--first" => {
                let x = next();
                first = Some((x, args.next().unwrap_or_else(|| stop("--first needs two places"))));
            }
            "--timeline" => csv = Some(next()),
            "--json" => json = Some(next()),
            "--late" => late.push(next()),
            "--delay" => delay = number(next()),
            "--tz" => tz = number(next()),
            "--year" => year = Some(number(next()) as i64),
            _ if a.starts_with("--") => stop(&format!("I don't know the option {a}")),
            _ => files.push(a),
        }
    }
    if files.len() < 2 {
        stop("give at least two logs (--help shows how)");
    }
    if delay < 0.0 {
        stop("--delay cannot be negative");
    }
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get()).min(16);
    let opt = Options { tz_seconds: (tz * 3600.0).round() as i64, year };
    let (mut logs, mut out, mut named) = (Vec::<Log>::new(), String::new(), Vec::<(String, &str)>::new());
    for item in &files {
        let (name, path) = match item.split_once('=') {
            Some((n, p)) if !Path::new(item).exists() => (n.to_string(), p),
            _ => (Path::new(item).file_name().map_or(item.clone(), |f| f.to_string_lossy().into_owned()), item.as_str()),
        };
        if named.iter().any(|l| l.0 == name) {
            stop(&format!("two logs are called {name}; use NAME=FILE"));
        }
        named.push((name, path));
    }
    for ((name, path), log) in named.iter().zip(parallel(&named, 4, |(name, path)| read::read(path, name, &opt, threads))) {
        let log = log.unwrap_or_else(|e| stop(&format!("cannot read {path}: {e}")));
        let span = match (log.events.first(), log.events.last()) {
            (Some(x), Some(y)) => format!(", {} to {}", when(x.t), when(y.t)),
            _ => String::new(),
        };
        let none = if log.skipped > 0 { format!(" ({} lines without a readable time)", log.skipped) } else { String::new() };
        let _ = writeln!(out, "{name}: {} lines{span}{none}", log.events.len());
        logs.push(log);
    }
    for item in &late {
        let found = item.rsplit_once('=').and_then(|(n, s)| Some((logs.iter().position(|l| l.name == n)?, s.parse::<f64>().ok()?)));
        let Some((n, s)) = found else { stop("--late needs NAME=SECONDS with the name of one of the logs") };
        logs[n].events.iter_mut().for_each(|e| e.t -= s);
        logs[n].notes.corrected.iter_mut().for_each(|c| c.2 -= s);
    }
    let trusted = trust.map(|t| logs.iter().position(|l| l.name == t).unwrap_or_else(|| stop(&format!("no log called '{t}'"))));
    let c = Clocks::new(&logs, trusted, delay, threads);
    c.results.iter().for_each(|r| describe(r, &logs, &mut out));
    summary(&c, trusted.is_some(), &mut out);
    if let Some((x, y)) = first {
        let place = |p: &str| -> (usize, &Event) {
            let found = p.rsplit_once(':').and_then(|(n, l)| Some((logs.iter().position(|x| x.name == n)?, l.parse::<u32>().ok()?)));
            let Some((n, line)) = found else {
                stop(&format!("Use NAME:LINE with one of these names: {}", logs.iter().map(|l| l.name.as_str()).collect::<Vec<_>>().join(", ")))
            };
            (n, logs[n].events.iter().find(|e| e.line == line).unwrap_or_else(|| stop(&format!("{} line {line} has no readable time", logs[n].name))))
        };
        let (x, y) = (place(&x), place(&y));
        let (verdict, why) = c.order(x, y);
        let _ = match verdict {
            0 => writeln!(out, "\nWhich came first?\n  Cannot tell: {why}."),
            v => {
                let w = if v < 0 { x } else { y };
                writeln!(out, "\nWhich came first?\n  {} line {} came first: {why}.", logs[w.0].name, w.1.line)
            }
        };
    }
    if let Some(p) = csv {
        timeline(&c, &p, threads).unwrap_or_else(|e| stop(&format!("cannot write {p}: {e}")));
        let _ = writeln!(out, "\nWrote {p}. Rows marked placed=no sit at their own, unchecked time.");
    }
    if let Some(p) = json {
        std::fs::write(&p, findings(&c, trusted.is_some())).unwrap_or_else(|e| stop(&format!("cannot write {p}: {e}")));
        let _ = writeln!(out, "\nWrote {p}.");
    }
    let _ = std::io::stdout().write_all(out.as_bytes());
    // everything is written: leave at once instead of tidying up millions of small pieces
    std::process::exit(0);
}
