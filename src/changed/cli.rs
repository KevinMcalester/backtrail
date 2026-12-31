//! backtrail changed
use super::news::{Firsts, New, Piece, What};
use super::settings::Difference;
use super::{news, settings};
use std::fmt::Write as _;
use crate::clocks::read::{Event, Options, find_iso};
use crate::clocks::{amount, parallel, when};
use crate::trail::{Opened, lines, open};

const HELP: &str = "backtrail changed: what was new on a device around the time a problem started.
Your files are only read, never changed or sent anywhere.

usage: backtrail changed [options] LOG [LOG ...]      each LOG is a file, or NAME=FILE

Say which device and when, one of:
  --device ADDRESS --when TIME  such as 2026-06-01T09:30:00
  --trace FILE.json             what backtrail trace --json wrote: its starting device and time

  --window MINUTES              how far to look on both sides (default 60, less in short logs)
  --settings BEFORE AFTER       also compare two copies of a settings file or folder
  --is NAME=ADDRESS             this log was written by the device with this address
  --trust NAME                  a log whose clock you know was right
  --json FILE.json              write the findings for other programs
  --tz HOURS                    time zone of lines that do not say one (default UTC)
  --year YEAR                   year for logs that do not say one (default: from the file date)
  --help";

const SHOWN: usize = 8;

fn stop(why: &str) -> ! {
    eprintln!("backtrail: error: {why}");
    std::process::exit(2);
}

/// True if the line mentions this address, and not one that only starts or ends the same.
fn mentions(raw: &[u8], ip: &str) -> bool {
    let part = |c: Option<&u8>| c.is_some_and(|c| c.is_ascii_alphanumeric());
    raw.windows(ip.len()).enumerate().any(|(i, w)| {
        let (l, r) = (i.checked_sub(1).and_then(|i| raw.get(i)), raw.get(i + ip.len()));
        w.eq_ignore_ascii_case(ip.as_bytes()) && !part(l) && l != Some(&b'.') && !part(r) && !(r == Some(&b'.') && part(raw.get(i + ip.len() + 1)))
    })
}

pub fn pieces(e: &Event, named: Option<&[(String, String)]>) -> (Option<String>, Vec<Piece>) {
    let found = if named.is_none() { lines::json(e.raw) } else { None };
    if let Some(n) = named.or(found.as_deref()) {
        // a running number is new on every line, which says nothing
        let n: Vec<(String, String)> = n.iter().filter(|x| x.0 != "RecordID").cloned().collect();
        return (None, news::cut("", Some(&n)));
    }
    let (a, b) = find_iso(e.raw, 0).map_or((0, 0), |f| (f.0, f.1));
    let text = [&e.raw[..a], b" ", &e.raw[b..]].concat();
    let text = String::from_utf8_lossy(&text);
    (news::program(&text), news::cut(&text, None))
}

/// A line as it is shown: not too long, and without passwords.
pub fn show(e: &Event) -> String {
    let t = settings::clean(&String::from_utf8_lossy(e.raw));
    if t.chars().count() > 160 { t.chars().take(157).collect::<String>() + "..." } else { t }
}

fn text(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' | '\\' => o.extend(['\\', c]),
            c if (c as u32) < 32 => {
                let _ = write!(o, "\\u{:04x}", c as u32);
            }
            c => o.push(c),
        }
    }
    o + "\""
}

pub struct Item<'a> {
    pub log: &'a str,
    pub event: &'a Event,
    pub new: &'a New,
}

/// One change for the report: when, what, and where to find it.
pub struct Change {
    pub t: f64,
    pub when: String,
    pub what: String,
    pub line: String,
    pub place: String,
}

pub fn words(i: &Item, at: f64) -> (String, String) {
    let gap = i.new.t - at;
    let side = if gap.abs() < 1.0 { "at the same time".into() } else { format!("{} {}", amount(gap), if gap < 0.0 { "before" } else { "after" }) };
    let what = match &i.new.what {
        What::Program(p) => format!("the first line ever from {p}"),
        What::Kind => "a kind of line never seen before".to_string(),
        What::Value { name, value, before, lines } => {
            let v = settings::clean(&settings::hide(name, value));
            let old: Vec<String> = before.iter().map(|b| settings::clean(&settings::hide(name, b))).collect();
            format!("{}{v} is new here; the {lines} earlier lines like this said {}{}", if name.is_empty() { String::new() } else { format!("{name} ") },
                old.join(", "), if old.len() > 3 { " and so on" } else { "" })
        }
        What::Stopped { lines, every } => format!("the last line like this; before that there were {lines}, about every {}", amount(*every)),
    };
    (side, what)
}

fn describe(i: &Item, at: f64, out: &mut String) {
    let (side, what) = words(i, at);
    let _ = writeln!(out, "  {}  {side}: {what}\n      {}  ({} line {})", when(i.new.t), show(i.event), i.log, i.event.line);
}

/// `brief`: leave out what the trail already said about the logs.
pub fn run(args: Vec<String>, brief: bool) -> Vec<Change> {
    let (mut files, mut given) = (Vec::<String>::new(), Vec::<String>::new());
    let (mut device, mut at, mut trace, mut copies, mut trust, mut json, mut year) = (None, None, None, None, None, None, None);
    let (mut tz, mut asked) = (0.0f64, None);
    let mut args = args.into_iter();
    while let Some(a) = args.next() {
        let (key, inline) = match a.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k.to_string(), Some(v.to_string())),
            _ => (a.clone(), None),
        };
        let mut next = || inline.clone().or_else(|| args.next()).unwrap_or_else(|| stop(&format!("{key} needs a value")));
        let number = |v: String| v.parse::<f64>().ok().filter(|x| x.is_finite()).unwrap_or_else(|| stop(&format!("{v} is not a number")));
        match key.as_str() {
            "--help" | "-h" => {
                println!("{HELP}");
                std::process::exit(0);
            }
            "--device" => device = Some(next()),
            "--when" => at = Some(next()),
            "--trace" => trace = Some(next()),
            "--window" => asked = Some(number(next())),
            "--settings" => {
                let x = next();
                copies = Some((x, args.next().unwrap_or_else(|| stop("--settings needs two files or folders"))));
            }
            "--is" => given.push(next()),
            "--trust" => trust = Some(next()),
            "--json" => json = Some(next()),
            "--tz" => tz = number(next()),
            "--year" => year = Some(number(next()) as i64),
            _ if a.starts_with("--") => stop(&format!("I don't know the option {a}")),
            _ => files.push(a),
        }
    }
    if asked.is_some_and(|w| w <= 0.0) {
        stop("--window must be more than 0");
    }
    if let Some(p) = &trace {
        let t = std::fs::read(p).unwrap_or_else(|e| stop(&format!("cannot read {p}: {e}")));
        let found = lines::json(&t).unwrap_or_default();
        let get = |k: &str| found.iter().find(|x| x.0 == k).map(|x| x.1.clone()).unwrap_or_else(|| stop(&format!("{p} was not written by backtrail trace --json")));
        let who = get("start");
        let ip = crate::trail::cli::address(&who);
        (device, at) = (device.or(Some(ip)), at.or(Some(get("start_utc") + "Z")));
    }
    let (Some(device), Some(at)) = (device, at) else { stop("say which device and when: --device ADDRESS with --when TIME, or --trace FILE.json") };
    let opt = Options { tz_seconds: (tz * 3600.0).round() as i64, year };
    let at = find_iso(at.as_bytes(), opt.tz_seconds).filter(|f| f.0 == 0 && f.1 == at.len()).and_then(|f| f.2)
        .unwrap_or_else(|| stop("--when needs a time such as 2026-06-01T09:30:00"));
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get()).min(16);
    let opened = open(&files, &given, trust.as_deref(), &opt, threads).unwrap_or_else(|e| stop(&e));
    let device = opened.address(&device).unwrap_or_else(|| stop(&format!("{device} is not an address, and no log here names it")));
    let Opened { text: mut out, logs, named, placed, found, .. } = opened;

    // the device's own log counts in full; from the others, only what mentions the device
    let me = found.names.find(&device);
    let numbers: Vec<usize> = (0..logs.len()).collect();
    let read: Vec<(Vec<u32>, Firsts)> = parallel(&numbers, threads, |&n| {
        let own = found.own[n].is_some() && found.own[n] == me;
        let mut rows: Vec<(f64, u32)> = logs[n].events.iter().enumerate().filter(|x| own || mentions(x.1.raw, &device))
            .filter_map(|(i, _)| placed[n][i].map(|p| (p.0, i as u32))).collect();
        rows.sort_by(|a, b| a.0.total_cmp(&b.0));
        let cut: Vec<(f64, Option<String>, Vec<Piece>)> = rows.iter().map(|&(t, i)| {
            let e = &logs[n].events[i as usize];
            let (program, pieces) = pieces(e, named[n].get(&e.line).map(Vec::as_slice));
            (t, program, pieces)
        }).collect();
        (rows.into_iter().map(|r| r.1).collect(), news::learn(&cut))
    });
    let (rows, firsts): (Vec<Vec<u32>>, Vec<Firsts>) = read.into_iter().unzip();
    let total: usize = rows.iter().map(Vec::len).sum();
    if total == 0 && !brief {
        stop(&format!("no line in these logs is about {device}"));
    }
    let own: Vec<&str> = numbers.iter().filter(|&&n| me.is_some() && found.own[n] == me).map(|&n| logs[n].name.as_str()).collect();
    let _ = writeln!(out, "\n{total} lines are about {device}{}", if own.is_empty() { "; none of these logs is its own, so changes inside it may not show".into() } else { format!("; its own log is {}", own.join(", ")) });

    // short logs: most of the time before it is needed to learn what is usual
    let before = firsts.iter().filter_map(Firsts::span).map(|x| (at - x.0) / 60.0).fold(0.0, f64::max);
    let window = asked.unwrap_or_else(|| (before / 4.0).clamp(1.0, 60.0));
    let all = news::around(&firsts, at, window * 60.0);
    let mut items: Vec<Item> = all.iter().enumerate().flat_map(|(n, v)| v.iter().map(move |new| (n, new)))
        .map(|(n, new)| Item { log: &logs[n].name, event: &logs[n].events[rows[n][new.line] as usize], new }).collect();
    items.sort_by(|a, b| a.new.chance.total_cmp(&b.new.chance).then(a.new.t.total_cmp(&b.new.t)));
    if brief {
        out.clear();
    }
    let _ = writeln!(out, "\nWhat changed on {device} around {}", when(at));
    let short = firsts.iter().all(|f| f.span().is_none_or(|(a, _)| at - window * 60.0 - a < 2.0 * window * 60.0));
    if short {
        let _ = writeln!(out, "  Careful: these logs hold little from before that time, so there is not much to compare with.");
    }
    if !items.iter().any(|i| i.new.chance <= news::LIKELY) {
        let _ = writeln!(out, "\n  Nothing stood out: no unusual new lines, names or values, and nothing went quiet.");
    }
    let stopped = |i: &&Item| matches!(i.new.what, What::Stopped { .. });
    let sure = |i: &&Item| i.new.chance <= news::LIKELY;
    let groups: [(&str, Vec<&Item>); 4] = [
        ("New just before it (most unusual first)", items.iter().filter(|i| sure(i) && !stopped(i) && i.new.t <= at + 1.0).collect()),
        ("New after it", items.iter().filter(|i| sure(i) && !stopped(i) && i.new.t > at + 1.0).collect()),
        ("Went quiet around then", items.iter().filter(stopped).collect()),
        ("Also new, but this happens here so often that it may mean nothing", items.iter().filter(|i| !sure(i)).take(5).collect()),
    ];
    for (title, list) in &groups {
        if !list.is_empty() {
            let _ = writeln!(out, "\n{title}");
            list.iter().take(SHOWN).for_each(|i| describe(i, at, &mut out));
            if list.len() > SHOWN {
                let _ = writeln!(out, "  and {} more; backtrail changed --json writes them all to a file", list.len() - SHOWN);
            }
        }
    }
    let mut settings_doc = Vec::new();
    if let Some((a, b)) = &copies {
        let d = settings::compare(a, b).unwrap_or_else(|e| stop(&format!("cannot compare {a} and {b}: {e}")));
        let _ = writeln!(out, "\nSettings that differ between {a} and {b}");
        let said: Vec<String> = d.iter().map(|d| match d {
            Difference::NewFile(f) => format!("{f}: new file"),
            Difference::GoneFile(f) => format!("{f}: file is gone"),
            Difference::Unread(f) => format!("{f}: changed, not shown"),
            Difference::Changed(f, k, x, y) if x == y => format!("{f}: {k} was changed"),
            Difference::Changed(f, k, x, y) => format!("{f}: {k} was {x}, now {y}"),
            Difference::Added(f, l) => format!("{f}: added {l}"),
            Difference::Removed(f, l) => format!("{f}: removed {l}"),
        }).collect();
        if said.is_empty() {
            let _ = writeln!(out, "  None.");
        }
        for s in said.iter().take(40) {
            let _ = writeln!(out, "  {s}");
        }
        if said.len() > 40 {
            let _ = writeln!(out, "  and {} more, all in the --json file", said.len() - 40);
        }
        settings_doc = said;
    }
    let _ = writeln!(out, "\nNew does not mean wrong. This is a short list to check, not proof.");
    if let Some(p) = &json {
        let rows: Vec<String> = items.iter().map(|i| {
            let (kind, extra) = match &i.new.what {
                What::Program(p) => ("new_program", format!(", \"name\": {}", text(p))),
                What::Kind => ("new_kind_of_line", String::new()),
                What::Value { name, value, .. } => ("new_value", format!(", \"name\": {}, \"value\": {}", text(name), text(&settings::clean(&settings::hide(name, value))))),
                What::Stopped { lines, every } => ("went_quiet", format!(", \"lines_before\": {lines}, \"every_s\": {every:.1}")),
            };
            format!("\n    {{\"what\": \"{kind}\"{extra}, \"utc\": \"{}\", \"seconds_from_problem\": {:.1}, \"coincidence\": {:e}, \"log\": {}, \"line\": {}}}",
                when(i.new.t), i.new.t - at, i.new.chance, text(i.log), i.event.line)
        }).collect();
        let doc = format!("{{\n  \"device\": {},\n  \"utc\": \"{}\",\n  \"changes\": [{}],\n  \"settings\": [{}]\n}}\n", text(&device), when(at), rows.join(","),
            settings_doc.iter().map(|s| text(s)).collect::<Vec<_>>().join(", "));
        std::fs::write(p, doc).unwrap_or_else(|e| stop(&format!("cannot write {p}: {e}")));
        let _ = writeln!(out, "\nWrote {p}.");
    }
    crate::output::print(&out);
    items.iter().filter(|i| i.new.chance <= news::LIKELY).map(|i| {
        let (side, what) = words(i, at);
        Change { t: i.new.t, when: when(i.new.t), what: format!("{what} ({side})"), line: show(i.event), place: format!("{} line {}", i.log, i.event.line) }
    }).collect()
}
