//! backtrail missing
use super::gap::look;
use super::records::{Skip, skips};
use super::{Gone, Place, Said, Silence, admitted, gone, silences, without_log};
use crate::clocks::read::Options;
use crate::clocks::{amount, when};
use crate::trail::{Opened, open};
use std::fmt::Write as _;

const HELP: &str = "backtrail missing: what these logs can't show you, and which ones to go and get.
Your files are only read, never changed or sent anywhere.

usage: backtrail missing [options] LOG [LOG ...]      each LOG is a file, or NAME=FILE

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

pub fn said(o: &Opened, s: &Said) -> String {
    format!("{} line {}, {}: {}", o.logs[s.log].name, s.line, when(s.t), s.what)
}

pub fn lacks(o: &Opened, g: &Gone) -> String {
    let by = g.by.iter().map(|&n| o.logs[n].name.as_str()).collect::<Vec<_>>().join(", ");
    format!("{} lacks {} connections{} that {by} saw from {} to {}; it normally has {:.0}% of them", o.logs[g.log].name, g.count,
        g.port.map_or(String::new(), |p| format!(" on port {p}")), when(g.from), when(g.to), 100.0 * g.usual)
}

pub fn skipped(o: &Opened, s: &Skip) -> String {
    let name = &o.logs[s.log].name;
    format!("{name}: {} record number{} of its {} log {} not here, between line {} ({}) and line {} ({}). {}. Events that were removed look like this, and so do events that were never collected", s.count,
        if s.count == 1 { "" } else { "s" }, s.channel, if s.count == 1 { "is" } else { "are" }, s.lines.0, when(s.from), s.lines.1, when(s.to), match s.others {
            0 => "All its other numbers follow each other".into(),
            1 => "Its numbers skip only once more".into(),
            n => format!("Its numbers skip {n} more times"),
        })
}

pub fn tell(o: &Opened, s: &Silence) -> String {
    let (name, long) = (&o.logs[s.log].name, amount(s.to - s.from));
    let mut t = match s.place {
        Place::Begin => format!("{name} starts {long} later than the first log, at {}", when(s.to)),
        Place::End => format!("{name} ends {long} before the last log, at {}", when(s.from)),
        Place::Middle => format!("{name} wrote nothing for {long}, from {} to {}", when(s.from), when(s.to)),
    };
    let _ = write!(t, " (longest silence otherwise: {})", amount(s.longest));
    if s.active > 0 {
        let _ = write!(t, ". Other logs saw {} connection{} of that device meanwhile that it normally writes down too, so it was probably on", s.active, if s.active == 1 { "" } else { "s" });
    } else if s.everywhere {
        t += ". The other logs were quiet then too, so perhaps nothing happened";
    } else if s.others > 0 {
        let _ = write!(t, ". The other logs wrote {} lines meanwhile", s.others);
    }
    t
}

/// The first and last moment of a log on the common clock, as in everything else that is told. True if that clock is not known.
fn covers(o: &Opened, n: usize) -> (f64, f64, bool) {
    let ends = |t: &mut dyn Iterator<Item = f64>| t.fold((f64::MAX, f64::MIN), |x, t| (x.0.min(t), x.1.max(t)));
    let (a, b) = ends(&mut o.placed[n].iter().flatten().map(|p| p.0));
    if a <= b {
        return (a, b, false);
    }
    let (a, b) = ends(&mut o.logs[n].events.iter().map(|e| e.t));
    (a, b, true)
}

/// The findings as sentences, by heading.
pub fn found(o: &Opened) -> Vec<(&'static str, Vec<String>)> {
    let name = |n: usize| o.logs[n].name.as_str();
    let told = admitted(o).iter().map(|s| said(o, s)).collect();
    let quiet = silences(o);
    let gaps = quiet.iter().map(|s| tell(o, s) + &look(o, s).iter().map(|x| format!("\n      {x}")).collect::<String>()).collect();
    let gone = gone(o, &quiet);
    let mut rows: Vec<String> = gone.iter().map(|g| lacks(o, g)).collect();
    rows.extend(o.unseen.iter().filter(|r| !gone.iter().any(|g| g.log == r.by) && !quiet.iter().any(|s| s.log == r.by)).map(|r| {
        let (a, b) = (r.lines[0], r.lines[r.lines.len() - 1]);
        format!("{} lines in {} ({a} to {b}) are of a kind that {} normally has too, but not these", r.lines.len(), name(r.log), name(r.by))
    }));
    let devices = without_log(o).iter().map(|d| {
        let plural = |n: usize, w: &str| format!("{n} {w}{}", if n == 1 { "" } else { "s" });
        format!("{}: {} to it, {} from it, {} on the other side", o.found.names.name(d.device), plural(d.taken, "connection"), d.opened, plural(d.peers, "device"))
    }).collect();
    vec![("The logs say so themselves", told), ("Unusual silences", gaps), ("Record numbers that are missing", skips(o).iter().map(|s| skipped(o, s)).collect()), ("Lines that another log should have too", rows), ("Devices that appear here but have no log of their own", devices)]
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

fn document(o: &Opened) -> String {
    let name = |n: usize| text(&o.logs[n].name);
    let list = |v: Vec<String>| format!("[{}]", v.join(","));
    let said = admitted(o).iter().map(|s| format!("\n    {{\"log\": {}, \"line\": {}, \"utc\": \"{}\", \"what\": {}}}", name(s.log), s.line, when(s.t), text(s.what))).collect();
    let quiet = silences(o);
    let gaps = quiet.iter().map(|s| format!("\n    {{\"log\": {}, \"from\": \"{}\", \"to\": \"{}\", \"where\": \"{}\", \"longest_other_s\": {:.1}, \"lines_in_other_logs\": {}, \"device_active\": {}, \"others_quiet_too\": {}, \"around\": {}}}",
        name(s.log), when(s.from), when(s.to), match s.place { Place::Begin => "begin", Place::Middle => "middle", Place::End => "end" }, s.longest, s.others, s.active, s.everywhere, list(look(o, s).iter().map(|x| text(x)).collect()))).collect();
    let skips = skips(o).iter().map(|s| format!("\n    {{\"log\": {}, \"channel\": {}, \"records\": {}, \"after_line\": {}, \"before_line\": {}, \"from\": \"{}\", \"to\": \"{}\", \"other_skips\": {}}}",
        name(s.log), text(&s.channel), s.count, s.lines.0, s.lines.1, when(s.from), when(s.to), s.others)).collect();
    let mut rows: Vec<String> = gone(o, &quiet).iter().map(|g| format!("\n    {{\"missing_in\": {}, \"seen_by\": {}, \"port\": {}, \"connections\": {}, \"from\": \"{}\", \"to\": \"{}\"}}", name(g.log), list(g.by.iter().map(|&n| name(n)).collect()),
        g.port.map_or("null".into(), |p| p.to_string()), g.count, when(g.from), when(g.to))).collect();
    rows.extend(o.unseen.iter().map(|r| format!("\n    {{\"log\": {}, \"missing_in\": {}, \"lines\": {:?}}}", name(r.log), name(r.by), r.lines)));
    let devices = without_log(o).iter().map(|d| format!("\n    {{\"device\": {}, \"to_it\": {}, \"from_it\": {}, \"peers\": {}}}", text(o.found.names.name(d.device)), d.taken, d.opened, d.peers)).collect();
    format!("{{\n  \"said_so\": {},\n  \"silences\": {},\n  \"skipped_records\": {},\n  \"missing_lines\": {},\n  \"devices_without_log\": {}\n}}\n", list(said), list(gaps), list(skips), list(rows), list(devices))
}

pub fn run(args: Vec<String>) {
    let (mut files, mut given) = (Vec::<String>::new(), Vec::<String>::new());
    let (mut trust, mut json, mut year, mut tz) = (None, None, None, 0.0f64);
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
            "--is" => given.push(next()),
            "--trust" => trust = Some(next()),
            "--json" => json = Some(next()),
            "--tz" => tz = number(next()),
            "--year" => year = Some(number(next()) as i64),
            _ if a.starts_with("--") => stop(&format!("I don't know the option {a}")),
            _ => files.push(a),
        }
    }
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get()).min(16);
    let opt = Options { tz_seconds: (tz * 3600.0).round() as i64, year };
    let o = open(&files, &given, trust.as_deref(), &opt, threads).unwrap_or_else(|e| stop(&e));
    if o.logs.is_empty() {
        stop("none of these files has a line with a time I can read");
    }
    let mut out = o.text.clone();
    let _ = writeln!(out, "\nWhat each log covers");
    for (n, l) in o.logs.iter().enumerate() {
        let (a, b, own) = covers(&o, n);
        let _ = writeln!(out, "  {}: {} to {}, {} lines{}", l.name, when(a), when(b), l.events.len(), if own { ", by its own clock" } else { "" });
    }
    let mut any = false;
    for (title, list) in found(&o) {
        if !list.is_empty() {
            any = true;
            let _ = writeln!(out, "\n{title}");
            list.iter().take(SHOWN).for_each(|x| out += &format!("  {x}\n"));
            if list.len() > SHOWN {
                let _ = writeln!(out, "  and {} more, all in the --json file", list.len() - SHOWN);
            }
        }
    }
    if !any {
        out += "\nNothing seems to be missing.\n";
    }
    let unknown: Vec<&str> = o.logs.iter().zip(&o.found.own).filter(|x| x.1.is_none()).map(|x| x.0.name.as_str()).collect();
    if !unknown.is_empty() {
        let _ = writeln!(out, "\nI could not tell which device wrote {}. If it is one of the devices above, say so with --is NAME=ADDRESS.", unknown.join(", "));
    }
    out += "\nA silence can be a device that was off, a full disk, or someone who tidied up. The logs can't tell which.\n";
    if let Some(p) = json {
        std::fs::write(&p, document(&o)).unwrap_or_else(|e| stop(&format!("cannot write {p}: {e}")));
        let _ = writeln!(out, "\nWrote {p}.");
    }
    crate::output::print(&out);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn covers_the_corrected_time() {
        let dir = std::env::temp_dir().join(format!("backtrail-covers-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let write = |name: &str, ahead: usize, words: &str| {
            let lines: String = (0..60).map(|n| (n, n * 3 + n * n % 7)).map(|(n, m)| format!("2026-06-01 {:02}:{:02}:00 {words} SRC=10.0.1.{} DST=10.0.0.1 SPT={} DPT=22\n", ahead + m / 60, m % 60, n % 9 + 2, 31_000 + n * 7)).collect();
            let path = dir.join(name);
            std::fs::write(&path, lines).unwrap();
            path.to_string_lossy().into_owned()
        };
        let files = [write("fw.log", 0, "fw ACCEPT"), write("srv.log", 5, "srv seen")];
        let o = open(&files, &[], Some("fw.log"), &Options { tz_seconds: 0, year: None }, 1).unwrap_or_else(|e| panic!("{e}"));
        std::fs::remove_dir_all(&dir).unwrap();
        let ((a, b, own), (c, d, _)) = (covers(&o, 1), covers(&o, 0));
        assert!(!own && (a - c).abs() < 2.0 && (b - d).abs() < 2.0, "{a} {b} {c} {d}");
    }
}
