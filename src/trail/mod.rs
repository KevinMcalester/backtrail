//! Where did it start? Opening logs on one common clock, and following connections back.
pub mod cli;
pub mod accounts;
pub mod hayabusa;
pub mod sessions;
pub mod windows;
pub mod lines;
pub mod links;
pub mod trace;

use links::{Found, Named, Placed};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::Read as _;
use std::path::Path;
use crate::clocks::read::{self, Log, Options, csv_rows};
use crate::clocks::solve::{Clocks, DELAY};
use crate::clocks::witness::Row;
use crate::clocks::{amount, parallel};

const WINDOWS: f64 = 300.0; // seconds a computer's clock may be off before Windows logins stop working

/// Files with named columns: line number -> its values with their names. The reader of times drops the names.
fn tables(path: &str) -> std::io::Result<HashMap<u32, Vec<(String, String)>>> {
    let csv = Path::new(path).extension().is_some_and(|e| e.eq_ignore_ascii_case("csv"));
    let mut start = Vec::new();
    std::fs::File::open(path)?.take(16).read_to_end(&mut start)?;
    let start = start.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&start);
    if !csv && !start.starts_with(b"#separator") {
        return Ok(HashMap::new());
    }
    let text = std::fs::read(path)?;
    let text = text.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&text);
    let s = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    let mut rows = HashMap::new();
    if csv {
        let mut all = csv_rows(text).into_iter();
        let head: Vec<String> = all.next().map_or(Vec::new(), |r| r.1.iter().map(|h| s(h)).collect());
        rows.extend(all.filter(|r| !r.1.is_empty()).map(|(n, r)| (n, head.iter().cloned().zip(r.iter().map(|v| s(v))).collect())));
    } else {
        let mut head: Vec<String> = Vec::new(); // Zeek
        for (n, line) in s(text).lines().enumerate() {
            if line.starts_with("#fields") {
                head = line.split('\t').skip(1).map(String::from).collect();
            } else if !head.is_empty() && !line.is_empty() && !line.starts_with('#') {
                rows.insert(n as u32 + 1, head.iter().cloned().zip(line.split('\t').map(String::from)).collect());
            }
        }
    }
    Ok(rows)
}

pub struct Opened {
    pub text: String, // what to tell the user about the files and their clocks
    pub logs: Vec<Log>,
    pub named: Named,
    pub placed: Placed,
    pub found: Found,
    pub names: Vec<String>, // of all files, also the empty ones
    pub files: Vec<String>, // the file each log came from
    pub merged: HashMap<String, HashMap<u32, u32>>, // for each timeline, lines about an event that already had one, and that one
    pub unseen: Vec<Row>,   // lines that another log should have had too
}

impl Opened {
    /// Finds NAME:LINE, where NAME is a log or the file it came from.
    pub fn line(&self, place: &str) -> Option<(usize, u32)> {
        let (name, line) = place.rsplit_once(':')?;
        let line = line.parse::<u32>().ok()?;
        (0..self.logs.len()).filter(|&n| self.logs[n].name == name || self.files[n] == name).find_map(|n| {
            let kept = self.merged.get(&self.files[n]).and_then(|m| m.get(&line)).unwrap_or(&line);
            Some((n, self.logs[n].events.iter().position(|e| e.line == *kept)? as u32))
        })
    }
    /// The address of a device that was given by its name, such as PC-12.
    pub fn address(&self, device: &str) -> Option<String> {
        let name = hayabusa::short(device);
        let end = |l: &str| l.rsplit_once(" (").filter(|x| hayabusa::short(x.0) == name).and_then(|x| x.1.strip_suffix(')')).map(String::from);
        lines::ip(device).or_else(|| self.found.names.list.iter().find_map(|l| end(l)))
            .or_else(|| self.found.names.list.iter().find(|l| hayabusa::short(l) == name).cloned())
    }
}

/// Reads the logs, puts them on one clock and finds the connections in them. `files`: FILE or NAME=FILE. `given`: NAME=ADDRESS.
pub fn open(files: &[String], given: &[String], trust: Option<&str>, opt: &Options, threads: usize) -> Result<Opened, String> {
    if files.is_empty() {
        return Err("give at least one log (--help shows how)".into());
    }
    let mut paths = Vec::<(String, &str)>::new();
    for item in files {
        let (name, path) = match item.split_once('=') {
            Some((n, p)) if !Path::new(item).exists() => (n.to_string(), p),
            _ => (Path::new(item).file_name().map_or(item.clone(), |f| f.to_string_lossy().into_owned()), item.as_str()),
        };
        if paths.iter().any(|l| l.0 == name) {
            return Err(format!("two logs are called {name}; use NAME=FILE"));
        }
        paths.push((name, path));
    }
    let mut out = String::new();
    let (mut logs, mut named, mut from, mut homes): (Vec<Log>, Named, Vec<String>, Vec<(String, String)>) = Default::default();
    let mut merged = HashMap::new();
    let read = parallel(&paths, 4, |(name, path)| Ok::<_, std::io::Error>((read::read(path, name, opt, threads)?, tables(path)?)));
    for ((name, path), got) in paths.iter().zip(read) {
        let (log, table) = got.map_err(|e| format!("cannot read {path}: {e}"))?;
        let none = if log.skipped > 0 { format!(" ({} without a readable time)", log.skipped) } else { String::new() };
        let _ = write!(out, "{name}: {} lines{none}", log.events.len());
        if let Some(rows) = hayabusa::rows(&log, &table) {
            let split = hayabusa::split(log, &rows);
            let _ = writeln!(out, ", a Hayabusa timeline of {} computer{}{}", split.logs.len(), if split.logs.len() == 1 { "" } else { "s" },
                if !split.merged.is_empty() { format!("; {} alerts were about an event that already had one", split.merged.len()) } else { String::new() });
            homes.extend(split.homes);
            merged.insert(name.clone(), split.merged);
            for (mut l, t) in split.logs {
                if logs.iter().any(|o| o.name == l.name) || paths.iter().any(|p| p.0 == l.name) {
                    l.name = format!("{name}/{}", l.name);
                }
                logs.push(l);
                named.push(t);
                from.push(name.clone());
            }
            continue;
        }
        out.push('\n');
        if !log.events.is_empty() {
            logs.push(log);
            named.push(table);
            from.push(name.clone());
        }
    }
    let mut own: Vec<Option<String>> = vec![None; logs.len()];
    // Windows computers have names; other logs know them by their address
    let known = hayabusa::addresses(&homes);
    let windows: Vec<bool> = (0..logs.len()).map(|n| named[n].values().next().is_some_and(|r| r.first().is_some_and(|x| x.0 == "RuleTitle"))).collect();
    let bare = |l: &str| l.rsplit_once('/').map_or(l, |x| x.1).to_string();
    for n in (0..logs.len()).filter(|&n| windows[n]) {
        let me = bare(&logs[n].name);
        own[n] = Some(known.get(&me).cloned().unwrap_or(me));
        for row in named[n].values_mut() {
            let at = |k: &str| row.iter().find(|x| x.0 == k).map(|x| x.1.clone());
            if let (None, Some(c)) = (at("src_ip"), at("SrcComp").or_else(|| at("WorkstationName"))) {
                let c = hayabusa::short(&c);
                row.push(("src_device".into(), known.get(&c).cloned().unwrap_or(c)));
            }
        }
    }
    for g in given {
        let bad = || format!("--is needs NAME=ADDRESS with the name of one of the logs, not {g}");
        let (n, ip) = g.split_once('=').filter(|x| !x.1.is_empty()).ok_or_else(bad)?;
        match logs.iter().position(|l| l.name == n) {
            Some(n) => own[n] = Some(ip.to_string()),
            None if paths.iter().any(|p| p.0 == n) => {}
            None => return Err(bad()),
        }
    }
    let trusted = match trust {
        Some(t) => Some(logs.iter().position(|l| l.name == t).ok_or(format!("no log called '{t}'"))?),
        None => None,
    };
    let clocks = (logs.len() > 1).then(|| Clocks::new(&logs, trusted, DELAY, threads));
    let numbers: Vec<usize> = (0..logs.len()).collect();
    let placed: Placed = parallel(&numbers, threads, |&n| logs[n].events.iter().map(|e| match &clocks {
        None => Some((e.t, 0.0)),
        Some(c) => c.corrected(n, e.t).map(|p| (p.0, p.1 + c.lateness(n, e))).or(windows[n].then_some((e.t, WINDOWS))),
    }).collect());
    let labels: Vec<(String, String)> = known.into_iter().map(|(n, ip)| (ip, n)).collect();
    let found = links::collect(&logs, &placed, &named, &own, &labels, threads);
    if let Some(c) = &clocks {
        let _ = writeln!(out, "\nClocks");
        let mut alone = Vec::new();
        for (n, log) in logs.iter().enumerate() {
            let t = log.events[log.events.len() / 2].t;
            let p = c.corrected(n, t);
            if p.is_none() && windows[n] {
                alone.push(log.name.as_str());
                continue;
            }
            let off = p.map_or(0.0, |p| t - p.0);
            let _ = writeln!(out, "  {}: {}", log.name, match p {
                None => "could not be compared with the others, so its lines are not used".into(),
                _ if n == c.reference => "used as the common clock".into(),
                Some(p) if off.abs() <= p.1.max(1.0) => "fits the common clock".into(),
                _ => format!("{} {}, corrected", amount(off), if off > 0.0 { "ahead" } else { "behind" }),
            });
        }
        if !alone.is_empty() {
            let _ = writeln!(out, "  {}: nothing to compare with; taken as right to within 5 min, the most Windows logins allow", alone.join(", "));
        }
    }
    for &(n, ip) in &found.guessed {
        let _ = writeln!(out, "  {} was written by {}, judging by the connections it shares with other logs", logs[n].name, found.names.name(ip));
    }
    for &(n, k) in &found.homeless {
        let _ = writeln!(out, "  {0}: {k} lines do not say which device wrote them. Tell me with --is {0}=ADDRESS", logs[n].name);
    }
    if found.unplaced > 0 {
        let _ = writeln!(out, "  {} connections are at a moment whose clock could not be checked, so they are not used", found.unplaced);
    }
    let _ = writeln!(out, "  {} connections found", found.links.len());
    let names = paths.into_iter().map(|p| p.0).collect();
    let unseen = clocks.map_or(Vec::new(), |c| c.unseen);
    Ok(Opened { text: out, logs, named, placed, found, names, files: from, merged, unseen })
}
