//! What the logs can't show: silent stretches, devices without a log, and lines that should be there but are not.
pub mod cli;
pub mod gap;
pub mod records;

use crate::clocks::witness;
use crate::trail::links::Link;
use crate::trail::{Opened, lines};
use std::collections::{HashMap, HashSet};

const DAY: f64 = 86_400.0;
const LEAST: usize = 30; // a log with fewer lines says nothing about what is usual
const SHORT: f64 = 60.0; // seconds: shorter silences are never worth a mention
const RARE: f64 = 0.01; // how many silences this long to expect by accident
const PROOF: usize = 10; // connections of the device that others saw during its silence: then it was on, and a little less rare will do

#[derive(Clone, Copy, PartialEq)]
pub enum Place {
    Begin,
    Middle,
    End,
}

pub struct Silence {
    pub log: usize,
    pub from: f64,
    pub to: f64,
    pub place: Place,
    pub longest: f64,   // the longest other silence in this log
    pub others: usize,  // lines the other logs wrote meanwhile
    pub active: usize,  // connections of this very device that other logs saw meanwhile
    pub everywhere: bool, // the others went quiet too
}

/// Connections that a device's own log should have written down, but only others did.
pub struct Gone {
    pub log: usize,
    pub by: Vec<usize>,
    pub port: Option<u16>,
    pub count: usize,
    pub from: f64,
    pub to: f64,
    pub usual: f64, // share of such connections it does write down
}

pub struct NoLog {
    pub device: u32,
    pub taken: usize,  // connections to it
    pub opened: usize, // connections from it
    pub peers: usize,
}

pub struct Said {
    pub log: usize,
    pub line: u32,
    pub t: f64,
    pub what: &'static str,
}

/// How many silences of at least `gap` to expect among these, if they are like the rest. `sorted`: longest first, without the ones in question.
fn expected(sorted: &[f64], gap: f64) -> f64 {
    let k = (sorted.len() / 20).clamp(10, 200).min(sorted.len() - 1);
    let base = sorted[k].max(0.5);
    let slope = sorted[..k].iter().map(|g| (g.max(base) / base).ln()).sum::<f64>() / k as f64;
    // a very regular log still gets some leeway
    k as f64 * (gap / base).powf(-1.0 / slope.clamp(0.1, 1e9))
}

fn between(ts: &[f64], a: f64, b: f64) -> usize {
    ts.partition_point(|&t| t < b).saturating_sub(ts.partition_point(|&t| t <= a))
}

/// True if this log is just as quiet at the same time on another day, such as every night.
fn usual(ts: &[f64], a: f64, b: f64) -> bool {
    let (first, last) = (ts[0], ts[ts.len() - 1]);
    let normal = ts.len() as f64 / (last - first) * (b - a);
    (1..=14).flat_map(|d| [d as f64 * DAY, d as f64 * -DAY]).filter(|s| a + s >= first && b + s <= last)
        .any(|s| between(ts, a + s, b + s) as f64 <= 0.1 * normal)
}

pub fn silences(o: &Opened) -> Vec<Silence> {
    let times: Vec<Vec<f64>> = o.placed.iter().zip(&o.logs).map(|(p, l)| {
        let mut t: Vec<f64> = p.iter().zip(&l.events).map(|(p, e)| p.map_or(e.t, |p| p.0)).collect();
        t.sort_by(f64::total_cmp);
        t
    }).collect();
    let placed = |n: usize| o.placed[n].iter().any(Option::is_some);
    let known: Vec<usize> = (0..times.len()).filter(|&n| placed(n) && times[n].len() >= LEAST).collect();
    let start = known.iter().map(|&n| times[n][0]).fold(f64::MAX, f64::min);
    let end = known.iter().map(|&n| times[n][times[n].len() - 1]).fold(f64::MIN, f64::max);
    let mut out = Vec::new();
    for n in (0..times.len()).filter(|&n| times[n].len() >= LEAST) {
        let ts = &times[n];
        let mut gaps: Vec<(f64, f64, f64, Place)> = ts.windows(2).map(|w| (w[1] - w[0], w[0], w[1], Place::Middle)).collect();
        if placed(n) {
            gaps.push((ts[0] - start, start, ts[0], Place::Begin));
            gaps.push((end - ts[ts.len() - 1], ts[ts.len() - 1], end, Place::End));
        }
        gaps.sort_by(|a, b| b.0.total_cmp(&a.0));
        // nights and weekends are normal, and would make a silence by day look normal too
        let nights: Vec<bool> = gaps.iter().enumerate().map(|(i, g)| i < 200 && g.0 > SHORT && g.3 == Place::Middle && usual(ts, g.1, g.2)).collect();
        let mut nights = nights.into_iter();
        gaps.retain(|_| nights.next() == Some(false));
        let sizes: Vec<f64> = gaps.iter().map(|g| g.0).collect();
        let me = o.found.own[n];
        // only the kinds of connections this log usually writes down say anything: many logs leave out what the device itself opens
        let mine: Vec<_> = o.found.links.iter().filter(|l| !l.stopped && me.is_some_and(|me| l.src == me || l.dst == me)).collect();
        let active = |a: f64, b: f64| {
            let mut kinds = HashMap::<(Option<u16>, bool), (usize, usize, usize)>::new(); // written down outside the silence, all outside, inside
            for l in &mine {
                let x = kinds.entry((l.dport, Some(l.src) == me)).or_default();
                if l.t - l.err > a && l.t + l.err < b {
                    x.2 += 1;
                } else {
                    x.0 += usize::from(l.seen.iter().any(|s| s.0 == n));
                    x.1 += 1;
                }
            }
            // a port with little history is judged by all connections in that direction
            let side = |out: bool| kinds.iter().filter(|k| k.0.1 == out).fold((0, 0), |s, k| (s.0 + k.1.0, s.1 + k.1.1));
            let sides = [side(false), side(true)];
            kinds.iter().filter(|(k, x)| {
                let (wrote, all) = if x.1 >= 5 { (x.0, x.1) } else { sides[usize::from(k.1)] };
                wrote > 0 && 2 * wrote >= all
            }).map(|x| x.1.2).sum::<usize>()
        };
        // every silence is judged by the ones shorter than it, so that two long ones do not excuse each other
        let odd = (0..sizes.len().saturating_sub(LEAST / 2).min(8)).rev()
            .find(|&i| sizes[i] > SHORT && sizes[i] > 1.5 * sizes[i + 1] && match expected(&sizes[i + 1..], sizes[i]) {
                e if e < RARE && sizes[i] > 3.0 * sizes[i + 1] => true,
                e => e < 1.0 && active(gaps[i].1, gaps[i].2) >= PROOF,
            }).map_or(0, |i| i + 1);
        for &(_, a, b, place) in &gaps[..odd] {
            let others: Vec<&Vec<f64>> = known.iter().filter(|&&m| m != n).map(|&m| &times[m]).collect();
            let quiet = others.iter().filter(|t| (between(t, a, b) as f64) < 0.1 * t.len() as f64 / (end - start).max(1.0) * (b - a)).count();
            out.push(Silence { log: n, from: a, to: b, place, longest: sizes.get(odd).copied().unwrap_or(0.0), others: others.iter().map(|t| between(t, a, b)).sum(), active: active(a, b),
                everywhere: !others.is_empty() && quiet == others.len() });
        }
    }
    out.sort_by(|a, b| a.everywhere.cmp(&b.everywhere).then(b.active.cmp(&a.active)).then((b.to - b.from).total_cmp(&(a.to - a.from))));
    out
}

/// Every port that a log names, with the time and who used it.
fn ports_in(o: &Opened, n: usize) -> HashMap<u16, Vec<(f64, Option<String>)>> {
    let mut all = HashMap::<_, Vec<_>>::new();
    for (e, p) in o.logs[n].events.iter().zip(&o.placed[n]) {
        if let (Some(p), Some((Some(port), src))) = (p, lines::read(e.raw, o.named[n].get(&e.line).map(Vec::as_slice)).map(|s| (s.sport, s.src))) {
            all.entry(port).or_default().push((p.0, src));
        }
    }
    all
}

/// True if the log has a connection from the same port at about the same time. In a flood ports come back within seconds, and
/// then nobody can tell which of two connections it wrote down.
fn unclear(o: &Opened, l: &Link, ports: &HashMap<u16, Vec<(f64, Option<String>)>>) -> bool {
    l.seen.iter().any(|&(m, at)| {
        let e = &o.logs[m].events[at as usize];
        let Some(s) = lines::read(e.raw, o.named[m].get(&e.line).map(Vec::as_slice)) else { return false };
        s.sport.and_then(|p| ports.get(&p)).into_iter().flatten()
            .any(|(t, src)| (t - l.t).abs() <= SHORT + l.err && (src.is_none() || s.src.is_none() || *src == s.src))
    })
}

pub fn gone(o: &Opened, silences: &[Silence]) -> Vec<Gone> {
    let mut out = Vec::new();
    for (n, me) in o.found.own.iter().enumerate().filter_map(|(n, m)| m.map(|m| (n, m))) {
        // lines whose clock could not be checked are there, they just can't be matched
        let mut loose: Vec<f64> = o.placed[n].iter().zip(&o.logs[n].events).filter(|x| x.0.is_none()).map(|x| x.1.t).collect();
        loose.sort_by(f64::total_cmp);
        let mut known = None;
        let mut ports = HashMap::<(Option<u16>, bool), Vec<usize>>::new();
        for (i, l) in o.found.links.iter().enumerate().filter(|x| !x.1.stopped && (x.1.src == me || x.1.dst == me) && between(&loose, x.1.t - SHORT, x.1.t + SHORT) == 0) {
            ports.entry((l.dport, l.src == me)).or_default().push(i);
        }
        let mut ports: Vec<_> = ports.into_iter().collect();
        ports.sort_unstable();
        for ((port, _), at) in ports {
            let seen: Vec<bool> = at.iter().map(|&i| o.found.links[i].seen.iter().any(|s| s.0 == n)).collect();
            let all: Vec<u32> = (0..at.len() as u32).collect();
            for row in witness::rows(&all, &seen) {
                let links: Vec<_> = row.iter().map(|&i| &o.found.links[at[i as usize]]).collect();
                let (from, to) = (links[0].t, links[links.len() - 1].t);
                // a silence says this already
                if silences.iter().any(|s| s.log == n && s.from - 60.0 <= from && to <= s.to + 60.0) {
                    continue;
                }
                let known = known.get_or_insert_with(|| ports_in(o, n));
                if 2 * links.iter().filter(|l| unclear(o, l, known)).count() >= links.len() {
                    continue;
                }
                let by: std::collections::BTreeSet<usize> = links.iter().flat_map(|l| l.seen.iter().map(|s| s.0)).collect();
                out.push(Gone { log: n, by: by.into_iter().collect(), port, count: row.len(), from, to, usual: seen.iter().filter(|&&s| s).count() as f64 / (seen.len() - row.len()) as f64 });
            }
        }
    }
    out.sort_by(|a, b| b.count.cmp(&a.count));
    out
}

/// Addresses inside a network, and devices known by name. The outside world can't be expected to hand in its logs.
pub fn inside(name: &str) -> bool {
    match name.split('%').next().unwrap_or(name).parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(a)) => a.is_private() && !name.ends_with(".255"),
        Ok(std::net::IpAddr::V6(a)) => matches!(a.segments()[0] & 0xfe00, 0xfc00) || a.segments()[0] & 0xffc0 == 0xfe80,
        Err(_) => !name.starts_with("(") && !name.starts_with("unknown holder"),
    }
}

/// Every hole in the logs, with its beginning and end.
pub fn times(o: &Opened) -> Vec<(f64, f64, String)> {
    let quiet = silences(o);
    let mut out: Vec<(f64, f64, String)> = admitted(o).iter().map(|s| (s.t, s.t, cli::said(o, s))).collect();
    out.extend(quiet.iter().map(|s| (s.from, s.to, std::iter::once(cli::tell(o, s)).chain(gap::look(o, s)).collect::<Vec<_>>().join("; "))));
    out.extend(records::skips(o).iter().map(|s| (s.from, s.to, cli::skipped(o, s))));
    out.extend(gone(o, &quiet).iter().map(|g| (g.from, g.to, cli::lacks(o, g))));
    out
}

pub fn without_log(o: &Opened) -> Vec<NoLog> {
    let own: HashSet<u32> = o.found.own.iter().flatten().copied().collect();
    let mut all = HashMap::<u32, (usize, usize, HashSet<u32>)>::new();
    for l in &o.found.links {
        for (me, other, to) in [(l.dst, l.src, true), (l.src, l.dst, false)] {
            if !own.contains(&me) && inside(o.found.names.name(me)) {
                let x = all.entry(me).or_default();
                if to { x.0 += 1 } else { x.1 += 1 }
                x.2.insert(other);
            }
        }
    }
    let mut out: Vec<NoLog> = all.into_iter().map(|(device, (taken, opened, p))| NoLog { device, taken, opened, peers: p.len() }).collect();
    out.sort_by(|a, b| b.peers.cmp(&a.peers).then((b.taken + b.opened).cmp(&(a.taken + a.opened))).then_with(|| o.found.names.name(a.device).cmp(o.found.names.name(b.device))));
    out
}

/// Lines in which a log says itself that something is gone.
pub fn admitted(o: &Opened) -> Vec<Said> {
    const WORDS: [(&str, &str); 7] = [("log was cleared", "the log was cleared"), ("log cleared", "the log was cleared"), ("messages lost", "lines were lost"),
        ("lost messages", "lines were lost"), ("begin to drop messages", "lines were dropped"), ("messages suppressed", "lines were left out"), ("messages due to rate-limiting", "lines were left out")];
    let mut out = Vec::new();
    for (n, log) in o.logs.iter().enumerate() {
        let mut last = HashMap::<&str, u64>::new();
        for (i, e) in log.events.iter().enumerate() {
            let t = o.placed[n][i].map_or(e.t, |p| p.0);
            if let Some(row) = o.named[n].get(&e.line).filter(|r| r.first().is_some_and(|x| x.0 == "RuleTitle")) {
                let get = |k: &str| row.iter().find(|x| x.0 == k).map_or("", |x| x.1.as_str());
                let channel = get("Channel");
                if matches!((channel, get("EventID")), ("Sec" | "Security", "1102") | ("Sys" | "System", "104")) {
                    out.push(Said { log: n, line: e.line, t, what: "the log was cleared" });
                }
                if let Ok(r) = get("RecordID").parse::<u64>() {
                    let old = last.insert(channel, r);
                    // events written at almost the same moment may swap places
                    if old.is_some_and(|o| o > r + 100) {
                        out.push(Said { log: n, line: e.line, t, what: "the record numbers jump back, so the log was replaced or the clock was changed" });
                    }
                }
                continue;
            }
            let low = |w: &[u8], k: &str| w.eq_ignore_ascii_case(k.as_bytes());
            if let Some(x) = WORDS.iter().find(|x| e.raw.len() >= x.0.len() && e.raw.windows(x.0.len()).any(|w| low(w, x.0))) {
                out.push(Said { log: n, line: e.line, t, what: x.1 });
            }
        }
    }
    out
}
