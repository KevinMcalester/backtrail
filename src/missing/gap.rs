//! What went on while a log was silent, and what was different when it came back.
use super::{Place, Silence};
use crate::changed::cli::{Item, pieces, words};
use crate::changed::news::{self, LIKELY, What};
use crate::clocks::when;
use crate::trail::Opened;
use std::collections::HashSet;

const AFTER: f64 = 600.0; // seconds after the silence in which something new counts
const SHOWN: usize = 3;

fn some(list: Vec<String>, what: &str) -> Vec<String> {
    let more = list.len().saturating_sub(SHOWN);
    list.into_iter().take(SHOWN).chain((more > 0).then(|| format!("and {more} more {what}"))).collect()
}

/// Sentences about one silence. Says nothing where nothing stood out.
pub fn look(o: &Opened, s: &Silence) -> Vec<String> {
    let mut out = Vec::new();
    let name = |d: u32| o.found.names.name(d);
    if let Some(me) = o.found.own[s.log] {
        let mut links: Vec<_> = o.found.links.iter().filter(|l| !l.stopped && (l.src == me || l.dst == me)).collect();
        links.sort_by(|a, b| a.t.total_cmp(&b.t));
        let start = links.first().map_or(s.from, |l| l.t);
        // what it never did before: a new port or direction, or a new device on the other side. Only worth a word if that is rare here:
        // the first half of the time before the silence is all news, so the second half says how often it happens
        let mut fresh = Vec::new();
        for whole in [false, true] {
            let mut known = HashSet::new();
            let (mut usual, mut now) = (0, Vec::new());
            for l in links.iter().take_while(|l| l.t + l.err < s.to) {
                if known.insert((l.src == me, l.dport, whole.then_some(l.src + l.dst))) {
                    if l.t - l.err > s.from {
                        now.push(*l);
                    } else if l.t > (start + s.from) / 2.0 {
                        usual += 1;
                    }
                }
            }
            let before = (s.from - start) / 2.0;
            let expected = (usual as f64 + 0.5) / before.max(1.0) * (s.to - s.from);
            if links.iter().filter(|l| l.t <= s.from).count() >= 20 && (now.len() as f64 > 2.0 * expected || !whole && usual == 0) {
                fresh.extend(now);
            }
        }
        fresh.sort_by(|a, b| a.t.total_cmp(&b.t));
        fresh.dedup_by_key(|l| l.seen[0]);
        let fresh = fresh.into_iter().map(|l| {
            let at = l.seen[0];
            format!("meanwhile, for the first time: {} {} connected to {}{} ({} line {})", when(l.t), name(l.src), name(l.dst), l.dport.map_or(String::new(), |p| format!(" on port {p}")),
                o.logs[at.0].name, o.logs[at.0].events[at.1 as usize].line)
        }).collect();
        out.extend(some(fresh, "such connections"));
    }
    if s.place != Place::Middle {
        return out;
    }
    let log = &o.logs[s.log];
    let mut rows: Vec<(f64, usize)> = o.placed[s.log].iter().enumerate().map(|(i, p)| (p.map_or(log.events[i].t, |p| p.0), i)).collect();
    rows.sort_by(|a, b| a.0.total_cmp(&b.0));
    let cut: Vec<_> = rows.iter().map(|&(t, i)| {
        let (program, p) = pieces(&log.events[i], o.named[s.log].get(&log.events[i].line).map(Vec::as_slice));
        (t, program, p)
    }).collect();
    let learned = [news::learn(&cut)];
    let tell = |at: f64, quiet: bool| {
        let all = news::around(&learned, at, AFTER).remove(0);
        all.iter().filter(|n| n.chance <= LIKELY && matches!(n.what, What::Stopped { .. }) == quiet && (quiet || n.t >= s.to)).map(|new| {
            let item = Item { log: &log.name, event: &log.events[rows[new.line].1], new };
            format!("{}: {} ({} line {})", if quiet { "not there any more afterwards" } else { "new afterwards" }, words(&item, at).1, log.name, item.event.line)
        }).collect::<Vec<_>>()
    };
    out.extend(some(tell(s.to, false), "new things"));
    out.extend(some(tell(s.from, true), "things that stopped"));
    out
}
