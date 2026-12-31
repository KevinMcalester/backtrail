//! Walks back from a problem: what reached this device before it, and is that more than coincidence?
use crate::trail::links::{Found, Link, Names, Placed, Seen};
use std::collections::{BTreeSet, HashMap, HashSet};
use crate::clocks::read::{Event, Log};

const BURST: f64 = 600.0; // seconds: repeats closer together than this count as one happening
const LIKELY: f64 = 0.05; // chance that something this rare came this soon before by accident
const RIVAL: f64 = 5.0; // the best candidate must be this many times less of a coincidence than the next
const SENT: f64 = 1.25; // two ways in are tried; a connection the device opened itself is less often the cause
const ASKED: f64 = 5.0;
const ACCOUNT: f64 = 2.0; // an account that matches is one more thing that could have matched
const SESSION: f64 = 0.001; // the log itself ties the two together; only a number used twice could mislead
const BEFORE: f64 = 600.0; // seconds: a program that names the next device may have started this long before it connected
const OTHER: f64 = 2.0; // once a kind of message is being followed, another kind is one more way in to try
const PAST: i32 = 3; // how many steps to look past a candidate
const RUN: f64 = 3600.0; // a device's first message of a run may be this far before the next
const HOPS: usize = 12;

/// Something on a device whose cause we look for.
#[derive(Clone)]
pub struct Moment {
    pub device: u32,
    pub t: f64,
    pub err: f64,
    pub lines: Seen,
    pub link: Option<u32>,
}

#[derive(Clone)]
pub struct Candidate {
    pub link: u32,
    pub other: u32,
    pub pulled: bool,           // the device asked for it, instead of being sent it
    pub chance: f64,
    pub before: f64,            // seconds before the effect
    pub sure: bool,             // the order is certain, even allowing for the clocks
    pub usual: usize,           // separate happenings of this kind in the logs, this one included
    pub shared: Option<String>, // a rare word in both lines
    pub session: bool, // the sign-in that opened the very session the lines at the moment are about
    pub account: Option<String>, // signed in here from there, and is what the lines at the moment are about
    pub chain: Option<u32>,     // the same kind of message reached the sender from here just before
}

pub struct Step {
    pub moment: Moment,
    pub candidates: Vec<Candidate>,
    pub chosen: Option<Candidate>,
}

#[derive(Clone, Copy, PartialEq)]
pub enum End {
    Unseen,
    Nothing,
    Tie,
    Long,
}

impl End {
    pub fn name(self) -> &'static str {
        match self {
            End::Unseen => "unseen",
            End::Nothing => "nothing",
            End::Tie => "tie",
            End::Long => "long",
        }
    }
}

type Kind = (u32, bool, Option<u16>);

/// How many separate times each kind of connection happened on a device. And for sent and asked for: those counts sorted,
/// each with how many seconds these happenings lasted.
#[derive(Default)]
struct Bursts {
    count: HashMap<Kind, usize>,
    each: HashMap<Kind, usize>, // every single connection
    sizes: [Vec<(usize, f64)>; 2],
}

fn in_order(all: impl Iterator<Item = (bool, usize, f64)>) -> [Vec<(usize, f64)>; 2] {
    let mut out = <[Vec<(usize, f64)>; 2]>::default();
    all.for_each(|(pulled, n, s)| out[usize::from(pulled)].push((n, s)));
    out.iter_mut().for_each(|s| s.sort_unstable_by(|x, y| x.0.cmp(&y.0).then(x.1.total_cmp(&y.1))));
    out
}

/// For every count, how many happenings of kinds at least this rare there were, and their seconds: one that goes on for hours is always near.
fn sums(sizes: &[Vec<(usize, f64)>; 2]) -> [Vec<(f64, f64)>; 2] {
    [0, 1].map(|w| sizes[w].iter().scan((0.0, 0.0), |s, x| {
        *s = (s.0 + x.0 as f64, s.1 + x.1);
        Some(*s)
    }).collect())
}

pub struct Tracer<'a> {
    pub logs: &'a [Log],
    pub placed: &'a Placed,
    pub links: Vec<Link>,
    pub names: Names,
    ends: Vec<(u32, u32)>,                 // the two devices of every link
    at: Vec<Vec<(u32, bool)>>,             // device -> its links, and whether it opened them
    accounts: HashMap<(usize, u32), String>,
    sessions: super::sessions::Sessions,
    writer: HashMap<u32, usize>,           // device -> its own log
    span: f64,
    bursts: Vec<Bursts>,
    once: Vec<(Option<u16>, u32, u32)>,    // connections of a kind seen once by the receiver
}

/// Sum of all counts that are not larger than n.
fn as_rare(sizes: &[usize], n: usize) -> f64 {
    sizes[..sizes.partition_point(|&k| k <= n)].iter().sum::<usize>() as f64
}

/// The line without anything that has a digit in it, so repeated kinds of lines look alike.
fn shape(raw: &[u8]) -> String {
    let t = String::from_utf8_lossy(raw);
    let mut out = String::new();
    let mut word = String::new();
    for c in t.chars().chain(['\n']) {
        if c.is_whitespace() {
            out += if word.contains(|c: char| c.is_ascii_digit()) { "#" } else { &word };
            word.clear();
            out.push(c);
        } else {
            word.push(c);
        }
    }
    out
}

impl<'a> Tracer<'a> {
    pub fn new(found: Found, logs: &'a [Log], placed: &'a Placed) -> Self {
        let Found { links, mut names, own, accounts, sessions, .. } = found;
        let ends: Vec<(u32, u32)> = links.iter().map(|x| (names.who(x.src, x.t), names.who(x.dst, x.t))).collect();
        let (start, end) = (links.first().map_or(0.0, |x| x.t), links.last().map_or(0.0, |x| x.t));
        let writer = own.iter().enumerate().filter_map(|(n, ip)| ip.map(|ip| (names.who(ip, end), n))).collect();
        let mut at = vec![Vec::new(); names.list.len()];
        for (i, _) in links.iter().enumerate().filter(|x| !x.1.stopped) {
            at[ends[i].1 as usize].push((i as u32, false));
            at[ends[i].0 as usize].push((i as u32, true));
        }
        let mut t = Tracer { logs, placed, links, names, ends, at, accounts, sessions, writer, span: (end - start).max(1.0), bursts: Vec::new(), once: Vec::new() };
        t.bursts = (0..t.at.len()).map(|d| t.count(d as u32)).collect();
        for d in 0..t.at.len() {
            for &(i, pulled) in &t.at[d] {
                let (a, b) = t.ends[i as usize];
                if !pulled && t.bursts[d].count[&(a, false, t.links[i as usize].dport)] == 1 {
                    t.once.push((t.links[i as usize].dport, a, b));
                }
            }
        }
        t
    }

    fn other(&self, i: u32, pulled: bool) -> u32 {
        let (a, b) = self.ends[i as usize];
        if pulled { b } else { a }
    }

    fn count(&self, d: u32) -> Bursts {
        let (mut last, mut lasted, mut b) = (HashMap::<Kind, f64>::new(), HashMap::<Kind, f64>::new(), Bursts::default());
        for &(i, pulled) in &self.at[d as usize] {
            let x = &self.links[i as usize];
            let k = (self.other(i, pulled), pulled, x.dport);
            *b.each.entry(k).or_default() += 1;
            match last.insert(k, x.t) {
                Some(t) if x.t - t <= BURST => *lasted.entry(k).or_default() += x.t - t,
                _ => *b.count.entry(k).or_default() += 1,
            }
        }
        b.sizes = in_order(b.count.iter().map(|(k, n)| (k.1, *n, lasted.get(k).copied().unwrap_or(0.0))));
        b
    }

    pub fn event(&self, at: (usize, u32)) -> &Event {
        &self.logs[at.0].events[at.1 as usize]
    }

    /// 1: a before b, -1: a after b, 0: cannot tell. A log that saw both settles it: one clock.
    fn order(&self, a: (f64, f64, &Seen), b: (f64, f64, &Seen)) -> i32 {
        let (mut before, mut after) = (false, false);
        for &x in a.2 {
            for &y in b.2.iter().filter(|y| y.0 == x.0) {
                let (s, t) = (self.event(x).t, self.event(y).t);
                before |= t > s;
                after |= t < s;
            }
        }
        if before != after {
            return if before { 1 } else { -1 };
        }
        let gap = b.0 - a.0;
        if gap.abs() <= a.1 + b.1 { 0 } else if gap > 0.0 { 1 } else { -1 }
    }

    /// Of all one-off connections away from the trail, how many use this port?
    fn share(&self, port: Option<u16>, trail: &[u32]) -> f64 {
        let rest = self.once.iter().filter(|x| !trail.contains(&x.1) && !trail.contains(&x.2));
        let (mut same, mut all) = (0, 0);
        for x in rest {
            all += 1;
            same += usize::from(x.0 == port);
        }
        (1 + same) as f64 / (1 + all) as f64
    }

    fn candidates(&self, m: &Moment, skip: &[u32], ports: &[(Option<u16>, bool)]) -> Vec<Candidate> {
        let here = &self.at[m.device as usize];
        let b = &self.bursts[m.device as usize];
        let mut tell: HashMap<u64, String> = HashMap::new();
        for &l in &m.lines {
            let e = self.event(l);
            for w in e.words {
                let t = w.text(e);
                if t.bytes().any(|c| c.is_ascii_alphabetic()) && !w.names_detail(e) && !matches!(t.as_str(), "true" | "false" | "tcp" | "udp") {
                    tell.insert(w.hash, t);
                }
            }
        }
        let common = |x: &Link| -> HashSet<u64> {
            if tell.is_empty() {
                return HashSet::new();
            }
            x.seen.iter().flat_map(|&s| self.event(s).words).map(|w| w.hash).filter(|h| tell.contains_key(h)).collect()
        };
        let mut having: HashMap<u64, usize> = HashMap::new();
        if !tell.is_empty() {
            for &(i, _) in here {
                for h in common(&self.links[i as usize]) {
                    *having.entry(h).or_default() += 1;
                }
            }
        }
        // the account at work here, and how many of the connections to and from here were in its name
        let account = m.lines.iter().find_map(|l| self.accounts.get(l));
        let signed = |x: &Link| account.is_some_and(|a| x.seen.iter().chain(&x.more).any(|s| self.accounts.get(s) == Some(a)));
        let by_account = here.iter().filter(|h| signed(&self.links[h.0 as usize])).count();
        let behind = self.sessions.behind(&m.lines);
        let kinds = sums(&b.sizes);
        let mut shares: HashMap<(Option<u16>, u32), f64> = HashMap::new();
        let mut best: Vec<Candidate> = Vec::new();
        let mut place: HashMap<u32, usize> = HashMap::new();
        for &(i, pulled) in here {
            let (x, other) = (&self.links[i as usize], self.other(i, pulled));
            if Some(i) == m.link || skip.contains(&other) {
                continue;
            }
            let o = self.order((x.t, x.err, &x.seen), (m.t, m.err, &m.lines));
            if o < 0 {
                continue;
            }
            let before = (m.t - x.t).max(0.0);
            // sent out together with the message we came from: the same thing going on to others, not what caused it
            let together = |l: u32| self.ends[l as usize].0 == m.device && self.links[l as usize].dport == x.dport;
            if pulled && (o == 0 || x.t >= m.t) && m.link.is_some_and(together) {
                continue;
            }
            let usual = b.count[&(other, pulled, x.dport)];
            let way = usize::from(pulled);
            let (happened, lasted) = kinds[way][b.sizes[way].partition_point(|k| k.0 <= usual) - 1];
            let mut p = 1.0 - (-(happened * (before + x.err + m.err + 1.0) + lasted) / self.span).exp();
            p *= if pulled { ASKED } else { SENT };
            if ports.contains(&(x.dport, pulled)) {
                // the same kind of message as further along the trail; what else its sender did says nothing about how common it is
                let share = shares.entry((x.dport, other)).or_insert_with(|| self.share(x.dport, &[skip, &[other]].concat()));
                p *= (SENT * *share).min(1.0);
            } else if !ports.is_empty() {
                p *= OTHER;
            }
            let name = account.filter(|_| !pulled && signed(x));
            if name.is_some() {
                p *= (ACCOUNT * by_account as f64 / here.len() as f64).min(1.0);
            }
            let word = common(x).into_iter().filter(|w| name.is_none_or(|a| !tell[w].to_lowercase().contains(a.as_str()))).min_by(|a, b| having[a].cmp(&having[b]).then_with(|| tell[a].cmp(&tell[b])));
            let shared = word.and_then(|w| {
                let share = ((tell.len() * having[&w]) as f64 / here.len() as f64).min(1.0);
                p *= share;
                (share < 0.2).then(|| tell[&w].clone())
            });
            let session = !pulled && x.seen.iter().chain(&x.more).any(|s| behind.contains(s));
            if session {
                p *= SESSION;
            }
            let c = Candidate { link: i, other, pulled, chance: p.min(1.0), before, sure: o > 0, usual, shared, session, account: name.cloned(), chain: None };
            match place.get(&other) {
                None => {
                    place.insert(other, best.len());
                    best.push(c);
                }
                Some(&n) if c.chance < best[n].chance => best[n] = c,
                _ => {}
            }
        }
        best.sort_by(|a, b| a.chance.total_cmp(&b.chance));
        best
    }

    /// The sender may have sent the same unusual thing to others first; its own cause came before all of them.
    fn first_of_run(&self, c: &Candidate) -> Moment {
        let port = self.links[c.link as usize].dport;
        let mut first = c.link;
        if !c.pulled {
            // a program that asks its server every minute is one long happening, but not the start of anything
            let b = &self.bursts[c.other as usize];
            let limits = [&b.count, &b.each].map(|k| k.get(&(self.ends[c.link as usize].1, true, port)).copied().unwrap_or(0));
            let as_odd = |to: u32| b.count[&(to, true, port)] <= limits[0] && b.each[&(to, true, port)] <= limits[1].max(3);
            for &(i, pulled) in self.at[c.other as usize].iter().rev() {
                let (y, t) = (&self.links[i as usize], self.links[first as usize].t);
                if pulled && y.dport == port && y.t < t && as_odd(self.other(i, true)) {
                    if t - y.t > RUN {
                        break;
                    }
                    first = i;
                }
            }
        }
        let x = &self.links[first as usize];
        Moment { device: c.other, t: x.t, err: x.err, lines: x.seen.clone(), link: Some(first) }
    }

    fn seen_receiving(&self, d: u32) -> bool {
        self.writer.contains_key(&d) || self.at[d as usize].iter().any(|x| !x.1)
    }

    /// Logs that know this device but stopped writing shortly before the moment.
    pub fn quiet(&self, m: &Moment) -> Vec<(usize, f64, f64)> {
        let logs: BTreeSet<usize> = self.at[m.device as usize].iter().flat_map(|x| &self.links[x.0 as usize].seen).map(|s| s.0).collect();
        let mut out = Vec::new();
        for n in logs {
            let ts: Vec<f64> = self.placed[n].iter().flatten().map(|p| p.0).collect();
            let mut gaps: Vec<f64> = ts.windows(2).map(|w| w[1] - w[0]).collect();
            if gaps.len() < 20 {
                continue;
            }
            gaps.sort_by(f64::total_cmp);
            let long = BURST.max(20.0 * gaps[gaps.len() / 2]);
            out.extend(ts.windows(2).filter(|w| w[1] - w[0] > long && w[0] < m.t && w[1] > m.t - RUN).map(|w| (n, w[0], w[1])));
        }
        out.sort_by(|a, b| self.logs[a.0].name.cmp(&self.logs[b.0].name).then(a.1.total_cmp(&b.1)));
        out
    }

    /// Unusual lines in the device's own log just before the moment, connections left out.
    pub fn own_words(&self, m: &Moment) -> Vec<(usize, u32)> {
        let Some(&n) = self.writer.get(&m.device) else { return Vec::new() };
        let linked: HashSet<u32> = self.at[m.device as usize].iter().flat_map(|x| &self.links[x.0 as usize].seen).filter(|s| s.0 == n).map(|s| s.1).collect();
        let mut kinds: HashMap<String, usize> = HashMap::new();
        let free: Vec<(u32, String)> = (0..self.logs[n].events.len() as u32).filter(|i| !linked.contains(i)).map(|i| (i, shape(self.event((n, i)).raw))).collect();
        for (_, s) in &free {
            *kinds.entry(s.clone()).or_default() += 1;
        }
        let mut sizes: Vec<usize> = kinds.values().copied().collect();
        sizes.sort_unstable();
        let mut out = Vec::new();
        for (i, s) in &free {
            let Some(p) = self.placed[n][*i as usize] else { continue };
            if m.lines.contains(&(n, *i)) || self.order((p.0, p.1, &vec![(n, *i)]), (m.t, m.err, &m.lines)) < 0 {
                continue;
            }
            let chance = 1.0 - (-as_rare(&sizes, kinds[s]) / self.span * ((m.t - p.0).max(0.0) + p.1 + m.err + 1.0)).exp();
            if chance < LIKELY {
                out.push((chance, *i));
            }
        }
        out.sort_by(|a, b| a.0.total_cmp(&b.0));
        out.into_iter().take(3).map(|x| (n, x.1)).collect()
    }

    /// One rare message proves little. The same kind reaching its sender shortly before that proves much more, and so on.
    fn look_past(&self, cs: &mut [Candidate], passed: &[u32]) {
        for c in cs.iter_mut().take(4) {
            let port = self.links[c.link as usize].dport;
            if c.pulled || port.is_none() {
                continue;
            }
            let (mut trail, mut at, mut q, alone) = (passed.to_vec(), c.clone(), c.chance, c.chance);
            for n in 1..=PAST {
                trail.push(at.other);
                let further = self.candidates(&self.first_of_run(&at), &trail, &[(port, false)]);
                let Some(f) = further.into_iter().find(|f| !f.pulled && self.links[f.link as usize].dport == port) else { break };
                q = (q * f.chance).max(1e-300);
                // chance of a product this small when all of them are coincidence; every step more is another way to look
                let mut term = 1.0;
                let sum: f64 = 1.0 + (1..=n).map(|k| {
                    term *= -q.ln() / k as f64;
                    term
                }).sum::<f64>();
                let all = 2f64.powi(n) * q * sum;
                if all < c.chance {
                    c.chance = all;
                }
                if n == 1 && all < alone {
                    c.chain = Some(f.other);
                }
                at = f;
            }
        }
        cs.sort_by(|a, b| a.chance.total_cmp(&b.chance));
    }

    pub fn back(&self, start: Moment) -> (Vec<Step>, End) {
        let (mut steps, mut passed, mut ports, mut m) = (Vec::<Step>::new(), vec![start.device], Vec::<(Option<u16>, bool)>::new(), start);
        while steps.len() < HOPS {
            let mut cs = self.candidates(&m, &passed, &ports);
            self.look_past(&mut cs, &passed);
            let end = if !self.seen_receiving(m.device) {
                cs.clear();
                Some(End::Unseen)
            } else if cs.first().is_none_or(|c| c.chance > LIKELY) {
                Some(End::Nothing)
            } else if cs.len() > 1 && cs[1].chance < RIVAL * cs[0].chance {
                Some(End::Tie)
            } else {
                None
            };
            cs.truncate(4);
            if let Some(end) = end {
                steps.push(Step { moment: m, candidates: cs, chosen: None });
                return (steps, end);
            }
            let c = cs[0].clone();
            let next = self.first_of_run(&c);
            let port = self.links[c.link as usize].dport;
            if !ports.contains(&(port, c.pulled)) {
                ports.push((port, c.pulled));
            }
            passed.push(next.device);
            steps.push(Step { moment: m, candidates: cs, chosen: Some(c) });
            m = next;
        }
        (steps, End::Long)
    }

    /// What was running on the device of one step: the program that passed it on, and the ones that started that, newest first.
    pub fn programs(&self, steps: &[Step], i: usize) -> Vec<(super::sessions::At, &str)> {
        let me = steps[i].moment.device;
        let Some(&n) = self.writer.get(&me) else { return Vec::new() };
        let own = |all: &mut dyn Iterator<Item = &(usize, u32)>| all.filter(|s| s.0 == n).copied().collect::<Vec<_>>();
        if i == 0 {
            return self.sessions.chain(&own(&mut steps[0].moment.lines.iter()));
        }
        let Some(c) = &steps[i - 1].chosen else { return Vec::new() };
        let x = &self.links[c.link as usize];
        let first = self.sessions.chain(&own(&mut x.seen.iter().chain(&x.more)));
        if !first.is_empty() {
            return first;
        }
        let to = self.names.name(steps[i - 1].moment.device);
        let names: Vec<&str> = to.split([' ', '(', ')']).filter(|p| !p.is_empty()).collect();
        let about = |s: super::sessions::At| s.0 == n && self.placed[s.0][s.1 as usize].is_some_and(|p| p.0 > x.t - BEFORE && p.0 < x.t + x.err + p.1 + 5.0);
        self.sessions.naming(&names, about)
    }

    /// Other devices the same kind of message reached afterwards, from any device on the trail.
    pub fn reached(&self, steps: &[Step]) -> Vec<(u32, u32)> {
        let ports: Vec<Option<u16>> = steps.iter().filter_map(|s| s.chosen.as_ref()).filter(|c| !c.pulled).map(|c| self.links[c.link as usize].dport).collect();
        let mut when: HashMap<u32, f64> = steps.iter().map(|s| (s.moment.device, s.moment.t)).collect();
        let mut todo: Vec<u32> = steps.iter().rev().map(|s| s.moment.device).collect();
        let (mut out, mut n) = (Vec::new(), 0);
        while n < todo.len() {
            let d = todo[n];
            n += 1;
            for &(i, pulled) in &self.at[d as usize] {
                let (x, other) = (&self.links[i as usize], self.other(i, pulled));
                if pulled && ports.contains(&x.dport) && x.t >= when[&d] && !when.contains_key(&other) && self.bursts[d as usize].count[&(other, true, x.dport)] == 1 {
                    when.insert(other, x.t);
                    out.push((other, i));
                    todo.push(other);
                }
            }
        }
        out.sort_by(|a, b| self.links[a.1 as usize].t.total_cmp(&self.links[b.1 as usize].t));
        out
    }

    /// How many connections in these logs are of this kind, bursts counted in full.
    pub fn same(&self, link: u32) -> usize {
        let (ends, port) = (self.ends[link as usize], self.links[link as usize].dport);
        self.ends.iter().zip(&self.links).filter(|x| *x.0 == ends && x.1.dport == port).count()
    }
    pub fn sender(&self, link: u32) -> u32 {
        self.ends[link as usize].0
    }
    pub fn known(&self, d: u32) -> bool {
        self.at.get(d as usize).is_some_and(|x| !x.is_empty())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The devices on the trail back from "v", with only these connections in the logs: from, to, port, time.
    fn trail(all: &[(&str, &str, u16, f64)], t: f64) -> Vec<String> {
        let mut names = Names::default();
        let mut links: Vec<Link> = all.iter().map(|&(a, b, port, t)| Link { src: names.id(a), dst: names.id(b), dport: Some(port), t, err: 1.0, seen: Vec::new(), more: Vec::new(), stopped: false }).collect();
        links.sort_by(|a, b| a.t.total_cmp(&b.t));
        let device = names.id("v");
        let placed = Placed::new();
        let tr = Tracer::new(Found { links, names, own: Vec::new(), guessed: Vec::new(), homeless: Vec::new(), unplaced: 0, accounts: HashMap::new(), sessions: Default::default() }, &[], &placed);
        let (steps, _) = tr.back(Moment { device, t, err: 0.0, lines: Vec::new(), link: None });
        steps.iter().map(|s| tr.names.name(s.moment.device).to_string()).collect()
    }

    #[test]
    fn follows_the_same_kind() {
        let ends = [("p", "q", 443, 0.0), ("p", "q", 443, 100_000.0)];
        // b passes it on to v and, in the same second, to x: x is not where b got it from
        let mut all = vec![("a", "b", 22, 50_000.0), ("b", "v", 22, 50_300.0), ("b", "x", 22, 50_300.5)];
        all.extend(ends);
        assert_eq!(trail(&all, 50_600.0), ["v", "b", "a"]);
        // something else that reached the first device well before is not enough to go on, once the trail has a kind of its own
        all.push(("c", "a", 8080, 47_500.0));
        assert_eq!(trail(&all, 50_600.0), ["v", "b", "a"]);
        // without a trail yet, it is
        let mut all = vec![("c", "v", 8080, 47_500.0)];
        all.extend(ends);
        assert_eq!(trail(&all, 50_000.0), ["v", "c"]);
    }
}
