//! Finds what is new in a stream of log lines: a kind of line never written before, a new value in a known kind of line,
//! or a regular kind of line that stopped.
use std::collections::HashMap;

const ALIKE: f64 = 0.6; // share of words two lines must have in common, in the same places, to be one kind
const MANY: usize = 4000; // a place with more different values than this says nothing when it changes again
pub const LIKELY: f64 = 0.05;
const WEAK: f64 = 0.5; // still mentioned, apart from the rest
const QUIET: f64 = 0.001; // chance that a regular line stays away this long by accident

/// A line cut into pieces: words that make up its kind, and values.
#[derive(Clone, Debug, PartialEq)]
pub enum Piece {
    Word(String),
    Value(String, String), // its name ("user" in user=ana; may be empty), and what it says
}

struct Slot {
    name: String,
    word: Option<String>, // still the same word in every line of this kind
    first: HashMap<String, usize>, // value -> the line that said it first
    full: bool,
    changes: Vec<f64>, // when a new value turned up
}

struct Kind {
    slots: Vec<Slot>,
    times: Vec<f64>,
    last: usize, // the newest line of this kind
}

pub struct New {
    pub line: usize, // place in the stream
    pub t: f64,
    pub chance: f64,
    pub what: What,
}

pub enum What {
    Program(String),
    Kind,
    Value { name: String, value: String, before: Vec<String>, lines: usize },
    Stopped { lines: usize, every: f64 },
}

fn months(w: &str) -> bool {
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"].contains(&w)
}

fn value(name: &str, v: &str) -> Piece {
    let v = v.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | '(' | ')' | '[' | ']' | '<' | '>'));
    // an address keeps its meaning without the port behind it
    let v = match v.rsplit_once(':') {
        Some((a, p)) if a.contains('.') && !a.contains(':') && a.bytes().all(|c| c.is_ascii_digit() || c == b'.') && p.bytes().all(|c| c.is_ascii_digit()) => a,
        _ => v,
    };
    Piece::Value(name.to_string(), v.to_string())
}

/// `text`: the line without its time.
pub fn cut(text: &str, named: Option<&[(String, String)]>) -> Vec<Piece> {
    if let Some(n) = named {
        return n.iter().filter(|x| !time_name(&x.0)).map(|(k, v)| value(k, v)).collect();
    }
    let mut out = Vec::new();
    // "Jun  1 09:30:00" at the start is the time
    let dated = text.split_whitespace().next().is_some_and(months);
    for w in text.split_whitespace().skip(if dated { 3 } else { 0 }) {
        if let Some((k, v)) = w.split_once('=') {
            if !k.is_empty() && k.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.')) {
                out.push(value(k, v));
                continue;
            }
        }
        // "sshd[812]:" is sshd, whichever process it was
        let bare = w.split_once('[').filter(|x| !x.0.is_empty() && x.1.trim_end_matches(':').strip_suffix(']').is_some_and(|n| n.bytes().all(|c| c.is_ascii_digit()))).map(|x| x.0);
        let w = bare.unwrap_or(w);
        if w.bytes().any(|c| c.is_ascii_digit()) { out.push(value("", w)) } else { out.push(Piece::Word(w.trim_end_matches([',', ';', ':', '.']).to_string())) }
    }
    out
}

/// The program a line says it is from: "sshd" in "myhost sshd[812]: Accepted ...".
pub fn program(text: &str) -> Option<String> {
    let dated = text.split_whitespace().next().is_some_and(months);
    text.split_whitespace().skip(if dated { 3 } else { 0 }).take(3).find_map(|w| {
        let w = w.strip_suffix(':')?;
        let w = w.split_once('[').map_or(w, |x| x.0);
        (w.starts_with(|c: char| c.is_ascii_alphabetic() || c == '/') && !w.contains(['=', ':'])).then(|| w.to_string())
    })
}

fn time_name(k: &str) -> bool {
    let k = k.to_ascii_lowercase();
    ["timestamp", "@timestamp", "time", "ts", "datetime", "date", "timecreated", "eventtime"].contains(&k.as_str())
}

impl Slot {
    fn of(p: &Piece, line: usize) -> Self {
        let (name, word, v) = match p {
            Piece::Word(w) => (String::new(), Some(w.clone()), w),
            Piece::Value(n, v) => (n.clone(), None, v),
        };
        Slot { name, word, first: HashMap::from([(v.clone(), line)]), full: false, changes: Vec::new() }
    }
    fn fits(&self, p: &Piece) -> Option<bool> {
        match p {
            Piece::Word(w) if self.name.is_empty() => Some(self.word.as_ref() == Some(w)),
            Piece::Value(n, _) if *n == self.name => Some(self.word.is_none()),
            Piece::Value(n, _) if n.is_empty() => Some(false),
            _ => None,
        }
    }
}

impl Kind {
    /// How much a line looks like this kind, or nothing if it cannot be this kind.
    fn like(&self, pieces: &[Piece]) -> Option<f64> {
        let (mut same, mut words) = (0, 0);
        for (s, p) in self.slots.iter().zip(pieces) {
            let hit = s.fits(p)?;
            same += usize::from(hit);
            words += usize::from(hit && s.word.is_some());
        }
        let share = same as f64 / pieces.len().max(1) as f64;
        // lines made of words must share at least one; lines made of names and values already share the names
        (share >= ALIKE && (words > 0 || self.slots.iter().all(|s| !s.name.is_empty()))).then_some(share)
    }
}

struct Stream {
    kinds: Vec<Kind>,
    kind_changes: Vec<f64>,
    programs: HashMap<String, usize>,
    program_changes: Vec<f64>,
    start: f64,
    end: f64,
}

const LOOK: usize = 300; // kinds of line to compare a line with, the latest first

struct Raw {
    line: usize,
    t: f64,
    kind: usize,
    slot: Option<usize>,
    program: Option<String>, // set if this line was the first from it
}

/// Everything that turned up for the first time in one log, with the log it belongs to.
pub struct Firsts {
    stream: Stream,
    raw: Vec<Raw>,
}

impl Firsts {
    /// First and last time, or nothing if there were no lines.
    pub fn span(&self) -> Option<(f64, f64)> {
        (!self.stream.kinds.is_empty()).then_some((self.stream.start, self.stream.end))
    }
}

/// Lines in order of time: when, the program, and the pieces.
pub fn learn(lines: &[(f64, Option<String>, Vec<Piece>)]) -> Firsts {
    let mut s = Stream { kinds: Vec::new(), kind_changes: Vec::new(), programs: HashMap::new(), program_changes: Vec::new(), start: lines.first().map_or(0.0, |l| l.0), end: lines.last().map_or(0.0, |l| l.0) };
    let mut raw = Vec::new();
    let mut drawers: HashMap<(usize, String), Vec<usize>> = HashMap::new();
    for (n, (t, program, pieces)) in lines.iter().enumerate() {
        let first = program.clone().filter(|p| !s.programs.contains_key(p));
        if let Some(p) = &first {
            s.programs.insert(p.clone(), n);
            s.program_changes.push(*t);
        }
        let head = pieces.iter().find_map(|p| match p {
            Piece::Word(w) => Some(w.clone()),
            Piece::Value(n, _) if !n.is_empty() => Some(format!("{n}=")),
            _ => None,
        }).unwrap_or_default();
        let drawer = drawers.entry((pieces.len(), head)).or_default();
        let mut best: Option<(f64, usize)> = None;
        for &k in drawer.iter().rev().take(LOOK) {
            if let Some(l) = s.kinds[k].like(pieces) {
                if best.is_none_or(|b| l > b.0) {
                    best = Some((l, k));
                }
            }
        }
        let Some((_, k)) = best else {
            drawer.push(s.kinds.len());
            raw.push(Raw { line: n, t: *t, kind: s.kinds.len(), slot: None, program: first });
            s.kind_changes.push(*t);
            s.kinds.push(Kind { slots: pieces.iter().map(|p| Slot::of(p, n)).collect(), times: vec![*t], last: n });
            continue;
        };
        let kind = &mut s.kinds[k];
        kind.times.push(*t);
        kind.last = n;
        for (i, (slot, p)) in kind.slots.iter_mut().zip(pieces).enumerate() {
            let (Piece::Word(v) | Piece::Value(_, v)) = p;
            if slot.full || slot.first.contains_key(v) {
                continue;
            }
            if slot.first.len() >= MANY {
                slot.full = true;
                slot.first.clear();
                continue;
            }
            slot.word = None;
            slot.first.insert(v.clone(), n);
            slot.changes.push(*t);
            raw.push(Raw { line: n, t: *t, kind: k, slot: Some(i), program: None });
        }
    }
    Firsts { stream: s, raw }
}

/// What was new around `at`, within `window` seconds on both sides. The chance is that of something this rare turning up
/// this close to the problem by accident, measured on the time before it.
pub fn around(all: &[Firsts], at: f64, window: f64) -> Vec<Vec<New>> {
    // the first part of a log is all news, so habits are measured on the rest
    let base = |s: &Stream| {
        let to = at - window;
        (s.start + (to - s.start) * 0.3, to)
    };
    let news = |c: &[f64], (from, to): (f64, f64)| c.iter().filter(|&&t| t > from && t <= to).count();
    let mut rates = Vec::new(); // of every place where something can be new: how often it was, and for how long we looked
    for f in all {
        let b = base(&f.stream);
        if b.1 > b.0 {
            rates.push((news(&f.stream.kind_changes, b), b.1 - b.0));
            rates.push((news(&f.stream.program_changes, b), b.1 - b.0));
            for k in &f.stream.kinds {
                rates.extend(k.slots.iter().filter(|s| !s.full).map(|s| (news(&s.changes, b), b.1 - b.0)));
            }
        }
    }
    rates.sort_by_key(|r| r.0);
    let mut sums = Vec::with_capacity(rates.len()); // news a second, from all places that are at least this quiet
    let mut sum = 0.0;
    for r in &rates {
        sum += r.0 as f64 / r.1;
        sums.push(sum);
    }
    let chance = |count: usize, long: f64, gap: f64| {
        let n = rates.partition_point(|r| r.0 <= count);
        1.0 - (-(if n == 0 { 0.0 } else { sums[n - 1] } + 1.0 / long) * (gap + 1.0)).exp()
    };
    all.iter().map(|f| {
        let (s, b) = (&f.stream, base(&f.stream));
        let mut out: Vec<New> = Vec::new();
        if b.1 <= b.0 {
            return out;
        }
        for r in f.raw.iter().filter(|r| (r.t - at).abs() <= window) {
            let k = &s.kinds[r.kind];
            let count = match (r.slot, &r.program) {
                (Some(i), _) => news(&k.slots[i].changes, b),
                (None, Some(_)) => news(&s.program_changes, b),
                _ => news(&s.kind_changes, b),
            };
            let p = chance(count, b.1 - b.0, (r.t - at).abs());
            let what = match r.slot {
                None => r.program.clone().map_or(What::Kind, What::Program),
                Some(i) => {
                    let before = k.times.partition_point(|&t| t < r.t);
                    if before < 3 {
                        continue; // too little seen of this kind of line to call a value new
                    }
                    // a place that says something new in many of its lines, such as a number that counts up
                    if count as f64 > 0.2 * news(&k.times, b).max(1) as f64 {
                        continue;
                    }
                    let slot = &k.slots[i];
                    let mut old: Vec<(&String, usize)> = slot.first.iter().map(|(v, &n)| (v, n)).filter(|x| x.1 < r.line).collect();
                    old.sort_by_key(|x| x.1);
                    if 2 * old.len() > before + 1 {
                        continue; // it says something else most of the time
                    }
                    let value = slot.first.iter().find(|x| *x.1 == r.line).map_or(String::new(), |x| x.0.clone());
                    What::Value { name: slot.name.clone(), value, before: old.into_iter().take(4).map(|x| x.0.clone()).collect(), lines: before }
                }
            };
            if p <= WEAK {
                match out.iter_mut().find(|o| o.line == r.line) {
                    Some(o) if o.chance <= p => {}
                    Some(o) => (o.chance, o.what) = (p, what),
                    None => out.push(New { line: r.line, t: r.t, chance: p, what }),
                }
            }
        }
        let regular: Vec<&Kind> = s.kinds.iter().filter(|k| news(&k.times, b) >= 10).collect();
        for k in &regular {
            let last = k.times[k.times.len() - 1];
            let mut gaps: Vec<f64> = k.times.windows(2).map(|w| w[1] - w[0]).collect();
            gaps.sort_by(f64::total_cmp);
            let (every, longest) = (gaps[gaps.len() / 2], gaps[gaps.len() - 1]);
            let rate = k.times.len() as f64 / (last - k.times[0]).max(1.0);
            let silent = s.end - last;
            let p = (-rate * silent).exp() * regular.len() as f64;
            if (last - at).abs() <= window.max(3.0 * every) && silent > 1.5 * longest && p < QUIET {
                out.push(New { line: k.last, t: last, chance: p, what: What::Stopped { lines: k.times.len(), every } });
            }
        }
        out.sort_by(|a, b| a.chance.total_cmp(&b.chance).then(a.t.total_cmp(&b.t)));
        out
    }).collect()
}
