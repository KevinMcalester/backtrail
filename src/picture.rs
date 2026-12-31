//! The case as one picture: a lane for every device, time from left to right, and the way the problem went.
//! It is plain SVG without any script, and every word in it goes through `safe`.
use crate::clocks::{amount, when};
use crate::report::safe;
use crate::trail::trace::{Candidate, End, Step, Tracer};
use std::fmt::Write as _;

const WEAK: f64 = 0.1; // the same bar as in the text of the trail
const LEFT: f64 = 176.0;
const RIGHT: f64 = 726.0;
const TOP: f64 = 34.0;
const LANE: f64 = 58.0;

struct Lane {
    name: String,
    clock: String,
    t: (f64, f64), // when the problem came, and when it went on
    possible: bool,
    busy: Vec<f64>,
    quiet: Vec<(f64, f64)>,
}

struct Arrow {
    lanes: (usize, usize),
    t: f64,
    err: f64,
    label: String,
    hint: String,
    possible: bool,
}

#[derive(Default)]
pub struct Picture {
    lanes: Vec<Lane>, // the earliest device first
    arrows: Vec<Arrow>,
}

/// `quiet`: log, from, to.
pub fn of(tr: &Tracer, steps: &[Step], end: End, own: &[Option<u32>], quiet: &[(usize, f64, f64)]) -> Picture {
    let placed = tr.placed;
    let lane = |d: u32, t: (f64, f64), possible: bool| {
        let me = tr.names.name(d);
        let logs: Vec<usize> = (0..own.len()).filter(|&n| own[n].is_some_and(|o| o == d || me.ends_with(&format!("({})", tr.names.name(o))))).collect();
        let times = |n: usize| placed[n].iter().flatten().map(|p| p.0);
        let clock = logs.first().map_or("own log not known".into(), |&n| {
            let mid = tr.logs[n].events.len() / 2;
            match placed[n][mid] {
                None => "clock not known".into(),
                Some(p) => match tr.logs[n].events[mid].t - p.0 {
                    off if off.abs() <= p.1.max(1.0) => "clock fits".to_string(),
                    off => format!("clock {} {}", amount(off), if off > 0.0 { "ahead" } else { "behind" }),
                },
            }
        });
        Lane { name: tr.names.name(d).into(), clock, t, possible, busy: logs.iter().flat_map(|&n| times(n)).collect(),
            quiet: quiet.iter().filter(|q| logs.contains(&q.0)).map(|q| (q.1, q.2)).collect() }
    };
    let arrow = |c: &Candidate, to: u32, lanes, err, number: Option<usize>| {
        let x = &tr.links[c.link as usize];
        let port = x.dport.map_or(String::new(), |p| format!("port {p}"));
        let (a, b) = (tr.names.name(c.other), tr.names.name(to));
        let what = if c.pulled { format!("{b} opened a connection to {a}") } else { format!("{a} connected to {b}") };
        Arrow { lanes, t: x.t, err, possible: number.is_none(), hint: format!("{} UTC: {what} {port}", when(x.t)),
            label: number.map_or(format!("possible, {port}"), |n| format!("{n}. {port}")).trim_end_matches([',', ' ']).into() }
    };
    let last = steps.last().expect("the problem itself is a step");
    let best = last.candidates.first().map_or(1.0, |c| c.chance);
    let maybe: Vec<&Candidate> = match end {
        End::Tie => last.candidates.iter().filter(|c| c.chance <= 5.0 * best).take(3).collect(),
        End::Nothing if best <= WEAK => last.candidates.iter().take(1).collect(),
        _ => Vec::new(),
    };
    let mut p = Picture::default();
    let first = maybe.len(); // the lane of the device it leads to
    for (i, c) in maybe.iter().enumerate() {
        let t = tr.links[c.link as usize].t;
        p.lanes.push(lane(c.other, (t, t), true));
        p.arrows.push(arrow(c, last.moment.device, (i, first), 0.0, None));
    }
    for (i, s) in steps.iter().rev().enumerate() {
        let came = s.chosen.as_ref().map_or(s.moment.t, |c| tr.links[c.link as usize].t);
        p.lanes.push(lane(s.moment.device, (came, s.moment.t), false));
        if let Some(c) = &s.chosen {
            let err = steps.get(steps.len() - i).map_or(0.0, |s| s.moment.err);
            p.arrows.push(arrow(c, s.moment.device, (first + i - 1, first + i), err, Some(i)));
        }
    }
    p
}

fn step(span: f64) -> f64 {
    const NICE: [f64; 20] = [1.0, 2.0, 5.0, 10.0, 15.0, 30.0, 60.0, 120.0, 300.0, 600.0, 900.0, 1800.0, 3600.0, 7200.0, 10800.0, 21600.0, 43200.0, 86400.0, 172800.0, 604800.0];
    NICE.into_iter().find(|n| span / n <= 6.0).unwrap_or((span / 6.0 / 86400.0).ceil() * 86400.0)
}

fn short(s: &str, n: usize) -> String {
    if s.chars().count() <= n { s.into() } else { s.chars().take(n - 1).chain(['…']).collect() }
}

impl Picture {
    /// `changes`: when, and what was new on the device the trail leads to.
    pub fn draw(&self, changes: &[(f64, &str)]) -> String {
        let Some(end) = self.lanes.last().map(|l| l.t.1) else { return String::new() };
        let main = self.lanes.iter().position(|l| !l.possible).unwrap_or(0);
        let begin = self.arrows.iter().map(|a| a.t).chain([self.lanes[main].t.0]).fold(end, f64::min);
        // changes may widen the picture a little, but not squeeze the trail
        let wide = (end - begin).max(60.0);
        let near = |t: f64| t > begin - 0.4 * wide && t < end + 0.2 * wide;
        let shown: Vec<_> = changes.iter().filter(|c| near(c.0)).collect();
        let (a, b) = shown.iter().fold((begin, end), |x, c| (x.0.min(c.0), x.1.max(c.0)));
        let (a, b) = (a - 0.06 * wide, b + 0.06 * wide);
        let x = |t: f64| LEFT + (t.clamp(a, b) - a) / (b - a) * (RIGHT - LEFT);
        let y = |lane: usize| TOP + LANE * (lane as f64 + 0.5);
        let bottom = TOP + LANE * self.lanes.len() as f64;
        let mut o = format!("<figure><svg viewBox=\"0 0 736 {:.0}\" role=\"img\" aria-label=\"The way the problem went, from {} to {}. The list below says the same in words.\">\
            <defs><pattern id=\"q\" width=\"6\" height=\"6\" patternUnits=\"userSpaceOnUse\" patternTransform=\"rotate(45)\"><path d=\"M0 0V6\" class=\"hatch\"/></pattern>\
            <marker id=\"m\" viewBox=\"0 0 8 8\" refX=\"7\" refY=\"4\" markerWidth=\"8\" markerHeight=\"8\" markerUnits=\"userSpaceOnUse\" orient=\"auto\"><path d=\"M0 0L8 4L0 8z\" class=\"head\"/></marker></defs>",
            bottom + 6.0, safe(&self.lanes[main].name), safe(&self.lanes[self.lanes.len() - 1].name));
        let every = step(b - a);
        let mut t = (a / every).ceil() * every;
        let mut day = String::new();
        while t <= b {
            let w = when(t);
            let clock = if every < 60.0 { &w[11..] } else { &w[11..16] };
            let _ = write!(o, "<path d=\"M{0:.1} {TOP}V{bottom:.0}\" class=\"grid\"/><text x=\"{0:.1}\" y=\"26\" class=\"small mid\">{clock}</text>", x(t));
            if day != w[..10] {
                day = w[..10].into();
                let _ = write!(o, "<text x=\"{:.1}\" y=\"12\" class=\"small mid\">{day}</text>", x(t));
            }
            t += every;
        }
        for (i, l) in self.lanes.iter().enumerate() {
            let (y, top) = (y(i), TOP + LANE * i as f64);
            let _ = write!(o, "<path d=\"M0 {top:.0}H736\" class=\"grid\"/><text x=\"0\" y=\"{:.0}\" class=\"name\">{}<title>{}</title></text><text x=\"0\" y=\"{:.0}\" class=\"small\">{}</text>",
                y - 3.0, safe(&short(&l.name, 23)), safe(&l.name), y + 13.0, safe(&l.clock));
            // how much its own log wrote: one thin bar for every part of the time
            const PARTS: usize = 110;
            let mut parts = [0usize; PARTS];
            for t in l.busy.iter().filter(|&&t| t >= a && t < b) {
                parts[(((t - a) / (b - a) * PARTS as f64) as usize).min(PARTS - 1)] += 1;
            }
            let most = parts.iter().copied().max().unwrap_or(0).max(1) as f64;
            let width = (RIGHT - LEFT) / PARTS as f64;
            for (n, &k) in parts.iter().enumerate().filter(|p| *p.1 > 0) {
                let h = 2.0 + 8.0 * (k as f64 / most).sqrt();
                let _ = write!(o, "<path d=\"M{:.1} {:.1}v-{h:.1}h{:.1}v{h:.1}z\" class=\"busy\"/>", LEFT + n as f64 * width, top + LANE - 1.0, width - 1.0);
            }
            for q in l.quiet.iter().filter(|q| q.1 > a && q.0 < b) {
                let _ = write!(o, "<rect x=\"{:.1}\" y=\"{:.0}\" width=\"{:.1}\" height=\"{:.0}\" class=\"quiet\"><title>Its log wrote nothing from {} to {} UTC</title></rect>",
                    x(q.0), top + 4.0, (x(q.1) - x(q.0)).max(2.0), LANE - 8.0, when(q.0), when(q.1));
            }
            let (from, to) = (x(l.t.0), x(l.t.1));
            let class = if l.possible { "way maybe" } else { "way" };
            let _ = write!(o, "<path d=\"M{from:.1} {y:.1}H{to:.1}\" class=\"{class}\"/>");
            let ends = i + 1 == self.lanes.len();
            let words = match (l.possible, i == main, ends) {
                (true, ..) => String::new(),
                (_, true, true) => "problem noticed".into(),
                (_, true, _) => "earliest device found".into(),
                (_, _, true) => format!("problem noticed {} later", amount(l.t.1 - l.t.0)),
                _ => format!("went on {} later", amount(l.t.1 - l.t.0)),
            };
            let room = words.chars().count() as f64 * 6.2;
            let (at, up, side) = if to + 10.0 + room < RIGHT { (to + 10.0, 0.0, "") } else if from - 10.0 - room > LEFT { (from - 10.0, 0.0, " end") } else { (from + 8.0, 11.0, "") };
            let _ = write!(o, "<circle cx=\"{to:.1}\" cy=\"{y:.1}\" r=\"5\" class=\"{}\"><title>{} UTC</title></circle><text x=\"{at:.1}\" y=\"{:.1}\" class=\"small{side}\">{words}</text>",
                if ends { "noticed" } else if l.possible { "dot maybe" } else { "dot" }, when(l.t.1), y + 4.0 - up);
        }
        // from where the possible ones came in, to the device they may have reached
        if let Some(t) = self.arrows.iter().filter(|r| r.possible).map(|r| r.t).reduce(f64::min) {
            let _ = write!(o, "<path d=\"M{:.1} {1:.1}H{2:.1}\" class=\"way maybe\"/>", x(t), y(main), x(self.lanes[main].t.0) - 6.0);
        }
        for r in &self.arrows {
            let (at, from, to) = (x(r.t), y(r.lanes.0), y(r.lanes.1));
            let mid = (y(r.lanes.1 - 1) + to) / 2.0;
            let _ = write!(o, "<path d=\"M{at:.1} {:.1}V{:.1}\" class=\"{}\" marker-end=\"url(#m)\"><title>{}</title></path>", from + 5.0, to - 6.0, if r.possible { "way maybe" } else { "way" }, safe(&r.hint));
            if r.possible {
                // these can stand close together, so each has its words on its own lane
                let side = at + 10.0 + r.label.chars().count() as f64 * 6.2 < RIGHT;
                let _ = write!(o, "<text x=\"{:.1}\" y=\"{:.1}\" class=\"small{}\">{}</text>", if side { at + 10.0 } else { at - 10.0 }, from + 4.0, if side { "" } else { " end" }, safe(&r.label));
                continue;
            }
            let give = x(r.t + r.err) - x(r.t - r.err);
            if r.err > 0.0 && give > 4.0 {
                let _ = write!(o, "<path d=\"M{0:.1} {mid:.1}H{1:.1}M{0:.1} {2:.1}v6M{1:.1} {2:.1}v6\" class=\"err\"><title>Known to within {3}</title></path>", x(r.t - r.err), x(r.t + r.err), mid - 3.0, amount(r.err));
            }
            let side = at + 8.0 + r.label.chars().count() as f64 * 6.2 < RIGHT;
            let _ = write!(o, "<text x=\"{:.1}\" y=\"{:.1}\" class=\"small{}\">{}</text>", if side { at + 8.0 } else { at - 8.0 }, mid - 5.0, if side { "" } else { " end" }, safe(&r.label));
        }
        for c in &shown {
            let _ = write!(o, "<path d=\"M{:.1} {:.1}l6 6l-6 6l-6 -6z\" class=\"new\"><title>{} UTC: {}</title></path>", x(c.0), y(main) - 21.0, when(c.0), safe(c.1));
        }
        o += "</svg><figcaption>Times in UTC, on one clock. Arrows show the way the problem went, and their numbers are those in the list below. ";
        if self.arrows.iter().any(|r| r.possible) {
            o += "Dashed means possible, not sure. ";
        }
        if !shown.is_empty() {
            o += "<svg viewBox=\"0 0 12 12\" class=\"key\"><path d=\"M6 0l6 6l-6 6l-6 -6z\" class=\"new\"/></svg> something new. ";
        }
        if self.lanes.iter().any(|l| l.quiet.iter().any(|q| q.1 > a && q.0 < b)) {
            o += "<svg viewBox=\"0 0 12 12\" class=\"key\"><rect width=\"12\" height=\"12\" class=\"quiet\"/></svg> its log is silent. ";
        }
        if self.lanes.iter().any(|l| !l.busy.is_empty()) {
            o += "Grey bars show how much each device's own log wrote.";
        }
        o + "</figcaption></figure>"
    }
}
