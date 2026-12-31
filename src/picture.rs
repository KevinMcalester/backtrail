//! The trail on a shared time scale.
//! Each device has its own strip. Text wraps outside the drawing.
use crate::clocks::{amount, when};
use crate::report::safe;
use crate::trail::trace::{Candidate, End, Step, Tracer};
use std::fmt::Write as _;

const WEAK: f64 = 0.1; // the same bar as in the text of the trail
const PARTS: usize = 100;

struct Lane {
    name: String,
    clock: String,
    t: (f64, f64), // when the problem came, and when it went on
    started: bool, // it began here, with a program, instead of coming from elsewhere
    possible: bool,
    busy: Vec<f64>,
    quiet: Vec<(f64, f64)>,
}

struct Arrow {
    lanes: (usize, usize),
    t: f64,
    err: f64,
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
        Lane { name: tr.names.name(d).into(), clock, t, possible, started: false, busy: logs.iter().flat_map(|&n| times(n)).collect(),
            quiet: quiet.iter().filter(|q| logs.contains(&q.0)).map(|q| (q.1, q.2)).collect() }
    };
    let arrow = |c: &Candidate, to: u32, lanes, err, possible: bool| {
        let x = &tr.links[c.link as usize];
        let port = x.dport.map_or(String::new(), |p| format!("port {p}"));
        let (a, b) = (tr.names.name(c.other), tr.names.name(to));
        let what = if c.pulled { format!("{b} opened a connection to {a}") } else { format!("{a} connected to {b}") };
        Arrow { lanes, t: x.t, err, possible, hint: format!("{} UTC: {what} {port}", when(x.t)) }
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
        p.arrows.push(arrow(c, last.moment.device, (i, first), 0.0, true));
    }
    for (i, s) in steps.iter().rev().enumerate() {
        // on the first device it began when the oldest program in the chain was started
        let origin = || tr.programs(steps, steps.len() - 1).last().and_then(|p| tr.placed[p.0.0][p.0.1 as usize]).map_or(s.moment.t, |p| p.0.min(s.moment.t));
        let came = s.chosen.as_ref().map_or_else(origin, |c| tr.links[c.link as usize].t);
        // with a program to begin with, the wait ends when it connected on, not at the first of a run of such connections
        let on = if s.chosen.is_none() && came < s.moment.t && steps.len() > 1 { steps[steps.len() - 2].chosen.as_ref().map_or(s.moment.t, |c| tr.links[c.link as usize].t) } else { s.moment.t };
        p.lanes.push(Lane { started: s.chosen.is_none() && came < s.moment.t, ..lane(s.moment.device, (came, on), false) });
        if let Some(c) = &s.chosen {
            let err = steps.get(steps.len() - i).map_or(0.0, |s| s.moment.err);
            p.arrows.push(arrow(c, s.moment.device, (first + i - 1, first + i), err, false));
        }
    }
    p
}

/// The same horizontal scale is used on every device.
struct Scale {
    lo: f64,
    hi: f64,
}

impl Scale {
    fn x(&self, t: f64) -> f64 {
        10.0 + 580.0 * ((t - self.lo) / (self.hi - self.lo)).clamp(0.0, 1.0)
    }
}

fn stamp(t: f64) -> String {
    safe(&when(t))
}

/// The bars are relative to the busiest part of this device's own log.
fn activity(o: &mut String, l: &Lane, scale: &Scale) {
    let mut bins = [0usize; PARTS];
    let span = scale.hi - scale.lo;

    for &t in &l.busy {
        if t >= scale.lo && t <= scale.hi {
            let n = ((t - scale.lo) / span * PARTS as f64) as usize;
            bins[n.min(PARTS - 1)] += 1;
        }
    }

    let peak = bins.iter().copied().max().unwrap_or(0).max(1) as f64;
    let width = 580.0 / PARTS as f64;

    for (n, k) in bins.into_iter().enumerate() {
        if k == 0 {
            continue;
        }

        let h = 2.0 + 9.0 * (k as f64 / peak).sqrt();
        let x = 10.0 + n as f64 * width;

        let _ = write!(o,
            "<path d=\"M{x:.2} 44v-{h:.2}h{:.2}v{h:.2}z\" fill=\"#768486\"/>",
            width - 1.2,
        );
    }
}

/// Draw only marks in the SVG. All words live in wrapping HTML.
fn strip(
    o: &mut String,
    i: usize,
    l: &Lane,
    scale: &Scale,
    link: Option<&Arrow>,
    target: f64,
    last: bool,
    changes: &[(f64, &str)],
) {
    let x = |t| scale.x(t);

    let _ = write!(o,
        "<svg aria-hidden=\"true\" focusable=\"false\" \
        viewBox=\"0 0 600 44\" preserveAspectRatio=\"none\">\
        <defs>\
        <pattern id=\"q{i}\" width=\"7\" height=\"7\" patternUnits=\"userSpaceOnUse\">\
        <path d=\"M0 7L7 0\" stroke=\"#657078\" stroke-width=\"1.2\"/>\
        </pattern>\
        </defs>\
        <path d=\"M10 23H590 M10 0V44 M155 0V44 M300 0V44 M445 0V44 M590 0V44\" \
        fill=\"none\" stroke=\"#bcc6c5\" stroke-width=\"1\"/>",
    );

    activity(o, l, scale);

    for &(a, b) in &l.quiet {
        if b > scale.lo && a < scale.hi {
            let _ = write!(o,
                "<rect x=\"{:.2}\" y=\"2\" width=\"{:.2}\" height=\"28\" \
                fill=\"url(#q{i})\"/>",
                x(a),
                (x(b) - x(a)).max(3.0),
            );
        }
    }

    let (a, b) = (x(l.t.0), x(l.t.1));

    if let Some(r) = link.filter(|r| !r.possible && r.err > 0.0) {
        let (u, v) = (x(r.t - r.err), x(r.t + r.err));

        let _ = write!(o,
            "<path d=\"M{u:.2} 6H{v:.2} M{u:.2} 1v10 M{v:.2} 1v10\" \
            fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\"/>",
        );
    }

    if l.possible {
        let to = x(target);

        let _ = write!(o,
            "<path d=\"M{a:.2} 23H{to:.2}\" \
            fill=\"none\" stroke=\"currentColor\" stroke-width=\"3\" \
            stroke-dasharray=\"6 4\"/>\
            <circle cx=\"{a:.2}\" cy=\"23\" r=\"6\" \
            fill=\"white\" stroke=\"currentColor\" stroke-width=\"2\"/>",
        );
    } else {
        let _ = write!(o,
            "<path d=\"M{a:.2} 23H{b:.2}\" \
            fill=\"none\" stroke=\"currentColor\" stroke-width=\"6\"/>\
            <circle cx=\"{a:.2}\" cy=\"23\" r=\"5\" fill=\"currentColor\"/>",
        );

        if last {
            let _ = write!(o,
                "<rect x=\"{:.2}\" y=\"16\" width=\"14\" height=\"14\" \
                fill=\"#963b1c\" stroke=\"#182d32\" stroke-width=\"1\"/>",
                b - 7.0,
            );
        } else if b - a > 12.0 {
            let _ = write!(o,
                "<path d=\"M{b:.2} 17v12m-7 -5l7 7 7 -7\" \
                stroke=\"currentColor\" stroke-width=\"3\" fill=\"none\"/>",
            );
        }
    }

    for &(t, _) in changes {
        let _ = write!(o,
            "<path d=\"M{:.2} 1l7 7 -7 7 -7 -7z\" \
            fill=\"#963b1c\" stroke=\"white\" stroke-width=\"1\"/>",
            x(t),
        );
    }

    *o += "</svg>";
}

impl Picture {
    /// `changes`: when, and what was new on the device the trail leads to.
    pub fn draw(&self, changes: &[(f64, &str)]) -> String {
        let Some(main) = self.lanes.iter().position(|l| !l.possible) else {
            return String::new();
        };

        let end = self.lanes.len() - 1;
        let first = &self.lanes[main];
        let last = &self.lanes[end];

        let times = self.lanes.iter()
            .flat_map(|l| [l.t.0, l.t.1])
            .chain(self.arrows.iter().map(|r| r.t));

        let begin = times.clone().reduce(f64::min).unwrap();
        let finish = times.reduce(f64::max).unwrap();

        // A distant change must not squeeze the whole trail into one mark.
        let wide = (finish - begin).max(60.0);
        let near = |t: f64| t > begin - 0.4 * wide && t < finish + 0.2 * wide;

        let shown: Vec<_> = changes.iter()
            .copied()
            .filter(|c| near(c.0))
            .collect();

        let (lo, hi) = shown.iter().fold((begin, finish), |(a, b), c| {
            (a.min(c.0), b.max(c.0))
        });

        let padding = ((hi - lo) * 0.04).max(1.0);
        let scale = Scale {
            lo: lo - padding,
            hi: hi + padding,
        };

        let possible = self.arrows.iter().any(|r| r.possible);
        let uncertain = self.arrows.iter().any(|r| r.err > 0.0);
        let quiet = self.lanes.iter().any(|l| {
            l.quiet.iter().any(|q| q.1 > scale.lo && q.0 < scale.hi)
        });
        let busy = self.lanes.iter().any(|l| !l.busy.is_empty());

        let mut o = String::from(
            "<figure aria-labelledby=\"route\" aria-describedby=\"route-description\">\
            <figcaption><h2 id=\"route\">The trail in UTC</h2>",
        );

        if main == end {
            let _ = write!(o,
                "<p id=\"route-description\">The problem was noticed on \
                <bdi>{}</bdi>. Each device below has its own time strip.</p>",
                safe(&last.name),
            );
        } else {
            let _ = write!(o,
                "<p id=\"route-description\">The trail leads back to \
                <bdi>{}</bdi>. The problem was noticed on <bdi>{}</bdi>. \
                Read down for the route and across for time.</p>",
                safe(&first.name),
                safe(&last.name),
            );
        }

        o += "<p>Every row uses the same time scale. \
            A thick line shows the wait on a device. \
            An arrow points to the next device. \
            A square marks when the problem was noticed.";

        if possible {
            o += " Dashed lines and open circles mean possible, not sure.";
        }

        if uncertain {
            o += " Brackets show time uncertainty where it is known.";
        }

        o += "</p>";

        if busy || quiet || !shown.is_empty() {
            o += "<p>";

            if busy {
                o += "Bars show how much each device’s own log wrote. ";
            }

            if quiet {
                o += "Stripes mark a silent log. ";
            }

            if !shown.is_empty() {
                o += "Diamonds mark something new.";
            }

            o += "</p>";
        }

        o += "</figcaption>";

        let _ = write!(o,
            "<div class=\"row scale\">\
            <b>Device and clock</b>\
            <div class=\"axis\"><span>{}</span><span>{}</span></div>\
            </div>",
            stamp(scale.lo),
            stamp(scale.hi),
        );

        for (i, l) in self.lanes.iter().enumerate() {
            let ends = i == end;
            let kind = if l.possible { "possible" } else { "trail-row" };
            let link = self.arrows.iter().find(|r| r.lanes.0 == i);

            let _ = write!(o,
                "<div class=\"row {kind}\">\
                <div>\
                <strong><span class=\"device-number\">{:02}</span>\
                <bdi>{}</bdi></strong>\
                <small>{}</small>",
                i + 1,
                safe(&l.name),
                safe(&l.clock),
            );

            if l.possible {
                o += "<small><strong>Possible source</strong></small>";
            } else if i == main && !ends {
                o += "<small>Earliest device found</small>";
            }

            o += "</div><div>";

            let marks = if i == main { shown.as_slice() } else { &[] };

            strip(
                &mut o,
                i,
                l,
                &scale,
                link,
                first.t.0,
                ends,
                marks,
            );

            if !l.possible && l.t.1 != l.t.0 {
                let elapsed = l.t.1 - l.t.0;

                let _ = write!(o,
                    "<p>{} <span class=\"stamp\">{}</span> · <b>{} {}</b></p>",
                    if l.started { "Started" } else { "Reached" },
                    stamp(l.t.0),
                    safe(&amount(elapsed.abs())),
                    if elapsed < 0.0 { "after it went on, so a clock is off" } else if ends { "before the problem" } else { "before it went on" },
                );
            } else if i == main && !ends && !l.possible {
                let _ = write!(o,
                    "<p>Earliest time found · <span class=\"stamp\">{}</span></p>",
                    stamp(l.t.0),
                );
            }

            if let Some(r) = link {
                let to = &self.lanes[r.lanes.1];

                o += "<div class=\"connection\">";

                if r.possible {
                    let _ = write!(o,
                        "<p><b>Possible route to {:02} · <bdi>{}</bdi></b></p>",
                        r.lanes.1 + 1,
                        safe(&to.name),
                    );
                } else {
                    let _ = write!(o,
                        "<p><b>To {:02} · <bdi>{}</bdi></b></p>",
                        r.lanes.1 + 1,
                        safe(&to.name),
                    );
                }

                let _ = write!(o,
                    "<p>{}</p>",
                    safe(&r.hint),
                );

                if r.err > 0.0 {
                    let _ = write!(o,
                        "<small>Time within ±{}</small>",
                        safe(&amount(r.err)),
                    );
                }

                o += "</div>";
            }

            if ends {
                let _ = write!(o,
                    "<strong class=\"noticed\">■ Problem noticed · {} UTC</strong>",
                    stamp(l.t.1),
                );
            }

            if i == main {
                for &(t, what) in &shown {
                    let _ = write!(o,
                        "<p class=\"new\">◆ New · {} · {}</p>",
                        stamp(t),
                        safe(what),
                    );
                }
            }

            for &(a, b) in &l.quiet {
                if b > scale.lo && a < scale.hi {
                    let _ = write!(o,
                        "<small class=\"silence\">Log silent from {} to {} UTC</small>",
                        stamp(a),
                        stamp(b),
                    );
                }
            }

            o += "</div></div>";
        }

        o += "</figure>";
        o
    }
}
