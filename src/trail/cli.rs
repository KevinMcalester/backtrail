//! backtrail trace
use std::fmt::Write as _;
use crate::clocks::read::{Options, find_iso};
use crate::clocks::{amount, when};
use crate::trail::trace::{Candidate, End, Moment, Step, Tracer};
use crate::trail::{Opened, lines, open};

const HELP: &str = "backtrail trace: follow a network problem back to the device it started on, from the logs alone.
Your log files are only read, never changed or sent anywhere.

usage: backtrail trace [options] LOG [LOG ...]      each LOG is a file, or NAME=FILE

Say where the problem is, one of:
  --problem NAME:LINE           the log line where you noticed it
  --device ADDRESS --when TIME  the device, and when, such as 2026-06-01T09:30:00

  --is NAME=ADDRESS             this log was written by the device with this address
  --trust NAME                  a log whose clock you know was right
  --json FILE.json              write the findings for other programs
  --tz HOURS                    time zone of lines that do not say one (default UTC)
  --year YEAR                   year for logs that do not say one (default: from the file date)
  --help";

const WEAK: f64 = 0.1; // a chance up to this is not enough to go on, but worth a look

fn stop(why: &str) -> ! {
    eprintln!("backtrail: error: {why}");
    std::process::exit(2);
}

/// "till (10.0.0.5)" and "unknown holder of 10.0.0.5" are names with their address.
pub fn address(name: &str) -> String {
    name.rsplit_once('(').and_then(|x| x.1.strip_suffix(')')).or_else(|| name.strip_prefix("unknown holder of ")).unwrap_or(name).into()
}

fn chance(p: f64) -> String {
    if p < 0.001 {
        "less than 1 in 1000".into()
    } else if p < 0.4 {
        format!("about 1 in {}", (1.0 / p).round_ties_even())
    } else {
        "high".into()
    }
}

fn tell(tr: &Tracer, c: &Candidate, device: u32, out: &mut String) {
    let x = &tr.links[c.link as usize];
    let (d, o) = (tr.names.name(device), tr.names.name(c.other));
    let port = x.dport.map_or(String::new(), |p| format!(" on port {p}"));
    let same = tr.same(c.link);
    let what = if c.pulled { format!("{d} opened a connection to {o}{port}") } else { format!("{o} connected to {d}{port}") };
    let _ = writeln!(out, "     {}  {what}", when(x.t));
    let _ = writeln!(out, "       {} before{}; {} in these logs; coincidence: {}", amount(c.before),
        if c.sure { "" } else { " (too close for the clocks to be sure of the order)" },
        if c.usual == 1 { if same > 1 { format!("the only time, a burst of {same},") } else { "the only time".into() } } else { format!("{} separate times", c.usual) }, chance(c.chance));
    if c.session {
        let _ = writeln!(out, "       what happened on {d} goes back to this very sign-in, by its session number");
    }
    if let Some(a) = &c.account {
        let _ = writeln!(out, "       the account {a} signed in from there, and it is the account in the lines about {d}");
    }
    if let Some(w) = &c.shared {
        let _ = writeln!(out, "       both lines mention \"{w}\"");
    }
    if let Some(from) = c.chain {
        let _ = writeln!(out, "       {o} itself got the same kind of connection from {} just before", tr.names.name(from));
    }
    let seen: Vec<String> = x.seen.iter().map(|&s| format!("{} line {}", tr.logs[s.0].name, tr.event(s).line)).collect();
    let _ = writeln!(out, "       see {}", seen.join(", "));
}

fn report(tr: &Tracer, steps: &[Step], end: End, out: &mut String) {
    let _ = writeln!(out, "\nWorking back from the problem");
    for (i, s) in steps.iter().enumerate() {
        let m = &s.moment;
        let known = if m.err > 0.0 { format!(" (known to within {})", amount(m.err)) } else { String::new() };
        let _ = writeln!(out, "\n{}. {}, {}{known}", i + 1, tr.names.name(m.device), when(m.t));
        for l in tr.own_words(m) {
            let e = tr.event(l);
            let raw: String = crate::changed::settings::clean(&String::from_utf8_lossy(e.raw)).chars().take(150).collect();
            let _ = writeln!(out, "     its own log just before: {raw}  ({} line {})", tr.logs[l.0].name, e.line);
        }
        let ran = tr.programs(steps, i);
        if !ran.is_empty() {
            let _ = writeln!(out, "   What was running there, each started by the next:");
            for (at, name) in ran {
                let _ = writeln!(out, "     {}  {name}  ({} line {})", when(tr.placed[at.0][at.1 as usize].map_or(tr.event(at).t, |p| p.0)), tr.logs[at.0].name, tr.event(at).line);
            }
        }
        if let Some(c) = &s.chosen {
            let _ = writeln!(out, "   Most likely came from:");
            tell(tr, c, m.device, out);
        }
    }
    let last = steps.last().expect("the problem itself is a step");
    let (device, d) = (last.moment.device, tr.names.name(last.moment.device));
    let _ = writeln!(out, "\nWhere it started");
    let weak = end == End::Nothing && last.candidates.first().is_some_and(|c| c.chance <= WEAK);
    let _ = match end {
        End::Tie => {
            let _ = writeln!(out, "  Cannot tell what reached {d}: these are about equally likely.");
            last_candidates(steps).into_iter().for_each(|c| tell(tr, c, device, out));
            Ok(())
        }
        End::Unseen => writeln!(out, "  {} {d}. These logs never show anything reaching it, so it may have started there or earlier.",
            if steps.len() > 1 { "The trail leads to" } else { "The problem was on" }),
        End::Long => writeln!(out, "  The trail is longer than {} devices and was cut off at {d}.", steps.len()),
        End::Nothing if weak => writeln!(out, "  The trail gets too weak to be sure at {d}. It may have started there, or have come from the device below."),
        End::Nothing if steps.len() == 1 => writeln!(out, "  Nothing unusual reached {d} shortly before. It may have started on {d} itself."),
        End::Nothing => writeln!(out, "  {d} is the earliest device these logs lead to. Nothing unusual reached it shortly before."),
    };
    if let (End::Nothing, Some(c)) = (end, last.candidates.first()) {
        let _ = writeln!(out, "{}", if weak {
            "  A weak lead. In tests on made-up logs about half of these were right:"
        } else {
            "  Closest thing found, but it could well be coincidence:"
        });
        tell(tr, c, device, out);
    }
    for (n, a, b) in tr.quiet(&last.moment) {
        let _ = writeln!(out, "  Careful: {} wrote nothing from {} to {}, so something may be missing there.", tr.logs[n].name, when(a), when(b));
    }
    let more = tr.reached(steps);
    if !more.is_empty() {
        let _ = writeln!(out, "\nAlso reached by the same kind of connection, so check these too");
        for (d, i) in more {
            let _ = writeln!(out, "  {}  {}, from {}", when(tr.links[i as usize].t), tr.names.name(d), tr.names.name(tr.sender(i)));
        }
    }
    let _ = writeln!(out, "\nThis is what the times and the rarity point to. It is a lead to check, not proof.");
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

fn document(tr: &Tracer, steps: &[Step], end: End, own: &[Option<u32>]) -> String {
    let name = |d: u32| text(tr.names.name(d));
    let list = |v: Vec<String>| format!("[{}]", v.join(", "));
    let cand = |c: &Candidate| {
        let x = &tr.links[c.link as usize];
        format!("{{\"from\": {}, \"asked_for_by_device\": {}, \"port\": {}, \"utc\": \"{}\", \"seconds_before\": {:.3}, \"order_certain\": {}, \"times_seen\": {}, \"connections\": {}, \"coincidence\": {:e}, \"shared_word\": {}, \"same_session\": {}, \"account\": {}, \"lines\": {{{}}}}}",
            name(c.other), c.pulled, x.dport.map_or("null".into(), |p| p.to_string()), when(x.t), c.before, c.sure, c.usual, tr.same(c.link), c.chance,
            c.shared.as_ref().map_or("null".into(), |w| text(w)), c.session, c.account.as_ref().map_or("null".into(), |w| text(w)),
            x.seen.iter().map(|&s| format!("{}: {}", text(&tr.logs[s.0].name), tr.event(s).line)).collect::<Vec<_>>().join(", "))
    };
    let step = |s: &Step| format!("\n    {{\"device\": {}, \"utc\": \"{}\", \"plus_minus_s\": {:.3}, \"chosen\": {}, \"candidates\": {}}}", name(s.moment.device),
        when(s.moment.t), s.moment.err, s.chosen.as_ref().map_or("null".into(), cand), list(s.candidates.iter().map(cand).collect()));
    let own = own.iter().enumerate().filter_map(|(n, o)| o.map(|o| format!("{}: {}", text(&tr.logs[n].name), name(o)))).collect::<Vec<_>>().join(", ");
    let more = tr.reached(steps).iter().map(|&(d, i)| format!("{}: {{\"utc\": \"{}\", \"from\": {}}}", name(d), when(tr.links[i as usize].t), name(tr.sender(i)))).collect::<Vec<_>>().join(", ");
    format!("{{\n  \"start\": {},\n  \"start_utc\": \"{}\",\n  \"ended_because\": \"{}\",\n  \"device_of_log\": {{{own}}},\n  \"steps\": {},\n  \"also_reached\": {{{more}}}\n}}\n",
        name(steps.last().expect("one step").moment.device), when(steps.last().expect("one step").moment.t), end.name(), list(steps.iter().map(step).collect()))
}

pub struct Passed {
    pub when: String,
    pub what: String,
    pub place: String,
}

/// The trail in words, for the report. Everything is in the order it happened.
pub struct Story {
    pub device: String, // where it leads to
    pub when: String,
    pub problem: String, // the device it was noticed on
    pub noticed: String,
    pub answer: String,
    pub trust: String,
    pub steps: Vec<Passed>,
    pub next: Vec<String>,
    pub files: String,
    pub holes: Vec<String>,
    pub picture: crate::picture::Picture,
}

fn story(tr: &Tracer, steps: &[Step], end: End, files: &[String], own: &[Option<u32>]) -> Story {
    let name = |d: u32| tr.names.name(d).to_string();
    let (first, last) = (&steps[0].moment, &steps[steps.len() - 1].moment);
    let d = name(last.device);
    let chosen: Vec<(&Step, &Candidate)> = steps.iter().filter_map(|s| Some((s, s.chosen.as_ref()?))).collect();
    let started = |at: (usize, u32)| when(tr.placed[at.0][at.1 as usize].map_or(tr.event(at).t, |p| p.0));
    // what ran on the device that passed it on, oldest first
    let ran = |i: usize| {
        let all = tr.programs(steps, i);
        let (oldest, _) = *all.last()?;
        let names: Vec<&str> = all.iter().rev().map(|x| x.1).collect();
        Some(Passed { when: started(oldest), what: format!("On {}: {}", name(steps[i].moment.device), names.join(", which started ")),
            place: format!("{} line {}. The log itself says which program started which.", tr.logs[oldest.0].name, tr.event(oldest).line) })
    };
    let mut passed: Vec<Passed> = chosen.iter().enumerate().rev().flat_map(|(i, (s, c))| {
        let x = &tr.links[c.link as usize];
        let (a, b) = if c.pulled { (s.moment.device, c.other) } else { (c.other, s.moment.device) };
        [ran(i + 1), Some(Passed {
            when: when(x.t),
            what: format!("{} connected to {}{}", name(a), name(b), x.dport.map_or(String::new(), |p| format!(" on port {p}"))),
            place: format!("{}. Chance that this is a coincidence: {}", x.seen.iter().map(|&s| format!("{} line {}", tr.logs[s.0].name, tr.event(s).line)).collect::<Vec<_>>().join(", "), chance(c.chance)),
        })]
    }).flatten().collect();
    passed.extend(ran(0));
    let weak = last_candidates(steps).first().copied().filter(|c| end == End::Nothing && c.chance <= WEAK);
    // where the trail ends, the log may still say which program it began with
    let origin = tr.programs(steps, steps.len() - 1).last().copied();
    let answer = match end {
        End::Nothing | End::Unseen if weak.is_none() && origin.is_some() => {
            let (at, program) = origin.expect("checked");
            format!("Most likely on {d}. What it passed on goes back to {program} there, started at {} UTC.", started(at))
        }
        End::Tie => format!("The trail leads back to {d}. More than one thing could have reached it, and these logs can't tell which."),
        End::Long => format!("The trail goes back {} devices, to {d}, and may go further.", steps.len()),
        End::Unseen if steps.len() == 1 => format!("The problem was on {d}. These logs never show anything reaching it, so it may have started there or earlier."),
        End::Nothing if weak.is_some() => format!("The trail gets too weak to be sure at {d}. It may have started there, or have come from {}.", name(weak.expect("checked").other)),
        _ if steps.len() == 1 => format!("Probably on {d} itself. These logs show nothing unusual reaching it shortly before."),
        End::Unseen => format!("The trail leads back to {d}. These logs never show anything reaching it, so it may have started there or earlier."),
        End::Nothing => format!("Most likely on {d}, around {} UTC. It is the earliest device these logs lead to.", when(last.t)),
    };
    let weakest = chosen.iter().map(|x| x.1).max_by(|a, b| a.chance.total_cmp(&b.chance));
    let trust = weakest.map_or(String::new(), |c| format!("Chance that the weakest step is a coincidence: {}{}.", chance(c.chance),
        if chosen.iter().all(|x| x.1.sure) { "" } else { ", and for at least one step the clocks are too close to be sure of the order" }));
    let mut next = vec![match origin {
        Some((at, program)) => format!("Look at {d} first, at {program}, which was started at {} UTC: is it expected there, and who started it?", started(at)),
        None => format!("Look at {d} first, at what was running and who was signed in around {} UTC.", when(last.t)),
    }];
    if let Some(c) = weak {
        next.push(format!("Check {} too. The connection between them is a weak lead: in tests on made-up logs about half of those were right.", name(c.other)));
    }
    if end == End::Tie {
        let mut others: Vec<String> = last_candidates(steps).iter().map(|c| name(c.other)).collect();
        others.dedup();
        next.push(format!("Check what reached it: {}.", others.join(", ")));
    }
    let mut bare: Vec<String> = steps.iter().map(|s| s.moment.device).filter(|&d| !own.iter().flatten().any(|&o| o == d || name(d).ends_with(&format!("({})", name(o))))).map(name).collect();
    bare.dedup();
    if !bare.is_empty() {
        next.push(format!("Get the logs of {}, unless one of these files is {} own: I could not tell.", bare.join(" and "), if bare.len() == 1 { "its" } else { "their" }));
    }
    let more: Vec<String> = tr.reached(steps).iter().map(|x| name(x.0)).collect();
    if !more.is_empty() {
        let list = more.iter().take(6).cloned().collect::<Vec<_>>().join(", ");
        next.push(format!("Check {list}{} too: reached by the same kind of connection.", if more.len() > 6 { format!(" and {} more", more.len() - 6) } else { String::new() }));
    }
    let logs = if files.len() > 5 { format!("{} logs", files.len()) } else { files.join(", ") };
    Story { device: d, when: origin.map_or_else(|| when(last.t), |o| started(o.0).min(when(last.t))), problem: name(first.device), noticed: when(first.t), answer, trust, steps: passed, next, files: logs, holes: Vec::new(), picture: Default::default() }
}

/// The candidates that are about as likely as the best one.
fn last_candidates(steps: &[Step]) -> Vec<&Candidate> {
    let all = &steps[steps.len() - 1].candidates;
    all.iter().filter(|c| c.chance <= 5.0 * all[0].chance).collect()
}

/// Prints the trail back, and returns it in words.
pub fn run(args: Vec<String>) -> Option<Story> {
    let (mut files, mut given) = (Vec::<String>::new(), Vec::<String>::new());
    let (mut problem, mut device, mut at, mut trust, mut json, mut year, mut tz) = (None, None, None, None, None, None, 0.0f64);
    let mut for_report = false;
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
            },
            "--problem" => problem = Some(next()),
            "--device" => device = Some(next()),
            "--when" => at = Some(next()),
            "--is" => given.push(next()),
            "--holes" => for_report = true, // from the whole case, for its report
            "--trust" => trust = Some(next()),
            "--json" => json = Some(next()),
            "--tz" => tz = number(next()),
            "--year" => year = Some(number(next()) as i64),
            _ if a.starts_with("--") => stop(&format!("I don't know the option {a}")),
            _ => files.push(a),
        }
    }
    if problem.is_none() && (device.is_none() || at.is_none()) {
        stop("say where the problem is: --problem NAME:LINE, or --device ADDRESS with --when TIME");
    }
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get()).min(16);
    let opt = Options { tz_seconds: (tz * 3600.0).round() as i64, year };
    let opened = open(&files, &given, trust.as_deref(), &opt, threads).unwrap_or_else(|e| stop(&e));
    let place = problem.as_ref().map(|p| opened.line(p).unwrap_or_else(|| stop(&format!("--problem: {p} is not a line with a readable time (names: {})", opened.names.join(", ")))));
    let device = device.map(|d| opened.address(&d).unwrap_or(d));
    let files = opened.names.clone();
    // the trail can be hours long, so what is missing is looked up once it is known
    let holes = for_report.then(|| crate::missing::times(&opened));
    let quiet: Vec<(usize, f64, f64)> = if for_report { crate::missing::silences(&opened).iter().map(|s| (s.log, s.from, s.to)).collect() } else { Vec::new() };
    let Opened { text: mut out, logs, named, placed, found, .. } = opened;
    let own_ids = found.own.clone();
    let mut tr = Tracer::new(found, &logs, &placed);
    let print = crate::output::print;
    let (ip, t, err, lines) = if let Some(place) = place {
        let Some((t, err)) = placed[place.0][place.1 as usize] else { stop("the clock at that line could not be checked; use --device and --when instead") };
        let e = tr.event(place);
        let ip = device.or_else(|| own_ids[place.0].map(|o| tr.names.name(o).to_string()))
            .or_else(|| lines::read(e.raw, named[place.0].get(&e.line).map(Vec::as_slice))?.src);
        let n = &logs[place.0].name;
        (ip.unwrap_or_else(|| stop(&format!("that line does not say which device it is about; add --device ADDRESS or --is {n}=ADDRESS"))), t, err, vec![place])
    } else {
        let w = at.expect("checked above");
        let t = find_iso(w.as_bytes(), opt.tz_seconds).filter(|f| f.0 == 0 && f.1 == w.len()).and_then(|f| f.2);
        (device.expect("checked above"), t.unwrap_or_else(|| stop("--when needs a time such as 2026-06-01T09:30:00")), 0.0, Vec::new())
    };
    let (first, last) = tr.links.iter().fold((f64::INFINITY, f64::NEG_INFINITY), |x, l| (x.0.min(l.t), x.1.max(l.t)));
    if t < first - 600.0 || t > last + 600.0 {
        let _ = writeln!(out, "\nCareful: the connections in these logs run from {} to {}, and that moment is outside. They can say little about it.", when(first), when(last));
    }
    let who = tr.names.find(&ip).map(|n| tr.names.who(n, t)).filter(|&d| tr.known(d));
    let Some(who) = who else {
        let _ = writeln!(out, "\nNo log here shows any connection of {ip}, so there is nothing to follow.");
        print(&out);
        std::process::exit(1)
    };
    let link = lines.first().and_then(|p| tr.links.iter().position(|x| x.seen.contains(p))).map(|i| i as u32);
    let (steps, end) = tr.back(Moment { device: who, t, err, lines, link });
    report(&tr, &steps, end, &mut out);
    if let Some(p) = json {
        std::fs::write(&p, document(&tr, &steps, end, &own_ids)).unwrap_or_else(|e| stop(&format!("cannot write {p}: {e}")));
        let _ = writeln!(out, "\nWrote {p}.");
    }
    print(&out);
    let mut told = story(&tr, &steps, end, &files, &own_ids);
    if for_report {
        told.picture = crate::picture::of(&tr, &steps, end, &own_ids, &quiet);
    }
    let (from, to) = (steps.last()?.moment.t - 3600.0, steps[0].moment.t + 60.0);
    told.holes = holes.into_iter().flatten().filter(|h| h.1 > from && h.0 < to).map(|h| h.2).collect();
    Some(told)
}
