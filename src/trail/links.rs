//! Joins what the logs say into connections: who opened one to whom, when, and which logs saw it.
use crate::trail::lines::{self, Said};
use std::collections::HashMap;
use crate::clocks::parallel;
use crate::clocks::read::{Event, Log};

const SAME: f64 = 30.0; // seconds: sightings of one connection in several logs may be this far apart, plus the clock error

pub type Seen = Vec<(usize, u32)>; // log, and the event's place in it

pub struct Link {
    pub src: u32,
    pub dst: u32,
    pub dport: Option<u16>,
    pub t: f64,
    pub err: f64,
    pub seen: Seen,
    pub more: Seen, // further lines of the same logs about it, such as the sign-in over it
    pub stopped: bool,
}

/// Every address and device name once, so the rest works with numbers.
#[derive(Default)]
pub struct Names {
    pub list: Vec<String>,
    numbers: HashMap<String, u32>,
    held: HashMap<u32, Vec<(f64, u32)>>,
}

impl Names {
    pub fn id(&mut self, name: &str) -> u32 {
        if let Some(&n) = self.numbers.get(name) {
            return n;
        }
        let n = self.list.len() as u32;
        self.list.push(name.to_string());
        self.numbers.insert(name.to_string(), n);
        n
    }
    pub fn find(&self, name: &str) -> Option<u32> {
        self.numbers.get(name).copied()
    }
    pub fn name(&self, id: u32) -> &str {
        &self.list[id as usize]
    }
    /// Which device held an address at a moment, from DHCP lines. Without them the address is the name.
    pub fn who(&mut self, ip: u32, t: f64) -> u32 {
        let Some(h) = self.held.get(&ip) else { return ip };
        if h.iter().all(|x| x.1 == h[0].1) {
            return h[0].1;
        }
        match h.partition_point(|x| x.0 <= t) {
            0 => {
                let n = format!("unknown holder of {}", self.name(ip));
                self.id(&n)
            }
            n => h[n - 1].1,
        }
    }
}

pub type Placed = Vec<Vec<Option<(f64, f64)>>>;
pub type Named = Vec<HashMap<u32, Vec<(String, String)>>>;

pub struct Found {
    pub links: Vec<Link>,
    pub names: Names,
    pub own: Vec<Option<u32>>,
    pub guessed: Vec<(usize, u32)>,
    pub homeless: Vec<(usize, usize)>,
    pub unplaced: usize,
    pub accounts: HashMap<(usize, u32), String>, // the account a line is about
    pub sessions: super::sessions::Sessions,
}

enum Line {
    Lease(String, String, Option<String>),
    Said(Said),
}

struct Row {
    t: f64,
    err: f64,
    log: usize,
    at: u32,
    src: Option<u32>,
    dst: Option<u32>,
    sport: Option<u16>,
    dport: Option<u16>,
    stopped: bool,
}

pub fn collect(logs: &[Log], placed: &Placed, named: &Named, given: &[Option<String>], labels: &[(String, String)], threads: usize) -> Found {
    let mut names = Names::default();
    let mut accounts = HashMap::new();
    let (mut rows, mut leases, mut unplaced) = (Vec::<Row>::new(), Vec::new(), 0);
    for (n, log) in logs.iter().enumerate() {
        let pieces: Vec<&[Event]> = log.events.chunks(4096).collect();
        let read = parallel(&pieces, threads, |p| p.iter().map(|e| match lines::lease(e.raw) {
            Some((a, m, h)) => (Some(Line::Lease(a, m, h)), None),
            None => {
                let row = named[n].get(&e.line).map(Vec::as_slice);
                (lines::read(e.raw, row).map(Line::Said), super::accounts::account(e.raw, row))
            }
        }).collect::<Vec<_>>());
        for (at, (line, who)) in read.into_iter().flatten().enumerate() {
            if let Some(who) = who {
                accounts.insert((n, at as u32), who);
            }
            match (line, placed[n][at]) {
                (Some(Line::Lease(ip, mac, host)), Some(p)) => leases.push((ip, p.0, mac, host)),
                (Some(Line::Said(_)), None) => unplaced += 1,
                (Some(Line::Said(s)), Some((t, err))) => {
                    let (src, dst) = (s.src.map(|x| names.id(&x)), s.dst.map(|x| names.id(&x)));
                    rows.push(Row { t, err, log: n, at: at as u32, src, dst, sport: s.sport, dport: s.dport, stopped: s.stopped });
                }
                _ => {}
            }
        }
    }
    // names that Windows logs give to addresses, unless the address was handed out by DHCP and may have moved
    for (ip, name) in labels {
        if !leases.iter().any(|l| l.0 == *ip) {
            leases.push((ip.clone(), 0.0, String::new(), Some(name.clone())));
        }
    }
    let mut named_leases: Vec<(u32, f64, String)> = leases.into_iter().map(|(ip, t, mac, host)| {
        let label = format!("{} ({ip})", host.unwrap_or(mac));
        (names.id(&ip), t, label)
    }).collect();
    named_leases.sort_by(|a, b| a.1.total_cmp(&b.1).then_with(|| a.2.cmp(&b.2)));
    for (ip, t, label) in named_leases {
        let who = names.id(&label);
        names.held.entry(ip).or_default().push((t, who));
    }
    rows.sort_by(|a, b| a.t.total_cmp(&b.t));

    // a log that only says "from X port P": the firewall line with the same X and P names the device that wrote it
    let mut own: Vec<Option<u32>> = given.iter().map(|g| g.as_ref().map(|g| names.id(g))).collect();
    let mut full: HashMap<(u32, u16), Vec<(f64, f64, u32)>> = HashMap::new();
    for r in &rows {
        if let (Some(s), Some(d), Some(p)) = (r.src, r.dst, r.sport) {
            full.entry((s, p)).or_default().push((r.t, r.err, d));
        }
    }
    let mut votes: Vec<Vec<(u32, usize)>> = vec![Vec::new(); logs.len()];
    let mut voted = Vec::new();
    for r in &rows {
        let (Some(s), None, Some(p), None) = (r.src, r.dst, r.sport, own[r.log]) else { continue };
        for &(t, err, d) in full.get(&(s, p)).into_iter().flatten() {
            if (r.t - t).abs() <= SAME + r.err + err {
                if votes[r.log].is_empty() {
                    voted.push(r.log);
                }
                match votes[r.log].iter_mut().find(|v| v.0 == d) {
                    Some(v) => v.1 += 1,
                    None => votes[r.log].push((d, 1)),
                }
            }
        }
    }
    let mut guessed = Vec::new();
    for n in voted {
        let v = &mut votes[n];
        v.sort_by_key(|x| std::cmp::Reverse(x.1));
        if v[0].1 >= 3 && v[0].1 >= 4 * v.get(1).map_or(0, |x| x.1) {
            own[n] = Some(v[0].0);
            guessed.push((n, v[0].0));
        }
    }

    let (mut links, mut homeless) = (Vec::<Link>::new(), Vec::<(usize, usize)>::new());
    let mut last: HashMap<(u32, Option<u16>, u32, bool), usize> = HashMap::new();
    for r in rows {
        let me = own[r.log];
        let (s, d) = (r.src.or(me), r.dst.or(me));
        let (Some(s), Some(d)) = (s, d) else {
            match homeless.iter_mut().find(|h| h.0 == r.log) {
                Some(h) => h.1 += 1,
                None => homeless.push((r.log, 1)),
            }
            continue;
        };
        if s == d {
            continue;
        }
        let has_port = r.sport.is_some();
        let key = (s, if has_port { r.sport } else { r.dport }, d, has_port);
        let old = last.get(&key).copied().filter(|&o| {
            let o = &links[o];
            let gap = (r.t - o.t).abs();
            if has_port {
                gap <= SAME + r.err + o.err && (r.dport.is_none() || o.dport.is_none() || r.dport == o.dport)
            } else {
                !o.seen.iter().any(|x| x.0 == r.log) && gap <= 2.0 + r.err + o.err
            }
        });
        if let Some(o) = old {
            let o = &mut links[o];
            if !o.seen.iter().any(|x| x.0 == r.log) {
                o.seen.push((r.log, r.at));
            } else {
                o.more.push((r.log, r.at));
            }
            o.dport = o.dport.or(r.dport);
            o.stopped &= r.stopped;
            if r.err < o.err {
                (o.t, o.err) = (r.t, r.err);
            }
            continue;
        }
        last.insert(key, links.len());
        links.push(Link { src: s, dst: d, dport: r.dport, t: r.t, err: r.err, seen: vec![(r.log, r.at)], more: Vec::new(), stopped: r.stopped });
    }
    links.sort_by(|a, b| a.t.total_cmp(&b.t));
    Found { links, names, own, guessed, homeless, unplaced, accounts, sessions: super::sessions::collect(logs, named) }
}
