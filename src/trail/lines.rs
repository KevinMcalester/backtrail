//! Reads one log line: which address opened a connection to which. The rules are the same as in whostarted/links.py.
use std::net::IpAddr;

const SRC: [&str; 12] = ["src", "srcip", "src_ip", "saddr", "srcaddr", "source_ip", "source.ip", "sourceip", "source address", "id.orig_h", "client_ip", "clientip"];
const DST: [&str; 11] = ["dst", "dstip", "dst_ip", "daddr", "dstaddr", "dest_ip", "destination_ip", "destination.ip", "destinationip", "destination address", "id.resp_h"];
const SPORT: [&str; 10] = ["spt", "sport", "src_port", "srcport", "source_port", "source.port", "sourceport", "source port", "id.orig_p", "client_port"];
const DPORT: [&str; 11] = ["dpt", "dport", "dst_port", "dstport", "dest_port", "destination_port", "destination.port", "destinationport", "destination port", "id.resp_p", "server_port"];
const STOPPED: [&str; 9] = ["deny", "denied", "drop", "dropped", "block", "blocked", "reject", "rejected", "refused"];

/// What a line says. `src` or `dst` is missing when the log leaves out its own address.
#[derive(Default, Debug, PartialEq, Clone)]
pub struct Said {
    pub src: Option<String>,
    pub sport: Option<u16>,
    pub dst: Option<String>,
    pub dport: Option<u16>,
    pub stopped: bool,
}

fn space(c: u8) -> bool {
    matches!(c, 9..=13 | 28..=32)
}

fn word(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c >= 0x80
}

fn skip(b: &[u8], mut i: usize) -> usize {
    while b.get(i).is_some_and(|&c| space(c)) {
        i += 1;
    }
    i
}

fn starts(b: &[u8], at: usize, what: &str) -> Option<usize> {
    let end = at + what.len();
    b.get(at..end)?.eq_ignore_ascii_case(what.as_bytes()).then_some(end)
}

pub fn ip(v: &str) -> Option<String> {
    let v = v.trim();
    if let Some((a, zone)) = v.split_once('%') {
        return match a.parse().ok()? {
            IpAddr::V6(x) if !zone.is_empty() && !zone.contains('%') => Some(format!("{x}%{zone}")),
            _ => None,
        };
    }
    v.parse::<IpAddr>().ok().map(|x| x.to_string())
}

fn port(v: &str) -> Option<u16> {
    if v.is_empty() || !v.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    v.trim_start_matches('0').parse().ok()
}

fn text(b: &[u8]) -> &str {
    std::str::from_utf8(b).unwrap_or("")
}

impl Said {
    fn name(&mut self, key: &str, value: &str) {
        let k = key.to_ascii_lowercase();
        let k = k.as_str();
        if SRC.contains(&k) {
            self.src = self.src.take().or_else(|| ip(value));
        } else if k == "src_device" {
            self.src = self.src.take().or_else(|| Some(value.to_string())); // a name, put there by hayabusa.rs
        } else if DST.contains(&k) || k == "server_ip" {
            self.dst = self.dst.take().or_else(|| ip(value));
        } else if SPORT.contains(&k) {
            self.sport = self.sport.or_else(|| port(value));
        } else if DPORT.contains(&k) {
            self.dport = self.dport.or_else(|| port(value));
        }
    }
    fn empty(&self) -> bool {
        self.src.is_none() && self.dst.is_none() && self.sport.is_none() && self.dport.is_none()
    }
}

/// KEY=value pairs, as firewalls write them.
fn pairs(b: &[u8], out: &mut Said) {
    let named = |c: u8| c.is_ascii_alphabetic() || c == b'_' || c == b'.';
    let ends = |c: u8| space(c) || matches!(c, b'"' | b',' | b';');
    let mut i = 0;
    while i < b.len() {
        if !named(b[i]) {
            i += 1;
            continue;
        }
        let from = i;
        while i < b.len() && named(b[i]) {
            i += 1;
        }
        let to = i;
        let at = skip(b, i);
        if b.get(at) != Some(&b'=') {
            continue;
        }
        let mut v = skip(b, at + 1);
        if b.get(v) == Some(&b'"') {
            v += 1;
        }
        let end = b[v.min(b.len())..].iter().position(|&c| ends(c)).map_or(b.len(), |n| v + n);
        if end > v {
            out.name(text(&b[from..to]), text(&b[v..end]));
            i = end;
        }
    }
}

/// The end of something shaped like 10.0.0.5 that starts here. It may still be no real address, such as 999.0.0.1.
fn address(b: &[u8], mut i: usize) -> Option<usize> {
    for part in 0..4 {
        if part > 0 {
            if b.get(i) != Some(&b'.') {
                return None;
            }
            i += 1;
        }
        let n = b[i.min(b.len())..].iter().take(3).take_while(|c| c.is_ascii_digit()).count();
        if n == 0 {
            return None;
        }
        i += n;
    }
    Some(i)
}

/// True if the text ends an address or port here, and does not go on with more digits.
fn done(b: &[u8], i: usize) -> bool {
    let i = i + usize::from(b.get(i) == Some(&b'.'));
    !b.get(i).is_some_and(u8::is_ascii_digit)
}

fn digits(b: &[u8], i: usize) -> usize {
    b[i.min(b.len())..].iter().take_while(|c| c.is_ascii_digit()).count()
}

type Place = (Option<String>, Option<u16>);

/// An address with ":443" or " port 443" after it.
fn place(b: &[u8], at: usize, spelled: bool) -> Option<Place> {
    let end = address(b, at)?;
    let from = if b.get(end) == Some(&b':') {
        Some(end + 1)
    } else if spelled && skip(b, end) > end {
        starts(b, skip(b, end), "port").filter(|&i| skip(b, i) > i).map(|i| skip(b, i))
    } else {
        None
    };
    let a = ip(text(&b[at..end]));
    if let Some(p) = from {
        let n = digits(b, p);
        if (1..=5).contains(&n) && done(b, p + n) {
            return Some((a, port(text(&b[p..p + n]))));
        }
    }
    done(b, end).then_some((a, None))
}

/// "10.0.0.5:50000 -> 10.0.0.9:445", also with => or the word "to".
fn arrow(b: &[u8]) -> Option<(Place, Place)> {
    for i in 0..b.len() {
        if !b[i].is_ascii_digit() || (i > 0 && (b[i - 1].is_ascii_digit() || b[i - 1] == b'.')) {
            continue;
        }
        let Some(end) = address(b, i) else { continue };
        let (mut j, mut p) = (end, None);
        if b.get(end) == Some(&b':') {
            let n = digits(b, end + 1);
            if !(1..=5).contains(&n) {
                continue;
            }
            j = end + 1 + n;
            p = port(text(&b[end + 1..j]));
        }
        let gap = skip(b, j);
        let after = if b[gap..].starts_with(b"->") || b[gap..].starts_with(b"=>") {
            gap + 2
        } else if b[gap..].starts_with("→".as_bytes()) {
            gap + 3
        } else if b[gap..].starts_with(b"to") && gap > j && !b.get(gap + 2).is_some_and(|&c| word(c)) {
            gap + 2
        } else {
            continue;
        };
        if let Some(other) = place(b, skip(b, after), false) {
            return Some(((ip(text(&b[i..end])), p), other));
        }
    }
    None
}

/// "from 10.0.0.5 port 50000" or "to 10.0.0.9:445".
fn after(b: &[u8], what: &str) -> Option<Place> {
    (0..b.len()).filter(|&i| i == 0 || !word(b[i - 1])).find_map(|i| {
        let end = starts(b, i, what)?;
        let at = skip(b, end);
        if at > end { place(b, at, true) } else { None }
    })
}

/// Web server logs start with the visitor: "10.0.0.5 - - ".
fn visitor(b: &[u8]) -> Option<String> {
    let at = skip(b, 0);
    let mut i = address(b, at)?;
    let who = ip(text(&b[at..i]));
    for _ in 0..2 {
        if b.get(i) != Some(&b' ') {
            return None;
        }
        let n = b[i + 1..].iter().take_while(|&&c| !space(c)).count();
        if n == 0 {
            return None;
        }
        i += 1 + n;
    }
    if b.get(i) == Some(&b' ') { who } else { None }
}

fn stopped(b: &[u8]) -> bool {
    let mut i = 0;
    while i < b.len() {
        if !word(b[i]) {
            i += 1;
            continue;
        }
        let n = b[i..].iter().take_while(|&&c| word(c)).count();
        if (4..=8).contains(&n) && STOPPED.iter().any(|w| b[i..i + n].eq_ignore_ascii_case(w.as_bytes())) {
            return true;
        }
        i += n;
    }
    false
}

/// Reads one JSON object into "a.b" -> text pairs. Lists are checked, but skipped unless asked for. Nothing if the line is not valid.
struct Json<'a> {
    b: &'a [u8],
    i: usize,
    lists: bool,
    out: Vec<(String, String)>,
}

impl Json<'_> {
    fn eat(&mut self, c: u8) -> Option<()> {
        self.gap();
        (self.b.get(self.i) == Some(&c)).then(|| self.i += 1)
    }
    fn gap(&mut self) {
        while matches!(self.b.get(self.i), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i += 1;
        }
    }
    fn string(&mut self) -> Option<String> {
        self.eat(b'"')?;
        let mut v = Vec::new();
        loop {
            let c = *self.b.get(self.i)?;
            self.i += 1;
            match c {
                b'"' => return Some(String::from_utf8_lossy(&v).into_owned()),
                b'\\' => {
                    let e = *self.b.get(self.i)?;
                    self.i += 1;
                    match e {
                        b'"' | b'\\' | b'/' => v.push(e),
                        b'n' | b't' | b'r' | b'b' | b'f' => v.push(b' '),
                        b'u' => {
                            let h = self.b.get(self.i..self.i + 4)?;
                            let n = u32::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok()?;
                            self.i += 4;
                            v.extend(char::from_u32(n).unwrap_or('?').to_string().bytes());
                        }
                        _ => return None,
                    }
                }
                0..=31 => return None,
                _ => v.push(c),
            }
        }
    }
    fn value(&mut self, name: &str, keep: bool, depth: usize) -> Option<()> {
        self.gap();
        match self.b.get(self.i)? {
            _ if depth > 200 => None,
            b'{' => {
                self.i += 1;
                if self.eat(b'}').is_some() {
                    return Some(());
                }
                loop {
                    self.gap();
                    let k = self.string()?;
                    self.eat(b':')?;
                    let full = if name.is_empty() { k } else { format!("{name}.{k}") };
                    self.value(&full, keep, depth + 1)?;
                    if self.eat(b',').is_none() {
                        return self.eat(b'}');
                    }
                }
            }
            b'[' => {
                self.i += 1;
                if self.eat(b']').is_some() {
                    return Some(());
                }
                loop {
                    self.value(name, keep && self.lists, depth + 1)?;
                    if self.eat(b',').is_none() {
                        return self.eat(b']');
                    }
                }
            }
            b'"' => {
                let v = self.string()?;
                if keep {
                    self.out.push((name.to_string(), v));
                }
                Some(())
            }
            _ => {
                let n = self.b[self.i..].iter().take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.')).count();
                let v = text(&self.b[self.i..self.i + n]);
                let number = v.trim_start_matches('-').starts_with(|c: char| c.is_ascii_digit()) && v.parse::<f64>().is_ok();
                if !number && !matches!(v, "true" | "false" | "null" | "NaN" | "Infinity" | "-Infinity") {
                    return None;
                }
                if keep {
                    self.out.push((name.to_string(), v.to_string()));
                }
                self.i += n;
                Some(())
            }
        }
    }
}

/// The names and values in a line that is one JSON object.
pub fn json(raw: &[u8]) -> Option<Vec<(String, String)>> {
    json_with(raw, false)
}

/// `lists`: what is in a list counts too, each with the name of the list.
pub fn json_with(raw: &[u8], lists: bool) -> Option<Vec<(String, String)>> {
    let mut j = Json { b: raw, i: 0, lists, out: Vec::new() };
    j.value("", true, 0)?;
    j.gap();
    (skip(raw, j.i) == raw.len()).then_some(j.out)
}

/// `named`: the line's values with their column names, for files that have them.
pub fn read(raw: &[u8], named: Option<&[(String, String)]>) -> Option<Said> {
    let mut f = Said::default();
    if let Some(n) = named {
        n.iter().for_each(|(k, v)| f.name(k, v));
    } else if raw.get(skip(raw, 0)) == Some(&b'{') {
        json(raw).iter().flatten().for_each(|(k, v)| f.name(k, v));
    }
    if f.empty() {
        pairs(raw, &mut f);
    }
    if f.src.is_none() || f.dst.is_none() {
        if let Some(((s, sp), (d, dp))) = arrow(raw) {
            f = Said { src: s, sport: sp, dst: d, dport: dp, stopped: false };
        } else if f.empty() {
            let (a, b) = (after(raw, "from"), after(raw, "to"));
            if a.is_none() && b.is_none() {
                f.src = visitor(raw);
                f.dport = f.src.is_some().then_some(80);
            }
            if let Some((s, p)) = a {
                (f.src, f.sport) = (s, p);
            }
            if let Some((d, p)) = b {
                (f.dst, f.dport) = (d, p);
            }
        }
    }
    if (f.src.is_none() && f.dst.is_none()) || f.src == f.dst {
        return None;
    }
    if let (Some(_), Some(_), Some(sp), Some(dp)) = (&f.src, &f.dst, f.sport, f.dport) {
        if sp < 1024 && dp >= 1024 {
            // a reply: the other side opened it
            f = Said { src: f.dst, sport: f.dport, dst: f.src, dport: f.sport, stopped: false };
        }
    }
    f.stopped = stopped(raw);
    Some(f)
}

/// "DHCPACK on 10.0.0.5 to aa:bb:cc:dd:ee:01 (till)": address, card address, name.
pub fn lease(raw: &[u8]) -> Option<(String, String, Option<String>)> {
    let at = raw.windows(7).position(|w| w.eq_ignore_ascii_case(b"DHCPACK"))? + 7;
    if raw.get(at).is_some_and(|&c| word(c)) {
        return None;
    }
    let (from, to) = (at..raw.len()).find_map(|i| {
        let e = if raw[i].is_ascii_digit() && !word(raw[i - 1]) { address(raw, i)? } else { return None };
        (!raw.get(e).is_some_and(|&c| word(c))).then_some((i, e))
    })?;
    let mac = (to..raw.len().saturating_sub(16)).find(|&i| (0..17).all(|k| if k % 3 == 2 { raw[i + k] == b':' } else { raw[i + k].is_ascii_hexdigit() }))?;
    let end = mac + 17;
    let open = skip(raw, end);
    let host = (open > end && raw.get(open) == Some(&b'(')).then(|| {
        let n = raw[open + 1..].iter().position(|&c| c == b')')?;
        (n > 0).then(|| String::from_utf8_lossy(&raw[open + 1..open + 1 + n]).into_owned())
    }).flatten();
    Some((text(&raw[from..to]).to_string(), text(&raw[mac..end]).to_ascii_lowercase(), host))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_lines() {
        let full = |stopped| Some((Some("10.0.0.5"), Some(50000), Some("10.0.0.9"), Some(445), stopped));
        for (raw, want) in [
            ("ACCEPT SRC=10.0.0.5 DST=10.0.0.9 PROTO=TCP SPT=50000 DPT=445", full(false)),
            ("action=\"deny\" srcip=10.0.0.5 srcport=50000 dstip=10.0.0.9 dstport=445", full(true)),
            ("{\"source\":{\"ip\":\"10.0.0.5\",\"port\":50000},\"x\":[1,{}],\"destination\":{\"ip\":\"10.0.0.9\",\"port\":445}}", full(false)),
            ("{TCP} 10.0.0.5:50000 -> 10.0.0.9:445", full(false)),
            ("SRC=10.0.0.9 DST=10.0.0.5 SPT=445 DPT=50000", full(false)),
            ("it connected to 10.0.0.9.", Some((None, None, Some("10.0.0.9"), None, false))),
            ("moved from 1.2.3.4.5 to 1.2.3.4.6", None),
            ("SRC=999.0.0.1 DST=10.0.0.300", None),
        ] {
            let got = read(raw.as_bytes(), None);
            assert_eq!(got.as_ref().map(|f| (f.src.as_deref(), f.sport, f.dst.as_deref(), f.dport, f.stopped)), want, "{raw}");
        }
        assert_eq!(lease(b"DHCPACK on 10.0.0.5 to AA:bb:cc:dd:ee:01 (till) via eth0"),
                   Some(("10.0.0.5".into(), "aa:bb:cc:dd:ee:01".into(), Some("till".into()))));
    }
}
