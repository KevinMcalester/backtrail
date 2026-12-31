//! Reads ordinary log files into events, in parallel. The rules began as those in whoseclock/read.py.
use std::fs;
use std::io;
use std::path::Path;
use std::time::UNIX_EPOCH;

const TIME_KEYS: [&str; 8] = ["timestamp", "@timestamp", "time", "ts", "datetime", "date", "timecreated", "eventtime"];
const MAX_WORDS: usize = 60;
const MONTHS: [&[u8]; 12] = [b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec"];

/// Something a line mentions: where it stands in the line's text, and a hash of it. Kept small on purpose,
/// since a big log has millions. Numbers and ports count as "#123", so they never mix with names.
#[derive(Clone, Copy)]
pub struct Word {
    pub hash: u64,
    at: u32,
    len: u32, // the top two bits say "this is a number" and "it has a digit"
}

const NUMBER: u32 = 1 << 31;
const DIGIT: u32 = 1 << 30;

impl Word {
    fn bytes<'a>(&self, body: &'a [u8]) -> &'a [u8] {
        &body[self.at as usize..][..(self.len & (DIGIT - 1)) as usize]
    }
    /// Is it the name of a detail, as in "User: ann ¦ Process: x"?
    pub fn names_detail(&self, e: &Event) -> bool {
        let (from, to) = (self.at as usize, self.at as usize + self.bytes(e.body).len());
        e.body[to..].starts_with(b": ") && (from == 0 || e.body[..from].ends_with("¦ ".as_bytes()))
    }
    pub fn text(&self, e: &Event) -> String {
        let t = String::from_utf8_lossy(self.bytes(e.body)).to_ascii_lowercase();
        if self.len & NUMBER != 0 { format!("#{t}") } else { t }
    }
    pub fn has_digit(&self) -> bool {
        self.len & DIGIT != 0
    }
    /// The first sixteen characters as a number, so most comparisons need no text.
    pub fn prefix(&self, e: &Event) -> u128 {
        let mut b = [0u8; 16];
        let mut n = 0;
        if self.len & NUMBER != 0 {
            b[0] = b'#';
            n = 1;
        }
        for (slot, c) in b[n..].iter_mut().zip(self.bytes(e.body)) {
            *slot = c.to_ascii_lowercase();
        }
        u128::from_be_bytes(b)
    }
    /// Alphabetical order of two words that start with the same sixteen characters.
    pub fn after_prefix(&self, e: &Event, other: &Word, o: &Event) -> std::cmp::Ordering {
        let low = |c: &u8| c.to_ascii_lowercase();
        self.bytes(e.body).iter().map(low).cmp(other.bytes(o.body).iter().map(low))
    }
    fn new(body: &[u8], from: usize, to: usize, number: bool) -> Self {
        const K: u64 = 0x9E37_79B9_7F4A_7C15;
        let mix = |h: u64, v: u64| {
            let m = ((h ^ v) as u128).wrapping_mul(0xA076_1D64_78BD_642F_E703_7ED1_A0B4_28DB);
            (m as u64) ^ ((m >> 64) as u64)
        };
        let text = &body[from..to];
        let mut h = K ^ text.len() as u64 ^ if number { 1 << 40 } else { 0 };
        for part in text.chunks(8) {
            let mut b = [0u8; 8];
            for (slot, c) in b.iter_mut().zip(part) {
                *slot = c.to_ascii_lowercase();
            }
            h = mix(h, u64::from_le_bytes(b)).wrapping_add(K);
        }
        let digit = number || text.iter().any(u8::is_ascii_digit);
        Word { hash: mix(h, K), at: from as u32, len: (to - from) as u32 | if number { NUMBER } else { 0 } | if digit { DIGIT } else { 0 } }
    }
}

#[derive(Clone, Copy)]
pub struct Event {
    pub t: f64,
    pub line: u32,
    pub words: &'static [Word],
    pub raw: &'static [u8],
    /// the text that the words point into
    pub body: &'static [u8],
}

impl Event {
    /// An event from parts: `head` is shown, but only `body` is used to compare clocks.
    pub fn made(t: f64, line: u32, head: &str, body: &str) -> Event {
        let raw = leak(format!("{head}{body}").into_bytes());
        let body = &raw[head.len()..];
        let (mut words, mut ips) = (Vec::new(), Vec::new());
        words_of(body, (body.len(), body.len()), &mut words, &mut ips);
        Event { t, line, words: Box::leak(words.into_boxed_slice()), raw, body }
    }
}

/// Where a log talks about its own clock (see evidence.rs).
#[derive(Default)]
pub struct Notes {
    pub corrected: Vec<(u32, f64, f64)>,
    pub servers: Vec<String>,
}

pub struct Log {
    pub name: String,
    pub events: Vec<Event>,
    pub skipped: usize,
    pub notes: Notes,
}

pub struct Options {
    pub tz_seconds: i64,
    pub year: Option<i64>,
}

fn digits(b: &[u8], at: usize, n: usize) -> Option<i64> {
    let s = b.get(at..at + n)?;
    s.iter().try_fold(0i64, |v, c| c.is_ascii_digit().then(|| v * 10 + (c - b'0') as i64))
}

/// Days since 1970 for a real calendar date.
pub fn days(y: i64, m: i64, d: i64) -> Option<i64> {
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let most = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if !(1..=9999).contains(&y) || !(1..=12).contains(&m) || d < 1 || d > most[m as usize - 1] {
        return None;
    }
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    Some(era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468)
}

fn seconds(y: i64, mo: i64, d: i64, h: i64, mi: i64, s: i64) -> Option<i64> {
    if h > 23 || mi > 59 || s > 59 {
        return None;
    }
    Some(days(y, mo, d)? * 86_400 + h * 3600 + mi * 60 + s)
}

fn is_word(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

fn is_space(c: u8) -> bool {
    matches!(c, 9..=13 | 32)
}

/// Finds "2026-07-02T12:00:00.5+02:00" and its relatives, also with 2026/07/02: (start, end, seconds since 1970 if it is a real date).
pub fn find_iso(b: &[u8], tz: i64) -> Option<(usize, usize, Option<f64>)> {
    let mut i = 0;
    while i + 19 <= b.len() {
        // the fifth character has to be a dash or a slash
        let Some(k) = b[i + 4..].iter().position(|&c| matches!(c, b'-' | b'/')) else { return None };
        i += k;
        if i + 19 > b.len() {
            return None;
        }
        let ok = b[i + 7] == b[i + 4] && matches!(b[i + 10], b'T' | b' ') && b[i + 13] == b':' && b[i + 16] == b':';
        let parts = if ok {
            (|| Some((digits(b, i, 4)?, digits(b, i + 5, 2)?, digits(b, i + 8, 2)?, digits(b, i + 11, 2)?, digits(b, i + 14, 2)?, digits(b, i + 17, 2)?)))()
        } else {
            None
        };
        let Some((y, mo, d, h, mi, s)) = parts else {
            i += 1;
            continue;
        };
        let mut e = i + 19;
        let mut micro = 0i64;
        if matches!(b.get(e), Some(b'.' | b',')) && b.get(e + 1).is_some_and(u8::is_ascii_digit) {
            e += 1;
            let mut n = 0;
            while let Some(c) = b.get(e).filter(|c| c.is_ascii_digit()) {
                if n < 6 {
                    micro = micro * 10 + (c - b'0') as i64;
                    n += 1;
                }
                e += 1;
            }
            micro *= 10i64.pow(6 - n);
        }
        let z = e + usize::from(b.get(e).is_some_and(|&c| is_space(c)));
        let (mut off, mut good) = (tz, true);
        if b.get(z) == Some(&b'Z') && !b.get(z + 1).is_some_and(|&c| is_word(c)) {
            off = 0;
            e = z + 1;
        } else if let Some(sign @ (b'+' | b'-')) = b.get(z) {
            let colon = usize::from(b.get(z + 3) == Some(&b':'));
            if let (Some(hh), Some(mm)) = (digits(b, z + 1, 2), digits(b, z + 3 + colon, 2)) {
                good = hh < 24 && mm < 60;
                off = (hh * 3600 + mm * 60) * if *sign == b'-' { -1 } else { 1 };
                e = z + 5 + colon;
            }
        }
        let t = if good { seconds(y, mo, d, h, mi, s).map(|v| ((v - off) * 1_000_000 + micro) as f64 / 1e6) } else { None };
        return Some((i, e, t));
    }
    None
}

/// Finds "[02/Jul/2026:12:00:00 +0000]".
fn find_apache(b: &[u8]) -> Option<(usize, usize, Option<f64>)> {
    let mut i = 0;
    while let Some(k) = b[i..].iter().position(|&c| c == b'[') {
        i += k;
        let p = &b[i..];
        if p.len() >= 28 && p[3] == b'/' && p[7] == b'/' && p[12] == b':' && p[15] == b':' && p[18] == b':' && p[21] == b' '
            && matches!(p[22], b'+' | b'-') && p[27] == b']' && p[4].is_ascii_uppercase() && p[5].is_ascii_lowercase() && p[6].is_ascii_lowercase()
        {
            let f = |a, n| digits(p, a, n);
            if let (Some(d), Some(y), Some(h), Some(mi), Some(s), Some(zh), Some(zm)) = (f(1, 2), f(8, 4), f(13, 2), f(16, 2), f(19, 2), f(23, 2), f(25, 2)) {
                let off = (zh * 3600 + zm * 60) * if p[22] == b'-' { -1 } else { 1 };
                let t = MONTHS.iter().position(|m| *m == &p[4..7]).filter(|_| zm < 60)
                    .and_then(|m| seconds(y, m as i64 + 1, d, h, mi, s)).map(|v| (v - off) as f64);
                return Some((i, i + 28, t));
            }
        }
        i += 1;
    }
    None
}

/// "Jul  2 12:00:00", with no year: (end, month, day, hour, minute, second).
fn find_bsd(b: &[u8]) -> Option<(usize, [i64; 5])> {
    let mut i = 0;
    if b.first() == Some(&b'<') {
        let n = b[1..].iter().take_while(|c| c.is_ascii_digit()).count();
        if (1..=3).contains(&n) && b.get(n + 1) == Some(&b'>') {
            i = n + 2;
        }
    }
    let m = MONTHS.iter().position(|m| b.get(i..i + 3) == Some(*m))? as i64 + 1;
    i += 3;
    let gap = b[i..].iter().take_while(|&&c| c == b' ').count();
    i += gap;
    let n = b[i..].iter().take(2).take_while(|c| c.is_ascii_digit()).count();
    if gap == 0 || n == 0 {
        return None;
    }
    let d = digits(b, i, n)?;
    i += n;
    if b.get(i) != Some(&b' ') || b.get(i + 3) != Some(&b':') || b.get(i + 6) != Some(&b':') {
        return None;
    }
    Some((i + 9, [m, d, digits(b, i + 1, 2)?, digits(b, i + 4, 2)?, digits(b, i + 7, 2)?]))
}

/// Finds "date=2026-07-02 time=12:00:00", with tz="+0200" somewhere after it if the zone is known.
fn find_split(b: &[u8], tz: i64) -> Option<(usize, usize, Option<f64>)> {
    let named = |from: usize, name: &[u8], n: usize| (from..b.len().saturating_sub(name.len() - 1)).find_map(|i| {
        let ok = b[i..].starts_with(name) && (i == 0 || !is_word(b[i - 1]));
        let at = i + name.len() + usize::from(ok && b.get(i + name.len()) == Some(&b'"'));
        ok.then(|| Some((i, at, b.get(at..at + n)?))).flatten()
    });
    let (start, at, date) = named(0, b"date=", 10)?;
    let (next, from, time) = named(at + 10, b"time=", 8)?;
    if next > at + 13 {
        return None;
    }
    let zone = named(from + 8, b"tz=", 5).map_or(&b""[..], |z| z.2);
    let whole = [date, b" ", time, zone].concat();
    let (0, _, t) = find_iso(&whole, tz)? else { return None };
    Some((start, from + 8, t))
}

/// The time of a line that says its year: the one nearest to the start. Later ones are part of the message.
fn first_time(b: &[u8], tz: i64) -> Option<(usize, usize, Option<f64>)> {
    let dated = [find_apache(b), find_iso(b, tz), find_split(b, tz)].into_iter().flatten().min_by_key(|x| x.0);
    let Some((e, v)) = find_epoch(b) else { return dated };
    let v = sane(v);
    // a line can also start with some other long number: then it is nowhere near the date that follows
    let other = !b[..e].contains(&b'.') && dated.and_then(|d| d.2).zip(v).is_some_and(|(d, v)| (d - v).abs() > 366.0 * 86_400.0);
    if other { dated } else { Some((0, e, v)) }
}

/// A line that starts with seconds (or milliseconds) since 1970.
fn find_epoch(b: &[u8]) -> Option<(usize, f64)> {
    let i = b.iter().take_while(|&&c| is_space(c)).count();
    let n = b[i..].iter().take_while(|c| c.is_ascii_digit()).count();
    if b.get(i) != Some(&b'1') || (n != 10 && n != 13) {
        return None;
    }
    let mut e = i + n;
    if n == 10 && b.get(e) == Some(&b'.') {
        let f = b[e + 1..].iter().take_while(|c| c.is_ascii_digit()).count();
        if f > 0 && !b.get(e + 1 + f).is_some_and(|&c| is_word(c)) {
            e += 1 + f;
        }
    }
    if b.get(e).is_some_and(|&c| is_word(c)) {
        return None;
    }
    Some((e, std::str::from_utf8(&b[i..e]).ok()?.parse().ok()?))
}

fn sane(n: f64) -> Option<f64> {
    let n = if n > 1e11 { n / 1000.0 } else { n };
    (n > 1e8 && n < 1e10).then_some(n)
}

/// `month_first`: how this file writes 02-03-2026, if that is known.
fn value_time(v: &[u8], tz: i64, month_first: Option<bool>) -> Option<f64> {
    match std::str::from_utf8(v).ok().and_then(|s| s.trim().parse::<f64>().ok()) {
        Some(n) => sane(n),
        None => find_iso(v, tz).map_or_else(|| other_time(v, tz, month_first), |x| x.2),
    }
}

/// The first two numbers of "22-02-2026 22:00:00", and whether AM or PM follows, which only the US style has.
fn dashed(v: &[u8]) -> Option<(i64, i64, bool)> {
    let v = v.trim_ascii();
    let shape = v.len() >= 19 && [(2, b'-'), (5, b'-'), (10, b' '), (13, b':'), (16, b':')].iter().all(|x| v[x.0] == x.1);
    let half = |w: &[u8]| w.eq_ignore_ascii_case(b"AM") || w.eq_ignore_ascii_case(b"PM");
    shape.then_some(())?;
    Some((digits(v, 0, 2)?, digits(v, 3, 2)?, v.split(|c| *c == b' ').any(half)))
}

/// Times that start with the day or the month: "22-02-2026 22:00:00.123 +02:00", "02-22-2026 10:00:00.123 PM -06:00"
/// and "Sun, 22 Feb 2026 22:00:00 -0600". They are put in the usual order and read as usual.
fn other_time(v: &[u8], tz: i64, month_first: Option<bool>) -> Option<f64> {
    let s = std::str::from_utf8(v).ok()?.trim();
    let iso = if let Some((a, b, half)) = dashed(v) {
        let (m, d) = if half || month_first? { (a, b) } else { (b, a) };
        let mut parts = s[11..].split(' ');
        let (time, mut zone) = (parts.next()?, parts.next().unwrap_or(""));
        let mut h = digits(time.as_bytes(), 0, 2)?;
        if half {
            (1..=12).contains(&h).then_some(())?;
            h = h % 12 + if zone.eq_ignore_ascii_case("PM") { 12 } else { 0 };
            zone = parts.next().unwrap_or("");
        }
        format!("{}-{m:02}-{d:02} {h:02}{} {zone}", &s[6..10], &time[2..])
    } else {
        let w: Vec<&str> = s.split_once(',')?.1.split_whitespace().collect();
        let [d, m, y, time, zone] = w[..] else { return None };
        let m = MONTHS.iter().position(|x| *x == m.as_bytes())? + 1;
        format!("{y}-{m:02}-{d:0>2} {time} {zone}")
    };
    let (from, to, t) = find_iso(iso.as_bytes(), tz)?;
    if from == 0 && to == iso.trim_end().len() { t } else { None }
}

/// Is 02-03-2026 the third of February or the second of March? Only a day above 12 somewhere in the file tells.
fn order<'a>(times: impl Iterator<Item = &'a [u8]>) -> Result<Option<bool>, &'static str> {
    let (mut month, mut day, mut open) = (false, false, false);
    for (a, b, half) in times.filter_map(dashed) {
        month |= half || b > 12;
        day |= a > 12;
        open |= a != b;
    }
    match (month, day) {
        (true, true) => Err("some of its dates start with the day and some with the month"),
        (false, false) if open => Err("its dates could start with the day or with the month, and no date in it tells which"),
        (false, false) => Ok(Some(true)),
        _ => Ok(Some(month)),
    }
}

fn has(b: &[u8], what: &[u8]) -> bool {
    b.windows(what.len()).any(|w| w == what)
}

/// One line of a Hayabusa timeline in JSON.
fn timeline(line: &[u8]) -> bool {
    line.first() == Some(&b'{') && has(line, b"\"Computer\"") && (has(line, b"\"RuleTitle\"") || has(line, b"\"hayabusa\""))
}

/// A Windows event in JSON, as log collectors save it. NXLog writes the computer's own time without its zone, and next to
/// it the time it was passed on, in UTC: that tells the zone.
fn windows_time(line: &[u8], tz: i64) -> Option<f64> {
    let at = |k: &[u8]| {
        let from = line.windows(k.len()).position(|w| w == k)? + k.len();
        find_iso(line[from..].split(|&c| c == b'"').nth(1)?, tz)
    };
    if !has(line, b"\"Channel\"") {
        return None;
    }
    if let Some(x) = at(b"\"SystemTime\"") {
        return x.2;
    }
    let own = at(b"\"EventTime\"")?.2?;
    let zone = at(b"\"@timestamp\"").and_then(|x| x.2).map_or(0.0, |sent| ((sent - own) / 900.0).round() * 900.0);
    Some(own + if zone.abs() <= 14.0 * 3600.0 { zone } else { 0.0 })
}

/// The time in a line of a JSON timeline.
fn json_time(line: &[u8]) -> Option<&[u8]> {
    let at = [&b"\"Timestamp\""[..], b"\"datetime\""].iter().find_map(|k| Some(line.windows(k.len()).position(|w| w == *k)? + k.len()))?;
    line[at..].split(|&c| c == b'"').nth(1)
}

/// JSON with every record spread over many lines: puts each record on the line where it opens, and leaves the lines
/// after it empty, so that the numbers stay right. A record that never closes becomes a line without a time.
fn unfold(text: &[u8]) -> Option<Vec<u8>> {
    let first = text.split(|&c| c == b'\n').map(|l| l.trim_ascii()).find(|l| !l.is_empty())?;
    if ![&b"{"[..], b"[", b"[{"].contains(&first) {
        return None;
    }
    let mut out = Vec::with_capacity(text.len());
    // lines held back until their record is complete, and the indent of its first line
    let (mut held, mut lines, mut indent, mut depth) = (Vec::new(), 0, 0, 0usize);
    let give = |out: &mut Vec<u8>, held: &mut Vec<u8>, lines: &mut usize, good: bool| {
        out.extend_from_slice(if good { held } else { b"?" });
        out.extend(std::iter::repeat_n(b'\n', *lines));
        held.clear();
        *lines = 0;
    };
    for line in text.split(|&c| c == b'\n') {
        let (body, margin) = (line.trim_ascii(), line.len() - line.trim_ascii_start().len());
        if depth > 0 && margin <= indent && body.first() == Some(&b'{') {
            give(&mut out, &mut held, &mut lines, false);
            depth = 0;
        }
        lines += 1;
        let mut body = body;
        if depth == 0 {
            indent = margin;
            while let Some((b'[' | b']' | b',' | b' ', rest)) = body.split_first() {
                body = rest;
            }
        }
        let (mut quoted, mut slash, mut end) = (false, false, body.len());
        for (i, &c) in body.iter().enumerate() {
            match c {
                _ if slash => slash = false,
                b'\\' if quoted => slash = true,
                b'"' => quoted = !quoted,
                b'{' if !quoted => depth += 1,
                b'}' if !quoted => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        end = i + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        held.extend_from_slice(&body[..end]);
        held.push(b' ');
        if depth == 0 {
            // what follows a record on its last line can only be a comma or the end of the list
            let good = !quoted && body[end..].iter().all(|c| matches!(c, b',' | b']' | b' '));
            give(&mut out, &mut held, &mut lines, good);
        }
    }
    if depth > 0 {
        give(&mut out, &mut held, &mut lines, false);
    }
    Some(out)
}

// --- words

fn add(out: &mut Vec<Word>, from: usize, w: Word) {
    if !out[from..].iter().any(|o| o.hash == w.hash) {
        out.push(w);
    }
}

/// An address with an optional port at `i`: (end of address, end of everything).
fn ipv4(b: &[u8], i: usize) -> Option<(usize, usize)> {
    let mut e = i;
    for part in 0..4 {
        let n = b[e..].iter().take(4).take_while(|c| c.is_ascii_digit()).count();
        if n == 0 || n > 3 {
            return None;
        }
        e += n;
        if part < 3 {
            if b.get(e) != Some(&b'.') {
                return None;
            }
            e += 1;
        }
    }
    let open = |at: usize| !b.get(at).is_some_and(|c| c.is_ascii_digit() || *c == b'.');
    if b.get(e) == Some(&b':') {
        let n = b[e + 1..].iter().take(6).take_while(|c| c.is_ascii_digit()).count();
        if (1..=5).contains(&n) && open(e + 1 + n) {
            return Some((e, e + 1 + n));
        }
    }
    open(e).then_some((e, e))
}

fn is_token(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'_' | b'@' | b'\\' | b'.' | b'/' | b':' | b'-')
}

/// Addresses, ports, names and numbers in a line, leaving out the piece from `cut.0` to `cut.1` (its time).
fn words_of(body: &[u8], cut: (usize, usize), out: &mut Vec<Word>, ips: &mut Vec<(usize, usize)>) {
    let from = out.len();
    let mut spans = [(0, 0); 2];
    let parts = [(0, cut.0), (cut.1, body.len())];
    ips.clear();
    for (n, &(lo, hi)) in parts.iter().enumerate() {
        let b = &body[..hi];
        let start = ips.len();
        let mut i = lo;
        while i < hi {
            if !b[i].is_ascii_digit() {
                i += 1;
                continue;
            }
            if i > lo && b[i - 1] == b'.' {
                while i < hi && (b[i].is_ascii_digit() || b[i] == b'.') {
                    i += 1;
                }
                continue;
            }
            if let Some((a, e)) = ipv4(b, i) {
                add(out, from, Word::new(b, i, a, false));
                if e > a {
                    add(out, from, Word::new(b, a + 1, e, true));
                }
                ips.push((i, e));
                i = e;
            } else {
                while i < hi && (b[i].is_ascii_digit() || b[i] == b'.') {
                    i += 1;
                }
            }
        }
        spans[n] = (start, ips.len());
    }
    for (n, &(lo, hi)) in parts.iter().enumerate() {
        let b = &body[..hi];
        let mut skip = ips[spans[n].0..spans[n].1].iter().peekable();
        let mut i = lo;
        while i < hi {
            if skip.peek().is_some_and(|s| s.0 == i) {
                i = skip.next().unwrap().1;
                continue;
            }
            if !is_token(b[i]) {
                i += 1;
                continue;
            }
            let mut s = i;
            let stop = skip.peek().map_or(hi, |s| s.0);
            while i < stop && is_token(b[i]) {
                i += 1;
            }
            let mut e = i;
            let trim = |c: u8| matches!(c, b'.' | b':' | b'/' | b'-' | b'\\');
            while s < e && trim(b[s]) {
                s += 1;
            }
            while s < e && trim(b[e - 1]) {
                e -= 1;
            }
            if s < e && b[s..e].iter().all(u8::is_ascii_digit) {
                if (3..=12).contains(&(e - s)) {
                    add(out, from, Word::new(b, s, e, true));
                }
            } else if e - s >= 3 {
                add(out, from, Word::new(b, s, e, false));
            }
            if out.len() - from >= MAX_WORDS {
                return;
            }
        }
    }
}

// --- JSON: just enough to check a line and pull its values out

struct Json<'a> {
    b: &'a [u8],
    i: usize,
    body: &'a mut Vec<u8>,
    time: Option<Option<f64>>,
    tz: i64,
    month_first: Option<bool>,
    text: Vec<u8>,
}

impl Json<'_> {
    fn space(&mut self) {
        while matches!(self.b.get(self.i), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i += 1;
        }
    }
    fn string(&mut self) -> Option<()> {
        self.text.clear();
        self.i += 1;
        loop {
            let c = *self.b.get(self.i)?;
            self.i += 1;
            match c {
                b'"' => return Some(()),
                b'\\' => {
                    let e = *self.b.get(self.i)?;
                    self.i += 1;
                    self.text.push(match e {
                        b'"' | b'\\' | b'/' => e,
                        b'b' => 8,
                        b'f' => 12,
                        b'n' => b'\n',
                        b'r' => b'\r',
                        b't' => b'\t',
                        b'u' => {
                            let h = self.b.get(self.i..self.i + 4).filter(|h| h.iter().all(u8::is_ascii_hexdigit))?;
                            self.i += 4;
                            let v = u32::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok()?;
                            if v < 128 { v as u8 } else { 0xFF }
                        }
                        _ => return None,
                    });
                }
                0..=31 => return None,
                _ => self.text.push(c),
            }
        }
    }
    /// Reads one value. `keep`: its text belongs to the line's body. `time`: it is the line's time.
    fn value(&mut self, keep: bool, time: bool, depth: usize) -> Option<()> {
        self.space();
        match *self.b.get(self.i)? {
            b'"' => {
                self.string()?;
                if time {
                    self.time = Some(value_time(&self.text, self.tz, self.month_first));
                }
                if keep {
                    self.body.extend_from_slice(&self.text);
                    self.body.push(b' ');
                }
            }
            b'{' => self.object(keep, depth)?,
            b'[' => {
                self.i += 1;
                self.space();
                if self.b.get(self.i) == Some(&b']') {
                    self.i += 1;
                    return Some(());
                }
                loop {
                    if depth > 900 {
                        return None;
                    }
                    self.value(keep, false, depth + 1)?;
                    self.space();
                    self.i += 1;
                    match self.b.get(self.i - 1)? {
                        b',' => {}
                        b']' => break,
                        _ => return None,
                    }
                }
            }
            _ => {
                let rest = &self.b[self.i..];
                for name in [&b"true"[..], b"false", b"null", b"NaN", b"Infinity", b"-Infinity"] {
                    if rest.starts_with(name) {
                        self.i += name.len();
                        if time {
                            self.time = Some(None);
                        }
                        return Some(());
                    }
                }
                let mut n = usize::from(rest[0] == b'-');
                let run = |at: usize| rest[at.min(rest.len())..].iter().take_while(|c| c.is_ascii_digit()).count();
                let whole = run(n);
                if whole == 0 {
                    return None;
                }
                n += if rest[n] == b'0' { 1 } else { whole };
                let mut int = true;
                if rest.get(n) == Some(&b'.') && run(n + 1) > 0 {
                    n += 1 + run(n + 1);
                    int = false;
                }
                if matches!(rest.get(n), Some(b'e' | b'E')) {
                    let s = usize::from(matches!(rest.get(n + 1), Some(b'+' | b'-')));
                    if run(n + 1 + s) > 0 {
                        n += 1 + s + run(n + 1 + s);
                        int = false;
                    }
                }
                if time {
                    self.time = Some(value_time(&rest[..n], self.tz, self.month_first));
                }
                if keep && int {
                    self.body.extend_from_slice(&rest[..n]);
                    self.body.push(b' ');
                }
                self.i += n;
            }
        }
        Some(())
    }
    fn object(&mut self, keep: bool, depth: usize) -> Option<()> {
        if depth > 900 {
            return None;
        }
        self.i += 1;
        self.space();
        if self.b.get(self.i) == Some(&b'}') {
            self.i += 1;
            return Some(());
        }
        loop {
            self.space();
            if self.b.get(self.i) != Some(&b'"') {
                return None;
            }
            self.string()?;
            let is_time = TIME_KEYS.iter().any(|k| self.text.eq_ignore_ascii_case(k.as_bytes()));
            self.space();
            if self.b.get(self.i) != Some(&b':') {
                return None;
            }
            self.i += 1;
            let first = is_time && depth == 0 && self.time.is_none();
            if first {
                self.time = Some(None);
            }
            self.value(keep && !is_time, first, depth + 1)?;
            self.space();
            self.i += 1;
            match self.b.get(self.i - 1)? {
                b',' => {}
                b'}' => return Some(()),
                _ => return None,
            }
        }
    }
}

// --- whole files

/// A line whose time still needs a year, which depends on the lines above it.
struct Yearless(usize, [i64; 5]);

#[derive(Default)]
struct Part {
    events: Vec<(f64, u32, u32, u32, &'static [u8], &'static [u8])>, // time, line, first word, last word, raw, body
    words: Vec<Word>,
    yearless: Vec<Yearless>,
    notes: Vec<(usize, Result<f64, String>)>,
    lines: u32,
    skipped: usize,
}

fn leak(v: Vec<u8>) -> &'static [u8] {
    Box::leak(v.into_boxed_slice())
}

fn parse_part(text: &'static [u8], opt: &Options, month_first: Option<bool>) -> Part {
    let mut p = Part::default();
    p.events.reserve(text.len() / 90);
    p.words.reserve(text.len() / 14);
    let (mut ips, mut body) = (Vec::new(), Vec::new());
    for line in text.split(|&c| c == b'\n') {
        p.lines += 1;
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let blank = |c: &u8| is_space(*c) || (28..32).contains(c);
        let Some(first) = line.iter().position(|c| !blank(c)) else { continue };
        let from = p.words.len();
        let mut t = None;
        let mut kept = line;
        if line[first] == b'{' {
            body.clear();
            let mut j = Json { b: line, i: first, body: &mut body, time: None, tz: opt.tz_seconds, month_first, text: Vec::new() };
            if j.object(true, 0).is_some() && { j.space(); j.i == line.len() } {
                t = windows_time(line, opt.tz_seconds).or(j.time.flatten());
                if t.is_some() {
                    // the words have to outlive this buffer
                    kept = leak(body.clone());
                    words_of(kept, (kept.len(), kept.len()), &mut p.words, &mut ips);
                }
            }
        }
        let mut yearless = None;
        // another date in a timeline's record is not when it happened
        if t.is_none() && !timeline(&line[first..]) {
            let mut cut = (0, 0);
            if let Some((e, when)) = find_bsd(line) {
                yearless = Some(when);
                t = Some(0.0);
                cut = (0, e);
            } else if let Some((s, e, v)) = first_time(line, opt.tz_seconds) {
                t = v;
                cut = (s, e);
            }
            if t.is_some() {
                words_of(line, cut, &mut p.words, &mut ips);
            }
        }
        let Some(t) = t else {
            p.skipped += 1;
            continue;
        };
        if let Some(y) = yearless {
            p.yearless.push(Yearless(p.events.len(), y));
        }
        crate::clocks::evidence::notes_in(line, |n| p.notes.push((p.events.len(), n)));
        p.events.push((t, p.lines, from as u32, p.words.len() as u32, line, kept));
    }
    p
}

/// The years of lines that do not say one, counted from the first: December followed by January means the year turned.
/// A line of late December that comes just after that belongs to the old year.
fn turns(lines: impl Iterator<Item = [i64; 5]>) -> (Vec<i64>, i64) {
    const DAY: i64 = 86_400;
    let (mut year, mut last) = (0, None::<i64>);
    let each = lines.map(|[m, d, h, mi, s]| {
        let Some(x) = seconds(2000, m, d, h, mi, s) else { return year }; // no such day; 2000 has them all
        match last {
            Some(l) if x < l - 200 * DAY => year += 1,
            Some(l) if year > 0 && x - 366 * DAY > l - 7 * DAY => return year - 1,
            _ => {}
        }
        last = Some(x);
        year
    }).collect();
    (each, year)
}

/// `year`: of the first line, if the user said so. `written`: when the file was last changed.
fn finish(name: &str, parts: Vec<Part>, year: Option<i64>, written: i64, tz: i64) -> Log {
    let mut log = Log { name: name.into(), events: Vec::new(), skipped: 0, notes: Notes::default() };
    log.events.reserve_exact(parts.iter().map(|p| p.events.len()).sum());
    let (years, turned) = turns(parts.iter().flat_map(|p| p.yearless.iter().map(|y| y.1)));
    let first = year.unwrap_or_else(|| {
        // the last line is no newer than the file, give or take a clock that runs ahead
        let end = parts.iter().rev().find_map(|p| p.yearless.last()).map(|y| y.1);
        let now = crate::clocks::civil(written.div_euclid(86_400)).0;
        let ahead = end.and_then(|[m, d, h, mi, s]| seconds(now, m, d, h, mi, s)).is_some_and(|t| t - tz > written + 31 * 86_400);
        now - i64::from(ahead) - turned
    });
    let mut years = years.into_iter();
    let mut above = 0u32;
    for mut p in parts {
        for Yearless(at, [m, d, h, mi, s]) in std::mem::take(&mut p.yearless) {
            let v = years.next().and_then(|y| seconds(first + y, m, d, h, mi, s));
            p.events[at].0 = v.map_or(f64::NAN, |v| (v - tz) as f64);
        }
        for (at, n) in p.notes {
            let e = &p.events[at];
            match n {
                Ok(size) if !e.0.is_nan() => log.notes.corrected.push((above + e.1, size, e.0)),
                Err(server) if !e.0.is_nan() => log.notes.servers.push(server),
                _ => {}
            }
        }
        let words: &'static [Word] = Box::leak(p.words.into_boxed_slice());
        // handing back this much memory takes longer than the program has left to live
        for &(t, line, a, b, raw, body) in Vec::leak(p.events).iter() {
            if t.is_nan() {
                log.skipped += 1;
            } else {
                log.events.push(Event { t, line: above + line, words: &words[a as usize..b as usize], raw, body });
            }
        }
        above += p.lines;
        log.skipped += p.skipped;
    }
    log.events.sort_by(|a, b| a.t.total_cmp(&b.t));
    log.notes.corrected.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.total_cmp(&b.1)));
    log
}

/// Rows of a CSV file, each with the number of its last line. The columns can also be split by semicolons or tabs.
pub fn csv_rows(b: &[u8]) -> Vec<(u32, Vec<Vec<u8>>)> {
    let head = b.split(|&c| c == b'\n').next().unwrap_or(b);
    let comma = [b',', b';', b'\t'].into_iter().find(|c| head.contains(c)).unwrap_or(b',');
    let (mut rows, mut row, mut field) = (Vec::new(), Vec::new(), Vec::new());
    let (mut line, mut quoted, mut any, mut i) = (1u32, false, false, 0);
    // where the last quote opened, and whether quotes on this line are just characters
    let (mut opened, mut plain, mut mended) = ((0, 0), false, 0);
    loop {
        if quoted {
            let end = b.get(i).is_none_or(|&c| c == b'"' && b.get(i + 1) != Some(&b'"'));
            let next = b.get(i + 1).is_none_or(|&c| c == comma || matches!(c, b'\r' | b'\n'));
            if end && (i >= b.len() || (!next && line > opened.1)) {
                // it never closes, or closes in the middle of another line's text: read on from there without it
                (i, line, quoted, plain) = (opened.0, opened.1, false, true);
                mended += 1;
                field.clear();
                continue;
            }
            match b[i] {
                b'"' if !end => {
                    field.push(b'"');
                    i += 1;
                }
                b'"' => quoted = false,
                c => {
                    line += u32::from(c == b'\n');
                    field.push(c);
                }
            }
            i += 1;
            continue;
        }
        let Some(&c) = b.get(i) else { break };
        i += 1;
        match c {
            b'"' if field.is_empty() && !plain && mended < 1000 => {
                (quoted, any) = (true, true);
                opened = (i - 1, line);
            }
            _ if c == comma => {
                row.push(std::mem::take(&mut field));
                any = true;
            }
            b'\r' | b'\n' => {
                if c == b'\r' && b.get(i) == Some(&b'\n') {
                    i += 1;
                }
                if any || !field.is_empty() {
                    row.push(std::mem::take(&mut field));
                }
                rows.push((line, std::mem::take(&mut row)));
                line += 1;
                (any, plain) = (false, false);
            }
            _ => {
                field.push(c);
                any = true;
            }
        }
    }
    if any || !field.is_empty() {
        row.push(field);
        rows.push((line, row));
    }
    rows
}

fn read_csv(text: &[u8], opt: &Options) -> Option<Result<Part, &'static str>> {
    let first = &text[..text.iter().position(|&c| c == b'\n').unwrap_or(text.len())];
    if !TIME_KEYS.iter().any(|k| first.to_ascii_lowercase().windows(k.len()).any(|w| w == k.as_bytes())) {
        return None;
    }
    let rows = csv_rows(text);
    let head = &rows.first()?.1;
    let col = head.iter().position(|h| TIME_KEYS.contains(&String::from_utf8_lossy(h).trim().to_lowercase().as_str()))?;
    // a date and a time that stand apart belong together
    let place = |what: &str| head.iter().position(|h| h.trim_ascii().eq_ignore_ascii_case(what.as_bytes()));
    let apart = place("date").zip(place("time")).filter(|x| x.0 == col || x.1 == col);
    let time = |r: &[Vec<u8>]| match apart {
        Some((d, t)) => Some([r.get(d)?.trim_ascii(), r.get(t)?.trim_ascii()].join(&b' ')),
        None => r.get(col).cloned(),
    };
    let times: Vec<Vec<u8>> = rows.iter().map(|r| time(&r.1).unwrap_or_default()).collect();
    let month_first = match order(times.iter().map(|t| &t[..])) {
        Err(why) if head.iter().any(|h| h == b"Computer") => return Some(Err(why)),
        x => x.unwrap_or(None),
    };
    let (mut p, mut ips) = (Part::default(), Vec::new());
    for ((line, row), v) in rows.iter().zip(&times).skip(1).filter(|r| !r.0.1.is_empty()) {
        let Some(t) = value_time(v, opt.tz_seconds, month_first) else {
            p.skipped += 1;
            continue;
        };
        let rest: Vec<&[u8]> = row.iter().enumerate().filter(|(i, v)| *i != col && !apart.is_some_and(|x| x.0 == *i || x.1 == *i) && !v.is_empty()).map(|x| &x.1[..]).collect();
        let raw = leak(rest.join(&b' '));
        let from = p.words.len();
        words_of(raw, (raw.len(), raw.len()), &mut p.words, &mut ips);
        crate::clocks::evidence::notes_in(raw, |n| p.notes.push((p.events.len(), n)));
        p.events.push((t, *line, from as u32, p.words.len() as u32, raw, raw));
    }
    Some(Ok(p))
}

/// Text that Windows wrote with two bytes for each character. It starts with a mark that says so.
fn utf16(b: &[u8]) -> Option<Vec<u8>> {
    let little = b.starts_with(b"\xFF\xFE");
    if !little && !b.starts_with(b"\xFE\xFF") {
        return None;
    }
    let units: Vec<u16> = b[2..].chunks_exact(2).map(|c| if little { u16::from_le_bytes([c[0], c[1]]) } else { u16::from_be_bytes([c[0], c[1]]) }).collect();
    Some(String::from_utf16_lossy(&units).into_bytes())
}

fn unclear(why: &str) -> io::Error {
    io::Error::other(format!("{why}; make the timeline again with --iso-8601 (--ISO-8601 in older versions)"))
}

pub fn read(path: &str, name: &str, opt: &Options, threads: usize) -> io::Result<Log> {
    let text = leak(fs::read(path)?);
    let csv = Path::new(path).extension().is_some_and(|e| e.eq_ignore_ascii_case("csv"));
    let text = match utf16(text) {
        Some(_) if csv => return Err(io::Error::other("it is a table in UTF-16; save it as UTF-8")),
        Some(t) => leak(t),
        None => text.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(text),
    };
    let written = fs::metadata(path).and_then(|m| m.modified()).ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs() as i64);
    if csv {
        if let Some(p) = read_csv(text, opt) {
            return Ok(finish(name, vec![p.map_err(unclear)?], opt.year, written, opt.tz_seconds));
        }
    }
    let text = unfold(text).map_or(text, leak);
    let lines = || text.split(|&c| c == b'\n').map(|l| l.trim_ascii());
    let month_first = if lines().find(|l| !l.is_empty()).is_some_and(timeline) {
        order(lines().filter_map(json_time)).map_err(unclear)?
    } else {
        None
    };
    // Cut the file into pieces that end at line ends, a few per thread so nobody waits long for the last one.
    let size = (text.len() / (threads * 3)).max(1 << 16);
    let (mut pieces, mut rest) = (Vec::new(), text);
    while rest.len() > size {
        let Some(n) = rest[size..].iter().position(|&c| c == b'\n') else { break };
        pieces.push(&rest[..size + n]);
        rest = &rest[size + n + 1..];
    }
    pieces.push(rest);
    let parts = crate::clocks::parallel(&pieces, threads, |p| parse_part(p, opt, month_first));
    Ok(finish(name, parts, opt.year, written, opt.tz_seconds))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clocks::when;

    fn times(name: &str, text: &[u8], year: Option<i64>, written: Option<&str>) -> (Vec<(u32, String)>, usize) {
        let path = std::env::temp_dir().join(format!("backtrail-read-{}-{name}", std::process::id()));
        fs::write(&path, text).unwrap();
        if let Some(w) = written {
            let t = find_iso(w.as_bytes(), 0).unwrap().2.unwrap();
            fs::File::options().write(true).open(&path).unwrap().set_modified(UNIX_EPOCH + std::time::Duration::from_secs(t as u64)).unwrap();
        }
        let log = read(path.to_str().unwrap(), name, &Options { tz_seconds: 0, year }, 2).unwrap();
        fs::remove_file(path).unwrap();
        let mut all: Vec<_> = log.events.iter().map(|e| (e.line, when(e.t))).collect();
        all.sort();
        (all, log.skipped)
    }

    #[test]
    fn the_first_date_counts() {
        for (line, want) in [
            ("Jun  1 19:26:30 fw kernel: lease until 2026-06-08 00:00:00 SRC=10.0.0.5", "2026-06-01 19:26:30"),
            ("1780342000.120 45 10.0.0.5 GET http://x/?at=2026-06-08 00:00:00", "2026-06-01 19:26:40"),
            ("1234567890 job started 2026-06-01 19:26:30", "2026-06-01 19:26:30"),
            ("2026-06-01 19:26:30 until [08/Jun/2026:00:00:00 +0000]", "2026-06-01 19:26:30"),
            ("2026-06-01 09:00:00 Zone up", "2026-06-01 07:00:00"),
            ("2026/06/01 09:30:00 [error] 5#5: x", "2026-06-01 07:30:00"),
            ("date=2026-06-01 time=09:30:00 devname=\"fw\" srcip=10.0.0.5", "2026-06-01 07:30:00"),
            ("date=\"2026-06-01\",time=\"09:30:00\",tz=\"-0500\",srcip=10.0.0.5", "2026-06-01 14:30:00"),
        ] {
            let zone = if line.contains("19:26") || line.starts_with('1') { 0 } else { 7200 };
            let p = parse_part(leak(line.into()), &Options { tz_seconds: zone, year: None }, None);
            let log = finish("x", vec![p], Some(2026), 0, zone);
            assert_eq!(log.events.iter().map(|e| when(e.t)).collect::<Vec<_>>(), [want], "{line}");
        }
    }

    #[test]
    fn new_year() {
        let log = b"Dec 31 23:59:00 a b\nJan  1 00:00:10 a b\nDec 31 23:59:59 a late\nJan  1 00:01:00 a b\n";
        let want = |y: i64| vec![(1, format!("{y}-12-31 23:59:00")), (2, format!("{}-01-01 00:00:10", y + 1)), (3, format!("{y}-12-31 23:59:59")), (4, format!("{}-01-01 00:01:00", y + 1))];
        assert_eq!(times("ny.log", log, None, Some("2027-01-01 00:02:00")).0, want(2026));
        assert_eq!(times("ny.log", log, Some(2020), Some("2027-01-01 00:02:00")).0, want(2020));
        // copied in January, written in December
        assert_eq!(times("dec.log", b"Dec 30 10:00:00 a b\n", None, Some("2027-01-02 00:00:00")).0[0].1, "2026-12-30 10:00:00");
        // a long quiet stretch is not the year before
        assert_eq!(times("gap.log", b"Jan  2 10:00:00 a b\nNov  9 10:00:00 a b\n", None, Some("2026-11-10 00:00:00")).0[0].1, "2026-01-02 10:00:00");
    }

    #[test]
    fn tables() {
        let row = |n: u32| format!("2026-06-01 09:30:0{n},10.0.0.5,\"a, b\"\n");
        let open = format!("time,src,note\n{}2026-06-01 09:30:02,10.0.0.6,\"cut\n{}{}", row(1), row(3), row(4));
        assert_eq!(times("open.csv", open.as_bytes(), None, None).0.iter().map(|x| x.0).collect::<Vec<_>>(), [2, 3, 4, 5]);
        let open = format!("time,src,note\n{}2026-06-01 09:30:02,10.0.0.6,\"cut\n2026-06-01 09:30:03,10.0.0.5,x\n", row(1));
        assert_eq!(times("open.csv", open.as_bytes(), None, None).0.len(), 3);
        // a value over two lines, and a quote in it, are still one value
        assert_eq!(csv_rows(b"a,b\n\"x\n\"\"y\"\"\",2\n"), [(1, vec![b"a".to_vec(), b"b".to_vec()]), (3, vec![b"x\n\"y\"".to_vec(), b"2".to_vec()])]);
        assert_eq!(times("semi.csv", b"time;src\n2026-06-01 09:30:00;10.0.0.5\n", None, None).0.len(), 1);
        assert_eq!(times("two.csv", b"Date,Time,src\n2026-06-01,09:30:00,10.0.0.5\n", None, None).0[0].1, "2026-06-01 09:30:00");
        let wide: Vec<u8> = "\u{feff}2026-06-01 09:30:00 caf\u{e9}\r\n".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(times("wide.log", &wide, None, None), (vec![(1, "2026-06-01 09:30:00".into())], 0));
    }
}
