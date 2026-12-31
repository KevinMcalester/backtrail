//! Compares two copies of settings: files, or folders with files in them.
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const LARGE: u64 = 4 << 20;

#[derive(Debug, PartialEq)]
pub enum Difference {
    NewFile(String),
    GoneFile(String),
    Unread(String),                          // changed, but not a text file we compare line by line
    Changed(String, String, String, String), // file, setting, before, after
    Added(String, String),
    Removed(String, String),
}

fn walk(root: &Path, at: &Path, out: &mut BTreeSet<String>) -> std::io::Result<()> {
    for e in std::fs::read_dir(at)? {
        let e = e?;
        let kind = e.file_type()?;
        if kind.is_dir() {
            walk(root, &e.path(), out)?;
        } else if kind.is_file() {
            // links are not followed, so a folder cannot lead out of itself or in circles
            out.insert(e.path().strip_prefix(root).unwrap_or(&e.path()).to_string_lossy().replace('\\', "/"));
        }
    }
    Ok(())
}

/// Every setting with its section in front, and what it is set to. Comments and empty lines are left out.
fn entries(text: &str) -> Vec<(String, String)> {
    let (mut section, mut out) = (String::new(), Vec::new());
    for l in text.lines() {
        let l = l.trim();
        if l.is_empty() || l.starts_with(['#', ';']) || l.starts_with("//") {
            continue;
        }
        if l.starts_with('[') && l.ends_with(']') && !l.contains(',') {
            section = format!("{l} ");
            continue;
        }
        let split = l.find(['=', ':']).or_else(|| l.find(char::is_whitespace));
        let (k, v) = split.map_or((l, ""), |i| (l[..i].trim(), l[i..].trim_start_matches(|c: char| matches!(c, '=' | ':') || c.is_whitespace()).trim()));
        out.push((format!("{section}{k}"), v.to_string()));
    }
    out
}

fn lines(file: &str, before: &str, after: &str, out: &mut Vec<Difference>) {
    let (mut keys, mut known) = (Vec::<String>::new(), std::collections::HashSet::new());
    let mut sets: [BTreeMap<String, Vec<String>>; 2] = Default::default();
    for (set, text) in sets.iter_mut().zip([before, after]) {
        for (k, v) in entries(text) {
            if known.insert(k.clone()) {
                keys.push(k.clone());
            }
            set.entry(k).or_default().push(v);
        }
    }
    let [old, new] = sets;
    for k in keys {
        let (mut a, mut b) = (old.get(&k).cloned().unwrap_or_default(), new.get(&k).cloned().unwrap_or_default());
        a.retain(|v| match b.iter().position(|w| w == v) {
            Some(i) => {
                b.remove(i);
                false
            }
            None => true,
        });
        let full = |v: String| if v.is_empty() { k.clone() } else { format!("{k} {}", hide(&k, &v)) };
        let both = a.len().min(b.len());
        for (x, y) in a.drain(..both).zip(b.drain(..both)).collect::<Vec<_>>() {
            out.push(Difference::Changed(file.into(), k.clone(), hide(&k, &x), hide(&k, &y)));
        }
        out.extend(a.into_iter().map(|v| Difference::Removed(file.into(), full(v))));
        out.extend(b.into_iter().map(|v| Difference::Added(file.into(), full(v))));
    }
}

/// Passwords and keys may have changed, but they are never shown.
pub fn hide(name: &str, value: &str) -> String {
    let n = name.to_ascii_lowercase();
    if ["pass", "secret", "token", "key", "pwd", "credential", "psk"].iter().any(|w| n.contains(w)) && !value.is_empty() { "(hidden)".into() } else { value.into() }
}

/// Where the value ends that starts at `from`: at its closing quote, or at the first sign that cannot belong to it.
fn value_end(c: &[char], from: usize) -> usize {
    match c.get(from) {
        Some(&q) if q == '"' || q == '\'' => {
            let mut i = from + 1;
            while i < c.len() && c[i] != q {
                i += if c[i] == '\\' { 2 } else { 1 };
            }
            (i + 1).min(c.len())
        }
        _ => (from..c.len()).find(|&i| c[i].is_whitespace() || matches!(c[i], '&' | ',' | ';' | '}' | ')' | '"' | '\'' | '|' | '¦')).unwrap_or(c.len()),
    }
}

/// A line of text without the passwords in it, as far as they can be recognised, and without codes for the terminal.
pub fn clean(text: &str) -> String {
    let words: Vec<String> = text.split(|c: char| c.is_whitespace() || c.is_control()).filter(|w| !w.is_empty()).map(String::from).collect();
    let c: Vec<char> = words.join(" ").chars().collect();
    let secret = |k: &str| hide(k, "x") != "x" || ["authorization", "cookie", "bearer"].iter().any(|w| k.to_ascii_lowercase().contains(w));
    // "psexec PC -u ann -p secret": next to a user name, -p is no port
    let login = words.iter().any(|w| w.eq_ignore_ascii_case("-u") || w.to_lowercase().contains("psexec"));
    let named = |c: char| c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | '/');
    let sql = words.iter().any(|w| w.contains("mysql") || w.contains("mariadb") || w.contains("sshpass"));
    let (mut out, mut i) = (String::new(), 0);
    while i < c.len() {
        // a name starts here: is it a secret, and where does its value start?
        if !named(c[i]) || (i > 0 && named(c[i - 1])) {
            out.push(c[i]);
            i += 1;
            continue;
        }
        let end = (i..c.len()).find(|&k| !named(c[k])).unwrap_or(c.len());
        let name: String = c[i..end].iter().collect();
        if name.contains("://") || c[end..].starts_with(&[':', '/', '/']) {
            // user:password@ in an address
            let stop = (end + 3..c.len()).find(|&k| c[k] == '/' || c[k].is_whitespace()).unwrap_or(c.len());
            if let Some(at) = (end + 3..stop).rev().find(|&k| c[k] == '@').filter(|&at| c[end + 3..at].contains(&':')) {
                out += &format!("{name}://(hidden)");
                i = at;
                continue;
            }
        }
        out += &name;
        i = end;
        let quote = usize::from(matches!(c.get(end), Some('"' | '\'')));
        let sign = matches!(c.get(end + quote), Some('=' | ':'));
        let short = login && name.eq_ignore_ascii_case("-p") && c.get(end) == Some(&' ') && !matches!(c.get(end + 1), Some('-') | None);
        let flag = name.starts_with('-') || name.eq_ignore_ascii_case("bearer");
        if sql && name.starts_with("-p") && name.len() > 2 && !name.starts_with("-pa") {
            out.truncate(out.len() - name.len() + 2);
            out += "(hidden)";
            i = value_end(&c, end);
        } else if short || (secret(&name) && (sign || (flag && c.get(end) == Some(&' ')))) || (name.eq_ignore_ascii_case("/p") && sign) {
            let mut from = if sign { end + quote + 1 } else { end };
            while c.get(from) == Some(&' ') {
                from += 1;
            }
            if from >= c.len() {
                continue;
            }
            let lower = name.to_ascii_lowercase();
            let mut to = value_end(&c, from);
            if lower.contains("cookie") {
                to = (from + 1..c.len()).find(|&k| matches!(c[k], '"' | '\'')).unwrap_or(c.len()).max(to);
            } else if lower.contains("authorization") && c.get(to) == Some(&' ') {
                to = value_end(&c, to + 1); // "Basic abc" is two words
            }
            out.extend(&c[end..from]);
            out += if matches!(c[from], '"' | '\'') { "\"(hidden)\"" } else { "(hidden)" };
            i = to;
        }
    }
    out
}

pub fn compare(before: &str, after: &str) -> std::io::Result<Vec<Difference>> {
    let (a, b) = (Path::new(before), Path::new(after));
    let (mut left, mut right, mut out) = (BTreeSet::new(), BTreeSet::new(), Vec::new());
    let single = a.is_file() && b.is_file();
    if single {
        let n = b.file_name().map_or(after.into(), |n| n.to_string_lossy().into_owned());
        left.insert(n.clone());
        right.insert(n);
    } else {
        walk(a, a, &mut left)?;
        walk(b, b, &mut right)?;
    }
    for f in left.union(&right) {
        match (left.contains(f), right.contains(f)) {
            (true, false) => out.push(Difference::GoneFile(f.clone())),
            (false, _) => out.push(Difference::NewFile(f.clone())),
            _ => {
                let (x, y) = if single { (a.to_path_buf(), b.to_path_buf()) } else { (a.join(f), b.join(f)) };
                if x.metadata()?.len().max(y.metadata()?.len()) > LARGE {
                    out.push(Difference::Unread(format!("{f} (too large to compare)")));
                    continue;
                }
                let (x, y) = (std::fs::read(x)?, std::fs::read(y)?);
                if x != y {
                    match (String::from_utf8(x), String::from_utf8(y)) {
                        (Ok(x), Ok(y)) if !x.contains('\0') && !y.contains('\0') => lines(f, &x, &y, &mut out),
                        _ => out.push(Difference::Unread(f.clone())),
                    }
                }
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords() {
        for (line, shown) in [
            ("a password=X b", "a password=(hidden) b"), (r#"app: {"user":"ana","password":"X y","n":1}"#, r#"app: {"user":"ana","password":"(hidden)","n":1}"#),
            ("GET /login?user=ana&password=X&n=1 HTTP", "GET /login?user=ana&password=(hidden)&n=1 HTTP"), ("Authorization: Bearer X", "Authorization: (hidden)"),
            ("tool --password X -v", "tool --password (hidden) -v"), ("Password: X", "Password: (hidden)"), ("mysql -u ana -pX db", "mysql -u ana -p(hidden) db"),
            ("ftp://ana:X@host/a", "ftp://(hidden)@host/a"), ("Cookie: id=X; b=X", "Cookie: (hidden)"), ("net use /p:X", "net use /p:(hidden)"),
            ("Accepted password for ana from 10.0.0.5 port 22", "Accepted password for ana from 10.0.0.5 port 22"), ("ssh -p22 host", "ssh -p22 host"),
            ("PsExec64.exe -accepteula PC -u ana -p X -i cmd", "PsExec64.exe -accepteula PC -u ana -p (hidden) -i cmd"), ("nc -l -p 80", "nc -l -p 80"),
            ("http://host:80/a time=12:30:00", "http://host:80/a time=12:30:00"), ("a\u{1b}[2Jb", "a [2Jb"),
        ] {
            assert_eq!(clean(line), shown);
        }
    }

    #[test]
    fn settings() {
        let mut out = Vec::new();
        lines("a.conf", "# old\nPort 22\n[web]\nport=80\npassword=one\ngone=1\nallow=a\nallow=b\n", "Port 2222\n[web]\nport=80\npassword=two\nnew=1\nallow=b\nallow=a\n", &mut out);
        let f = || "a.conf".to_string();
        assert_eq!(out, [
            Difference::Changed(f(), "Port".into(), "22".into(), "2222".into()),
            Difference::Changed(f(), "[web] password".into(), "(hidden)".into(), "(hidden)".into()),
            Difference::Removed(f(), "[web] gone 1".into()),
            Difference::Added(f(), "[web] new 1".into()),
        ]);
    }
}
