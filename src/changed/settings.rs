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
    let mut keys: Vec<String> = Vec::new();
    let mut sets: [BTreeMap<String, Vec<String>>; 2] = Default::default();
    for (set, text) in sets.iter_mut().zip([before, after]) {
        for (k, v) in entries(text) {
            if !keys.contains(&k) {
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

/// A line of text without the passwords in it, as far as they can be recognised.
pub fn clean(text: &str) -> String {
    let secret = |k: &str| hide(k, "x") != "x";
    let mut next = false;
    let words: Vec<String> = text.split_whitespace().map(|w| {
        let cut = w.find(['=', ':']).filter(|&i| i > 0 && i + 1 < w.len());
        if std::mem::take(&mut next) {
            return "(hidden)".into();
        }
        if let Some((name, at)) = w.split_once("://").and_then(|(name, x)| Some((name, x.split_once('@')?))) {
            if at.0.contains(':') && !at.0.contains('/') {
                return format!("{name}://(hidden)@{}", at.1);
            }
        }
        if let Some(i) = cut {
            let k = w[..i].trim_matches(['"', '\'', '{', ',']);
            if secret(k) || k.eq_ignore_ascii_case("/p") {
                return format!("{}(hidden)", &w[..=i]);
            }
            return w.into();
        }
        // "--password hunter2" and "Password: hunter2", but not "Accepted password for"
        next = secret(w) && (w.starts_with(['-', '/']) || w.ends_with([':', '=']));
        w.into()
    }).collect();
    words.join(" ")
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
