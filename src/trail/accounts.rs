//! Which user account a log line is about. The same account signing in from device to device is part of a trail.

/// The account that was used on the device, before the one that asked for it.
const NAMES: [&str; 15] = ["targetusername", "tgtuser", "user", "username", "user_name", "user.name", "account", "accountname", "srcuser", "suser", "duser", "subjectusername", "src_user", "dst_user", "login"];
/// The computer itself, or nobody.
const NOBODY: [&str; 9] = ["system", "local service", "network service", "anonymous logon", "local system", "localsystem", "n/a", "none", "unknown"];

/// "CORP\ann" and "Ann@corp.example" are both ann.
fn clean(v: &str) -> Option<String> {
    let v = v.trim().trim_matches(['"', '\'']);
    let v = v.rsplit('\\').next()?;
    let v = v.split('@').next()?.trim().to_lowercase();
    let service = ["dwm-", "umfd-"].iter().any(|p| v.starts_with(p));
    (!v.is_empty() && v.len() <= 64 && v.contains(char::is_alphabetic) && !v.ends_with('$') && !service && !NOBODY.contains(&v.as_str())).then_some(v)
}

fn has(b: &[u8], what: &[u8]) -> bool {
    b.windows(what.len()).any(|w| w.eq_ignore_ascii_case(what))
}

/// `named`: the line's values with their names, for files that have them.
pub fn account(raw: &[u8], named: Option<&[(String, String)]>) -> Option<String> {
    // someone who could not sign in was not there
    if let Some(row) = named {
        let is = |k: &str, v: &str| row.iter().any(|x| x.0 == k && x.1 == v);
        if is("EventID", "4625") || is("EventID", "4771") || is("EventID", "4776") {
            return None;
        }
        return NAMES.iter().find_map(|n| row.iter().filter(|x| x.0.eq_ignore_ascii_case(n)).find_map(|x| clean(&x.1)));
    }
    if !has(raw, b"user") && !(has(raw, b"accepted ") && has(raw, b" for ")) {
        return None;
    }
    if ["fail", "invalid", "denied", "incorrect"].iter().any(|w| has(raw, w.as_bytes())) {
        return None;
    }
    if raw.trim_ascii_start().first() == Some(&b'{') {
        let row = super::lines::json(raw)?;
        return NAMES.iter().find_map(|n| row.iter().filter(|x| x.0.eq_ignore_ascii_case(n)).find_map(|x| clean(&x.1)));
    }
    let text = std::str::from_utf8(raw).ok()?;
    let low = text.to_ascii_lowercase();
    // user="ann", srcuser=ann
    for n in NAMES {
        for (at, _) in low.match_indices(n) {
            let whole = !low[..at].ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_' || c == '.');
            if let Some(rest) = text[at + n.len()..].strip_prefix('=').filter(|_| whole) {
                let v = match rest.strip_prefix('"') {
                    Some(q) => q.split('"').next()?,
                    None => rest.split([' ', ',', ';', '\t']).next()?,
                };
                if let Some(v) = clean(v) {
                    return Some(v);
                }
            }
        }
    }
    // "Accepted publickey for ann from", "session opened for user ann(uid=1000)"
    let word = |after: &str| low.find(after).and_then(|at| clean(text[at + after.len()..].split([' ', '(', ',', ':']).next()?));
    if low.contains("accepted ") { word(" for ") } else { word("for user ") }
}

#[cfg(test)]
mod tests {
    use super::account;

    #[test]
    fn who() {
        for (raw, want) in [
            ("sshd[7]: Accepted publickey for ann from 10.0.0.5 port 50000 ssh2", Some("ann")),
            ("sshd[7]: Failed password for ann from 10.0.0.5 port 50000 ssh2", None),
            ("sshd[7]: Failed password for invalid user ann from 10.0.0.5", None),
            ("pam_unix(sshd:session): session opened for user ann(uid=1000) by (uid=0)", Some("ann")),
            ("action=accept srcuser=\"CORP\\Ann\" srcip=10.0.0.5", Some("ann")),
            (r#"{"user":"ann@corp.example","src_ip":"10.0.0.5"}"#, Some("ann")),
            ("the user went home", None),
            ("SRC=10.0.0.5 DST=10.0.0.9", None),
        ] {
            assert_eq!(account(raw.as_bytes(), None).as_deref(), want, "{raw}");
        }
        let row = |all: &[(&str, &str)]| all.iter().map(|x| (x.0.to_string(), x.1.to_string())).collect::<Vec<_>>();
        assert_eq!(account(b"", Some(&row(&[("SubjectUserName", "PC-2$"), ("TargetUserName", "ann")]))).as_deref(), Some("ann"));
        assert_eq!(account(b"", Some(&row(&[("User", "NT AUTHORITY\\SYSTEM")]))), None);
        assert_eq!(account(b"", Some(&row(&[("EventID", "4625"), ("TgtUser", "ann")]))), None);
    }
}
