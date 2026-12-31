//! Windows gives every sign-in a number, and what is started in it carries that number. So a line about a program can lead
//! straight to the sign-in it ran in, and to the device that came from. No chance is involved here.
use super::links::Named;
use crate::clocks::read::Log;
use std::collections::HashMap;

/// Log, and the event's place in it.
type At = (usize, u32);

#[derive(Default)]
pub struct Sessions {
    of: HashMap<At, u64>,             // the session a line is about
    opened: HashMap<(usize, u64), Vec<u32>>, // the sign-ins over the network that opened it, oldest first
}

fn number(row: &[(String, String)], keys: &[&str]) -> Option<u64> {
    let v = keys.iter().find_map(|k| row.iter().find(|x| x.0.eq_ignore_ascii_case(k)))?.1.trim();
    let n = v.strip_prefix("0x").map_or_else(|| v.parse().ok(), |h| u64::from_str_radix(h, 16).ok())?;
    // these belong to the computer itself, not to anyone who signed in
    (n > 0x3ff).then_some(n)
}

fn guid(row: &[(String, String)]) -> Option<&str> {
    row.iter().find(|x| x.0.eq_ignore_ascii_case("ProcessGuid") || x.0 == "PGUID").map(|x| x.1.as_str())
}

pub fn collect(logs: &[Log], named: &Named) -> Sessions {
    let mut s = Sessions::default();
    for (n, log) in logs.iter().enumerate().filter(|x| !named[x.0].is_empty()) {
        let mut programs: HashMap<&str, u64> = HashMap::new();
        let rows = || log.events.iter().enumerate().filter_map(|(at, e)| Some((at as u32, named[n].get(&e.line)?.as_slice())));
        for (at, row) in rows() {
            let event = row.iter().find(|x| x.0 == "EventID").map_or("", |x| x.1.as_str());
            if event == "4624" {
                if let Some(id) = number(row, &["TargetLogonId", "TgtLID", "LID"]).filter(|_| row.iter().any(|x| x.0 == "src_ip")) {
                    s.opened.entry((n, id)).or_default().push(at);
                }
            } else if let Some(id) = number(row, &["LogonId", "LID", "SubjectLogonId", "TargetLogonId"]) {
                s.of.insert((n, at), id);
                if let Some(g) = guid(row) {
                    programs.insert(g, id);
                }
            }
        }
        // what a program did later names the program, not the session
        for (at, row) in rows() {
            if let Some(id) = guid(row).and_then(|g| programs.get(g)) {
                s.of.entry((n, at)).or_insert(*id);
            }
        }
    }
    s
}

impl Sessions {
    /// The sign-ins over the network that opened the sessions these lines are about.
    pub fn behind(&self, lines: &[At]) -> Vec<At> {
        lines.iter().filter_map(|l| Some((l.0, self.opened.get(&(l.0, *self.of.get(l)?))?))).flat_map(|(n, all)| all.iter().map(move |&at| (n, at))).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clocks::read::Event;

    #[test]
    fn a_program_leads_to_its_sign_in() {
        let rows = [
            vec![("EventID", "4624"), ("TargetLogonId", "0x1a2b3"), ("src_ip", "10.0.0.5")],
            vec![("EventID", "1"), ("LogonId", "0x1a2b3"), ("ProcessGuid", "{7}")],
            vec![("EventID", "3"), ("ProcessGuid", "{7}")],
            vec![("EventID", "1"), ("LogonId", "0x3e7"), ("ProcessGuid", "{8}")],
            vec![("EventID", "3"), ("ProcessGuid", "{8}")],
        ];
        let events = (0..rows.len() as u32).map(|i| Event::made(f64::from(i), i + 1, "", "")).collect();
        let logs = [Log { name: "PC-2".into(), events, skipped: 0, notes: Default::default() }];
        let named = vec![rows.iter().enumerate().map(|(i, r)| (i as u32 + 1, r.iter().map(|x| (x.0.to_string(), x.1.to_string())).collect())).collect()];
        let s = collect(&logs, &named);
        assert_eq!([1, 2, 3, 4].map(|at| s.behind(&[(0, at)])), [vec![(0, 0)], vec![(0, 0)], vec![], vec![]]);
    }
}
