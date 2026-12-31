//! Windows gives every sign-in a number, and what is started in it carries that number. So a line about a program can lead
//! straight to the sign-in it ran in, and to the device that came from. No chance is involved here.
//! A program that a service started runs in a session of its own; there the way goes on with whoever installed the service.
use super::links::Named;
use crate::clocks::read::Log;
use std::collections::HashMap;

/// Log, and the event's place in it.
pub type At = (usize, u32);
type Row = [(String, String)];

const UP: usize = 12; // programs that started programs
const START: f64 = 60.0; // seconds: the line about installing a service may come this much after the service's start

#[derive(Default)]
pub struct Sessions {
    of: HashMap<At, Vec<u64>>,               // the session a line is about, and those behind it
    opened: HashMap<(usize, u64), Vec<u32>>, // the sign-ins over the network that opened it, oldest first
    started: Vec<Started>,
    program: HashMap<At, usize>,             // the program a line is about
}

struct Started {
    at: At,
    name: String,
    command: String,
    parent: Option<usize>,
}

/// Windows itself; everything on a computer was started by these in the end.
const WINDOWS: [&str; 9] = ["explorer.exe", "services.exe", "svchost.exe", "winlogon.exe", "userinit.exe", "wininit.exe", "smss.exe", "csrss.exe", "taskhostw.exe"];

/// A program that was started: its session, the program that started it, and whether that was the service manager.
struct Program<'a> {
    number: usize,
    session: Option<u64>,
    parent: Option<&'a str>,
    service: Option<(f64, String)>,
}

fn number(row: &[(String, String)], keys: &[&str]) -> Option<u64> {
    let v = keys.iter().find_map(|k| row.iter().find(|x| x.0.eq_ignore_ascii_case(k)))?.1.trim();
    let n = v.strip_prefix("0x").map_or_else(|| v.parse().ok(), |h| u64::from_str_radix(h, 16).ok())?;
    // these belong to the computer itself, not to anyone who signed in
    (n > 0x3ff).then_some(n)
}

fn value<'a>(row: &'a Row, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|k| row.iter().find(|x| x.0.eq_ignore_ascii_case(k))).map(|x| x.1.as_str())
}

/// "%SystemRoot%\\tool.exe -k x" and "C:\\Windows\\TOOL.exe" are the same program.
fn file(path: &str) -> String {
    let low = path.to_lowercase();
    let end = low.find(".exe").map_or(low.len(), |i| i + 4);
    low[..end].rsplit(['\\', '/']).next().unwrap_or("").trim_matches('"').to_string()
}

pub fn collect(logs: &[Log], named: &Named) -> Sessions {
    let mut s = Sessions::default();
    for (n, log) in logs.iter().enumerate().filter(|x| !named[x.0].is_empty()) {
        let mut programs: HashMap<&str, Program> = HashMap::new();
        let mut installed: HashMap<String, Vec<(f64, u64)>> = HashMap::new();
        let rows = || log.events.iter().enumerate().filter_map(|(at, e)| Some((at as u32, e.t, named[n].get(&e.line)?.as_slice())));
        for (at, t, row) in rows() {
            let own = number(row, &["LogonId", "LID", "SubjectLogonId"]);
            match value(row, &["EventID"]).unwrap_or("") {
                "4624" => {
                    if let Some(id) = number(row, &["TargetLogonId", "TgtLID", "LID"]).filter(|_| row.iter().any(|x| x.0 == "src_ip")) {
                        s.opened.entry((n, id)).or_default().push(at);
                    }
                }
                "4697" => {
                    if let (Some(f), Some(id)) = (value(row, &["ServiceFileName", "Path"]), own) {
                        installed.entry(file(f)).or_default().push((t, id));
                    }
                }
                "1" => {
                    if let Some(g) = value(row, &["ProcessGuid", "PGUID"]) {
                        let by_manager = value(row, &["ParentImage", "ParentCmdline"]).is_some_and(|p| file(p) == "services.exe");
                        let service = value(row, &["Image", "Proc"]).filter(|_| by_manager).map(|f| (t, file(f)));
                        let path = value(row, &["Image", "Proc"]).unwrap_or("");
                        let name = path.rsplit(['\\', '/']).next().unwrap_or("").to_string();
                        s.started.push(Started { at: (n, at), name, command: value(row, &["CommandLine", "Cmdline"]).unwrap_or("").to_lowercase(), parent: None });
                        programs.insert(g, Program { number: s.started.len() - 1, session: own, parent: value(row, &["ParentProcessGuid", "ParentPGUID"]), service });
                    }
                }
                _ => {}
            }
        }
        for p in programs.values() {
            s.started[p.number].parent = p.parent.and_then(|g| programs.get(g)).map(|x| x.number).filter(|&x| x != p.number);
        }
        for (at, _, row) in rows() {
            // a program started for someone else is about both
            let mut all: Vec<u64> = [&["LogonId", "LID", "SubjectLogonId"][..], &["TargetLogonId"]].iter().filter_map(|k| number(row, k)).collect();
            let mut g = value(row, &["ProcessGuid", "PGUID"]);
            if let Some(p) = g.and_then(|g| programs.get(g)) {
                s.program.insert((n, at), p.number);
            }
            for _ in 0..UP {
                let Some(p) = g.and_then(|g| programs.get(g)) else { break };
                all.extend(p.session);
                if let Some((t, f)) = &p.service {
                    all.extend(installed.get(f).and_then(|i| i.iter().rfind(|x| x.0 <= t + START)).map(|x| x.1));
                }
                g = p.parent;
            }
            if !all.is_empty() {
                all.dedup();
                s.of.insert((n, at), all);
            }
        }
    }
    s
}

impl Sessions {
    /// The program these lines are about, and the ones that started it, newest first. Stops at Windows itself.
    pub fn chain(&self, lines: &[At]) -> Vec<(At, &str)> {
        self.up(lines.iter().find_map(|l| self.program.get(l).copied()))
    }

    /// The same for the last program whose command names another computer.
    pub fn naming(&self, other: &[&str], when: impl Fn(At) -> bool) -> Vec<(At, &str)> {
        let part = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
        let named = |text: &str| other.iter().filter(|o| o.len() > 2).any(|o| {
            let o = o.to_lowercase();
            text.match_indices(&o).any(|(i, _)| !text[..i].ends_with(part) && !text[i + o.len()..].starts_with(part))
        });
        self.up(self.started.iter().rposition(|p| when(p.at) && named(&p.command)))
    }

    fn up(&self, from: Option<usize>) -> Vec<(At, &str)> {
        let next = |&i: &usize| self.started[i].parent;
        std::iter::successors(from, next).take(UP).map(|i| &self.started[i]).take_while(|p| !p.name.is_empty() && !WINDOWS.contains(&p.name.to_lowercase().as_str()))
            .map(|p| (p.at, p.name.as_str())).collect()
    }

    /// The sign-ins over the network behind these lines: for each line, those of the nearest session that has any.
    pub fn behind(&self, lines: &[At]) -> Vec<At> {
        let nearest = |l: &At| self.of.get(l)?.iter().find_map(|id| self.opened.get(&(l.0, *id))).map(|all| (l.0, all));
        lines.iter().filter_map(nearest).flat_map(|(n, all)| all.iter().map(move |&at| (n, at))).collect()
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
            // a service installed over the network, and the program it started for someone
            vec![("EventID", "1"), ("LogonId", "0x3e7"), ("ProcessGuid", "{9}"), ("Image", "C:\\Windows\\TOOL.exe"), ("ParentImage", "C:\\Windows\\System32\\services.exe")],
            vec![("EventID", "4697"), ("SubjectLogonId", "0x1a2b3"), ("ServiceFileName", "%SystemRoot%\\tool.exe -k x")],
            vec![("EventID", "1"), ("LogonId", "0x99999"), ("Image", "C:\\x\\other.exe"), ("ProcessGuid", "{10}"), ("ParentProcessGuid", "{9}")],
        ];
        let events = (0..rows.len() as u32).map(|i| Event::made(f64::from(i), i + 1, "", "")).collect();
        let logs = [Log { name: "PC-2".into(), events, skipped: 0, notes: Default::default() }];
        let named = vec![rows.iter().enumerate().map(|(i, r)| (i as u32 + 1, r.iter().map(|x| (x.0.to_string(), x.1.to_string())).collect())).collect()];
        let s = collect(&logs, &named);
        assert_eq!(s.chain(&[(0, 7)]).iter().map(|x| x.0.1).collect::<Vec<_>>(), [7, 5]);
        assert_eq!([1, 2, 7, 3, 4].map(|at| s.behind(&[(0, at)])), [vec![(0, 0)], vec![(0, 0)], vec![(0, 0)], vec![], vec![]]);
    }
}
