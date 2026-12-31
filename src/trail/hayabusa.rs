//! Timelines from Hayabusa (Windows event logs): one file holds many computers, and every computer has its own clock.
//! So a timeline is taken apart into one log per computer, and its packed details become named values.
use super::lines;
use crate::clocks::read::{Event, Log, Notes};
use std::collections::{BTreeMap, HashMap, HashSet};

type Row = Vec<(String, String)>;
type Table = HashMap<u32, Row>;

pub struct Split {
    pub logs: Vec<(Log, Table)>,       // one for each computer
    pub homes: Vec<(String, String)>,  // a computer, and an address it was seen with
    pub joined: usize,                 // alerts about an event that another alert was already about
}

const PACKED: [&str; 3] = ["Details", "ExtraFieldInfo", "AllFieldInfo"];

fn get<'a>(row: &'a [(String, String)], key: &str) -> &'a str {
    row.iter().find(|x| x.0 == key).map_or("", |x| x.1.trim())
}

/// The rows of a timeline: from a table, or from JSON lines.
pub fn rows(log: &Log, table: &Table) -> Option<Table> {
    let ours = |r: &Row| r.iter().any(|x| x.0 == "Computer") && (r.iter().any(|x| x.0 == "RuleTitle") || get(r, "timestamp_desc") == "hayabusa");
    let first = log.events.first()?;
    if let Some(r) = table.get(&first.line) {
        return ours(r).then(|| table.clone());
    }
    if !ours(&lines::json(first.raw)?) {
        return None;
    }
    Some(log.events.iter().filter_map(|e| Some((e.line, lines::json(e.raw)?))).collect())
}

/// "PC-12.corp.example" and "pc-12" are the same computer.
pub fn short(name: &str) -> String {
    let n = name.trim().trim_start_matches('\\');
    if lines::ip(n).is_some() { n.into() } else { n.split('.').next().unwrap_or(n).to_uppercase() }
}

fn address(v: &str) -> Option<String> {
    let a = lines::ip(v.trim().trim_start_matches("::ffff:"))?;
    (a != "127.0.0.1" && a != "::1" && a != "0.0.0.0" && a != "::").then_some(a)
}

/// "Type: 3 ¦ SrcIP: 10.0.0.5" as names and values. Addresses and ports get the names the other logs use.
fn unpack(row: &Row) -> (Row, Vec<String>) {
    let (mut out, mut said) = (Row::new(), Vec::new());
    let mut add = |k: &str, v: &str| {
        let (k, v) = (k.trim(), v.trim());
        if k.is_empty() || v.is_empty() || v == "-" || v == "n/a" {
            return;
        }
        said.push(format!("{k}: {v}")); // as Hayabusa wrote it, for people and for comparing clocks
        let low = k.to_ascii_lowercase();
        let known = match low.as_str() {
            "srcip" | "ipaddress" | "sourceip" | "sourceaddress" | "clientaddress" => "src_ip",
            "tgtip" | "dstip" | "destinationip" | "destaddress" => "dst_ip",
            "srcport" | "ipport" | "sourceport" => "src_port",
            "tgtport" | "dstport" | "destinationport" | "destport" => "dst_port",
            _ => return out.push((k.into(), v.into())),
        };
        let v = if known.ends_with("ip") { address(v) } else { Some(v.to_string()).filter(|v| v != "0") };
        if let Some(v) = v.filter(|_| !out.iter().any(|x| x.0 == known)) {
            out.push((known.into(), v));
        }
    };
    for (k, v) in row {
        if PACKED.contains(&k.as_str()) {
            v.split(['¦', '\n']).filter_map(|p| p.split_once(": ").or_else(|| p.trim_end().strip_suffix(':').map(|k| (k, "")))).for_each(|(k, v)| add(k, v));
        } else if let Some(x) = PACKED.iter().find_map(|p| k.strip_prefix(p)?.strip_prefix('.')) {
            add(x, v);
        }
    }
    (out, said)
}

pub fn split(log: Log, table: &Table) -> Split {
    let mut logs = BTreeMap::<String, (Vec<Event>, Table)>::new();
    let mut seen = HashMap::<(String, String, String, String), u32>::new();
    let (mut homes, mut joined) = (Vec::new(), 0);
    let mut lines_of = HashMap::<String, HashSet<u32>>::new();
    for e in &log.events {
        let Some(row) = table.get(&e.line) else { continue };
        let me = short(get(row, "Computer"));
        let me = if me.is_empty() || me == "-" { "(NO COMPUTER)".to_string() } else { me };
        let title = [get(row, "RuleTitle"), get(row, "message")].into_iter().find(|t| !t.is_empty()).unwrap_or("").to_string();
        let (channel, number, record) = (get(row, "Channel"), get(row, "EventID"), get(row, "RecordID"));
        let (_, own) = logs.entry(me.clone()).or_default();
        // several rules can fire on one event
        if record.parse::<u64>().is_ok() {
            let key = (me.clone(), channel.to_string(), number.to_string(), record.to_string());
            if let Some(first) = seen.get(&key) {
                if let Some(t) = own.get_mut(first).and_then(|r: &mut Row| r.iter_mut().find(|x| x.0 == "RuleTitle")) {
                    if !t.1.split(" + ").any(|x| x == title) {
                        t.1 = format!("{} + {title}", t.1);
                    }
                }
                joined += 1;
                continue;
            }
            seen.insert(key, e.line);
        }
        let (mut details, said) = unpack(row);
        if !details.iter().any(|x| x.0 == "dst_port") {
            // what kind of connection it was: remote desktop, or a shared folder
            let kind = details.iter().find(|x| x.0 == "Type" || x.0 == "LogonType").map_or("", |x| x.1.split_whitespace().next().unwrap_or(""));
            match (number, kind) {
                ("4624" | "4625", "10") => details.push(("dst_port".into(), "3389".into())),
                ("5140" | "5145", _) => details.push(("dst_port".into(), "445".into())),
                _ => {}
            }
        }
        let find = |k: &str| details.iter().find(|x| x.0 == k).map(|x| x.1.as_str());
        for (name, ip) in [("SrcComp", "src_ip"), ("WorkstationName", "src_ip"), ("SrcHost", "src_ip"), ("SourceHostname", "src_ip"), ("ClientName", "src_ip"),
            ("TgtHost", "dst_ip"), ("DestinationHostname", "dst_ip")] {
            if let (Some(n), Some(a)) = (find(name), find(ip)) {
                homes.push((short(n), a.to_string()));
            }
        }
        if find("Initiated").is_some_and(|v| v.eq_ignore_ascii_case("true")) {
            homes.extend(find("src_ip").map(|a| (me.clone(), a.to_string())));
        }
        // the rule's name and number are the same everywhere, so they say nothing about the clocks
        let event = Event::made(e.t, e.line, &format!("{title} | "), &said.join(" ¦ "));
        let mut named: Row = vec![("RuleTitle".into(), title), ("Channel".into(), channel.into()), ("EventID".into(), number.into())];
        if !record.is_empty() {
            named.push(("RecordID".into(), record.into()));
        }
        named.extend(details);
        let (events, own) = logs.get_mut(&me).expect("made above");
        events.push(event);
        own.insert(e.line, named);
        lines_of.entry(me).or_default().insert(e.line);
    }
    let logs = logs.into_iter().map(|(name, (events, table))| {
        let corrected = log.notes.corrected.iter().filter(|c| lines_of[&name].contains(&c.0)).copied().collect();
        (Log { name, events, skipped: 0, notes: Notes { corrected, servers: Vec::new() } }, table)
    }).collect();
    Split { logs, homes, joined }
}

/// The address each computer had most of the time, and the computer each address belonged to. Only clear cases.
pub fn addresses(homes: &[(String, String)]) -> HashMap<String, String> {
    let mut count = HashMap::<(&str, &str), usize>::new();
    let (mut by_name, mut by_ip) = (HashMap::<&str, usize>::new(), HashMap::<&str, usize>::new());
    for (n, ip) in homes {
        *count.entry((n, ip)).or_default() += 1;
        *by_name.entry(n).or_default() += 1;
        *by_ip.entry(ip).or_default() += 1;
    }
    count.into_iter().filter(|((n, ip), k)| 5 * k >= 4 * by_name[n] && 5 * k >= 4 * by_ip[ip]).map(|((n, ip), _)| (n.into(), ip.into())).collect()
}
