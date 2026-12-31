//! Timelines from Hayabusa (Windows event logs): one file holds many computers, and every computer has its own clock.
//! So a timeline is taken apart into one log per computer, and its packed details become named values.
use super::lines;
use crate::clocks::read::{Event, Log, Notes};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Mutex;

type Row = Vec<(String, String)>;
type Table = HashMap<u32, Row>;

pub struct Split {
    pub logs: Vec<(Log, Table)>,       // one for each computer
    pub homes: Vec<(String, String)>,  // a computer, and an address it was seen with
    pub merged: HashMap<u32, u32>,     // lines of alerts about an event that already had one, and the line that was kept
    pub what: &'static str,
}

/// Rows that belong to no single computer, and so to no single clock.
pub const NOBODY: &str = "(NO COMPUTER)";
pub const SEVERAL: &str = "(SEVERAL COMPUTERS)";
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
    let values = lines::json(first.raw)?;
    if !ours(&values) {
        super::windows::row(&values)?;
        let read = super::parallel(&log.events.chunks(4096).collect::<Vec<_>>(), 8, |c| c.iter().filter_map(|e| Some((e.line, super::windows::row(&lines::json(e.raw)?)?))).collect::<Vec<_>>());
        return Some(read.into_iter().flatten().collect());
    }
    Some(log.events.iter().filter_map(|e| Some((e.line, lines::json_with(e.raw, true)?))).collect())
}

/// The computers of the timeline in this file, or the log as it was if it is no timeline.
pub fn open(log: Log, path: &str) -> std::io::Result<Result<Split, Log>> {
    Ok(match rows(&log, &super::tables(path)?) {
        Some(rows) => Ok(split(log, &rows)),
        None => Err(log),
    })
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

/// What stands between two details: "¦", in older versions "‖", with --multiline a new line, with --tab-separator a tab.
/// A command line can hold any of them, so the one that most rows of the timeline have is the right one.
fn separator(table: &Table) -> char {
    let mut best = ('¦', 0);
    for c in ['¦', '‖', '\n', '\t'] {
        let n = table.values().flatten().filter(|(k, v)| PACKED.contains(&k.as_str()) && v.contains(c)).count();
        if n > best.1 {
            best = (c, n);
        }
    }
    best.0
}

/// "Type: 3 ¦ SrcIP: 10.0.0.5" as names and values. Addresses and ports get the names the other logs use.
fn unpack(row: &Row, between: char) -> (Row, Vec<String>) {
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
            v.split(between).filter_map(|p| p.split_once(": ").or_else(|| p.trim_end().strip_suffix(':').map(|k| (k, "")))).for_each(|(k, v)| add(k, v));
        } else if let Some(x) = PACKED.iter().find_map(|p| k.strip_prefix(p)?.strip_prefix('.')) {
            add(x, v);
        }
    }
    (out, said)
}

/// Says something once, also when a file is read again for the next part of a case.
fn warn(what: String) {
    static SAID: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let mut said = SAID.lock().unwrap_or_else(|e| e.into_inner());
    if !said.contains(&what) {
        eprintln!("backtrail: note: {what}");
        said.push(what);
    }
}

pub fn split(log: Log, table: &Table) -> Split {
    let mut logs = BTreeMap::<String, (Vec<Event>, Table)>::new();
    let mut seen = HashMap::<(String, String, String, String), u32>::new();
    let (mut homes, mut merged) = (Vec::new(), HashMap::new());
    let mut lines_of = HashMap::<String, HashSet<u32>>::new();
    let (between, mut left_out) = (separator(table), 0);
    for e in &log.events {
        let Some(row) = table.get(&e.line) else { continue };
        let me = match get(row, "Computer") {
            "" | "-" => NOBODY.to_string(),
            c if c.contains(['¦', '/', '‖']) => SEVERAL.to_string(), // a rule that counts can cover more than one
            c => short(c),
        };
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
                merged.insert(e.line, *first);
                continue;
            }
            seen.insert(key, e.line);
        }
        let (mut details, said) = unpack(row, between);
        left_out += usize::from(row.iter().any(|(k, v)| PACKED.contains(&k.as_str()) && v.trim() == "DUP"));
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
    if left_out > 0 {
        warn(format!("{}: {left_out} lines only say DUP where their details were (--remove-duplicate-data), so what they said is not used", log.name));
    }
    let logs = logs.into_iter().map(|(name, (events, table))| {
        let corrected = log.notes.corrected.iter().filter(|c| lines_of[&name].contains(&c.0)).copied().collect();
        (Log { name, events, skipped: 0, notes: Notes { corrected, servers: Vec::new() } }, table)
    }).collect();
    // raw events have no level; only a timeline judges them
    let judged = table.values().next().is_none_or(|r| r.iter().any(|x| x.0 == "Level"));
    Split { logs, homes, merged, what: if judged { "a Hayabusa timeline" } else { "Windows events" } }
}

/// The address each computer had most of the time, and the computer each address belonged to. Only clear cases.
pub fn addresses(homes: &[(String, String)]) -> HashMap<String, String> {
    let mut count = HashMap::<(&str, &str), usize>::new();
    let (mut by_name, mut by_ip) = (HashMap::<&str, usize>::new(), HashMap::<&str, usize>::new());
    for (n, ip) in homes.iter().filter(|h| !h.1.starts_with("fe80:")) {
        *count.entry((n, ip)).or_default() += 1;
        *by_name.entry(n).or_default() += 1;
        *by_ip.entry(ip).or_default() += 1;
    }
    count.into_iter().filter(|((n, ip), k)| 5 * k >= 4 * by_name[n] && 5 * k >= 4 * by_ip[ip]).map(|((n, ip), _)| (n.into(), ip.into())).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clocks::read::{read, Options};

    /// Each computer of a made-up timeline, with the times and the named values of its lines.
    fn try_out(name: &str, text: &str) -> Result<Vec<(String, Vec<(f64, u32, Row)>)>, String> {
        let path = std::env::temp_dir().join(format!("backtrail-{}-{name}", std::process::id()));
        let path = path.to_str().unwrap();
        std::fs::write(path, text).unwrap();
        let log = read(path, name, &Options { tz_seconds: 0, year: Some(2026) }, 2).map_err(|e| e.to_string());
        let split = log.map(|l| (l.skipped, open(l, path).unwrap()));
        std::fs::remove_file(path).unwrap();
        let (skipped, split) = split?;
        let split = split.map_err(|_| "no timeline".to_string())?;
        let mut all: Vec<_> = split.logs.into_iter().map(|(l, t)| (l.name, l.events.iter().map(|e| (e.t, e.line, t[&e.line].clone())).collect())).collect();
        if skipped > 0 {
            all.push((format!("{skipped} skipped"), Vec::new()));
        }
        Ok(all)
    }

    const T: f64 = 1_771_797_600.0; // 2026-02-22 22:00:00 UTC

    fn check(name: &str, text: &str) {
        let got = try_out(name, text).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(got.len(), 1, "{name}: {got:?}");
        let (t, _, row) = &got[0].1[0];
        assert_eq!((got[0].0.as_str(), t.floor()), ("PC-2", T), "{name}");
        for (k, v) in [("RuleTitle", "Logon"), ("EventID", "4624"), ("src_ip", "10.0.0.5"), ("src_port", "50000"), ("dst_port", "3389")] {
            assert_eq!(get(row, k), v, "{name}: {row:?}");
        }
    }

    #[test]
    fn times() {
        let csv = |t: &str| format!("Timestamp,RuleTitle,Level,Computer,Channel,EventID,RecordID,Details\n\"{t}\",Logon,info,PC-2.a.example,Sec,4624,7,Type: 10 ¦ SrcIP: 10.0.0.5 ¦ IpPort: 50000\n");
        let json = |t: &str| format!("{{\"Timestamp\":\"{t}\",\"RuleTitle\":\"Logon\",\"Computer\":\"PC-2\",\"Channel\":\"Sec\",\"EventID\":4624,\"RecordID\":7,\"Details\":{{\"Type\":10,\"SrcIP\":\"10.0.0.5\",\"IpPort\":50000,\"Note\":\"2001-01-01 00:00:00\"}}}}\n");
        for t in ["2026-02-22 23:00:00.123 +01:00", "2026-02-22 22:00:00.123 +00:00", "2026-02-22T22:00:00.1234567Z", "2026-02-22 16:00:00.123456-06:00", "Sun, 22 Feb 2026 16:00:00 -0600",
            "22-02-2026 23:00:00.123 +01:00", "02-22-2026 16:00:00.123 -06:00", "02-22-2026 04:00:00.123 PM -06:00", "02-23-2026 12:00:00.123 AM +02:00"] {
            check("t.csv", &csv(t));
            check("t.jsonl", &json(t));
        }
        // the day and the month could be swapped, so nothing is read
        for t in ["03-02-2026 22:00:00.123 +00:00"] {
            assert!(try_out("t.csv", &csv(t)).unwrap_err().contains("no date in it tells"));
            assert!(try_out("t.jsonl", &json(t)).unwrap_err().contains("no date in it tells"));
        }
        assert!(try_out("t.jsonl", &(json("22-02-2026 22:00:00.123 +00:00") + &json("02-22-2026 22:00:00.123 +00:00"))).unwrap_err().contains("some with the month"));
        // one clear date settles the others; a time that is none is skipped, whatever other date the record holds
        let got = try_out("t.jsonl", &(json("03-02-2026 22:00:00.123 +00:00") + &json("22-02-2026 22:00:00.123 +00:00").replace(":7,", ":8,") + &json("soon"))).unwrap();
        assert_eq!(got[0].1.iter().map(|x| (T - x.0).round() as i64 / 86_400).collect::<Vec<_>>(), [19, 0]);
        assert_eq!(got[1].0, "1 skipped");
    }

    #[test]
    fn profiles() {
        let (t, d, x) = ("2026-02-22 22:00:00.123 +00:00", "Type: 10 ¦ SrcIP: 10.0.0.5", "IpPort: 50000 ¦ LogonProcessName: User32");
        let all = "LogonType: 10 ¦ IpAddress: 10.0.0.5 ¦ IpPort: 50000 ¦ TargetUserName: ann";
        let tags = "LatMov,T1021 ¦ T1078,attack.x";
        for (name, head, row) in [
            ("minimal.csv", "Timestamp,RuleTitle,Level,Computer,Channel,EventID,RecordID,Details", format!("{t},Logon,info,PC-2,Sec,4624,7,{d} ¦ IpPort: 50000")),
            ("old-order.csv", "Timestamp,Computer,Channel,EventID,Level,RecordID,RuleTitle,Details", format!("{t},PC-2,Security,4624,info,7,Logon,{d} ¦ IpPort: 50000")),
            ("standard.csv", "Timestamp,RuleTitle,Level,Computer,Channel,EventID,RecordID,Details,ExtraFieldInfo,RuleID", format!("{t},Logon,info,PC-2,Sec,4624,7,{d},{x},ab12")),
            ("verbose.csv", "Timestamp,RuleTitle,Level,Computer,Channel,EventID,MitreTactics,MitreTags,OtherTags,RecordID,Details,ExtraFieldInfo,RuleFile,RuleID,EvtxFile", format!("{t},Logon,info,PC-2,Sec,4624,{tags},7,{d},{x},a.yml,ab12,s.evtx")),
            ("all-field-info.csv", "Timestamp,RuleTitle,Level,Computer,Channel,EventID,RecordID,AllFieldInfo,RuleFile,RuleID,EvtxFile", format!("{t},Logon,info,PC-2,Sec,4624,7,{all},a.yml,ab12,s.evtx")),
            ("all-field-info-verbose.csv", "Timestamp,RuleTitle,Level,Computer,Channel,EventID,MitreTactics,MitreTags,OtherTags,RecordID,AllFieldInfo,RuleFile,RuleID,EvtxFile", format!("{t},Logon,info,PC-2,Sec,4624,{tags},7,{all},a.yml,ab12,s.evtx")),
            ("super-verbose.csv", "Timestamp,RuleTitle,Level,Computer,Channel,EventID,RuleAuthor,RuleModifiedDate,Status,RecordID,Details,ExtraFieldInfo,MitreTactics,MitreTags,OtherTags,Provider,RuleCreationDate,RuleFile,RuleID,EvtxFile",
                format!("{t},Logon,info,PC-2,Sec,4624,someone,2025/01/02,stable,7,{d},{x},{tags},Sec-Audit,2020/11/08,a.yml,ab12,s.evtx")),
            ("timesketch-minimal.csv", "datetime,timestamp_desc,message,Level,Computer,Channel,EventID,MitreTactics,MitreTags,OtherTags,RecordID,Details,RuleFile,RuleID,EvtxFile", format!("{t},hayabusa,Logon,info,PC-2,Sec,4624,{tags},7,{d} ¦ IpPort: 50000,a.yml,ab12,s.evtx")),
            ("timesketch-verbose.csv", "datetime,timestamp_desc,message,Level,Computer,Channel,EventID,MitreTactics,MitreTags,OtherTags,RecordID,Details,ExtraFieldInfo,RuleFile,RuleID,EvtxFile", format!("{t},hayabusa,Logon,info,PC-2,Sec,4624,{tags},7,{d},{x},a.yml,ab12,s.evtx")),
            ("geo.csv", "Timestamp,RuleTitle,Level,Computer,Channel,EventID,RecordID,Details,ExtraFieldInfo,SrcASN,SrcCity,SrcCountry,TgtASN,TgtCity,TgtCountry", format!("{t},Logon,info,PC-2,Sec,4624,7,{d},{x},Private,-,-,-,-,-")),
            ("multiline.csv", "Timestamp,RuleTitle,Level,Computer,Channel,EventID,RecordID,Details,ExtraFieldInfo", format!("{t},Logon,info,PC-2,Sec,4624,7,\"{}\",\"{}\"", d.replace(" ¦ ", "\n"), x.replace(" ¦ ", "\r\n"))),
            ("tabs.csv", "Timestamp,RuleTitle,Level,Computer,Channel,EventID,RecordID,Details,ExtraFieldInfo", format!("{t},Logon,info,PC-2,Sec,4624,7,{},{}", d.replace(" ¦ ", "\t"), x.replace(" ¦ ", "\t"))),
            ("double-bar.csv", "Timestamp,RuleTitle,Level,Computer,Channel,EventID,RecordID,Details", format!("{t},Logon,info,PC-2,Sec,4624,7,{d} ¦ IpPort: 50000").replace('¦', "‖")),
        ] {
            check(name, &format!("{head}\n{row}\n"));
        }
    }

    #[test]
    fn two_alerts_about_one_event() {
        let path = std::env::temp_dir().join(format!("backtrail-{}-twice.csv", std::process::id()));
        let path = path.to_str().unwrap().to_string();
        let row = |rule: &str, n: u32| format!("2026-02-22 22:00:00.123 +00:00,{rule},PC-2,Sec,4624,{n},Type: 3 ¦ SrcIP: 10.0.0.5\n");
        std::fs::write(&path, format!("Timestamp,RuleTitle,Computer,Channel,EventID,RecordID,Details\n{}{}{}", row("One", 7), row("Two", 7), row("One", 8))).unwrap();
        let o = super::super::open(&[format!("t={path}")], &[], None, &Options { tz_seconds: 0, year: None }, 2).map_err(|e| panic!("{e}")).ok().unwrap();
        std::fs::remove_file(&path).unwrap();
        for place in ["t:2", "t:3", "PC-2:3"] {
            assert_eq!(o.line(place).map(|(n, at)| o.logs[n].events[at as usize].line), Some(2), "{place}");
        }
        assert_eq!(o.line("t:4").map(|(n, at)| o.logs[n].events[at as usize].line), Some(4));
        assert!(o.line("t:5").is_none());
    }

    #[test]
    fn json_shapes() {
        let one = |n: u32| format!("{{\n    \"Timestamp\": \"2026-02-22 22:00:00.{n:03} +00:00\",\n    \"RuleTitle\": \"Logon\",\n    \"Computer\": \"PC-2\",\n    \"EventID\": 4624,\n    \"MitreTags\": [\n        \"T1021\"\n    ],\n    \"RecordID\": {n},\n    \"Details\": {{\n        \"Type\": 10,\n        \"Cmdline\": \"a }} {{ \\\" b\",\n        \"SrcIP\": [\"10.0.0.5\"],\n        \"IpPort\": 50000\n    }}\n}}");
        let two = format!("{}\n{}\n", one(1), one(2));
        check("p.json", &two);
        check("p.json", &format!("[\n{},\n{}\n]\n", one(1), one(2)));
        // a record has the number of the line where it opens
        assert_eq!(try_out("p.json", &two).unwrap()[0].1.iter().map(|x| x.1).collect::<Vec<_>>(), [1, 17]);
        // one that was cut off is counted, and does not take the next one with it
        let cut = one(1).rsplit_once("        \"IpPort\"").unwrap().0.to_string();
        let got = try_out("p.json", &format!("{cut}{}\n{cut}", one(2))).unwrap();
        assert_eq!((got[0].1.len(), got[1].0.as_str()), (1, "2 skipped"));
        // details that are plain text, as rules that count have them, and rows about more than one computer
        let text = "{\"Timestamp\":\"2026-02-22 22:00:00.1 +00:00\",\"RuleTitle\":\"Many\",\"Computer\":\"PC-2 ¦ PC-3\",\"RecordID\":\"\",\"Details\":\"Count: 9 ¦ IpAddress: 10.0.0.5\"}\n";
        let got = try_out("p.jsonl", text).unwrap();
        assert_eq!((got[0].0.as_str(), get(&got[0].1[0].2, "src_ip")), (SEVERAL, "10.0.0.5"));
    }
}
