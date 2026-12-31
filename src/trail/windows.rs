//! Windows events in JSON lines, as log collectors save them: NXLog, Winlogbeat and evtx_dump.
//! Each event becomes a row like one of a timeline, so the rest is read the same way (see hayabusa.rs).

type Row = Vec<(String, String)>;

const COMPUTER: [&str; 4] = ["Hostname", "Computer", "winlog.computer_name", "Event.System.Computer"];
const NUMBER: [&str; 5] = ["EventID", "event_id", "winlog.event_id", "Event.System.EventID", "Event.System.EventID.#text"];
const CHANNEL: [&str; 3] = ["Channel", "winlog.channel", "Event.System.Channel"];
const RECORD: [&str; 5] = ["RecordNumber", "EventRecordID", "winlog.record_id", "Event.System.EventRecordID", "RecordID"];
/// What the program that ran the event's values are kept under.
const VALUES: [&str; 3] = ["winlog.event_data.", "Event.EventData.", "Event.UserData."];

/// About the event's journey to this file, or numbers that are different each time: nothing a person looks for.
const ENVELOPE: [&str; 46] = ["message", "port", "host", "tags", "category", "task", "threadid", "keywords", "opcode", "opcodevalue", "severity", "severityvalue", "version", "eventtype",
    "eventtime", "eventreceivedtime", "utctime", "sourcemodulename", "sourcemoduletype", "sourcename", "providerguid", "executionprocessid", "activityid", "relatedactivityid", "userid",
    "accountname", "accounttype", "domain", "processguid", "parentprocessguid", "logonguid", "logonid", "subjectlogonid", "targetlogonid", "targetlinkedlogonid", "processid", "newprocessid",
    "parentprocessid", "layerrtid", "filterrtid", "layername", "creationutctime", "previouscreationutctime", "hashes", "terminalsessionid", "transactionid"];

fn first<'a>(all: &'a Row, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|k| all.iter().find(|x| x.0 == *k)).map(|x| x.1.trim()).filter(|v| !v.is_empty())
}

/// What happened, in words, for the events that matter most here.
fn title(channel: &str, number: &str) -> String {
    let channel = channel.to_ascii_lowercase();
    let known = if channel.contains("sysmon") {
        match number {
            "1" => "Program started",
            "3" => "Network connection",
            "11" => "File created",
            "12" | "13" | "14" => "Registry changed",
            "22" => "Name looked up",
            _ => "",
        }
    } else if channel == "security" {
        match number {
            "4624" => "Logon",
            "4625" => "Logon failed",
            "4648" => "Logon with other credentials",
            "4688" => "Program started",
            "4697" => "Service installed",
            "4698" => "Task created",
            "4720" => "Account created",
            "1102" => "Log cleared",
            "5140" | "5145" => "Shared folder opened",
            "5156" => "Network connection",
            _ => "",
        }
    } else {
        match (channel.as_str(), number) {
            ("system", "7045") => "Service installed",
            ("system", "104") => "Log cleared",
            _ => "",
        }
    };
    if known.is_empty() { format!("Event {number}") } else { known.into() }
}

/// The row for one event, or nothing if these values are no Windows event.
pub fn row(all: &Row) -> Option<Row> {
    let (computer, number, channel) = (first(all, &COMPUTER)?, first(all, &NUMBER)?, first(all, &CHANNEL)?);
    number.parse::<u32>().ok()?;
    let mut out: Row = vec![("Computer".into(), computer.into()), ("RuleTitle".into(), title(channel, number)), ("Channel".into(), channel.into()),
        ("EventID".into(), number.into()), ("RecordID".into(), first(all, &RECORD).unwrap_or("").into())];
    let nested = all.iter().any(|x| VALUES.iter().any(|p| x.0.starts_with(p)));
    for (k, v) in all {
        let name = match VALUES.iter().find_map(|p| k.strip_prefix(p)) {
            Some(n) => n.rsplit('.').next().unwrap_or(n),
            None if nested || k.starts_with(['@', '#']) || [&COMPUTER[..], &NUMBER, &CHANNEL, &RECORD].iter().any(|l| l.contains(&k.as_str())) => continue,
            None => k,
        };
        // "-" and "%%1843" are Windows' ways to say nothing
        if v == "-" || v.starts_with("%%") || ENVELOPE.iter().any(|x| name.eq_ignore_ascii_case(x)) {
            continue;
        }
        out.push((format!("Details.{name}"), v.clone()));
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use crate::trail::lines;

    #[test]
    fn collectors() {
        for raw in [
            r#"{"EventTime":"2026-02-22 16:00:00","Hostname":"PC-2.a.example","Channel":"Security","EventID":4624,"RecordNumber":7,"IpAddress":"10.0.0.5","LogonType":"10","port":60737,"Message":"x"}"#,
            r#"{"@timestamp":"2026-02-22T22:00:00.123Z","winlog":{"computer_name":"PC-2.a.example","channel":"Security","event_id":"4624","record_id":7,"event_data":{"IpAddress":"10.0.0.5","LogonType":"10"}},"message":"x"}"#,
            r##"{"Event":{"System":{"Computer":"PC-2.a.example","Channel":"Security","EventID":4624,"EventRecordID":7,"TimeCreated":{"#attributes":{"SystemTime":"2026-02-22T22:00:00.123Z"}}},"EventData":{"IpAddress":"10.0.0.5","LogonType":10}}}"##,
        ] {
            let got = super::row(&lines::json(raw.as_bytes()).unwrap()).unwrap();
            let want = [("Computer", "PC-2.a.example"), ("RuleTitle", "Logon"), ("Channel", "Security"), ("EventID", "4624"), ("RecordID", "7"), ("Details.IpAddress", "10.0.0.5"), ("Details.LogonType", "10")];
            assert_eq!(got.iter().map(|x| (x.0.as_str(), x.1.as_str())).collect::<Vec<_>>(), want, "{raw}");
        }
        assert!(super::row(&lines::json(br#"{"Hostname":"a","EventID":"x","Channel":"b"}"#).unwrap()).is_none());
    }
}
