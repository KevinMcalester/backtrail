//! Windows numbers the events of each of its logs. A number that is not there was an event once.
use crate::trail::Opened;
use std::collections::HashMap;

const ENOUGH: usize = 100; // events; fewer say nothing about how whole the log is
const WHOLE: f64 = 0.9; // share of numbers that must follow each other: else somebody picked out some events, and the rest is not missing
const FEW: usize = 3; // so many skips in an otherwise unbroken log are all worth a mention
const BIG: u64 = 50; // filters skip a few at a time

pub struct Skip {
    pub log: usize,
    pub channel: String,
    pub count: u64,
    pub lines: (u32, u32), // before and after it
    pub from: f64,
    pub to: f64,
    pub others: usize, // other skips in the same log
}

pub fn skips(o: &Opened) -> Vec<Skip> {
    let mut out = Vec::new();
    for (n, log) in o.logs.iter().enumerate() {
        let mut all = HashMap::<String, Vec<(u64, u32, f64)>>::new();
        for (e, p) in log.events.iter().zip(&o.placed[n]) {
            // a timeline of alerts holds only some events, so its numbers always skip
            let Some(row) = o.named[n].get(&e.line).filter(|r| r.first().is_some_and(|x| x.0 == "RuleTitle") && !r.iter().any(|x| x.0 == "Level")) else { continue };
            let get = |k: &str| row.iter().find(|x| x.0 == k).map(|x| x.1.as_str());
            if let (Some(c), Some(Ok(id))) = (get("Channel"), get("RecordID").map(str::parse::<u64>)) {
                all.entry(c.to_ascii_lowercase()).or_default().push((id, e.line, p.map_or(e.t, |p| p.0)));
            }
        }
        for (channel, mut ids) in all {
            ids.sort_by_key(|x| x.0);
            ids.dedup_by_key(|x| x.0);
            let holes: Vec<_> = ids.windows(2).filter(|w| w[1].0 - w[0].0 > 1).collect();
            if ids.len() < ENOUGH || (holes.len() as f64) > (1.0 - WHOLE) * ids.len() as f64 {
                continue;
            }
            out.extend(holes.iter().filter(|w| holes.len() <= FEW || w[1].0 - w[0].0 > BIG).map(|w| Skip { log: n, channel: channel.clone(), count: w[1].0 - w[0].0 - 1,
                lines: (w[0].1, w[1].1), from: w[0].2.min(w[1].2), to: w[0].2.max(w[1].2), others: holes.len() - 1 }));
        }
    }
    out.sort_by(|a, b| a.others.cmp(&b.others).then(b.count.cmp(&a.count)).then(a.from.total_cmp(&b.from)));
    out
}

#[cfg(test)]
mod tests {
    use crate::clocks::read::Options;

    #[test]
    fn a_number_that_is_not_there() {
        let made = |name: &str, gone: &dyn Fn(usize) -> bool| {
            let text: String = (0..400).filter(|n| !gone(*n)).map(|n| format!(
                "{{\"EventTime\":\"2026-02-22 16:{:02}:{:02}\",\"Hostname\":\"PC-2\",\"Channel\":\"Security\",\"EventID\":4624,\"RecordNumber\":{}}}\n", n / 60, n % 60, 7000 + n)).collect();
            let path = std::env::temp_dir().join(format!("backtrail-{name}-{}.json", std::process::id()));
            std::fs::write(&path, text).unwrap();
            let o = crate::trail::open(&[path.to_string_lossy().into_owned()], &[], None, &Options { tz_seconds: 0, year: None }, 1).unwrap_or_else(|e| panic!("{e}"));
            std::fs::remove_file(&path).unwrap();
            super::skips(&o).iter().map(|s| (s.count, s.lines)).collect::<Vec<_>>()
        };
        assert_eq!(made("whole", &|_| false), []);
        assert_eq!(made("one", &|n| n == 200), [(1, (200, 201))]);
        assert_eq!(made("some", &|n| (100..160).contains(&n) || n % 30 == 7), [(60, (96, 97))]); // small ones happen all the time here
        assert_eq!(made("picked", &|n| n % 3 == 0), []);
    }
}
