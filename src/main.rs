// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 KevinMcalester
//! backtrail: fix the clocks, follow a problem back to where it started, and see what changed there.
//! Everything comes from log files, which are only read, never changed or sent anywhere.
mod changed;
mod clocks;
mod missing;
mod output;
mod picture;
mod report;
mod trail;

const HELP: &str = "backtrail: when something goes wrong on a network, find out where it started, from the logs alone.
Your files are only read, never changed or sent anywhere.

  backtrail LOG [LOG ...] --problem NAME:LINE     the whole case: clocks, trail, and what changed where it started
  backtrail clocks  LOG LOG [LOG ...]             whose clock is wrong, and which of two lines came first
  backtrail trace   LOG [LOG ...] --problem ...   follow a problem back to the device it started on
  backtrail changed LOG [LOG ...] --device ...    what was new on a device around a time
  backtrail missing LOG [LOG ...]                 what these logs can't show: silences, missing lines, devices without a log

For the whole case, say where you noticed the problem:
  --problem NAME:LINE           the log line where you noticed it, or
  --device ADDRESS --when TIME  the device, and when, such as 2026-06-01T09:30:00
  --report FILE.html            also write the case on one page, to hand to someone
It also takes --window and --settings from changed, and --is, --trust, --tz and --year.

Example, for a problem noticed at line 36 of pc-12's own log:
  backtrail *.log --problem pc-12.log:36 --device 10.0.1.12 --report case.html

Each command explains its options with --help. --version shows the version.";

fn stop(why: &str) -> ! {
    eprintln!("backtrail: error: {why}");
    std::process::exit(2);
}

fn case(args: Vec<String>) {
    let (mut first, mut second, mut page) = (Vec::new(), Vec::new(), None);
    let mut args = args.into_iter();
    while let Some(a) = args.next() {
        let key = a.split_once('=').map_or(a.as_str(), |x| x.0).to_string();
        let mut all = vec![a.clone()];
        let more = match key.as_str() {
            "--report" => 1,
            "--json" => stop("write files with trace --json or changed --json"),
            "--settings" => 2,
            k if k.starts_with("--") => 1,
            _ => 0,
        };
        let inline = usize::from(a.starts_with("--") && a.contains('='));
        for _ in inline..more {
            all.push(args.next().unwrap_or_else(|| stop(&format!("{key} needs a value"))));
        }
        match key.as_str() {
            "--report" => {
                let p = a.split_once('=').map_or_else(|| all[1].clone(), |x| x.1.to_string());
                if !report::free(&p) {
                    stop(&format!("{p} exists and is not a report, so I leave it alone; choose another name"));
                }
                page = Some(p);
            }
            "--window" | "--settings" => second.extend(all),
            "--problem" | "--device" | "--when" => first.extend(all),
            _ => {
                first.extend(all.iter().cloned());
                second.extend(all);
            }
        }
    }
    if page.is_some() {
        first.push("--holes".into());
    }
    let Some(story) = trail::cli::run(first) else { return };
    let ip = trail::cli::address(&story.device);
    second.extend(["--device".into(), ip, "--when".into(), story.when.clone() + "Z"]);
    let changes = changed::cli::run(second, true);
    if let Some(p) = page {
        std::fs::write(&p, report::page(&story, &changes, &story.holes)).unwrap_or_else(|e| stop(&format!("cannot write {p}: {e}")));
        output::print(&format!("\nWrote {p}, one page to hand to someone. Read it before you pass it on.\n"));
    }
}

/// True if the name fits a pattern with * and ?, large and small letters alike.
fn fits(name: &[char], pattern: &[char]) -> bool {
    match pattern.first() {
        None => name.is_empty(),
        Some('*') => (0..=name.len()).any(|i| fits(&name[i..], &pattern[1..])),
        Some(c) => name.first().is_some_and(|n| *c == '?' || n.to_lowercase().eq(c.to_lowercase())) && fits(&name[1..], &pattern[1..]),
    }
}

/// Windows leaves *.log to the program; other systems have already replaced it by the names.
fn expand(arg: String) -> Vec<String> {
    if !cfg!(windows) || arg.starts_with("--") || !arg.contains(['*', '?']) {
        return vec![arg];
    }
    let (folder, pattern) = arg.rfind(['/', '\\']).map_or(("", arg.as_str()), |i| arg.split_at(i + 1));
    let pattern: Vec<char> = pattern.chars().collect();
    let mut found: Vec<String> = std::fs::read_dir(if folder.is_empty() { "." } else { folder }).into_iter().flatten().flatten()
        .filter(|e| e.path().is_file()).map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| fits(&n.chars().collect::<Vec<_>>(), &pattern)).map(|n| format!("{folder}{n}")).collect();
    found.sort();
    if found.is_empty() { stop(&format!("no file matches {arg}")) } else { found }
}

#[cfg(test)]
mod tests {
    #[test]
    fn patterns() {
        let fits = |n: &str, p: &str| super::fits(&n.chars().collect::<Vec<_>>(), &p.chars().collect::<Vec<_>>());
        assert!(fits("pc-4.LOG", "*.log") && fits("pc-4.log", "pc-?.log") && fits("a.log", "*"));
        assert!(!fits("pc-12.log", "pc-?.log") && !fits("a.log.txt", "*.log") && !fits("", "?"));
    }
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).flat_map(expand).collect();
    if let Some(p) = output::taken(&args) {
        stop(&format!("{p} exists and was not written by me, so I leave it alone; choose another name"));
    }
    let command = args.first().is_some_and(|a| ["clocks", "trace", "missing", "changed"].contains(&a.as_str()));
    match args.first().map(String::as_str) {
        None | Some("--help" | "-h" | "help") => output::print(&format!("{HELP}\n")),
        _ if !command && args.iter().any(|a| a == "--help" || a == "-h") => output::print(&format!("{HELP}\n")),
        Some("--version") => println!("backtrail {}\nCopyright (C) 2026 KevinMcalester. Licence: AGPL-3.0-or-later. No warranty.", env!("CARGO_PKG_VERSION")),
        Some("clocks") => clocks::cli::run(args.split_off(1)),
        Some("trace") => drop(trail::cli::run(args.split_off(1))),
        Some("missing") => missing::cli::run(args.split_off(1)),
        Some("changed") => drop(changed::cli::run(args.split_off(1), false)),
        _ => case(args),
    }
}
