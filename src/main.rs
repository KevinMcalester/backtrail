// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 KevinMcalester
//! backtrail: fix the clocks, follow a problem back to where it started, and see what changed there.
//! Everything comes from log files, which are only read, never changed or sent anywhere.
mod changed;
mod clocks;
mod missing;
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
    // "till (10.0.0.5)" is a name with its address
    let ip = story.device.rsplit_once('(').and_then(|x| x.1.strip_suffix(')')).map_or(story.device.clone(), String::from);
    second.extend(["--device".into(), ip, "--when".into(), story.when.clone() + "Z"]);
    let changes = changed::cli::run(second, true);
    if let Some(p) = page {
        std::fs::write(&p, report::page(&story, &changes, &story.holes)).unwrap_or_else(|e| stop(&format!("cannot write {p}: {e}")));
        println!("\nWrote {p}, one page to hand to someone. Read it before you pass it on.");
    }
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None | Some("--help" | "-h" | "help") => println!("{HELP}"),
        Some("--version") => println!("backtrail {}\nCopyright (C) 2026 KevinMcalester. Licence: AGPL-3.0-or-later. No warranty.", env!("CARGO_PKG_VERSION")),
        Some("clocks") => clocks::cli::run(args.split_off(1)),
        Some("trace") => drop(trail::cli::run(args.split_off(1))),
        Some("missing") => missing::cli::run(args.split_off(1)),
        Some("changed") => drop(changed::cli::run(args.split_off(1), false)),
        _ => case(args),
    }
}
