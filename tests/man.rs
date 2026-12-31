//! The man page and --help must name the same options, and the same version as the program.
use std::{collections::BTreeSet, process::Command};

fn options(text: &str) -> BTreeSet<String> {
    text.split("--").skip(1).map(|s| s.chars().take_while(char::is_ascii_lowercase).collect()).filter(|s: &String| !s.is_empty()).collect()
}

#[test]
fn man_page_matches_help() {
    let page = include_str!("../man/backtrail.1").replace("\\-", "-");
    let help: String = [&["--help"][..], &["clocks", "--help"], &["trace", "--help"], &["changed", "--help"], &["missing", "--help"]].iter()
        .map(|a| String::from_utf8(Command::new(env!("CARGO_BIN_EXE_backtrail")).args(*a).output().unwrap().stdout).unwrap()).collect();
    assert_eq!(options(&page), options(&help));
    assert!(page.contains(concat!("backtrail ", env!("CARGO_PKG_VERSION"), "\"")), "the man page names another version");
}
