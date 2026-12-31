//! What backtrail writes: never over somebody's own file, and never with codes in it that a terminal would obey.
use std::io::Write as _;

/// How the files that backtrail writes itself begin.
const OURS: [&str; 6] = ["{\n  \"start\":", "{\n  \"device\":", "{\n  \"reference\":", "{\n  \"said_so\":", "corrected_utc,plus_minus_s,", "message,datetime,timestamp_desc,log,"];

/// True if this file may be written: it is new or empty, or backtrail wrote it before.
fn free(path: &str) -> bool {
    !std::path::Path::new(path).exists() || std::fs::read(path).is_ok_and(|b| b.is_empty() || OURS.iter().any(|o| b.starts_with(o.as_bytes())))
}

/// The first file among these arguments that would be overwritten and is not ours. Asked before any work is done.
pub fn taken(args: &[String]) -> Option<&str> {
    args.iter().enumerate().find_map(|(i, a)| {
        let path = match a.split_once('=') {
            Some(("--json" | "--timeline" | "--timesketch", p)) => p,
            _ if a == "--json" || a == "--timeline" || a == "--timesketch" => args.get(i + 1)?,
            _ => return None,
        };
        (!free(path)).then_some(path)
    })
}

/// Prints text that may hold pieces of a log, without the marks that make a file name read backwards. Whoever reads it may stop early, as `head` does.
pub fn print(text: &str) {
    let plain: String = text.chars().map(|c| if (c.is_control() && c != '\n') || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') { ' ' } else { c }).collect();
    let _ = std::io::stdout().write_all(plain.as_bytes());
}

#[cfg(test)]
mod tests {
    #[test]
    fn own_files_only() {
        let at = std::env::temp_dir().join(format!("backtrail-{}.log", std::process::id()));
        let args = |p: &str| vec!["a.log".to_string(), "--json".into(), p.into()];
        let p = at.to_str().unwrap();
        assert_eq!(super::taken(&args(p)), None);
        std::fs::write(&at, "2026-06-01 a line of a log\n").unwrap();
        assert_eq!(super::taken(&args(p)), Some(p));
        assert_eq!(super::taken(&[format!("--timeline={p}")]), Some(p));
        std::fs::write(&at, "{\n  \"start\": 1}").unwrap();
        assert_eq!(super::taken(&args(p)), None);
        std::fs::remove_file(&at).unwrap();
    }
}
