//! The case on one page, for someone who was not there: one HTML file that needs nothing else and prints on one sheet.
use crate::changed::cli::Change;
use crate::trail::cli::Story;
use std::fmt::Write as _;

const MARK: &str = "<!DOCTYPE html><!-- backtrail report -->";
const CHANGES: usize = 4;
const HOLES: usize = 4;
const STEPS: usize = 6;

const STYLE: &str = "
:root{color-scheme:light}
*{box-sizing:border-box;margin:0}
body{font:15px/1.45 system-ui,'Segoe UI',Roboto,sans-serif;color:#1c2326;background:#fff;max-width:760px;margin:0 auto;padding:32px 24px}
h1{font-size:26px;line-height:1.2;margin-bottom:6px}
h2{font-size:16px;margin:22px 0 8px;padding-top:12px;border-top:1px solid #c9d1d4}
.when,.src{color:#4c5a60;font-size:13px}
.answer{font-size:18px;line-height:1.4;margin:14px 0 4px}
ol,ul{padding-left:20px}
li{margin:0 0 8px;overflow-wrap:anywhere}
ol.trail{list-style:none;padding:0}
ol.trail li{display:grid;grid-template-columns:150px 1fr;gap:12px;margin-bottom:10px}
ol.trail .when{padding-top:2px;font-variant-numeric:tabular-nums}
figure{margin:18px 0 0}
figure>svg{display:block;width:100%;height:auto;font:11.5px system-ui,'Segoe UI',Roboto,sans-serif;print-color-adjust:exact;-webkit-print-color-adjust:exact}
figcaption{margin-top:8px;color:#4c5a60;font-size:13px}
svg text{fill:#1c2326}svg .small{fill:#4c5a60;font-size:11px;font-variant-numeric:tabular-nums;paint-order:stroke;stroke:#fff;stroke-width:3px}svg .name{font-size:12.5px;font-weight:600}
.mid{text-anchor:middle}.end{text-anchor:end}.grid{stroke:#e3e8ea;fill:none}.busy{fill:#c3ccd0}
.way{stroke:#257de0;stroke-width:2.5;fill:none}.maybe{stroke-dasharray:4 4}.dot,.head{fill:#257de0}.dot.maybe{fill:#fff;stroke:#257de0;stroke-width:2;stroke-dasharray:none}
.noticed{fill:#dc3c3d}.err{stroke:#1c2326;fill:none}.new{fill:#f47230;stroke:#fff}.quiet{fill:url(#q)}.hatch{stroke:#8a979d;stroke-width:1.5}
.key{display:inline-block;width:11px;height:11px;vertical-align:-1px}
code{font:12.5px/1.4 ui-monospace,Consolas,monospace;color:#33434a;overflow-wrap:anywhere}
footer{margin-top:22px;padding-top:12px;border-top:1px solid #c9d1d4;color:#4c5a60;font-size:13px}
@media(max-width:520px){ol.trail li{grid-template-columns:1fr;gap:0}}
@media print{@page{size:auto;margin:13mm}body{font-size:10.5pt;padding:0;max-width:none}h1{font-size:18pt}.answer{font-size:13pt}h2{margin:10pt 0 5pt;padding-top:7pt}li{margin-bottom:4pt;break-inside:avoid}ol.trail li{margin-bottom:5pt}}
";

/// Log lines can hold anything, so nothing from them may act as part of the page.
pub fn safe(s: &str) -> String {
    let mut o = String::new();
    for c in s.chars() {
        match c {
            '&' => o += "&amp;",
            '<' => o += "&lt;",
            '>' => o += "&gt;",
            '"' => o += "&quot;",
            '\'' => o += "&#39;",
            // also the invisible ones that turn text around
            c if c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') => o.push(' '),
            c => o.push(c),
        }
    }
    o
}

fn more(o: &mut String, all: usize, shown: usize) {
    if all > shown {
        let _ = write!(o, "<li>And {} more, in the full output.</li>", all - shown);
    }
}

/// True if this file may be written: it is new, or an older report.
pub fn free(path: &str) -> bool {
    !std::path::Path::new(path).exists() || std::fs::read(path).is_ok_and(|b| b.starts_with(MARK.as_bytes()))
}

pub fn page(s: &Story, changes: &[Change], holes: &[String]) -> String {
    let mut o = format!("{MARK}\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\"><title>Where it started: {}</title><style>{STYLE}</style></head><body>",
        safe(&s.device));
    let _ = write!(o, "<h1>Where did it start?</h1><p class=\"when\">Problem noticed on {} at {} UTC</p><p class=\"answer\">{}</p><p>{}</p>",
        safe(&s.problem), safe(&s.noticed), safe(&s.answer), safe(&s.trust));
    o += &s.picture.draw(&changes.iter().take(CHANGES).map(|c| (c.t, c.what.as_str())).collect::<Vec<_>>());
    if !s.steps.is_empty() {
        o += "<h2>What happened, in order</h2><ol class=\"trail\">";
        if s.steps.len() > STEPS {
            let _ = write!(o, "<li><span></span><span>The first {} steps are in the full output.</span></li>", s.steps.len() - STEPS);
        }
        for (n, x) in s.steps.iter().enumerate().skip(s.steps.len().saturating_sub(STEPS)) {
            let _ = write!(o, "<li><span class=\"when\">{}</span><span>{}. {}<br><span class=\"src\">{}</span></span></li>", safe(&x.when), n + 1, safe(&x.what), safe(&x.place));
        }
        let _ = write!(o, "<li><span class=\"when\">{}</span><span>Problem noticed on {}</span></li></ol>", safe(&s.noticed), safe(&s.problem));
    }
    let _ = write!(o, "<h2>What was new on {} around then</h2>", safe(&s.device));
    if changes.is_empty() {
        o += "<p>Nothing stood out in these logs.</p>";
    } else {
        o += "<ul>";
        for c in changes.iter().take(CHANGES) {
            let _ = write!(o, "<li>{}: {}<br><code>{}</code> <span class=\"src\">{}</span></li>", safe(&c.when), safe(&c.what), safe(&c.line), safe(&c.place));
        }
        more(&mut o, changes.len(), CHANGES);
        o += "</ul>";
    }
    o += "<h2>What to do next</h2><ul>";
    s.next.iter().for_each(|n| o += &format!("<li>{}</li>", safe(n)));
    o += "</ul>";
    if !holes.is_empty() {
        o += "<h2>What these logs can&#39;t show</h2><ul>";
        holes.iter().take(HOLES).for_each(|h| o += &format!("<li>{}</li>", safe(h)));
        more(&mut o, holes.len(), HOLES);
        o += "</ul>";
    }
    let _ = write!(o, "<footer>Based on {}. Where clocks disagreed and it could be measured, the times above are corrected. \
        New or unusual does not mean wrong. This is a lead to check, not proof against a person or a device. Log lines can hold private details, so read this page before you pass it on. Made with backtrail.</footer></body></html>\n",
        safe(&s.files));
    o
}

#[cfg(test)]
mod tests {
    #[test]
    fn log_text_stays_text() {
        assert_eq!(super::safe("<img src=x onerror='a()'>&\u{202e}"), "&lt;img src=x onerror=&#39;a()&#39;&gt;&amp; ");
    }
}
