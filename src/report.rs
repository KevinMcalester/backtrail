//! A self-contained case report for someone who was not there.
use crate::changed::cli::Change;
use crate::trail::cli::Story;
use std::fmt::Write as _;

const MARK: &str = "<!DOCTYPE html><!-- backtrail report -->";
const CHANGES: usize = 4;
const HOLES: usize = 4;

const STYLE: &str = r#"
:root {
    color-scheme: light;
    --ink: #182d32;
    --muted: #496166;
    --line: #d2dcda;
    --accent: #00685e;
    --warm: #963b1c;
    --paper: #fff;
    --soft: #f0f5f3;
}

* {
    box-sizing: border-box;
}

body {
    margin: 0;
    background: #eef2f1;
    color: var(--ink);
    font: 15px/1.5 system-ui, "Segoe UI", sans-serif;
    overflow-wrap: anywhere;
}

main {
    max-width: 1050px;
    margin: 32px auto;
    padding: 40px 48px;
    background: var(--paper);
    border: 1px solid var(--line);
}

h1, h2, h3, p, figure, ol, ul {
    margin: 0;
}

h1, h2, h3, strong, b {
    font-weight: 650;
}

header {
    display: flex;
    justify-content: space-between;
    align-items: baseline;
    flex-wrap: wrap;
    gap: 8px;
    padding-bottom: 15px;
    border-bottom: 2px solid var(--ink);
}

.brand {
    font-size: 23px;
    font-weight: 750;
    letter-spacing: -.8px;
}

.eyebrow {
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 1.5px;
    text-transform: uppercase;
    color: var(--muted);
}

h1 {
    margin: 28px 0 8px;
    font-size: clamp(25px, 4vw, 34px);
    line-height: 1.18;
    letter-spacing: -.8px;
}

h2 {
    font-size: 20px;
    line-height: 1.3;
    letter-spacing: -.3px;
}

h3 {
    font-size: 16px;
    line-height: 1.35;
}

.when, .src, small, footer, figcaption p {
    color: var(--muted);
    font-size: 13px;
}

.when, .axis, .row, .stamp {
    font-variant-numeric: tabular-nums;
}

.summary {
    margin-top: 20px;
    padding: 19px 22px;
    background: var(--soft);
    border-left: 4px solid var(--accent);
}

.answer {
    max-width: 72ch;
    font-size: 19px;
    line-height: 1.45;
    font-weight: 600;
}

.trust {
    margin-top: 10px;
}

.caution {
    margin-top: 8px;
    color: var(--muted);
    font-size: 13px;
}

figure {
    margin-top: 32px;
    border: 1px solid var(--line);
}

figcaption {
    padding: 20px 20px 15px;
}

figcaption p {
    margin-top: 6px;
}

.row {
    display: grid;
    grid-template-columns: minmax(145px, 24%) minmax(0, 1fr);
    gap: 20px;
    align-items: start;
    padding: 14px 20px;
    border-top: 1px solid var(--line);
    font-size: 13px;
}

.row > div {
    min-width: 0;
}

.row strong {
    display: block;
    font-size: 15px;
}

.row small {
    display: block;
    margin-top: 4px;
}

.row p {
    margin-top: 4px;
}

.row svg {
    display: block;
    width: 100%;
    height: 46px;
    color: var(--accent);
    overflow: hidden;
}

.row.possible {
    border-top-style: dashed;
}

.row.possible svg {
    color: var(--muted);
}

.row.possible strong {
    color: var(--muted);
}

.row b {
    color: var(--accent);
}

.row.scale {
    background: var(--soft);
    padding-top: 10px;
    padding-bottom: 10px;
    color: var(--muted);
    font-size: 12px;
}

.axis {
    display: flex;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 5px 14px;
    font-size: 12px;
}

.axis span {
    max-width: 100%;
}

.axis span:last-child {
    margin-left: auto;
    text-align: right;
}

.device-number {
    display: inline-block;
    margin-right: 6px;
    color: var(--muted);
    font-size: 12px;
    font-weight: 600;
}

.connection {
    margin-top: 7px;
    padding-left: 10px;
    border-left: 2px solid var(--accent);
}

.possible .connection {
    border-left: 2px dashed var(--muted);
}

.row .noticed {
    margin-top: 7px;
    color: var(--warm);
    font-size: 14px;
}

.row .new {
    margin-top: 8px;
    color: var(--warm);
}

.row .silence {
    margin-top: 7px;
    padding-left: 9px;
    border-left: 2px dotted var(--muted);
}

section {
    margin-top: 30px;
    padding-top: 19px;
    border-top: 1px solid var(--line);
}

section h2 {
    margin-bottom: 14px;
}

ol, ul {
    padding-left: 21px;
}

li {
    margin-bottom: 12px;
}

li:last-child {
    margin-bottom: 0;
}

li::marker {
    color: var(--accent);
    font-weight: 650;
}

.trail {
    padding-left: 28px;
}

.trail li {
    padding: 0 0 12px 5px;
    border-bottom: 1px solid var(--line);
}

.trail li:last-child {
    padding-bottom: 0;
    border-bottom: 0;
}

.event {
    display: grid;
    grid-template-columns: 166px minmax(0, 1fr);
    gap: 15px;
}

.event .when {
    padding-top: 2px;
}

.src {
    display: block;
    margin-top: 3px;
}

.changes {
    list-style: none;
    padding: 0;
}

.changes li {
    padding-bottom: 13px;
    border-bottom: 1px solid var(--line);
}

.changes li:last-child {
    border: 0;
    padding-bottom: 0;
}

code {
    display: block;
    margin-top: 7px;
    padding: 10px 12px;
    background: var(--soft);
    border-left: 2px solid var(--line);
    color: var(--ink);
    font: 13px/1.5 ui-monospace, Consolas, monospace;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    word-break: break-word;
}

footer {
    margin-top: 32px;
    padding-top: 17px;
    border-top: 2px solid var(--ink);
}

footer p + p {
    margin-top: 6px;
}

@media (max-width: 760px) {
    main {
        margin: 0;
        padding: 26px 22px;
        border: 0;
    }

    .row {
        grid-template-columns: minmax(125px, 27%) minmax(0, 1fr);
        gap: 14px;
        padding: 14px;
    }

    figcaption {
        padding: 16px 14px;
    }

    .event {
        grid-template-columns: 1fr;
        gap: 3px;
    }
}

@media (max-width: 560px) {
    body {
        font-size: 14px;
    }

    main {
        padding: 20px 15px;
    }

    h1 {
        margin-top: 22px;
    }

    h2 {
        font-size: 19px;
    }

    .summary {
        padding: 15px;
    }

    .answer {
        font-size: 17px;
    }

    .row {
        grid-template-columns: minmax(0, 1fr);
        gap: 8px;
    }

    .row.scale > b {
        display: none;
    }

    .row svg {
        height: 42px;
    }

    .row strong {
        font-size: 15px;
    }

    .axis {
        font-size: 11px;
    }

    figure, section {
        margin-top: 24px;
    }

    code {
        font-size: 12px;
    }
}

@media print {
    @page {
        size: auto;
        margin: 12mm;
    }

    :root {
        --ink: #000;
        --muted: #333;
        --accent: #000;
        --warm: #000;
        --line: #aaa;
        --paper: #fff;
        --soft: #fff;
    }

    body {
        background: #fff;
        font-size: 10pt;
    }

    main {
        max-width: none;
        margin: 0;
        padding: 0;
        border: 0;
    }

    header {
        padding-bottom: 6pt;
    }

    .brand {
        font-size: 15pt;
    }

    h1 {
        margin: 12pt 0 4pt;
        font-size: 19pt;
    }

    h2 {
        font-size: 13pt;
    }

    .summary {
        margin-top: 8pt;
        padding: 8pt 10pt;
        border: 1px solid #777;
        border-left: 3px solid #000;
    }

    .answer {
        font-size: 12pt;
    }

    .trust, .caution {
        margin-top: 4pt;
    }

    figure, section, footer {
        margin-top: 13pt;
    }

    figcaption {
        padding: 8pt;
    }

    figcaption p {
        margin-top: 3pt;
    }

    .row {
        grid-template-columns: 25% minmax(0, 1fr);
        gap: 10pt;
        padding: 6pt 8pt;
        font-size: 9pt;
        break-inside: avoid;
    }

    .row.scale {
        padding: 5pt 8pt;
    }

    .row.scale > b {
        display: block;
    }

    .row svg {
        height: 28pt;
        print-color-adjust: exact;
        -webkit-print-color-adjust: exact;
    }

    .row strong, .row .noticed {
        font-size: 10pt;
    }

    .row p, .row small {
        margin-top: 2pt;
    }

    .when, .src, small, footer, figcaption p, .axis {
        font-size: 8.5pt;
    }

    section {
        padding-top: 8pt;
    }

    section h2 {
        margin-bottom: 6pt;
    }

    h1, h2, h3, figcaption, .scale {
        break-after: avoid;
    }

    li, .summary, header {
        break-inside: avoid;
    }

    li {
        margin-bottom: 5pt;
    }

    .event {
        grid-template-columns: 120pt minmax(0, 1fr);
        gap: 8pt;
    }

    .trail li, .changes li {
        padding-bottom: 5pt;
    }

    code {
        padding: 4pt 6pt;
        font-size: 8pt;
        border: 1px solid #aaa;
    }

    footer {
        padding-top: 7pt;
    }
}
"#;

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
    let mut o = format!("{MARK}\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\"><title>Backtrail: {}</title><style>{STYLE}</style></head><body>",
        safe(&s.device));

    o += "<main><header><span class=\"brand\">backtrail</span>\
        <span class=\"eyebrow\">Network report</span></header>";

    let _ = write!(o,
        "<h1>Where might it have started?</h1>\
        <p class=\"when\">Problem noticed on <bdi>{}</bdi> at {} UTC</p>\
        <div class=\"summary\">\
        <p class=\"answer\">{}</p>\
        <p class=\"trust\">{}</p>\
        <p class=\"caution\">This is a lead to check, not proof.</p>\
        </div>",
        safe(&s.problem),
        safe(&s.noticed),
        safe(&s.answer),
        safe(&s.trust),
    );

    let shown: Vec<_> = changes.iter()
        .take(CHANGES)
        .map(|c| (c.t, c.what.as_str()))
        .collect();

    o += &s.picture.draw(&shown);

    if !s.steps.is_empty() {
        o += "<section><h2>What happened, in order</h2>\
            <ol class=\"trail\">";

        for x in &s.steps {
            let _ = write!(o,
                "<li><div class=\"event\">\
                <span class=\"when\">{} UTC</span>\
                <div>{}<span class=\"src\">{}</span></div>\
                </div></li>",
                safe(&x.when),
                safe(&x.what),
                safe(&x.place),
            );
        }

        let _ = write!(o,
            "<li><div class=\"event\">\
            <span class=\"when\">{} UTC</span>\
            <div><strong>Problem noticed on <bdi>{}</bdi></strong></div>\
            </div></li></ol></section>",
            safe(&s.noticed),
            safe(&s.problem),
        );
    }

    let _ = write!(o,
        "<section><h2>What was new on <bdi>{}</bdi> around then</h2>",
        safe(&s.device),
    );

    if changes.is_empty() {
        o += "<p>Nothing stood out in these logs.</p>";
    } else {
        o += "<ul class=\"changes\">";

        for c in changes.iter().take(CHANGES) {
            let _ = write!(o,
                "<li><span class=\"when\">{} UTC</span>\
                <h3>{}</h3>\
                <code>{}</code>\
                <span class=\"src\">{}</span></li>",
                safe(&c.when),
                safe(&c.what),
                safe(&c.line),
                safe(&c.place),
            );
        }

        more(&mut o, changes.len(), CHANGES);
        o += "</ul>";
    }

    o += "</section>";

    if !holes.is_empty() {
        o += "<section><h2>What these logs can&#39;t show</h2><ul>";

        for h in holes.iter().take(HOLES) {
            let _ = write!(o, "<li>{}</li>", safe(h));
        }

        more(&mut o, holes.len(), HOLES);
        o += "</ul></section>";
    }

    if !s.next.is_empty() {
        o += "<section><h2>What to do next</h2><ul>";

        for n in &s.next {
            let _ = write!(o, "<li>{}</li>", safe(n));
        }

        o += "</ul></section>";
    }

    let _ = write!(o,
        "<footer>\
        <p><strong>Based on {}</strong></p>\
        <p>Where clocks disagreed and it could be measured, the times above are corrected.</p>\
        <p>New or unusual does not mean wrong. This is a lead to check, not proof against a person or a device.</p>\
        <p>Log lines can hold private details, so read this page before you pass it on.</p>\
        <p>Made with backtrail.</p>\
        </footer></main></body></html>",
        safe(&s.files),
    );

    o
}

#[cfg(test)]
mod tests {
    #[test]
    fn log_text_stays_text() {
        assert_eq!(super::safe("<img src=x onerror='a()'>&\u{202e}"), "&lt;img src=x onerror=&#39;a()&#39;&gt;&amp; ");
    }
}
