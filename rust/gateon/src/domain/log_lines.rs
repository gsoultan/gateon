// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What lines of the gateway's log say, counted.

use std::collections::BTreeMap;
use std::fmt::Write;

use kinetio_http::json::{Value, from_slice};

/// A longer line is counted and not read.
const MOST: usize = 64 * 1024;
/// How much of a line without fields stands for its message.
const BEGINNING: usize = 60;
/// What nobody who uses a site asks for.
const PROBED: [&str; 9] =
    ["/.env", "/.git", "/.aws", "/.ssh", "/.htpasswd", "/etc/passwd", "/wp-login.php", "/phpmyadmin", "/server-status"];

/// The fields of a line that are looked at.
#[derive(Debug, Default, PartialEq, Eq)]
struct Fields {
    level: String,
    message: String,
    status: String,
    path: String,
}

impl Fields {
    fn set(&mut self, name: &str, value: impl Into<String>) {
        match name {
            "level" => self.level = value.into(),
            "msg" => self.message = value.into(),
            "status" => self.status = value.into(),
            "path" => self.path = value.into(),
            _ => {}
        }
    }

    fn read(line: &str) -> Option<Self> {
        if line.len() > MOST {
            return None;
        }
        if line.starts_with('{') { Self::json(line) } else { Self::pairs(line) }
    }

    fn json(line: &str) -> Option<Self> {
        let value: Value = from_slice(line.as_bytes()).ok()?;
        let Value::Object(members) = value else { return None };
        let mut fields = Self::default();
        for (name, value) in members {
            match value {
                Value::String(value) => fields.set(&name, value),
                Value::Number(value) => fields.set(&name, value.as_u64().map_or_else(String::new, |n| n.to_string())),
                _ => {}
            }
        }
        Some(fields)
    }

    /// `name=value name="a value"`. A line in which a client could have put
    /// its own fields is read up to there only.
    fn pairs(mut line: &str) -> Option<Self> {
        let mut fields = Self::default();
        while let Some((name, rest)) = line.split_once('=') {
            if name.is_empty() || name.contains([' ', '"']) {
                break;
            }
            let Some((value, rest)) = cut(rest) else { break };
            fields.set(name, value);
            line = rest.trim_start_matches(' ');
        }
        (!fields.level.is_empty()).then_some(fields)
    }
}

/// A value and what follows it.
fn cut(text: &str) -> Option<(String, &str)> {
    let Some(quoted) = text.strip_prefix('"') else {
        let end = text.find(' ').unwrap_or(text.len());
        return text.split_at_checked(end).map(|(value, rest)| (value.to_owned(), rest));
    };
    let (mut value, mut is_escaped) = (String::new(), false);
    for (at, c) in quoted.char_indices() {
        match c {
            _ if is_escaped => {
                value.push(if c == 'n' { '\n' } else { c });
                is_escaped = false;
            }
            '\\' => is_escaped = true,
            '"' => return Some((value, quoted.get(at + 1..)?)),
            c => value.push(c),
        }
    }
    None
}

#[derive(Debug, Default)]
struct Tally {
    errors: usize,
    warnings: usize,
    others: usize,
    refused: usize,
    failed: usize,
    probes: usize,
    messages: BTreeMap<String, usize>,
}

impl Tally {
    fn add(&mut self, line: &str) {
        let line = line.trim();
        let fields = Fields::read(line);
        let is = |level: &str| match &fields {
            Some(fields) => fields.level.eq_ignore_ascii_case(level),
            None => line.split(' ').any(|word| word == level || word == level.to_ascii_uppercase()),
        };
        if is("error") {
            self.errors += 1;
        } else if is("warn") || is("warning") {
            self.warnings += 1;
        } else {
            self.others += 1;
        }
        let fields = fields.unwrap_or_else(|| {
            let message = line.chars().take(BEGINNING).collect();
            Fields { message, ..Fields::default() }
        });
        match fields.status.as_bytes() {
            b"401" | b"403" | b"429" => self.refused += 1,
            [b'5', _, _] => self.failed += 1,
            _ => {}
        }
        let path = fields.path.to_ascii_lowercase();
        self.probes += usize::from(PROBED.iter().any(|probe| path.starts_with(probe)));
        if !fields.message.is_empty() {
            *self.messages.entry(fields.message).or_default() += 1;
        }
    }

    fn verdict(&self) -> &'static str {
        if self.errors + self.failed > 0 {
            "Errors are present and should be investigated first. "
        } else if self.refused + self.probes > 0 {
            "Requests were refused or probed for sensitive paths; check whether one client accounts for them. "
        } else if self.warnings > 0 {
            "Warnings are present; review them for early signs of trouble. "
        } else {
            "No errors, warnings, refusals or probes detected: the gateway appears healthy. "
        }
    }
}

fn count(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// What the lines say, in words.
pub fn summary(lines: &[String]) -> String {
    if lines.is_empty() {
        return "No logs were provided to analyze.".into();
    }
    let mut tally = Tally::default();
    lines.iter().for_each(|line| tally.add(line));
    let Tally { errors, warnings, others, refused, failed, probes, .. } = tally;
    let mut out = format!("Analyzed {} log lines: {errors} error, {warnings} warning, {others} info/other. ", lines.len());
    if refused + failed + probes > 0 {
        let failed = count(failed, "server error (5xx)", "server errors (5xx)");
        let probes = count(probes, "probe for a sensitive path", "probes for sensitive paths");
        let _ = write!(out, "Requests: {refused} refused (401/403/429), {failed}, {probes}. ");
    }
    out.push_str(tally.verdict());
    let mut messages: Vec<_> = tally.messages.into_iter().collect();
    // Those as often as each other stay in the order of their names.
    messages.sort_by_key(|(_, times)| std::cmp::Reverse(*times));
    let top: Vec<_> = messages.iter().take(3).map(|(message, times)| format!("{message:?} (×{times})")).collect();
    if !top.is_empty() {
        let _ = write!(out, "Most frequent messages: {}. ", top.join(", "));
    }
    out.push_str("(Local Mode: deterministic analysis on this server.)");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(lines: &[&str]) -> String {
        summary(&lines.iter().map(|line| (*line).to_owned()).collect::<Vec<_>>())
    }

    #[test]
    fn lines_are_counted_by_their_fields() {
        let told = of(&[
            r#"time=1 level=INFO msg="access log" path=/a status=200"#,
            r#"time=1 level=INFO msg="access log" path=/.env status=403"#,
            r#"{"level":"INFO","msg":"access log","path":"/b","status":502}"#,
            r#"{"level":"WARN","msg":"slow \"one\""}"#,
            "2026 ERROR it broke",
        ]);
        assert!(told.starts_with("Analyzed 5 log lines: 1 error, 1 warning, 3 info/other. "), "{told}");
        assert!(told.contains("1 refused (401/403/429), 1 server error (5xx), 1 probe for a sensitive path"), "{told}");
        assert!(
            told.contains("Errors are present") && told.contains(r#""access log" (×3), "2026 ERROR it broke" (×1)"#),
            "{told}"
        );
    }

    #[test]
    fn what_a_client_wrote_is_no_field() {
        let told = of(&[r#"time=1 level=INFO msg="access log" agent="x level=ERROR status=500" status=200"#]);
        assert!(told.contains("0 error") && !told.contains("Requests:") && told.contains("appears healthy"), "{told}");
        // Nor is an error one because its message has the word in it.
        assert!(of(&[r#"{"level":"INFO","msg":"no error here"}"#]).contains("0 error"));
        assert!(of(&["an errorless day"]).contains("0 error"));
    }

    #[test]
    fn anything_can_be_a_line() {
        for line in ["", "{", "=", "level=", "level=\"", "a=\"\\", "{\"level\":[]}", "[1]", &"ż".repeat(100), &"{".repeat(70_000)]
        {
            assert!(of(&[line]).starts_with("Analyzed 1 log lines"), "{}", line.len());
        }
        assert!(of(&[]).contains("No logs"));
    }
}
