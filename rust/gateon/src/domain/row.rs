// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What a learned model reads of a request (ADR 0110).
//!
//! A row is made in one way when a model is taught and when it is asked: if the
//! two ever differed, the model would be asked about something it never
//! learned, and nothing would say so.
//!
//! No column holds what the client wrote. Each is a number or a word from a
//! list that ends, so that no model can learn an attack by heart, and whoever
//! teaches one can read all that it is taught.

use super::example::Example;

/// The columns, in the order of a row. A model that was taught knows them by
/// these names: one that is renamed is empty for it.
pub const COLUMNS: [&str; 28] = [
    "hits_sqli",
    "hits_xss",
    "hits_rce",
    "hits_injection",
    "hits_exploit",
    "hits_protocol",
    "hits_scanner",
    "hits_other",
    "max_confidence",
    "anomaly_score",
    "gateway_rules",
    "why",
    "method",
    "path_depth",
    "path_length",
    "extension",
    "args",
    "headers",
    "longest_value",
    "encoded_share",
    "double_encoded",
    "entropy_longest",
    "symbol_share",
    "dot_segments",
    "control_bytes",
    "user_agent",
    "accept_missing",
    "content_type",
];

/// What a rule looks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    /// Questions to a database.
    Sqli,
    /// Scripts in a page.
    Xss,
    /// Commands.
    Rce,
    /// Other languages.
    Injection,
    /// Files and addresses that nobody is to have.
    Exploit,
    /// Requests that are not what HTTP says.
    Protocol,
    /// Programs that look for holes.
    Scanner,
    /// All else.
    Other,
}

impl Family {
    const ALL: [Self; 8] =
        [Self::Sqli, Self::Xss, Self::Rce, Self::Injection, Self::Exploit, Self::Protocol, Self::Scanner, Self::Other];

    /// What the tags of a rule say. The first that says anything counts.
    fn of_tag(tag: &str) -> Option<Self> {
        Some(match tag {
            "sqli" | "nosqli" | "attack-sqli" => Self::Sqli,
            "xss" | "attack-xss" => Self::Xss,
            "rce" | "attack-rce" | "shelli" | "webshell" | "php" | "java" | "deserialization" => Self::Rce,
            "ssti" | "spel" | "xxe" | "xslt" | "yaml" | "llm" | "ldapi" | "crlf" => Self::Injection,
            "traversal" | "lfi" | "rfi" | "ssrf" | "redirect" | "upload" => Self::Exploit,
            "protocol" | "dos" | "response-splitting" => Self::Protocol,
            "scanner" | "recon" => Self::Scanner,
            _ => return None,
        })
    }

    /// That of a rule with these tags, which the gateway files under
    /// `category` if it is its own.
    pub fn of<'t>(tags: impl IntoIterator<Item = &'t str>, category: &str) -> Self {
        let filed = || match category {
            "SQLi" => Self::Sqli,
            "XSS" => Self::Xss,
            "RCE" => Self::Rce,
            "Injection" => Self::Injection,
            "Exploit" => Self::Exploit,
            "Protocol" => Self::Protocol,
            "Scanner" => Self::Scanner,
            _ => Self::Other,
        };
        tags.into_iter().find_map(Self::of_tag).unwrap_or_else(filed)
    }

    /// What an opinion calls it.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Sqli => "sqli",
            Self::Xss => "xss",
            Self::Rce => "rce",
            Self::Injection => "injection",
            Self::Exploit => "exploit",
            Self::Protocol => "protocol",
            Self::Scanner => "scanner",
            Self::Other => "waf_rule",
        }
    }
}

/// A rule that found something.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hit {
    /// Its number.
    pub rule: u32,
    /// What it looks for.
    pub family: Family,
    /// How sure it is, from 0 to 4.
    pub confidence: u8,
    /// What it counts for.
    pub score: i32,
}

/// The values of a request, in the order of [`COLUMNS`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row(pub [String; COLUMNS.len()]);

/// What counts as an extension; another is another. A client that invents one
/// adds no word to the list.
const EXTENSIONS: [&str; 24] = [
    "php", "asp", "aspx", "jsp", "cgi", "pl", "env", "git", "bak", "sql", "ini", "conf", "xml", "json", "js", "css", "html",
    "png", "jpg", "svg", "ico", "txt", "zip", "gz",
];
const METHODS: [&str; 7] = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];
/// Programs rather than browsers. Anybody can say to be anything, so this says
/// little by itself.
const TOOLS: [&str; 16] = [
    "curl",
    "wget",
    "python",
    "go-http-client",
    "sqlmap",
    "nikto",
    "nmap",
    "masscan",
    "zgrab",
    "nuclei",
    "gobuster",
    "dirbuster",
    "wpscan",
    "httpie",
    "java/",
    "libwww",
];

fn known<'a>(word: &str, all: &[&'a str]) -> &'a str {
    all.iter().find(|one| **one == word).copied().unwrap_or("other")
}

fn yes(is: bool) -> String {
    if is { "yes" } else { "no" }.to_owned()
}

/// A share or a measure. The same request has the same text on every machine.
fn rounded(number: f64) -> String {
    format!("{number:.3}")
}

fn extension(path: &str) -> &'static str {
    let name = path.rsplit_once('/').map_or(path, |(_, name)| name);
    match name.rsplit_once('.').map_or("", |(_, extension)| extension) {
        "" => "none",
        extension => known(&extension.to_lowercase(), &EXTENSIONS),
    }
}

/// How many bytes are written as `%` and two digits.
fn escapes(text: &str) -> usize {
    text.as_bytes().windows(3).filter(|of| matches!(of, [b'%', a, b] if a.is_ascii_hexdigit() && b.is_ascii_hexdigit())).count()
}

/// How many bytes are nothing that an ordinary path or value is made of.
fn symbols(text: &str) -> usize {
    text.bytes().filter(|b| !b.is_ascii_alphanumeric() && !b"/-_. ".contains(b)).count()
}

/// How many bits a byte of it says, 0 to 8.
#[expect(clippy::cast_precision_loss, reason = "a request is short")]
fn entropy(text: &str) -> f64 {
    let mut counts = [0_usize; 256];
    for byte in text.bytes() {
        counts.iter_mut().skip(byte.into()).take(1).for_each(|count| *count += 1);
    }
    let all = text.len() as f64;
    counts.iter().filter(|count| **count > 0).map(|count| *count as f64 / all).fold(0.0, |sum, share| sum - share * share.log2())
}

#[expect(clippy::cast_precision_loss, reason = "a request is short")]
fn share(part: usize, all: usize) -> f64 {
    if all == 0 { 0.0 } else { (part as f64 / all as f64).min(1.0) }
}

fn agent(of: &Example) -> &'static str {
    let agent = header(of, "user-agent").to_lowercase();
    match agent.as_str() {
        "" => "missing",
        agent if agent.starts_with("mozilla/") => "browser",
        agent if TOOLS.iter().any(|tool| agent.contains(tool)) => "tool",
        _ => "other",
    }
}

fn header<'a>(of: &'a Example, name: &str) -> &'a str {
    of.headers.iter().find(|(known, _)| known.eq_ignore_ascii_case(name)).map_or("", |(_, value)| value)
}

/// The values of all parameters.
fn values(of: &Example) -> Vec<&str> {
    let query = of.parts().1;
    let written = query.split('&').filter(|_| !query.is_empty()).map(|pair| pair.split_once('=').map_or("", |(_, value)| value));
    let mut all: Vec<_> = of.args.values().map(String::as_str).chain(written).collect();
    // The first of the longest is looked at, whatever order they came in.
    all.sort_unstable();
    all
}

impl Row {
    /// That of a request which was sent because of `why`, in which the gateway's
    /// own firewall had matched so many rules and the strict one `hits`.
    pub fn of(of: &Example, (why, rules): (&str, usize), hits: &[Hit]) -> Self {
        let hits_of = |family: Family| hits.iter().filter(|hit| hit.family == family).count().to_string();
        let [sqli, xss, rce, injection, exploit, protocol, scanner, other] = Family::ALL.map(hits_of);
        // Nothing found is less than the least sure of all rules.
        let surest = hits.iter().map(|hit| i32::from(hit.confidence)).max().unwrap_or(-1).to_string();
        let score = hits.iter().map(|hit| hit.score).sum::<i32>().to_string();
        let why = if ["matched", "outside_schema", "sampled"].contains(&why) { why } else { "none" };

        let (path, values) = (of.parts().0, values(of));
        let inside = path.trim_matches('/');
        let depth = if inside.is_empty() { 0 } else { inside.matches('/').count() + 1 };
        let longest = values.iter().fold("", |longest, value| if value.len() > longest.len() { value } else { longest });
        // Each for itself: two values together are nothing that was sent.
        let pieces = || std::iter::once(path).chain(values.iter().copied());
        let bytes = pieces().map(str::len).sum();
        let has = |is: fn(&str) -> bool| yes(pieces().any(is));
        Self([
            sqli,
            xss,
            rce,
            injection,
            exploit,
            protocol,
            scanner,
            other,
            surest,
            score,
            rules.to_string(),
            why.to_owned(),
            known(&of.verb().to_uppercase(), &METHODS).to_owned(),
            depth.to_string(),
            path.len().to_string(),
            extension(path).to_owned(),
            values.len().to_string(),
            of.headers.len().to_string(),
            longest.len().to_string(),
            rounded(share(3 * pieces().map(escapes).sum::<usize>(), bytes)),
            has(|text| text.contains("%25")),
            rounded(entropy(longest)),
            rounded(share(pieces().map(symbols).sum(), bytes)),
            has(|text| text.contains("../") || text.contains("..\\")),
            has(|text| text.bytes().any(|b| b.is_ascii_control()) || text.contains("%00")),
            agent(of).to_owned(),
            yes(header(of, "accept").is_empty()),
            yes(!header(of, "content-type").is_empty()),
        ])
    }

    /// The names and what is under them.
    pub fn fields(&self) -> impl Iterator<Item = (&'static str, &str)> {
        COLUMNS.into_iter().zip(self.0.iter().map(String::as_str))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use beerus::Result;

    use super::*;

    fn row(line: &str, hits: &[Hit]) -> Result<BTreeMap<&'static str, String>> {
        let row = Row::of(&Example::read(line)?, ("matched", 2), hits);
        Ok(row.fields().map(|(name, value)| (name, value.to_owned())).collect())
    }

    #[test]
    fn a_row_says_what_a_request_looks_like() -> Result<()> {
        let line = r#"{"method":"get","target":"/a/b/../.env","args":{"q":"%2527","z":"aabb"},
            "headers":{"User-Agent":"curl/8","accept":"*/*"}}"#;
        let hit = |rule, family, confidence, score| Hit { rule, family, confidence, score };
        let hits = [hit(1, Family::Sqli, 1, 3), hit(2, Family::Sqli, 3, 5), hit(3, Family::Other, 0, 2)];
        let row = row(line, &hits)?;
        for (name, value) in [
            ("hits_sqli", "2"),
            ("hits_other", "1"),
            ("hits_xss", "0"),
            ("max_confidence", "3"),
            ("anomaly_score", "10"),
            ("gateway_rules", "2"),
            ("why", "matched"),
            ("method", "GET"),
            ("path_depth", "4"),
            ("path_length", "12"),
            ("extension", "env"),
            ("args", "2"),
            ("headers", "2"),
            ("longest_value", "5"),
            ("encoded_share", "0.143"),
            ("double_encoded", "yes"),
            ("entropy_longest", "1.922"),
            ("symbol_share", "0.048"),
            ("dot_segments", "yes"),
            ("control_bytes", "no"),
            ("user_agent", "tool"),
            ("accept_missing", "no"),
            ("content_type", "no"),
        ] {
            assert_eq!(row.get(name).map(String::as_str), Some(value), "{name}");
        }
        Ok(())
    }

    #[test]
    fn nothing_that_a_client_writes_is_in_a_row() -> Result<()> {
        let odd = r#"{"method":"BREW","target":"/x.evil\u0000?a=%00&b","args":{"c":"\n"},"headers":{"user-agent":"evil","content-type":"evil"}}"#;
        let row = row(odd, &[])?;
        let words = ["other", "none", "yes", "no", "matched", "missing", "browser", "tool"];
        for (name, value) in &row {
            assert!(words.contains(&value.as_str()) || value.parse::<f64>().is_ok(), "{name} is {value}");
        }
        let of = |name| row.get(name).map(String::as_str);
        assert_eq!((of("method"), of("extension"), of("control_bytes")), (Some("other"), Some("other"), Some("yes")));
        assert_eq!((of("max_confidence"), of("args"), of("content_type")), (Some("-1"), Some("3"), Some("yes")));
        Ok(())
    }

    #[test]
    fn a_rule_is_of_the_first_family_that_its_tags_name() {
        assert_eq!(Family::of(["owasp", "php", "sqli"], "XSS"), Family::Rce);
        assert_eq!(Family::of(["owasp"], "XSS"), Family::Xss);
        assert_eq!(Family::of([], "Malware"), Family::Other);
    }
}
