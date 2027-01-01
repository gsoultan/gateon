// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Which requests a route takes: a rule such as
//! ``Host(`api.example.com`) && PathPrefix(`/v1`)``.
//!
//! ```text
//! expr    = and { "||" and }
//! and     = unary { "&&" unary }
//! unary   = { "!" } primary
//! primary = "(" expr ")" | name "(" [ value { "," value } ] ")"
//! value   = "`" text "`" | `"` text `"`
//! ```
//!
//! What saves a rule and what routes by it read it with this one parser, and
//! a rule it cannot read whole is refused: read in part, it would match what
//! nobody meant.

mod cover;

use beerus::Result;
use regex::Regex;

use super::fail::invalid;

/// How deep parentheses nest; reading and matching recurse once for each.
const DEEPEST: usize = 32;
/// The conditions, as a refusal lists them.
const CONDITIONS: [&str; 8] = ["Host", "HostRegexp", "Path", "PathPrefix", "PathRegex", "Methods", "Headers", "L4"];
/// A condition this many edits from a known one was meant to be it.
const TYPO: usize = 2;

/// What a rule looks at.
pub struct Asked<'a> {
    /// The method, as sent.
    pub method: &'a str,
    /// The host, without its port.
    pub host: &'a str,
    /// The decoded path.
    pub path: &'a str,
    /// The first header of a name, whatever its case.
    pub header: &'a dyn Fn(&str) -> Option<&'a str>,
}

/// Whether a path is `prefix` or below it. `/apiary` is not below `/api`.
fn is_below(path: &str, prefix: &str) -> bool {
    path.strip_prefix(prefix).is_some_and(|rest| rest.is_empty() || rest.starts_with('/') || prefix.ends_with('/'))
}

/// A rule that has been read.
#[derive(Clone, Debug)]
pub struct Rule(Node);

#[derive(Clone, Debug)]
enum Node {
    All(Vec<Node>),
    Any(Vec<Node>),
    Not(Box<Node>),
    Host(String),
    HostRegexp(Regex),
    Path(String),
    PathPrefix(String),
    PathRegex(Regex),
    Methods(Vec<String>),
    Header(String, String),
    /// Chosen by entrypoint: TCP and UDP.
    L4,
}

impl Rule {
    /// Reads a whole rule.
    ///
    /// # Errors
    /// At which character it stops making sense, and why.
    pub fn parse(text: &str) -> Result<Self> {
        let read = || {
            let mut parser = Parser { text, at: 0, depth: 0 };
            parser.skip_space();
            if parser.is_at_end() {
                return Err(Stop {
                    at: 0,
                    why: "the rule is empty; a route needs at least one condition, such as PathPrefix(`/`)".into(),
                });
            }
            let node = parser.any()?;
            parser.skip_space();
            if parser.is_at_end() { Ok(Self(node)) } else { Err(parser.unexpected("conditions are joined with && or ||")) }
        };
        read()
            .map_err(|stop: Stop| invalid(format!("invalid route rule at character {}: {}", characters(text, stop.at), stop.why)))
    }

    /// Whether the rule takes this request.
    pub fn is_match(&self, asked: &Asked<'_>) -> bool {
        self.0.is_match(asked)
    }

    /// Whether it looks at the host.
    pub fn has_host(&self) -> bool {
        self.0.is_any(&|node| matches!(node, Node::Host(_) | Node::HostRegexp(_)))
    }

    /// The host it names, for choosing a certificate; none when it could be
    /// more than one.
    pub fn host(&self) -> Option<&str> {
        self.0.host()
    }

    /// The hosts it names.
    pub fn hosts(&self) -> Vec<&str> {
        let mut all = Vec::new();
        self.0.hosts(&mut all);
        all
    }

    /// What the paths it takes start with, when it says.
    pub fn prefix(&self) -> Option<&str> {
        self.0.prefix()
    }
}

impl Node {
    fn is_match(&self, asked: &Asked<'_>) -> bool {
        // A preflight names the method it asks for and cannot carry the
        // request's own headers.
        let preflight = || (asked.header)("access-control-request-method").filter(|m| !m.is_empty() && asked.method == "OPTIONS");
        match self {
            Self::All(nodes) => nodes.iter().all(|n| n.is_match(asked)),
            Self::Any(nodes) => nodes.iter().any(|n| n.is_match(asked)),
            Self::Not(node) => !node.is_match(asked),
            Self::Host(host) => is_host(host, asked.host),
            Self::HostRegexp(regex) => regex.is_match(asked.host),
            Self::Path(path) => asked.path == path,
            Self::PathPrefix(prefix) => is_below(asked.path, prefix),
            Self::PathRegex(regex) => regex.is_match(asked.path),
            Self::Methods(methods) => {
                methods.iter().any(|m| m == asked.method)
                    || preflight().is_some_and(|wanted| methods.iter().any(|m| m.eq_ignore_ascii_case(wanted)))
            }
            Self::Header(name, value) => (asked.header)(name) == Some(value.as_str()) || preflight().is_some(),
            Self::L4 => true,
        }
    }

    fn is_any(&self, is_so: &dyn Fn(&Self) -> bool) -> bool {
        is_so(self)
            || match self {
                Self::All(nodes) | Self::Any(nodes) => nodes.iter().any(|n| n.is_any(is_so)),
                Self::Not(node) => node.is_any(is_so),
                _ => false,
            }
    }

    fn prefix(&self) -> Option<&str> {
        match self {
            Self::PathPrefix(prefix) => Some(prefix),
            Self::All(nodes) => nodes.iter().find_map(Self::prefix),
            _ => None,
        }
    }

    fn host(&self) -> Option<&str> {
        match self {
            Self::Host(host) => Some(host),
            Self::All(nodes) => nodes.iter().find_map(Self::host),
            _ => None,
        }
    }

    fn hosts<'a>(&'a self, all: &mut Vec<&'a str>) {
        match self {
            Self::Host(host) => all.push(host),
            Self::All(nodes) | Self::Any(nodes) => nodes.iter().for_each(|node| node.hosts(all)),
            _ => {}
        }
    }
}

/// Whether `host` is `wanted`, which may start with `*.`. A trailing dot and
/// the brackets of an IPv6 address are spelling.
pub fn is_host(wanted: &str, host: &str) -> bool {
    fn bare(h: &str) -> &str {
        let h = h.strip_suffix('.').unwrap_or(h);
        h.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(h)
    }
    let (wanted, host) = (bare(wanted), bare(host));
    let ends_with = |suffix: &str| {
        let end = host.len().checked_sub(suffix.len()).filter(|before| *before > 0);
        end.and_then(|at| host.as_bytes().get(at..)).is_some_and(|end| end.eq_ignore_ascii_case(suffix.as_bytes()))
    };
    match wanted.strip_prefix('*') {
        Some("") => true,
        Some(suffix) if suffix.starts_with('.') => ends_with(suffix),
        _ => wanted.eq_ignore_ascii_case(host),
    }
}

fn characters(text: &str, at: usize) -> usize {
    text.get(..at).map_or(0, |before| before.chars().count()) + 1
}

/// Where reading stopped, and why.
struct Stop {
    at: usize,
    why: String,
}

type Read<T> = Result<T, Stop>;

/// A quoted value, and where its quote opens.
struct Value<'a> {
    text: &'a str,
    at: usize,
}

struct Parser<'a> {
    text: &'a str,
    at: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn rest(&self) -> &'a str {
        self.text.get(self.at..).unwrap_or_default()
    }

    fn is_at_end(&self) -> bool {
        self.at >= self.text.len()
    }

    fn skip_space(&mut self) {
        let rest = self.rest();
        self.at += rest.len() - rest.trim_start_matches([' ', '\t', '\n', '\r']).len();
    }

    fn take(&mut self, token: &str) -> bool {
        self.skip_space();
        let is_there = self.rest().starts_with(token);
        if is_there {
            self.at += token.len();
        }
        is_there
    }

    fn stop<T>(&self, why: impl Into<String>) -> Read<T> {
        Err(Stop { at: self.at, why: why.into() })
    }

    /// Stops here, quoting what is here.
    fn unexpected(&self, wanted: &str) -> Stop {
        const SHOWN: usize = 16;
        let rest = self.rest();
        let why = if rest.is_empty() {
            format!("the rule ends too early; {wanted}")
        } else {
            let more = if rest.chars().nth(SHOWN).is_some() { "..." } else { "" };
            format!("unexpected {:?}{more}; {wanted}", rest.chars().take(SHOWN).collect::<String>())
        };
        Stop { at: self.at, why }
    }

    fn any(&mut self) -> Read<Node> {
        self.list("||", Self::all, Node::Any)
    }

    fn all(&mut self) -> Read<Node> {
        self.list("&&", Self::unary, Node::All)
    }

    fn list(&mut self, joint: &str, part: fn(&mut Self) -> Read<Node>, join: fn(Vec<Node>) -> Node) -> Read<Node> {
        let first = part(self)?;
        if !self.take(joint) {
            return Ok(first);
        }
        let mut parts = vec![first, part(self)?];
        while self.take(joint) {
            parts.push(part(self)?);
        }
        Ok(join(parts))
    }

    /// A run of `!` is one negation or none: it can be as long as a body,
    /// and the stack is not.
    fn unary(&mut self) -> Read<Node> {
        let mut is_negated = false;
        while self.take("!") {
            is_negated = !is_negated;
        }
        let node = self.primary()?;
        Ok(if is_negated { Node::Not(Box::new(node)) } else { node })
    }

    fn primary(&mut self) -> Read<Node> {
        self.skip_space();
        if self.is_at_end() {
            return self.stop("expected a condition, such as Host(`example.com`), but the rule ends here");
        }
        let open = self.at;
        if !self.rest().starts_with('(') {
            return self.condition();
        }
        if self.depth == DEEPEST {
            return self.stop(format!("parentheses nest more than {DEEPEST} deep"));
        }
        self.at += 1;
        self.depth += 1;
        let node = self.any()?;
        self.depth -= 1;
        if self.take(")") {
            return Ok(node);
        }
        Err(self.unexpected(&format!("expected ) to close the parenthesis at character {}", characters(self.text, open))))
    }

    fn condition(&mut self) -> Read<Node> {
        let start = self.at;
        let rest = self.rest();
        let end = rest.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(rest.len());
        let name = rest.get(..end).unwrap_or_default();
        if name.is_empty() {
            return Err(self.unexpected("expected a condition, such as Host(`example.com`)"));
        }
        if !CONDITIONS.contains(&name) {
            return self.stop(unknown(name));
        }
        self.at += end;
        if !self.take("(") {
            return Err(self.unexpected(&format!("expected ( after {name}")));
        }
        let values = self.values(name)?;
        build(name, &values).map_err(|(value, why)| Stop { at: value.and_then(|i| values.get(i)).map_or(start, |v| v.at), why })
    }

    fn values(&mut self, name: &str) -> Read<Vec<Value<'a>>> {
        let mut values = Vec::new();
        if self.take(")") {
            return Ok(values);
        }
        loop {
            values.push(self.value()?);
            if self.take(")") {
                return Ok(values);
            }
            if !self.take(",") {
                return if self.is_at_end() {
                    self.stop(format!("expected ) to close {name}(, but the rule ends here"))
                } else {
                    Err(self.unexpected(&format!("expected , or ) after a value of {name}")))
                };
            }
        }
    }

    fn value(&mut self) -> Read<Value<'a>> {
        self.skip_space();
        let at = self.at;
        let mut rest = self.rest().chars();
        let quote = match rest.next() {
            None => return self.stop("expected a value in backticks, such as `example.com`, but the rule ends here"),
            Some(quote @ ('`' | '"')) => quote,
            Some(_) => return Err(self.unexpected("expected a value in backticks or double quotes, such as `example.com`")),
        };
        let Some((text, _)) = rest.as_str().split_once(quote) else {
            return self.stop("this value's quote is never closed");
        };
        self.at += text.len() + 2;
        Ok(Value { text, at })
    }
}

fn unknown(name: &str) -> String {
    let wanted = name.to_ascii_lowercase();
    let near = CONDITIONS.iter().map(|c| (distance(&wanted, &c.to_ascii_lowercase()), c)).min_by_key(|(d, _)| *d);
    let meant = near.filter(|(d, _)| *d <= TYPO).map_or_else(String::new, |(_, c)| format!(" (did you mean {c}?)"));
    format!(
        "unknown condition {name:?}{meant}; the conditions are Host, HostRegexp, Path, PathPrefix, PathRegex, Methods and Headers"
    )
}

/// How many letters have to change to make `a` into `b`.
fn distance(a: &str, b: &str) -> usize {
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, x) in a.bytes().enumerate() {
        let mut corner = i;
        let mut left = i + 1;
        for (y, cell) in std::iter::once(None).chain(b.bytes().map(Some)).zip(&mut row) {
            let Some(y) = y else {
                *cell = left;
                continue;
            };
            let here = (corner + usize::from(x != y)).min(left + 1).min(*cell + 1);
            corner = std::mem::replace(cell, here);
            left = here;
        }
    }
    row.last().copied().unwrap_or(a.len())
}

/// Which value is at fault, if it is one, and why.
type Fault = (Option<usize>, String);

fn build(name: &str, values: &[Value<'_>]) -> Result<Node, Fault> {
    match name {
        "Host" => {
            let wanted = "a host name, such as Host(`example.com`); for several hosts write Host(`a`) || Host(`b`)";
            one(name, values, wanted).map(Node::Host)
        }
        "Path" => one(name, values, "a path, such as Path(`/health`)").map(Node::Path),
        "PathPrefix" => {
            let wanted = "a path prefix, such as PathPrefix(`/api`); PathPrefix(`/`) matches every path";
            one(name, values, wanted).map(Node::PathPrefix)
        }
        "HostRegexp" => regex(name, values).map(Node::HostRegexp),
        "PathRegex" => regex(name, values).map(Node::PathRegex),
        "Methods" => methods(values),
        "Headers" => match values {
            [name, value] if is_token(name.text) => Ok(Node::Header(name.text.to_ascii_lowercase(), value.text.into())),
            [name, _] => Err((Some(0), format!("{:?} is not a header name", name.text))),
            _ => Err((None, "Headers takes a header name and a value, such as Headers(`X-Env`, `prod`)".into())),
        },
        _ if values.is_empty() => Ok(Node::L4),
        _ => Err((Some(0), "L4() takes no values".into())),
    }
}

fn one(name: &str, values: &[Value<'_>], wanted: &str) -> Result<String, Fault> {
    match values {
        [value] if value.text.is_empty() => Err((Some(0), format!("{name}'s value is empty; it needs {wanted}"))),
        [value] => Ok(value.text.into()),
        _ => Err((None, format!("{name} takes one value: {wanted}"))),
    }
}

fn regex(name: &str, values: &[Value<'_>]) -> Result<Regex, Fault> {
    let text = one(name, values, &format!("a regular expression, such as {name}(`^/api/v[0-9]+/`)"))?;
    compile(&text).map_err(|why| (Some(0), format!("{name}'s regular expression does not compile: {why}")))
}

/// Compiles an operator's expression.
///
/// # Errors
/// Why not, on one line.
pub fn compile(text: &str) -> Result<Regex, String> {
    Regex::new(text).map_err(|e| {
        let why = e.to_string();
        why.lines().last().map_or_else(String::new, |line| line.trim_start_matches("error: ").to_owned())
    })
}

fn methods(values: &[Value<'_>]) -> Result<Node, Fault> {
    if values.is_empty() {
        return Err((None, "Methods takes one or more methods, such as Methods(`GET`, `POST`)".into()));
    }
    if let Some(i) = values.iter().position(|v| !is_token(v.text)) {
        let text = values.get(i).map_or("", |v| v.text);
        return Err((Some(i), format!("{text:?} is not a method; each method is its own value, such as Methods(`GET`, `POST`)")));
    }
    Ok(Node::Methods(values.iter().map(|v| v.text.to_ascii_uppercase()).collect()))
}

/// Whether `text` is an RFC 9110 token: what a method and a header name are.
pub fn is_token(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_says_where_and_why() {
        for (rule, at, why) in [
            ("PathPrefix(`/bad", 12, "quote is never closed"),
            ("Host(`internal.example.com`", 28, "expected ) to close Host("),
            ("Hots(`internal.example.com`)", 1, r#"unknown condition "Hots" (did you mean Host?)"#),
            ("PathPrefx(`/admin`)", 1, r#"unknown condition "PathPrefx" (did you mean PathPrefix?)"#),
            ("PathRegex(`^/(admin`)", 11, "regular expression does not compile: unclosed group"),
            ("Host(``)", 6, "Host's value is empty"),
            ("PathPrefix(``)", 12, "PathPrefix(`/`) matches every path"),
            ("   ", 1, "the rule is empty"),
            ("Host(`a`) &&", 13, "the rule ends here"),
            ("Host(`a`) Path(`/x`)", 11, "joined with && or ||"),
            ("Host(`a`) & Path(`/x`)", 11, "joined with && or ||"),
            ("internal.example.com", 1, r#"unknown condition "internal""#),
            ("Host(`a`, `b`)", 1, "Host(`a`) || Host(`b`)"),
            ("Methods(`GET, POST`)", 9, "each method is its own value"),
            ("Headers(`X-Env`)", 1, "a header name and a value"),
            ("(Host(`a`) || Host(`b`)", 24, "close the parenthesis at character 1"),
            ("L4(`x`)", 4, "L4() takes no values"),
            ("Host(`é`) && Hots(`x`)", 14, "unknown condition"),
            ("Host(é)", 6, r#"unexpected "é)"; expected a value"#),
        ] {
            let told = Rule::parse(rule).map_or_else(|e| e.message, |_| "nothing".into());
            assert!(told.starts_with(&format!("invalid route rule at character {at}: ")) && told.contains(why), "{rule}: {told}");
        }
    }

    fn takes(rule: &str, method: &str, url: (&str, &str), headers: &[(&str, &str)]) -> bool {
        let header = |name: &str| headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| *v);
        let asked = Asked { method, host: url.0, path: url.1, header: &header };
        Rule::parse(rule).is_ok_and(|r| r.is_match(&asked))
    }

    #[test]
    fn a_rule_takes_what_it_says() {
        let preflight = |method| vec![("Access-Control-Request-Method", method)];
        for (rule, method, url, headers, is_taken) in [
            ("PathPrefix(`/`)", "GET", ("a", "/x"), vec![], true),
            ("PathPrefix(`/api`)", "GET", ("a", "/apiary"), vec![], false),
            ("PathPrefix(`/api`)", "GET", ("a", "/api"), vec![], true),
            ("PathPrefix(`/api/`)", "GET", ("a", "/api/x"), vec![], true),
            ("Host(`*`)", "GET", ("a", "/"), vec![], true),
            ("Host(`*.example.com`)", "GET", ("API.example.com.", "/"), vec![], true),
            ("Host(`*.example.com`)", "GET", ("example.com", "/"), vec![], false),
            ("Host(`*.example.com`)", "GET", ("evilexample.com", "/"), vec![], false),
            ("Host(`::1`)", "GET", ("[::1]", "/"), vec![], true),
            ("Host(\"a.b\") && PathPrefix(\"/v1\")", "GET", ("a.b", "/v2"), vec![], false),
            ("Host(`a`) && Path(`/i`) && Methods(`get`) && Headers(`X-C`, `v`)", "GET", ("a", "/i"), vec![("x-c", "v")], true),
            ("HostRegexp(`.*\\.b\\.c$`) && Path(`/api`)", "GET", ("x.b.c", "/api"), vec![], true),
            ("PathRegex(`^/api/v[0-9]+/`)", "GET", ("a", "/api/v12/x"), vec![], true),
            ("!Host(`a`) || !!PathPrefix(`/b`) || Methods(\"PUT\")", "GET", ("a", "/c"), vec![], false),
            ("Path(`/a`) || Path(`/b`) && Host(`z`)", "GET", ("a", "/a"), vec![], true),
            ("(Path(`/a`) || Path(`/b`)) && Host(`z`)", "GET", ("a", "/a"), vec![], false),
            ("Headers(`X-Api`, ``)", "GET", ("a", "/"), vec![], false),
            ("L4()", "GET", ("a", "/"), vec![], true),
            ("Methods(`PUT`) && Headers(`X-Env`, `prod`)", "OPTIONS", ("a", "/"), preflight("put"), true),
            ("Methods(`PUT`) && Headers(`X-Env`, `prod`)", "OPTIONS", ("a", "/"), preflight("DELETE"), false),
            ("Methods(`PUT`)", "GET", ("a", "/"), preflight("PUT"), false),
        ] {
            assert!(Rule::parse(rule).is_ok(), "{rule}");
            assert_eq!(takes(rule, method, url, &headers), is_taken, "{rule} {method} {url:?}");
        }
    }

    #[test]
    fn a_hostile_rule_costs_no_stack() {
        let many = format!("{}Host(`a`)", "!".repeat((1 << 20) - 1));
        assert!(!takes(&many, "GET", ("a", "/"), &[]) && takes(&many, "GET", ("b", "/"), &[]));
        let nested = |n: usize| format!("{}Host(`a`){}", "(".repeat(n), ")".repeat(n));
        assert!(Rule::parse(&nested(DEEPEST)).is_ok() && Rule::parse(&nested(DEEPEST + 1)).is_err());
    }

    #[test]
    fn a_certificate_is_chosen_by_the_one_host() {
        let host = |rule: &str| Rule::parse(rule).ok().and_then(|r| r.host().map(str::to_owned));
        assert_eq!(host("PathPrefix(`/x`) && Host(`a.b`)").as_deref(), Some("a.b"));
        for rule in ["Host(`a`) || Host(`b`)", "!Host(`a`)", "Path(`/x`)"] {
            assert_eq!(host(rule), None, "{rule}");
        }
    }
}
