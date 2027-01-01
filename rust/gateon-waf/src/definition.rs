// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Rules an operator writes, as JSON.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

use gwaf::{Action, Confidence, Operator, Phase, Rule, RuleId, Ruleset, Severity, Target, TargetKind, Transform, op};
use gwaf_patterns::Pattern;
use kinetio_http::json::{Value, from_slice};

use crate::builtin::built_in;
use crate::operator::{OfKey, Present, segments};

/// The longest a definition may be.
const LONGEST: usize = 64 * 1024;
/// Where the IDs begin of rules whose name is no number.
const NAMED: u32 = 100_000_000;
const EXAMPLE: &str = r#"{"phase":"request_body","targets":["args"],"operator":{"kind":"contains","pattern":"evil"},"severity":"critical","confidence":"high","msg":"Evil detected"}"#;

const PHASES: [(&str, Phase); 4] = [
    ("request_headers", Phase::RequestHeaders),
    ("request_body", Phase::RequestBody),
    ("response_headers", Phase::ResponseHeaders),
    ("response_body", Phase::ResponseBody),
];
const SEVERITIES: [(&str, Severity); 4] =
    [("notice", Severity::Notice), ("warning", Severity::Warning), ("error", Severity::Error), ("critical", Severity::Critical)];
const TRANSFORMS: [(&str, Transform); 5] = [
    ("lowercase", Transform::Lowercase),
    ("urldecode", Transform::UrlDecode),
    ("remove_whitespace", Transform::RemoveWhitespace),
    ("compress_whitespace", Transform::CompressWhitespace),
    ("normalize_path", Transform::NormalizePath),
];
const TARGETS: [(&str, TargetKind); 21] = [
    ("method", TargetKind::RequestMethod),
    ("uri", TargetKind::RequestUri),
    ("path", TargetKind::RequestPath),
    ("protocol", TargetKind::RequestProtocol),
    ("headers", TargetKind::RequestHeaders),
    ("header_names", TargetKind::RequestHeaderNames),
    ("args", TargetKind::Args),
    ("arg_names", TargetKind::ArgNames),
    ("args_get", TargetKind::ArgsGet),
    ("args_post", TargetKind::ArgsPost),
    ("args_joined", TargetKind::ArgsJoined),
    ("body", TargetKind::RequestBody),
    ("file_names", TargetKind::FileNames),
    ("cookies", TargetKind::RequestCookies),
    ("cookie_names", TargetKind::RequestCookieNames),
    ("remote_addr", TargetKind::RemoteAddr),
    ("resolved", TargetKind::Resolved),
    ("resp_status", TargetKind::ResponseStatus),
    ("resp_headers", TargetKind::ResponseHeaders),
    ("resp_hdr_name", TargetKind::ResponseHeaderNames),
    ("resp_body", TargetKind::ResponseBody),
];

/// What is wrong with a definition, and what would be right.
#[derive(Debug, PartialEq)]
pub struct Wrong(String);

impl fmt::Display for Wrong {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Wrong {}

fn wrong<T>(why: impl Into<String>) -> Result<T, Wrong> {
    Err(Wrong(why.into()))
}

/// The engine's ID of the rule that is stored as `id`: that number, or for
/// any other name always the same one.
///
/// # Errors
/// When the number is one of the engine's or of the gateway's own rules.
pub fn rule_id(id: &str) -> Result<u32, Wrong> {
    let Ok(number) = id.parse::<u32>() else {
        // FNV-1a.
        let hash = id.bytes().fold(0x811c_9dc5_u32, |hash, byte| (hash ^ u32::from(byte)).wrapping_mul(0x0100_0193));
        return Ok(NAMED + hash % (u32::MAX - NAMED));
    };
    if number < RuleId::USER_MIN.0 {
        return wrong(format!("the numbers below {} are the engine's; take a higher one or a name", RuleId::USER_MIN.0));
    }
    if built_in(number).is_some() {
        return wrong(format!("{number} is a rule of the gateway; take another number or a name"));
    }
    Ok(number)
}

/// The rule `definition` describes, with the ID it is to have, for every WAF
/// of this paranoia level and above.
///
/// # Errors
/// When it describes none the engine could run there.
pub fn rule(id: u32, level: i32, definition: &str) -> Result<Rule, Wrong> {
    let definition = definition.trim();
    if definition.is_empty() {
        return wrong(format!("a rule needs a definition, such as {EXAMPLE}"));
    }
    if definition.len() > LONGEST {
        return wrong(format!("the definition is longer than {LONGEST} bytes"));
    }
    if !definition.starts_with('{') {
        return wrong(format!("the WAF reads no SecLang directives; write the rule as JSON, such as {EXAMPLE}"));
    }
    let value: Value = from_slice(definition.as_bytes()).map_err(|e| Wrong(format!("the definition is no JSON: {e}")))?;
    let mut fields = Fields::of(value, "the definition")?;
    let rule = Rule {
        id: RuleId(id),
        derived_from: None,
        phase: one_of("phase", &fields.text("phase")?.unwrap_or_else(|| "request_headers".into()), &PHASES)?,
        targets: targets(fields.texts("targets")?)?,
        transforms: fields.texts("transforms")?.iter().map(|t| one_of("transform", t, &TRANSFORMS)).collect::<Result<_, _>>()?,
        op: operator(fields.value("operator"))?,
        actions: vec![action(fields.text("action")?.as_deref(), fields.number("status")?)?],
        severity: one_of("severity", &fields.text("severity")?.unwrap_or_default(), &SEVERITIES)?,
        confidence: one_of(
            "confidence",
            &fields.text("confidence")?.unwrap_or_default(),
            &Confidence::ALL.map(|confidence| (confidence.name(), confidence)),
        )?,
        msg: fields
            .text("msg")?
            .filter(|m| !m.trim().is_empty())
            .map_or_else(|| wrong("msg is required: a block that says nothing cannot be explained"), |m| Ok(m.into()))?,
        tags: fields.texts("tags")?.into_iter().map(Into::into).collect(),
    };
    fields.finish()?;
    // The engine leaves out what is less sure than its level asks for, so the
    // rule would be listed there and never run.
    let least = Confidence::from_paranoia_level(level);
    if rule.confidence < least {
        return wrong(format!(
            "a rule of paranoia level {level} needs a confidence of {} at least, or no WAF of that level runs it",
            least.name()
        ));
    }
    // What the engine itself would not run, such as a rule of the request
    // that reads the response.
    Ruleset::compile_user_rules(vec![rule.clone()]).map_err(|e| Wrong(e.to_string()))?;
    Ok(rule)
}

/// The fields of an object. One that nobody asks for is a mistake: the rule
/// would do something else than it says.
struct Fields {
    of: &'static str,
    left: Vec<(String, Value)>,
}

impl Fields {
    fn of(value: Value, of: &'static str) -> Result<Self, Wrong> {
        let Value::Object(left) = value else { return wrong(format!("{of} is no object")) };
        let mut seen = BTreeSet::new();
        if let Some((twice, _)) = left.iter().find(|(name, _)| !seen.insert(name.as_str())) {
            return wrong(format!("{twice:?} is there twice"));
        }
        Ok(Self { of, left: left.into_iter().collect() })
    }

    fn value(&mut self, name: &str) -> Option<Value> {
        let at = self.left.iter().position(|(n, _)| n == name)?;
        Some(self.left.swap_remove(at).1).filter(|v| !matches!(v, Value::Null))
    }

    fn text(&mut self, name: &str) -> Result<Option<String>, Wrong> {
        match self.value(name) {
            None => Ok(None),
            Some(Value::String(text)) => Ok(Some(text)),
            Some(_) => wrong(format!("{name} is no text")),
        }
    }

    fn texts(&mut self, name: &str) -> Result<Vec<String>, Wrong> {
        let list = match self.value(name) {
            None => return Ok(Vec::new()),
            Some(Value::Array(list)) => list,
            Some(_) => return wrong(format!("{name} is no list")),
        };
        let text = |value| {
            if let Value::String(text) = value { Ok(text) } else { wrong(format!("{name} has something that is no text")) }
        };
        list.into_iter().map(text).collect()
    }

    fn number(&mut self, name: &str) -> Result<usize, Wrong> {
        let Some(value) = self.value(name) else { return Ok(0) };
        (if let Value::Number(n) = value { n.as_u64() } else { None })
            .and_then(|n| usize::try_from(n).ok())
            .map_or_else(|| wrong(format!("{name} is no whole number")), Ok)
    }

    fn finish(self) -> Result<(), Wrong> {
        match self.left.first() {
            Some((name, _)) => wrong(format!("{} has no field {name:?}", self.of)),
            None => Ok(()),
        }
    }
}

fn one_of<T: Copy>(what: &str, given: &str, known: &[(&str, T)]) -> Result<T, Wrong> {
    let name = given.trim().to_ascii_lowercase();
    match known.iter().find(|(known, _)| *known == name) {
        Some((_, value)) => Ok(*value),
        None => {
            let names: Vec<&str> = known.iter().map(|(name, _)| *name).collect();
            wrong(format!("{what} {given:?} is none of {}", names.join(", ")))
        }
    }
}

fn targets(given: Vec<String>) -> Result<Vec<Target>, Wrong> {
    if given.is_empty() {
        return wrong("targets is empty: a rule that reads nothing matches nothing");
    }
    let target = |text: String| {
        let (kind, name) = text.split_once(':').unwrap_or((&text, ""));
        let kind = one_of("target", kind, &TARGETS)?;
        Ok(if name.is_empty() { Target::all(kind) } else { Target::named(kind, name.to_owned()) })
    };
    given.into_iter().map(target).collect()
}

fn action(name: Option<&str>, status: usize) -> Result<Action, Wrong> {
    let status = match u16::try_from(status) {
        Ok(0) => None,
        Ok(status @ 400..=599) => Some(status),
        _ => return wrong(format!("status {status} is no refusal; take one from 400 to 599")),
    };
    // There is no "allow": it would switch the other rules off for whatever
    // it matches. An exception says the same and where.
    let blocks = [("block", Action::Block), ("", Action::Block), ("score", Action::Score), ("log", Action::Log)];
    let name = name.unwrap_or_default().trim().to_ascii_lowercase();
    match (blocks.into_iter().find(|(known, _)| *known == name), status) {
        (None, _) => wrong(format!("action {name:?} is none of block, score, log")),
        (Some((_, Action::Block)), Some(status)) => Ok(Action::BlockWithStatus(status)),
        (Some(_), Some(_)) => wrong(format!("status goes with the action block, not {name}")),
        (Some((_, action)), None) => Ok(action),
    }
}

fn operator(given: Option<Value>) -> Result<Arc<dyn Operator>, Wrong> {
    let Some(given) = given else { return wrong("operator is required") };
    let mut fields = Fields::of(given, "the operator")?;
    let kind = fields.text("kind")?.unwrap_or_default().trim().to_ascii_lowercase();
    let pattern = fields.text("pattern")?.unwrap_or_default();
    let (values, least, separator) = (fields.texts("values")?, fields.number("min")?, fields.text("separator")?);
    let suffix = fields.text("key_suffix")?.unwrap_or_default();
    fields.finish()?;
    if pattern.is_empty() && matches!(kind.as_str(), "regex" | "contains" | "prefix") {
        return wrong(format!("the operator {kind} needs a pattern"));
    }
    let inner: Arc<dyn Operator> = match kind.as_str() {
        "regex" => Arc::new(Pattern::new(&pattern).map_err(|e| Wrong(format!("the pattern cannot be used: {e}")))?),
        "contains" => Arc::new(op::contains(&pattern)),
        "contains_any" if values.is_empty() || values.iter().any(String::is_empty) => {
            return wrong("the operator contains_any needs values, none of them empty");
        }
        "contains_any" => Arc::new(op::contains_any(&values)),
        "equals" => Arc::new(op::equals(pattern.as_bytes())),
        "prefix" => Arc::new(op::has_prefix(pattern.as_bytes())),
        "present" => Arc::new(Present(pattern)),
        "segment_count" => {
            let separator = separator.unwrap_or_else(|| "/".into());
            let [separator] = separator.as_bytes() else { return wrong("separator is more or less than one byte") };
            if least == 0 {
                return wrong("the operator segment_count needs a min above 0");
            }
            Arc::new(segments(&pattern, *separator, least))
        }
        _ => {
            let kinds = "regex, contains, contains_any, equals, prefix, present, segment_count";
            return wrong(format!("the operator {kind:?} is none of {kinds}"));
        }
    };
    Ok(if suffix.is_empty() { inner } else { Arc::new(OfKey { suffix, inner }) })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whether `definition`'s rule refuses `body`, sent as JSON.
    fn refuses(definition: &str, body: &str) -> Result<bool, Box<dyn std::error::Error>> {
        let waf = gwaf::Waf::builder().without_core_rules().rules([rule(1_000_001, 1, definition)?]).build()?;
        let mut tx = waf.transaction();
        tx.set_request_line("POST", "/a/b/c", "HTTP/1.1");
        tx.add_request_header("Content-Type", "application/json");
        if tx.process_request_headers().is_blocked() {
            return Ok(true);
        }
        tx.set_request_body(body.as_bytes());
        Ok(tx.process_request_body().is_blocked())
    }

    fn with(operator: &str) -> String {
        format!(
            r#"{{"phase":"request_body","targets":["args"],"operator":{operator},"severity":"critical","confidence":"high","msg":"m"}}"#
        )
    }

    #[test]
    fn each_test_finds_what_it_names() -> Result<(), Box<dyn std::error::Error>> {
        for (operator, hit, miss) in [
            (r#"{"kind":"regex","pattern":"^ev.l$"}"#, "evil", "devil"),
            (r#"{"kind":"contains","pattern":"evil"}"#, "devil", "good"),
            (r#"{"kind":"contains_any","values":["evil","bad"]}"#, "so bad", "good"),
            (r#"{"kind":"equals","pattern":"evil"}"#, "evil", "devil"),
            (r#"{"kind":"prefix","pattern":"evil"}"#, "evils", "devil"),
            (r#"{"kind":"segment_count","min":2,"separator":"-"}"#, "a-b-c", "a-b"),
        ] {
            let body = |value: &str| format!(r#"{{"x":"{value}"}}"#);
            assert!(refuses(&with(operator), &body(hit))?, "{operator} {hit}");
            assert!(!refuses(&with(operator), &body(miss))?, "{operator} {miss}");
        }
        let password = with(r#"{"kind":"equals","pattern":"123456","key_suffix":"password"}"#);
        assert!(refuses(&password, r#"{"user":{"password":"123456"}}"#)?);
        assert!(!refuses(&password, r#"{"user":{"pin":"123456"}}"#)?);
        let deep = r#"{"targets":["path"],"operator":{"kind":"segment_count","min":3},"severity":"notice","confidence":"high","msg":"m"}"#;
        assert!(refuses(deep, "{}")?);
        Ok(())
    }

    #[test]
    fn a_mistake_is_named_when_the_rule_is_saved() {
        let good = with(r#"{"kind":"contains","pattern":"evil"}"#);
        assert!(rule(1_000_001, 1, &good).is_ok());
        for (from, to, names) in [
            ("{", "", "SecLang"),
            (&*good, "", "needs a definition"),
            ("\"m\"", "\" \"", "msg"),
            ("request_body", "body", "phase"),
            ("\"args\"", "", "targets"),
            ("\"args\"", "\"argz\"", "args_joined"),
            ("\"args\"", "\"resp_body\"", "RESPONSE_BODY"),
            ("critical", "urgent", "severity"),
            ("high", "sure", "certain"),
            ("high", "medium", "level 1 needs a confidence of high"),
            ("\"contains\"", "\"has\"", "segment_count"),
            ("\"pattern\"", "\"patern\"", "patern"),
            ("\"evil\"", "\"\"", "pattern"),
            ("\"contains\",\"pattern\":\"evil\"", "\"regex\",\"pattern\":\"(?=a)\"", "pattern"),
            ("\"contains\"", "\"contains_any\"", "values"),
            ("\"msg\":", "\"action\":\"allow\",\"msg\":", "action"),
            ("\"msg\":", "\"status\":200,\"msg\":", "status"),
            ("\"msg\":", "\"action\":\"log\",\"status\":403,\"msg\":", "status"),
            ("\"msg\":", "\"mesage\":1,\"msg\":", "mesage"),
            ("\"msg\":", "\"msg\":\"a\",\"msg\":", "twice"),
            ("\"msg\":", "\"transforms\":[\"base64\"],\"msg\":", "transform"),
        ] {
            let bad = good.replacen(from, to, 1);
            let why = rule(1_000_001, 1, &bad).err().map(|e| e.to_string()).unwrap_or_default();
            assert!(why.contains(names), "{bad}: {why}");
        }
    }

    #[test]
    fn a_rule_keeps_its_number_and_takes_nobody_elses() {
        assert_eq!(rule_id("1000001"), Ok(1_000_001));
        assert!(rule_id("942100").is_err() && rule_id("1910001").is_err());
        // As the gateway has always numbered them.
        assert_eq!(rule_id(""), Ok(NAMED + 0x811c_9dc5 % (u32::MAX - NAMED)));
        let named = rule_id("block-evil").unwrap_or(0);
        assert!(named >= NAMED && rule_id("block-evil") == Ok(named) && rule_id("block-evils") != Ok(named));
    }
}
