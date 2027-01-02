// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Records: what was answered, reduced to what has to stay the same.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde_json::{Map, Value, json};

use crate::Result;
use crate::http::Response;

/// A suite's records, by name.
#[derive(Default)]
pub struct Records(BTreeMap<String, Value>);

impl Records {
    /// Adds one. A name is used once: a second use would hide the first.
    pub fn add(&mut self, name: impl Into<String>, value: Value) -> Result<()> {
        let name = name.into();
        if self.0.insert(name.clone(), value).is_some() {
            return Err(format!("two records are named {name:?}").into());
        }
        Ok(())
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// How many there are.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Writes them as the new truth.
    pub fn bless(&self, file: &Path) -> Result<()> {
        // One record per line, so a changed answer is a changed line.
        let mut out = String::from("{\n");
        for (i, (name, value)) in self.0.iter().enumerate() {
            let comma = if i + 1 == self.0.len() { "" } else { "," };
            out.push_str(&format!("  {}: {value}{comma}\n", Value::from(name.as_str())));
        }
        out.push_str("}\n");
        fs::write(file, out)?;
        Ok(())
    }

    /// What differs from the recorded truth, one line each, apart from what
    /// is meant to.
    pub fn compare(&self, file: &Path, meant: &Meant) -> Result<Vec<String>> {
        let text = fs::read(file).map_err(|e| format!("{}: {e}", file.display()))?;
        let mut want: BTreeMap<String, Value> = serde_json::from_slice(&text)?;
        let mut differences = Vec::new();
        for (name, answer) in &meant.answers {
            // A difference that is none any more would hide the next one.
            match want.insert(name.clone(), answer.clone()) {
                Some(recorded) if recorded != *answer => {}
                _ => differences.push(format!("{name}: listed as a difference from the record, and is none")),
            }
        }
        for (name, value) in &mut want {
            if let Some(got) = self.0.get(name) {
                meant.spared.iter().for_each(|spared| {
                    spared.spare(value, got);
                });
            }
        }
        for (name, value) in &want {
            match self.0.get(name) {
                None => differences.push(format!("{name}: recorded, but this run did not produce it")),
                Some(got) if got != value => differences.push(format!("{name}:\n      recorded {value}\n      answered {got}")),
                Some(_) => {}
            }
        }
        for name in self.0.keys().filter(|n| !want.contains_key(*n)) {
            differences.push(format!("{name}: produced, but never recorded"));
        }
        Ok(differences)
    }
}

/// The answers a gateway is meant to give otherwise than the record, each
/// with the reason.
#[derive(Default)]
pub struct Meant {
    answers: BTreeMap<String, Value>,
    /// Header lines that are in the record and need not be in an answer.
    spared: Vec<Spared>,
}

/// A header line the record has nearly everywhere.
struct Spared(String);

impl Spared {
    fn read(line: &str, change: &Value) -> Option<Self> {
        change.get("why").and_then(Value::as_str).filter(|why| !why.trim().is_empty())?;
        Some(Self(line.to_owned()))
    }

    /// Takes it out of a record where the answer does not have it either, and
    /// says how often.
    fn spare(&self, want: &mut Value, got: &Value) -> usize {
        match (want, got) {
            (Value::Array(want), Value::Array(got)) => {
                let before = want.len();
                if !got.iter().any(|line| *line == *self.0) {
                    want.retain(|line| *line != *self.0);
                }
                let gone = before - want.len();
                gone + want.iter_mut().zip(got).map(|(want, got)| self.spare(want, got)).sum::<usize>()
            }
            (Value::Object(want), Value::Object(got)) => {
                let (mut gone, mut told) = (0, 0);
                for (key, want) in &mut *want {
                    let here = got.get(key).map_or(0, |got| self.spare(want, got));
                    gone += here;
                    told += if key == "backend" { here } else { 0 };
                }
                if let (true, Some(Value::Array(want)), Some(Value::Array(got))) =
                    (told > 0, want.get_mut("headers"), got.get("headers"))
                {
                    want.iter_mut().for_each(|header| self.shorten(header, got));
                }
                gone
            }
            _ => 0,
        }
    }

    /// A backend that answers with what it was asked has a shorter answer
    /// without the line: by its name and its value as a list of two.
    fn shorten(&self, header: &mut Value, got: &[Value]) {
        let length = header.as_str().and_then(|h| h.strip_prefix("Content-Length: ")).and_then(|n| n.parse::<usize>().ok());
        let Some((length, (name, value))) = length.zip(self.0.split_once(": ")) else { return };
        let line = json!([name, value]).to_string().len() + 1;
        let shorter = json!(format!("Content-Length: {}", length.saturating_sub(line)));
        if got.contains(&shorter) {
            *header = shorter;
        }
    }
}

impl Meant {
    /// Reads a suite's part of a file of them.
    pub fn read(file: &Path, suite: &str) -> Result<Self> {
        let refused = |why: String| format!("{}: {why}", file.display());
        let text = fs::read(file).map_err(|e| refused(e.to_string()))?;
        let mut all: BTreeMap<String, BTreeMap<String, Value>> =
            serde_json::from_slice(&text).map_err(|e| refused(e.to_string()))?;
        let mut meant = BTreeMap::new();
        for (name, change) in all.remove(suite).unwrap_or_default() {
            let (Some(answer), Some(why)) = (change.get("answer"), change.get("why").and_then(Value::as_str)) else {
                return Err(refused(format!("{name}: needs an answer and the reason why")).into());
            };
            if why.trim().is_empty() {
                return Err(refused(format!("{name}: the reason is empty")).into());
            }
            meant.insert(name, answer.clone());
        }
        let everywhere = all.remove("everywhere").unwrap_or_default();
        let spared = everywhere
            .iter()
            .map(|(line, change)| Spared::read(line, change).ok_or_else(|| refused(format!("{line}: needs the reason why"))));
        Ok(Self { answers: meant, spared: spared.collect::<std::result::Result<_, String>>()? })
    }
}

/// The form of a JSON value: names and types, not contents.
pub fn shape(value: &Value) -> Value {
    match value {
        Value::Null => json!("null"),
        Value::Bool(_) => json!("bool"),
        Value::Number(_) => json!("number"),
        Value::String(_) => json!("string"),
        Value::Array(items) => Value::Array(items.iter().map(shape).reduce(merge).into_iter().collect()),
        Value::Object(fields) => Value::Object(fields.iter().map(|(k, v)| (k.clone(), shape(v))).collect()),
    }
}

/// One form for the elements of a list, holding every field any of them has.
fn merge(a: Value, b: Value) -> Value {
    match (a, b) {
        (Value::Object(mut a), Value::Object(b)) => {
            for (name, theirs) in b {
                let merged = match a.remove(&name) {
                    Some(ours) => merge(ours, theirs),
                    None => theirs,
                };
                a.insert(name, merged);
            }
            Value::Object(a)
        }
        (Value::Array(a), Value::Array(b)) => Value::Array(a.into_iter().chain(b).reduce(merge).into_iter().collect()),
        (a, b) if a == b => a,
        (a, b) => json!(format!("{} or {}", text(&a), text(&b))),
    }
}

fn text(value: &Value) -> String {
    value.as_str().map_or_else(|| value.to_string(), str::to_owned)
}

/// An answer's status, type and form.
pub fn outline(response: &Response) -> Value {
    let mut out = Map::new();
    out.insert("status".into(), json!(response.status));
    if let Some(kind) = response.header("Content-Type") {
        out.insert("type".into(), json!(kind.split(';').next().unwrap_or_default().trim()));
    }
    if let Ok(body) = serde_json::from_slice::<Value>(&response.body) {
        out.insert("body".into(), shape(&body));
    }
    Value::Object(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_has_the_fields_of_all_its_elements() {
        assert_eq!(shape(&json!([{"a": 1}, {"b": [true]}, {"b": []}])), json!([{"a": "number", "b": ["bool"]}]));
    }

    #[test]
    fn a_line_nobody_misses_is_no_part_of_what_is_echoed_either() {
        let record = |lines: &[&str], length| {
            let all = [&["Content-Length: ", length][..]].concat().concat();
            json!({"backend": [{"headers": lines}], "headers": [all, "X: 1"]})
        };
        let mut want = record(&["A: bc", "Accept-Encoding: gzip"], "100");
        let spared = Spared("Accept-Encoding: gzip".into());
        // `["Accept-Encoding","gzip"],` is 27 long.
        assert_eq!(spared.spare(&mut want, &record(&["A: bc"], "73")), 1);
        assert_eq!(want, record(&["A: bc"], "73"));
        assert_eq!(spared.spare(&mut want, &record(&["A: bc"], "72")), 0);
        assert_eq!(want, record(&["A: bc"], "73"));
        // Any other length is one that is wrong.
        let mut want = record(&["Accept-Encoding: gzip"], "100");
        assert_eq!(spared.spare(&mut want, &record(&[], "74")), 1);
        assert_eq!(want, record(&[], "100"));
    }

    #[test]
    fn a_change_a_loss_and_an_addition_are_all_reported() -> Result<()> {
        let dir = crate::gateway::Workdir::new()?;
        let file = dir.path().join("g.json");
        let mut old = Records::default();
        for (name, value) in [("same", 1), ("changed", 1), ("lost", 1)] {
            old.add(name, json!(value))?;
        }
        old.bless(&file)?;
        assert!(old.compare(&file, &Meant::default())?.is_empty());
        let mut new = Records::default();
        for (name, value) in [("same", 1), ("changed", 2), ("added", 1)] {
            new.add(name, json!(value))?;
        }
        assert_eq!(new.compare(&file, &Meant::default())?.len(), 3);
        let meant = dir.path().join("m.json");
        fs::write(&meant, r#"{"g": {"changed": {"answer": 2, "why": "better"}}, "h": {"same": {"answer": 1, "why": "-"}}}"#)?;
        assert_eq!(new.compare(&file, &Meant::read(&meant, "g")?)?.len(), 2);
        // One that the record agrees with is out of date.
        assert_eq!(old.compare(&file, &Meant::read(&meant, "h")?)?.len(), 1);
        fs::write(&meant, r#"{"g": {"changed": {"answer": 2}}}"#)?;
        assert!(Meant::read(&meant, "g").is_err(), "a difference with no reason was taken");
        Ok(())
    }
}
