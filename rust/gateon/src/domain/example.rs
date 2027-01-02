// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! A request as the firewall's tools keep it: what was asked for, without who
//! asked and without credentials.

use std::collections::BTreeMap;

use beerus::Result;
use kinetio_http::json::{Value, from_slice};

use super::fail::invalid;
use super::form::form;

/// It.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Example {
    /// Its method, or nothing for GET.
    pub method: String,
    /// Its path, with its query where somebody wrote it down by hand.
    pub target: String,
    /// Its headers.
    pub headers: BTreeMap<String, String>,
    /// Its parameters, decoded.
    pub args: BTreeMap<String, String>,
}

/// A text, or nothing where there is none.
fn text(of: &Value, name: &str) -> Result<String> {
    match of.get(name) {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(text)) => Ok(text.clone()),
        Some(_) => Err(invalid(format!("{name:?} is not a text"))),
    }
}

fn texts(of: &Value, name: &str) -> Result<BTreeMap<String, String>> {
    match of.get(name) {
        None | Some(Value::Null) => Ok(BTreeMap::new()),
        Some(Value::Object(all)) => all
            .iter()
            .map(|(key, value)| match value {
                Value::String(value) => Ok((key.clone(), value.clone())),
                _ => Err(invalid(format!("{key:?} in {name:?} is not a text"))),
            })
            .collect(),
        Some(_) => Err(invalid(format!("{name:?} is not an object"))),
    }
}

impl Example {
    /// Reads one.
    ///
    /// # Errors
    /// When something in it is not what it has to be.
    pub fn of(value: &Value) -> Result<Self> {
        if !matches!(value, Value::Object(_)) {
            return Err(invalid("it is not an object"));
        }
        Ok(Self {
            method: text(value, "method")?,
            target: text(value, "target")?,
            headers: texts(value, "headers")?,
            args: texts(value, "args")?,
        })
    }

    /// Reads one from a line of a file.
    ///
    /// # Errors
    /// When the line is no such request.
    pub fn read(line: &str) -> Result<Self> {
        Self::of(&from_slice(line.as_bytes()).map_err(|_| invalid("it is not JSON"))?)
    }

    /// What the request line says of it.
    pub fn verb(&self) -> &str {
        if self.method.is_empty() { "GET" } else { &self.method }
    }

    /// What was asked for, with its parameters. In which order they came and how
    /// they were encoded is not known, so an attack that is in either is not
    /// in this.
    pub fn uri(&self) -> String {
        if self.args.is_empty() {
            return self.target.clone();
        }
        let args: Vec<_> = self.args.iter().map(|(name, value)| (name.as_str(), value.as_str())).collect();
        format!("{}{}{}", self.target, if self.target.contains('?') { '&' } else { '?' }, form(&args))
    }

    /// Its path, and the query that somebody wrote after it.
    pub fn parts(&self) -> (&str, &str) {
        self.target.split_once('?').unwrap_or((&self.target, ""))
    }

    /// What it has in common with others like it: its method, its path and the
    /// names of its parameters.
    pub fn likeness(&self) -> String {
        let (path, query) = self.parts();
        let written =
            query.split('&').filter(|_| !query.is_empty()).map(|pair| pair.split_once('=').map_or(pair, |(name, _)| name));
        let mut names: Vec<_> = self.args.keys().map(String::as_str).chain(written).collect();
        names.sort_unstable();
        names.dedup();
        format!("{} {path} {}", self.verb().to_uppercase(), names.join("&"))
    }
}

/// One that somebody wants an opinion on.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sample {
    /// What it is called in the answer.
    pub id: String,
    /// Why it was sent.
    pub why: String,
    /// The rules of the gateway's own firewall that matched in it.
    pub rules: Vec<u32>,
    /// It.
    pub example: Example,
}

impl Sample {
    fn of(value: &Value) -> Result<Self> {
        let number = |rule: &Value| u32::try_from(rule.as_number()?.as_u64()?).ok();
        let rules = match value.get("rules") {
            None | Some(Value::Null) => Some(Vec::new()),
            Some(Value::Array(all)) => all.iter().map(number).collect(),
            Some(_) => None,
        };
        let rules = rules.ok_or_else(|| invalid("\"rules\" are not numbers of rules"))?;
        Ok(Self { id: text(value, "id")?, why: text(value, "why")?, rules, example: Example::of(value)? })
    }

    /// Reads all that came together.
    ///
    /// # Errors
    /// When something in it is not what it has to be.
    pub fn read(batch: &[u8]) -> Result<Vec<Self>> {
        let batch: Value = from_slice(batch).map_err(|_| invalid("it is not JSON"))?;
        let all = match batch.get("samples") {
            Some(Value::Array(all)) => all.as_slice(),
            None | Some(Value::Null) if matches!(batch, Value::Object(_)) => &[],
            _ => return Err(invalid("it has no list of samples")),
        };
        all.iter().filter(|one| !matches!(one, Value::Null)).map(Self::of).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_is_read_and_asked_again() -> Result<()> {
        let line = r#"{"name":"r GET /a","method":"post","target":"/a","headers":{"Accept":"*/*"},"args":{"q":"1 & 2","b":"é"}}"#;
        let one = Example::read(line)?;
        assert_eq!((one.verb(), one.uri().as_str()), ("post", "/a?b=%C3%A9&q=1%20%26%202"));
        assert_eq!(one.headers.get("Accept").map(String::as_str), Some("*/*"));
        let by_hand = Example::read(r#"{"target":"/a?z=1&b&z=2","args":{"q":"x"},"headers":null}"#)?;
        assert_eq!((by_hand.verb(), by_hand.uri().as_str()), ("GET", "/a?z=1&b&z=2&q=x"));
        assert_eq!((one.likeness().as_str(), by_hand.likeness().as_str()), ("POST /a b&q", "GET /a b&q&z"));
        assert_eq!(Example::read(r#"{"target":"/a"}"#)?.likeness(), "GET /a ");
        for line in ["", "7", "{", r#"{"target":7}"#, r#"{"args":[]}"#, r#"{"args":{"a":1}}"#] {
            assert!(Example::read(line).is_err(), "{line}");
        }
        Ok(())
    }

    #[test]
    fn samples_are_read_together() -> Result<()> {
        let batch = r#"{"samples":[{"id":"1","why":"matched","rules":[7,8],"target":"/a"},null,{"id":"2"}]}"#;
        let all = Sample::read(batch.as_bytes())?;
        let told: Vec<_> = all.iter().map(|one| (one.id.as_str(), one.why.as_str(), one.rules.as_slice())).collect();
        assert_eq!(told, [("1", "matched", [7, 8].as_slice()), ("2", "", &[])]);
        assert_eq!(all.first().map(|one| one.example.target.as_str()), Some("/a"));
        assert!(Sample::read(b"{}")?.is_empty() && Sample::read(br#"{"samples":null}"#)?.is_empty());
        for batch in [
            "",
            "[]",
            "7",
            r#"{"samples":{}}"#,
            r#"{"samples":[7]}"#,
            r#"{"samples":[{"rules":["7"]}]}"#,
            r#"{"samples":[{"rules":[-1]}]}"#,
        ] {
            assert!(Sample::read(batch.as_bytes()).is_err(), "{batch}");
        }
        Ok(())
    }
}
