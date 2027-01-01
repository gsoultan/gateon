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

    /// What differs from the recorded truth, one line each.
    pub fn compare(&self, file: &Path) -> Result<Vec<String>> {
        let text = fs::read(file).map_err(|e| format!("{}: {e}", file.display()))?;
        let want: BTreeMap<String, Value> = serde_json::from_slice(&text)?;
        let mut differences = Vec::new();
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
    fn a_change_a_loss_and_an_addition_are_all_reported() -> Result<()> {
        let dir = crate::gateway::Workdir::new()?;
        let file = dir.path().join("g.json");
        let mut old = Records::default();
        for (name, value) in [("same", 1), ("changed", 1), ("lost", 1)] {
            old.add(name, json!(value))?;
        }
        old.bless(&file)?;
        assert!(old.compare(&file)?.is_empty());
        let mut new = Records::default();
        for (name, value) in [("same", 1), ("changed", 2), ("added", 1)] {
            new.add(name, json!(value))?;
        }
        assert_eq!(new.compare(&file)?.len(), 3);
        Ok(())
    }
}
