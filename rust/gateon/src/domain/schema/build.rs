// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Reads a JSON Schema: the one of 2020-12, and what the drafts before it
//! wrote in another way.

use std::collections::{HashMap, HashSet};

use beerus::Result;
use kinetio_http::json::{Number, Value, from_slice};
use regex::{Regex, RegexBuilder};

use super::{Node, Range, Schema, canonical};
use crate::domain::fail::invalid;

/// The most schemas there may be in one.
const MOST: usize = 50_000;
/// How large a pattern may become.
const PATTERN: usize = 1 << 20;

/// What describes schemas without being one of them, or what has schemas in
/// it under names.
const KINDS: [&str; 7] = ["null", "boolean", "integer", "number", "string", "array", "object"];

fn wrong(at: &str, why: &str) -> beerus::Error {
    invalid(format!("schema: {} {why}", if at.is_empty() { "#" } else { at }))
}

/// Puts a pattern as JavaScript has it in the words of the library here.
fn translated(pattern: &str) -> String {
    let (mut out, mut is_in_class, mut rest) = (String::with_capacity(pattern.len() + 16), false, pattern.chars().peekable());
    while let Some(c) = rest.next() {
        match c {
            '\\' => match rest.next() {
                Some('d') => out.push_str("[0-9]"),
                Some('D') => out.push_str("[^0-9]"),
                Some('w') => out.push_str("[0-9A-Za-z_]"),
                Some('W') => out.push_str("[^0-9A-Za-z_]"),
                Some(next) => out.extend(['\\', next]),
                None => out.push('\\'),
            },
            '[' if is_in_class => out.push_str("\\["),
            '[' => {
                is_in_class = true;
                out.push('[');
                if rest.next_if_eq(&'^').is_some() {
                    out.push('^');
                }
            }
            ']' => {
                is_in_class = false;
                out.push(']');
            }
            '&' | '~' if is_in_class => out.extend(['\\', c]),
            _ => out.push(c),
        }
    }
    out
}

struct Builder<'a> {
    root: &'a Value,
    /// Its own name.
    id: &'a str,
    nodes: Vec<Option<Node>>,
    /// Which of them a pointer leads to.
    places: HashMap<String, usize>,
    /// What is under a name of its own.
    names: HashMap<String, String>,
    /// What is still to be read.
    open: Vec<(String, &'a Value, usize)>,
}

fn escaped(name: &str) -> String {
    name.replace('~', "~0").replace('/', "~1")
}

/// The value a pointer leads to.
fn at<'a>(root: &'a Value, pointer: &str) -> Option<&'a Value> {
    pointer.split('/').skip(1).try_fold(root, |value, part| {
        let part = part.replace("~1", "/").replace("~0", "~");
        match value {
            Value::Array(all) => all.get(part.parse::<usize>().ok()?),
            other => other.get(&part),
        }
    })
}

impl<'a> Builder<'a> {
    /// The place of a schema, which is read later if it has none yet.
    fn place(&mut self, pointer: String, value: &'a Value) -> Result<usize> {
        if let Some(place) = self.places.get(&pointer) {
            return Ok(*place);
        }
        if self.nodes.len() >= MOST {
            return Err(wrong(&pointer, "is one schema too many"));
        }
        let place = self.nodes.len();
        self.nodes.push(None);
        self.places.insert(pointer.clone(), place);
        self.open.push((pointer, value, place));
        Ok(place)
    }

    /// Finds what has a name of its own.
    fn name(&mut self, root: &'a Value) -> Result<()> {
        let mut open = vec![(String::new(), root, 0)];
        while let Some((pointer, value, depth)) = open.pop() {
            if depth > 128 {
                return Err(wrong(&pointer, "is too deep"));
            }
            match value {
                Value::Array(all) => open.extend(all.iter().enumerate().map(|(n, v)| (format!("{pointer}/{n}"), v, depth + 1))),
                Value::Object(members) => {
                    for (name, value) in members {
                        if let (true, Some(text)) =
                            (["$anchor", "$dynamicAnchor", "$id", "id"].contains(&name.as_str()), value.as_str())
                        {
                            let text = text.strip_suffix('#').unwrap_or(text);
                            let name = if name.ends_with("nchor") { format!("#{text}") } else { text.to_owned() };
                            self.names.entry(name).or_insert_with(|| pointer.clone());
                        }
                        // What is given as an example is no schema.
                        if !["enum", "const", "default", "examples", "example"].contains(&name.as_str()) {
                            open.push((format!("{pointer}/{}", escaped(name)), value, depth + 1));
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn refer(&mut self, from: &str, text: &str) -> Result<usize> {
        let missing = || wrong(from, &format!("refers to {text:?}, which is not in this schema"));
        let (document, fragment) = text.split_once('#').unwrap_or((text, ""));
        let base = if document.is_empty() || document == self.id {
            String::new()
        } else {
            let sibling = self.id.rsplit_once('/').map(|(dir, _)| format!("{dir}/{document}"));
            let found = self.names.get(document).or_else(|| self.names.get(&sibling?));
            found.cloned().ok_or_else(missing)?
        };
        let fragment = beerus::httpx::percent_decode(fragment, false).ok_or_else(missing)?;
        let pointer = if fragment.is_empty() || fragment.starts_with('/') {
            format!("{base}{fragment}")
        } else {
            self.names.get(&format!("#{fragment}")).cloned().ok_or_else(missing)?
        };
        let value = at(self.root, &pointer).ok_or_else(missing)?;
        self.place(pointer, value)
    }

    fn all(&mut self, pointer: &str, value: &'a Value) -> Result<Vec<usize>> {
        let all = value.as_array().ok_or_else(|| wrong(pointer, "is no list of schemas"))?;
        all.iter().enumerate().map(|(n, one)| self.place(format!("{pointer}/{n}"), one)).collect()
    }

    fn named(&mut self, pointer: &str, value: &'a Value) -> Result<Vec<(String, usize)>> {
        let Value::Object(members) = value else { return Err(wrong(pointer, "is no object of schemas")) };
        members.iter().map(|(name, one)| Ok((name.clone(), self.place(format!("{pointer}/{}", escaped(name)), one)?))).collect()
    }

    /// Reads one schema.
    fn node(&mut self, pointer: &str, value: &'a Value) -> Result<Node> {
        let mut node = Node::default();
        let members = match value {
            Value::Bool(is_any) => return Ok(Node { is_never: !is_any, ..node }),
            Value::Object(members) => members,
            _ => return Err(wrong(pointer, "is no schema: an object, true or false")),
        };
        for (name, of) in members {
            let here = format!("{pointer}/{}", escaped(name));
            self.keyword(&mut node, (name, of), &here)?;
        }
        self.pairs(&mut node, pointer, value)?;
        Ok(node)
    }

    fn keyword(&mut self, node: &mut Node, (name, of): (&str, &'a Value), here: &str) -> Result<()> {
        match name {
            "type" => node.kinds = Some(kinds(here, of)?),
            "const" => node.only = Some(HashSet::from([canonical(of)])),
            "enum" => {
                let all = of.as_array().ok_or_else(|| wrong(here, "is no list"))?;
                let all: HashSet<String> = all.iter().map(canonical).collect();
                // Beside `const`, it has to be both.
                node.only = Some(node.only.take().map_or(all.clone(), |only| only.intersection(&all).cloned().collect()));
            }
            "multipleOf" => node.multiple = Some(number(here, of)?).filter(|n| n.as_f64() > 0.0),
            "minLength" => node.length.0 = count(here, of)?,
            "maxLength" => node.length.1 = Some(count(here, of)?),
            "minItems" => node.items_count.0 = count(here, of)?,
            "maxItems" => node.items_count.1 = Some(count(here, of)?),
            "minProperties" => node.members_count.0 = count(here, of)?,
            "maxProperties" => node.members_count.1 = Some(count(here, of)?),
            "pattern" => node.pattern = Some(pattern(here, of.as_str().unwrap_or_default())?),
            "uniqueItems" => node.is_unique = of.as_bool() == Some(true),
            "required" => node.required = texts(here, of)?,
            "properties" => node.properties = self.named(here, of)?.into_iter().collect(),
            "patternProperties" => {
                let all = self.named(here, of)?;
                node.patterns = all.into_iter().map(|(text, place)| Ok((pattern(here, &text)?, place))).collect::<Result<_>>()?;
            }
            "additionalProperties" => node.additional = Some(self.place(here.to_owned(), of)?),
            "propertyNames" => node.names = Some(self.place(here.to_owned(), of)?),
            "unevaluatedProperties" => node.other_properties = Some(self.place(here.to_owned(), of)?),
            "unevaluatedItems" => node.other_items = Some(self.place(here.to_owned(), of)?),
            "dependentSchemas" => node.dependent.extend(self.named(here, of)?),
            "dependentRequired" | "dependencies" => self.dependencies(node, of, here)?,
            "prefixItems" => node.prefix = self.all(here, of)?,
            "items" if of.as_array().is_some() => node.prefix = self.all(here, of)?,
            "items" => node.items = Some(self.place(here.to_owned(), of)?),
            "allOf" => node.all.extend(self.all(here, of)?),
            "anyOf" => node.any = self.all(here, of)?,
            "oneOf" => node.one = self.all(here, of)?,
            "not" => node.not = Some(self.place(here.to_owned(), of)?),
            "$ref" | "$dynamicRef" | "$recursiveRef" => {
                let text = of.as_str().ok_or_else(|| wrong(here, "is no text"))?;
                let place = self.refer(here, text)?;
                node.all.push(place);
            }
            _ => {}
        }
        Ok(())
    }

    fn dependencies(&mut self, node: &mut Node, of: &'a Value, here: &str) -> Result<()> {
        let Value::Object(members) = of else { return Err(wrong(here, "is no object")) };
        for (name, needs) in members {
            let pointer = format!("{here}/{}", escaped(name));
            if needs.as_array().is_some() {
                node.needs.push((name.clone(), texts(&pointer, needs)?));
            } else {
                node.dependent.push((name.clone(), self.place(pointer, needs)?));
            }
        }
        Ok(())
    }

    /// Keywords that mean something only together.
    fn pairs(&mut self, node: &mut Node, pointer: &str, value: &'a Value) -> Result<()> {
        let has = |name: &str| value.get(name);
        let mut schema = |name: &str| value.get(name).map(|of| self.place(format!("{pointer}/{name}"), of)).transpose();
        if let Some(contains) = schema("contains")? {
            let least = has("minContains").map_or(Ok(1), |of| count(pointer, of))?;
            node.contains = Some((contains, least, has("maxContains").map(|of| count(pointer, of)).transpose()?));
        }
        if let Some(when) = schema("if")? {
            node.when = Some((when, schema("then")?, schema("else")?));
        }
        // It says something only beside a list, which is what `items` was.
        if has("items").is_some_and(|items| items.as_array().is_some()) {
            node.items = schema("additionalItems")?;
        }
        let bound = |name: &str, other: &str| -> Result<(Option<Number>, Option<Number>)> {
            let plain = has(name).map(|of| number(pointer, of)).transpose()?;
            Ok(match has(other) {
                Some(Value::Bool(true)) => (None, plain),
                Some(Value::Bool(false)) | None => (plain, None),
                Some(of) => (plain, Some(number(pointer, of)?)),
            })
        };
        let ((least, above), (most, below)) = (bound("minimum", "exclusiveMinimum")?, bound("maximum", "exclusiveMaximum")?);
        node.range = Range { least, above, most, below };
        Ok(())
    }
}

fn kinds(here: &str, of: &Value) -> Result<u8> {
    let bit = |name: &str| {
        let place = KINDS.iter().position(|kind| *kind == name);
        place.map(|place| 1_u8 << place).ok_or_else(|| wrong(here, &format!("names {name:?}, which is no type")))
    };
    match of {
        Value::String(name) => bit(name),
        _ => texts(here, of)?.iter().try_fold(0, |all, name| Ok(all | bit(name)?)),
    }
}

/// The number of a value's kind, as of [`kinds`]; a number has two when it is
/// whole.
pub fn kind_of(value: &Value) -> u8 {
    match value {
        Value::Null => 1,
        Value::Bool(_) => 1 << 1,
        Value::Number(n) if super::whole(*n).is_some() => 1 << 2 | 1 << 3,
        Value::Number(_) => 1 << 3,
        Value::String(_) => 1 << 4,
        Value::Array(_) => 1 << 5,
        Value::Object(_) => 1 << 6,
    }
}

/// The names of kinds, for people.
pub fn names_of(kinds: u8) -> String {
    let all: Vec<&str> = KINDS.iter().enumerate().filter(|(n, _)| kinds & (1 << n) != 0).map(|(_, name)| *name).collect();
    all.join(" or ")
}

fn number(here: &str, of: &Value) -> Result<Number> {
    match of {
        Value::Number(number) => Ok(*number),
        _ => Err(wrong(here, "has no number where one has to be")),
    }
}

fn count(here: &str, of: &Value) -> Result<usize> {
    let whole = number(here, of).ok().and_then(super::whole).and_then(|n| usize::try_from(n).ok());
    whole.ok_or_else(|| wrong(here, "has no whole number of 0 or more where one has to be"))
}

fn texts(here: &str, of: &Value) -> Result<Vec<String>> {
    let all = of.as_array().and_then(|all| all.iter().map(|one| one.as_str().map(str::to_owned)).collect());
    all.ok_or_else(|| wrong(here, "is no list of texts"))
}

fn pattern(here: &str, text: &str) -> Result<Regex> {
    let built = RegexBuilder::new(&translated(text)).size_limit(PATTERN).build();
    built.map_err(|_| {
        wrong(here, &format!("has the pattern {text:?}, which cannot be used: it is wrong, too large, or looks ahead or back"))
    })
}

/// Reads a schema.
///
/// # Errors
/// What in it cannot be held against a body.
pub fn read(text: &str) -> Result<Schema> {
    let root: Value = from_slice(text.as_bytes()).map_err(|_| wrong("", "is no JSON"))?;
    let id = root.get("$id").or_else(|| root.get("id")).and_then(Value::as_str).unwrap_or_default();
    let id = id.strip_suffix('#').unwrap_or(id);
    let mut builder =
        Builder { root: &root, id, nodes: Vec::new(), places: HashMap::new(), names: HashMap::new(), open: Vec::new() };
    builder.name(&root)?;
    builder.place(String::new(), &root)?;
    while let Some((pointer, value, place)) = builder.open.pop() {
        let node = builder.node(&pointer, value)?;
        builder.nodes.get_mut(place).into_iter().for_each(|of| *of = Some(node.clone()));
    }
    let nodes: Vec<Node> = builder.nodes.into_iter().map(Option::unwrap_or_default).collect();
    let is_tracking = nodes.iter().any(|node| node.other_items.is_some() || node.other_properties.is_some());
    Ok(Schema { nodes, is_tracking })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pattern_means_what_it_does_in_a_browser() -> Result<()> {
        for (text, is, is_not) in [
            (r"^\d+$", "12", "\u{661}\u{662}"),
            (r"^\w$", "a", "\u{e9}"),
            (r"^[\w.-]+@[a-z]+$", "a.b-c@d", "a b@d"),
            (r"^[[\]]$", "[", "a"),
            (r"^[a&&b]$", "&", "c"),
            (r"^[^\d/]\/$", "a/", "1/"),
            (r"^\u0041$", "A", "B"),
        ] {
            let pattern = pattern("", text)?;
            assert!(pattern.is_match(is) && !pattern.is_match(is_not), "{text}");
        }
        assert!(pattern("", "(?=a)b").is_err() && pattern("", "(").is_err());
        Ok(())
    }
}
