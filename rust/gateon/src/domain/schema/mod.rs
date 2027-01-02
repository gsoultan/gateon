// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Whether a JSON value is as a schema says.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;

use kinetio_http::json::{Number, Value};
use regex::Regex;

pub use self::build::read;
use self::build::{kind_of, names_of};

mod build;

/// What a number has to be: at least, above, at most, below.
#[derive(Clone, Copy, Debug, Default)]
struct Range {
    least: Option<Number>,
    above: Option<Number>,
    most: Option<Number>,
    below: Option<Number>,
}

/// One schema. Others in it are known by their places.
#[derive(Clone, Debug, Default)]
struct Node {
    is_never: bool,
    /// Which kinds it may be, a bit for each.
    kinds: Option<u8>,
    /// It is one of these, as [`canonical`] writes them.
    only: Option<HashSet<String>>,
    multiple: Option<Number>,
    range: Range,
    length: (usize, Option<usize>),
    pattern: Option<Regex>,
    prefix: Vec<usize>,
    items: Option<usize>,
    contains: Option<(usize, usize, Option<usize>)>,
    items_count: (usize, Option<usize>),
    is_unique: bool,
    other_items: Option<usize>,
    required: Vec<String>,
    properties: HashMap<String, usize>,
    patterns: Vec<(Regex, usize)>,
    additional: Option<usize>,
    names: Option<usize>,
    members_count: (usize, Option<usize>),
    needs: Vec<(String, Vec<String>)>,
    dependent: Vec<(String, usize)>,
    other_properties: Option<usize>,
    all: Vec<usize>,
    any: Vec<usize>,
    one: Vec<usize>,
    not: Option<usize>,
    when: Option<(usize, Option<usize>, Option<usize>)>,
}

/// A schema that can be held against bodies.
#[derive(Debug)]
pub struct Schema {
    nodes: Vec<Node>,
    /// Whether it has to be known what was looked at.
    is_tracking: bool,
}

/// Why a value is not as it should be.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fault {
    /// Which part of the schema it is against.
    pub keyword: &'static str,
    /// What is wrong.
    pub message: String,
    /// Where: names and numbers, the innermost first.
    path: Vec<String>,
}

impl Fault {
    /// Where in the value it is, as a JSON pointer.
    pub fn place(&self) -> String {
        self.path.iter().rev().fold(String::new(), |all, part| all + "/" + &part.replace('~', "~0").replace('/', "~1"))
    }
}

/// The items and members that some schema has looked at, by their numbers.
#[derive(Debug, Default)]
struct Seen(HashSet<usize>);

type Checked = Result<(), Fault>;

fn fault(keyword: &'static str, message: impl Into<String>) -> Checked {
    Err(Fault { keyword, message: message.into(), path: Vec::new() })
}

/// A number that is whole, whichever way it is written.
fn whole(number: Number) -> Option<i128> {
    match (number.as_i64(), number.as_u64(), number.as_f64()) {
        (Some(n), ..) => Some(n.into()),
        (_, Some(n), _) => Some(n.into()),
        #[expect(clippy::cast_possible_truncation, reason = "it is whole and in range")]
        (.., n) if n.fract() == 0.0 && n.abs() < 1e30 => Some(n as i128),
        _ => None,
    }
}

fn order(a: Number, b: Number) -> Ordering {
    match (whole(a), whole(b)) {
        (Some(a), Some(b)) => a.cmp(&b),
        _ => a.as_f64().total_cmp(&b.as_f64()),
    }
}

fn is_multiple(number: Number, of: Number) -> bool {
    if let (Some(number), Some(of)) = (whole(number), whole(of)) {
        return of == 0 || number % of == 0;
    }
    // 0.07 is seven times 0.01, though not in binary.
    let times = number.as_f64() / of.as_f64();
    times.is_finite() && (times - times.round()).abs() <= 1e-9 * times.abs().max(1.0)
}

/// A value as a text that is the same for the same values: members are in
/// order, and 1.0 is 1.
fn canonical(value: &Value) -> String {
    fn write(value: &Value, out: &mut String) {
        match value {
            Value::Null => out.push('n'),
            Value::Bool(is) => out.push(if *is { 't' } else { 'f' }),
            Value::Number(number) => {
                let _ = match whole(*number) {
                    Some(whole) => write!(out, "{whole}"),
                    None => write!(out, "{:?}", number.as_f64()),
                };
            }
            Value::String(text) => {
                let _ = write!(out, "{}\"{text}", text.len());
            }
            Value::Array(all) => {
                out.push('[');
                for one in all {
                    write(one, out);
                    out.push(',');
                }
                out.push(']');
            }
            Value::Object(members) => {
                let mut members: Vec<_> = members.iter().collect();
                members.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));
                out.push('{');
                for (name, value) in members {
                    let _ = write!(out, "{}\"{name}:", name.len());
                    write(value, out);
                    out.push(',');
                }
                out.push('}');
            }
        }
    }
    let mut out = String::new();
    write(value, &mut out);
    out
}

/// How deep schemas may lead into each other at one place of a value.
const DEEPEST: usize = 400;

struct Judge<'s> {
    schema: &'s Schema,
    /// How much may still be looked at.
    left: u64,
    depth: usize,
}

impl Schema {
    /// Holds a value against it. `size` is how long that was as a text: what
    /// it may cost grows with that and not with what the schema makes of it.
    ///
    /// # Errors
    /// What is wrong, as far as the first thing that is.
    pub fn check(&self, value: &Value, size: usize) -> Result<(), Fault> {
        let left = 1_000_000 + (size as u64).saturating_mul(8);
        Judge { schema: self, left, depth: 0 }.check(0, value, &mut Seen::default())
    }
}

fn is_between(count: usize, (least, most): (usize, Option<usize>)) -> bool {
    count >= least && most.is_none_or(|most| count <= most)
}

/// A limit in words.
fn limits((least, most): (usize, Option<usize>)) -> String {
    match most {
        Some(most) if most == least => format!("exactly {most}"),
        Some(most) => format!("between {least} and {most}"),
        None => format!("at least {least}"),
    }
}

impl<'s> Judge<'s> {
    fn spend(&mut self, steps: usize) -> Checked {
        match self.left.checked_sub(steps as u64) {
            Some(left) => self.left = left,
            None => return fault("$schema", "takes too long to hold against the schema"),
        }
        Ok(())
    }

    /// Holds a value against the schema at a place.
    fn check(&mut self, place: usize, value: &Value, seen: &mut Seen) -> Checked {
        let Some(node) = self.schema.nodes.get(place) else { return Ok(()) };
        self.spend(1)?;
        self.depth += 1;
        if self.depth > DEEPEST {
            return fault("$ref", "is too deep for the schema");
        }
        let done = self.node(node, value, seen);
        self.depth -= 1;
        done
    }

    fn node(&mut self, node: &'s Node, value: &Value, seen: &mut Seen) -> Checked {
        if node.is_never {
            return fault("false", "may not be there");
        }
        if let Some(kinds) = node.kinds.filter(|kinds| kinds & kind_of(value) == 0) {
            return fault("type", format!("is not of the type {}", names_of(kinds)));
        }
        if let Some(only) = &node.only {
            let text = canonical(value);
            self.spend(text.len() / 16)?;
            if !only.contains(&text) {
                return fault("enum", "is none of the values it may have");
            }
        }
        match value {
            Value::Number(number) => number_of(node, *number)?,
            Value::String(text) => self.text(node, text)?,
            Value::Array(all) => self.array(node, all, seen)?,
            Value::Object(members) => self.object(node, (value, members), seen)?,
            _ => {}
        }
        self.together(node, value, seen)?;
        match value {
            Value::Array(all) => {
                node.other_items.map_or(Ok(()), |other| self.others(other, all.iter(), seen, "unevaluatedItems"))
            }
            Value::Object(members) => {
                let values = members.iter().map(|(_, value)| value);
                let done =
                    node.other_properties.map_or(Ok(()), |other| self.others(other, values, seen, "unevaluatedProperties"));
                done.map_err(|mut e| {
                    // It is known by its name.
                    let place = e.path.last().and_then(|n| members.get(n.parse::<usize>().ok()?)).map(|(name, _)| name.clone());
                    e.path.last_mut().zip(place).into_iter().for_each(|(last, name)| *last = name);
                    e
                })
            }
            _ => Ok(()),
        }
    }

    /// Holds what nothing else has looked at against a schema.
    fn others<'v>(
        &mut self,
        other: usize,
        values: impl Iterator<Item = &'v Value>,
        seen: &mut Seen,
        keyword: &'static str,
    ) -> Checked {
        for (n, value) in values.enumerate() {
            if seen.0.insert(n) {
                self.inner(other, value, &n.to_string()).map_err(|e| Fault { keyword, ..e })?;
            }
        }
        Ok(())
    }

    fn inner(&mut self, place: usize, value: &Value, name: &str) -> Checked {
        self.check(place, value, &mut Seen::default()).map_err(|mut e| {
            e.path.push(name.to_owned());
            e
        })
    }

    fn text(&mut self, node: &Node, text: &str) -> Checked {
        if node.length != (0, None) && !is_between(text.chars().count(), node.length) {
            return fault("length", format!("has to have {} characters", limits(node.length)));
        }
        if let Some(pattern) = &node.pattern {
            self.spend(text.len() / 8)?;
            if !pattern.is_match(text) {
                return fault("pattern", "does not match the pattern");
            }
        }
        Ok(())
    }

    fn array(&mut self, node: &'s Node, all: &[Value], seen: &mut Seen) -> Checked {
        if !is_between(all.len(), node.items_count) {
            return fault("items", format!("has to have {} items", limits(node.items_count)));
        }
        for (n, one) in all.iter().enumerate() {
            let Some(place) = node.prefix.get(n).copied().or(node.items) else { break };
            self.inner(place, one, &n.to_string())?;
            if self.schema.is_tracking {
                seen.0.insert(n);
            }
        }
        if node.is_unique {
            let mut known = HashSet::with_capacity(all.len());
            for (n, one) in all.iter().enumerate() {
                let text = canonical(one);
                self.spend(text.len() / 16 + 1)?;
                if !known.insert(text) {
                    return fault("uniqueItems", format!("has the same item twice, once as number {n}"));
                }
            }
        }
        let Some((place, least, most)) = node.contains else { return Ok(()) };
        let mut found = 0;
        for (n, one) in all.iter().enumerate() {
            if self.is(place, one, &mut Seen::default())? {
                found += 1;
                if self.schema.is_tracking {
                    seen.0.insert(n);
                }
            }
        }
        if is_between(found, (least, most)) { Ok(()) } else { fault("contains", "does not have the items it has to have") }
    }

    fn object(&mut self, node: &'s Node, (value, members): (&Value, &[(String, Value)]), seen: &mut Seen) -> Checked {
        if !is_between(members.len(), node.members_count) {
            return fault("properties", format!("has to have {} members", limits(node.members_count)));
        }
        let names: HashSet<&str> = match node.required.len() + node.needs.len() + node.dependent.len() {
            0 => HashSet::new(),
            _ => members.iter().map(|(name, _)| name.as_str()).collect(),
        };
        let missing = |all: &[String]| all.iter().find(|name| !names.contains(name.as_str())).cloned();
        if let Some(name) = missing(&node.required) {
            return fault("required", format!("lacks {name:?}"));
        }
        for (_, needs) in node.needs.iter().filter(|(name, _)| names.contains(name.as_str())) {
            if let Some(name) = missing(needs) {
                return fault("dependentRequired", format!("lacks {name:?}"));
            }
        }
        for (n, (name, value)) in members.iter().enumerate() {
            if self.member(node, name, value)? && self.schema.is_tracking {
                seen.0.insert(n);
            }
        }
        for (_, place) in node.dependent.iter().filter(|(name, _)| names.contains(name.as_str())) {
            self.check(*place, value, seen)?;
        }
        Ok(())
    }

    /// Whether a schema is for this member, which it is held against.
    fn member(&mut self, node: &'s Node, name: &str, value: &Value) -> Result<bool, Fault> {
        if let Some(names) = node.names {
            self.inner(names, &Value::String(name.to_owned()), name).map_err(|e| Fault { keyword: "propertyNames", ..e })?;
        }
        let mut is_known = false;
        if let Some(place) = node.properties.get(name) {
            self.inner(*place, value, name)?;
            is_known = true;
        }
        for (pattern, place) in &node.patterns {
            self.spend(name.len() / 8 + 1)?;
            if pattern.is_match(name) {
                self.inner(*place, value, name)?;
                is_known = true;
            }
        }
        match node.additional {
            Some(place) if !is_known => {
                let done = self.inner(place, value, name);
                done.map_err(|e| if e.keyword == "false" { Fault { keyword: "additionalProperties", ..e } } else { e })?;
                Ok(true)
            }
            _ => Ok(is_known),
        }
    }

    /// Whether a value is as the schema at a place says. What is not is no
    /// fault; that it takes too long to say is one.
    fn is(&mut self, place: usize, value: &Value, seen: &mut Seen) -> Result<bool, Fault> {
        let (mut found, depth) = (Seen::default(), self.depth);
        match self.check(place, value, &mut found) {
            Ok(()) => {
                seen.0.extend(found.0);
                Ok(true)
            }
            Err(e) if e.keyword == "$schema" || e.keyword == "$ref" => Err(e),
            Err(_) => {
                self.depth = depth;
                Ok(false)
            }
        }
    }

    /// What holds for a value in all its kinds.
    fn together(&mut self, node: &'s Node, value: &Value, seen: &mut Seen) -> Checked {
        for place in &node.all {
            self.check(*place, value, seen)?;
        }
        if !node.any.is_empty() {
            let mut is_any = false;
            for place in &node.any {
                is_any |= self.is(*place, value, seen)?;
                if is_any && !self.schema.is_tracking {
                    break;
                }
            }
            if !is_any {
                return fault("anyOf", "is none of what it may be");
            }
        }
        if !node.one.is_empty() {
            let mut found = 0;
            for place in &node.one {
                found += usize::from(self.is(*place, value, seen)?);
            }
            if found != 1 {
                return fault("oneOf", format!("has to be exactly one of what it may be, and is {found}"));
            }
        }
        if let Some(not) = node.not
            && self.is(not, value, &mut Seen::default())?
        {
            return fault("not", "is what it may not be");
        }
        if let Some((when, then, otherwise)) = node.when {
            let next = if self.is(when, value, seen)? { then } else { otherwise };
            next.map_or(Ok(()), |place| self.check(place, value, seen))?;
        }
        Ok(())
    }
}

fn number_of(node: &Node, number: Number) -> Checked {
    let is = |limit: Option<Number>, allowed: &[Ordering]| limit.is_none_or(|limit| allowed.contains(&order(number, limit)));
    let Range { least, above, most, below } = node.range;
    if !is(least, &[Ordering::Greater, Ordering::Equal]) || !is(above, &[Ordering::Greater]) {
        return fault("minimum", "is too small");
    }
    if !is(most, &[Ordering::Less, Ordering::Equal]) || !is(below, &[Ordering::Less]) {
        return fault("maximum", "is too large");
    }
    if node.multiple.is_some_and(|of| !is_multiple(number, of)) {
        return fault("multipleOf", "is no multiple of what it has to be");
    }
    Ok(())
}

#[cfg(test)]
mod tests;
