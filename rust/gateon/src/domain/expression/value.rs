// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What an expression works with.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::rc::Rc;

use kinetio_http::json::{Number, Value};

use super::Fault;

/// A value. Those of the request stay where they are.
#[derive(Clone, Debug)]
pub enum Val<'a> {
    Null,
    Bool(bool),
    Whole(i64),
    Real(f64),
    Text(Cow<'a, str>),
    List(List<'a>),
    Map(Map<'a>),
}

/// Values in a row.
#[derive(Clone, Debug)]
pub enum List<'a> {
    Made(Rc<Vec<Val<'a>>>),
    Claim(&'a [Value]),
}

/// Values under names.
#[derive(Clone, Debug)]
pub enum Map<'a> {
    Made(Rc<Vec<(Val<'a>, Val<'a>)>>),
    Claim(&'a [(String, Value)]),
    /// Names that are the same in any case, when it says so.
    Fields(&'a [(String, Vec<String>)], bool),
}

fn of<'a>(value: &'a Value) -> Val<'a> {
    match value {
        Value::Null => Val::Null,
        Value::Bool(is) => Val::Bool(*is),
        Value::Number(Number::Int(whole)) => Val::Whole(*whole),
        Value::Number(number) => Val::Real(number.as_f64()),
        Value::String(text) => Val::Text(text.into()),
        Value::Array(all) => Val::List(List::Claim(all)),
        Value::Object(pairs) => Val::Map(Map::Claim(pairs)),
    }
}

fn texts(all: &[String]) -> Val<'_> {
    Val::List(List::Made(Rc::new(all.iter().map(|text| Val::Text(text.into())).collect())))
}

impl<'a> List<'a> {
    pub fn len(&self) -> usize {
        match self {
            Self::Made(all) => all.len(),
            Self::Claim(all) => all.len(),
        }
    }

    pub fn get(&self, at: usize) -> Option<Val<'a>> {
        match self {
            Self::Made(all) => all.get(at).cloned(),
            Self::Claim(all) => all.get(at).map(of),
        }
    }
}

impl<'a> Map<'a> {
    pub fn len(&self) -> usize {
        match self {
            Self::Made(all) => all.len(),
            Self::Claim(all) => all.len(),
            Self::Fields(all, _) => all.len(),
        }
    }

    /// The name at a place.
    pub fn name(&self, at: usize) -> Option<Val<'a>> {
        match self {
            Self::Made(all) => all.get(at).map(|(name, _)| name.clone()),
            Self::Claim(all) => all.get(at).map(|(name, _)| Val::Text(name.into())),
            Self::Fields(all, _) => all.get(at).map(|(name, _)| Val::Text(name.into())),
        }
    }

    /// What is under a name.
    pub fn get(&self, name: &str) -> Option<Val<'a>> {
        match self {
            Self::Made(all) => {
                all.iter().find(|(of, _)| matches!(of, Val::Text(of) if of == name)).map(|(_, value)| value.clone())
            }
            Self::Claim(all) => all.iter().find(|(of, _)| of == name).map(|(_, value)| self::of(value)),
            Self::Fields(all, is_any_case) => {
                let is_it = |of: &str| if *is_any_case { of.eq_ignore_ascii_case(name) } else { of == name };
                all.iter().find(|(of, _)| is_it(of)).map(|(_, values)| texts(values))
            }
        }
    }

    /// What is under a value.
    pub fn at(&self, name: &Val<'a>) -> Option<Val<'a>> {
        match (self, name) {
            (_, Val::Text(name)) => self.get(name),
            (Self::Made(all), name) => all.iter().find(|(of, _)| of.is_simply(name)).map(|(_, value)| value.clone()),
            _ => None,
        }
    }
}

fn whole_and_real(whole: i64, real: f64) -> Option<Ordering> {
    // Beyond 2^53 not every whole number has a real one.
    #[expect(clippy::cast_precision_loss, reason = "what is lost is compared after it")]
    match (whole as f64).partial_cmp(&real)? {
        Ordering::Equal if real < 9_223_372_036_854_775_808.0 =>
        {
            #[expect(clippy::cast_possible_truncation, reason = "it is within the bounds")]
            Some(whole.cmp(&(real as i64)))
        }
        Ordering::Equal => Some(Ordering::Less),
        other => Some(other),
    }
}

impl Val<'_> {
    /// Whether two values that hold no others are the same.
    pub fn is_simply(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Null, Self::Null) => true,
            _ => self.order(other) == Ok(Some(Ordering::Equal)),
        }
    }

    /// Which of two comes first; of a number that is none, nothing does.
    pub fn order(&self, other: &Self) -> Result<Option<Ordering>, Fault> {
        Ok(match (self, other) {
            (Self::Bool(a), Self::Bool(b)) => Some(a.cmp(b)),
            (Self::Whole(a), Self::Whole(b)) => Some(a.cmp(b)),
            (Self::Real(a), Self::Real(b)) => a.partial_cmp(b),
            (Self::Whole(a), Self::Real(b)) => whole_and_real(*a, *b),
            (Self::Real(a), Self::Whole(b)) => whole_and_real(*b, *a).map(Ordering::reverse),
            (Self::Text(a), Self::Text(b)) => Some(a.cmp(b)),
            _ => return Err("these two have no order"),
        })
    }
}
