// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Working an expression out.

use std::borrow::Cow;
use std::cell::{Cell, OnceCell};
use std::cmp::Ordering;
use std::rc::Rc;

use kinetio_http::json::Value;

use super::tree::{Fold, Function, Node, Op, pattern};
use super::value::{List, Map, Val};
use super::{Fault, Fields, Sight};
use crate::domain::claims::Claims;

/// What a pattern costs that is compiled for one request.
const COMPILED: u64 = 20_000;

type Found<'a> = Result<Val<'a>, Fault>;

/// An expression being worked out. What it may cost is counted in steps, so
/// that one request with very many headers cannot keep a core busy.
pub struct Run<'a> {
    sight: &'a Sight<'a>,
    left: Cell<u64>,
}

/// What is read of a request when something asks for it.
#[derive(Default)]
pub struct Read {
    pub headers: OnceCell<Fields>,
    pub query: OnceCell<Fields>,
}

fn text(text: &str) -> Val<'_> {
    Val::Text(Cow::Borrowed(text))
}

fn is(is: bool) -> Found<'static> {
    Ok(Val::Bool(is))
}

fn whole(whole: usize) -> Found<'static> {
    i64::try_from(whole).map(Val::Whole).map_err(|_| "a number is too large")
}

impl<'a> Run<'a> {
    pub fn new(sight: &'a Sight<'a>, steps: u64) -> Self {
        Self { sight, left: Cell::new(steps) }
    }

    fn spend(&self, steps: usize) -> Result<(), Fault> {
        let left = self.left.get().checked_sub(steps as u64).ok_or("it takes too many steps")?;
        self.left.set(left);
        Ok(())
    }

    /// What a node comes to. `items` is what the folds around are at.
    pub fn value(&self, node: &'a Node, items: &mut Vec<Val<'a>>) -> Found<'a> {
        self.spend(1)?;
        Ok(match node {
            Node::Null => Val::Null,
            Node::Bool(is) => Val::Bool(*is),
            Node::Whole(whole) => Val::Whole(*whole),
            Node::Real(real) => Val::Real(*real),
            Node::Text(of) => text(of),
            Node::Item(at) => items.get(*at).cloned().ok_or("there is no such item")?,
            Node::List(all) => {
                let all = all.iter().map(|node| self.value(node, items)).collect::<Result<Vec<_>, _>>()?;
                Val::List(List::Made(Rc::new(all)))
            }
            Node::Map(pairs) => self.map(pairs, items)?,
            Node::Request => self.request()?,
            Node::Auth => Val::Map(self.auth()),
            Node::Field(of, name) => self.field(of, name, items)?.ok_or("no such key")?,
            Node::Has(of, name) => Val::Bool(self.field(of, name, items)?.is_some()),
            Node::At(both) => {
                let [of, at] = &**both;
                self.at(&self.value(of, items)?, &self.value(at, items)?)?
            }
            Node::Not(of) => Val::Bool(!self.decides(of, items)?),
            Node::Negative(of) => match self.value(of, items)? {
                Val::Whole(whole) => Val::Whole(whole.checked_neg().ok_or("a number is too large")?),
                Val::Real(real) => Val::Real(-real),
                _ => return Err("only a number has a negative"),
            },
            Node::And(all) => self.row(all, false, items)?,
            Node::Or(all) => self.row(all, true, items)?,
            Node::Choose(of) => {
                let [which, yes, no] = &**of;
                self.value(if self.decides(which, items)? { yes } else { no }, items)?
            }
            Node::Two(op, both) => {
                let [a, b] = &**both;
                self.two(*op, &self.value(a, items)?, &self.value(b, items)?)?
            }
            Node::Ask(function, of) => self.ask(*function, of, items)?,
            Node::Matches(of, pattern) => {
                let Val::Text(of) = self.value(of, items)? else { return Err("only a text matches") };
                self.spend(of.len())?;
                Val::Bool(pattern.is_match(&of))
            }
            Node::Each(fold, of) => self.each(*fold, of, items)?,
        })
    }

    fn decides(&self, node: &'a Node, items: &mut Vec<Val<'a>>) -> Result<bool, Fault> {
        if let Val::Bool(is) = self.value(node, items)? { Ok(is) } else { Err("a yes or a no is needed") }
    }

    /// Any part that is `settles` settles it, also when another fails.
    fn row(&self, all: &'a [Node], settles: bool, items: &mut Vec<Val<'a>>) -> Found<'a> {
        let mut failed = None;
        for node in all {
            match self.decides(node, items) {
                Ok(is) if is == settles => return Ok(Val::Bool(settles)),
                Ok(_) => {}
                Err(fault) => failed = failed.or(Some(fault)),
            }
        }
        failed.map_or(Ok(Val::Bool(!settles)), Err)
    }

    fn map(&self, pairs: &'a [(Node, Node)], items: &mut Vec<Val<'a>>) -> Found<'a> {
        let mut made: Vec<(Val<'a>, Val<'a>)> = Vec::with_capacity(pairs.len());
        for (name, value) in pairs {
            let (name, value) = (self.value(name, items)?, self.value(value, items)?);
            if !matches!(name, Val::Text(_) | Val::Whole(_) | Val::Bool(_)) {
                return Err("a name is a text, a whole number or a yes or no");
            }
            self.spend(made.len())?;
            if made.iter().any(|(of, _)| of.is_simply(&name)) {
                return Err("a name is there twice");
            }
            made.push((name, value));
        }
        Ok(Val::Map(Map::Made(Rc::new(made))))
    }

    fn auth(&self) -> Map<'a> {
        match self.sight.auth.map(Claims::all) {
            Some(Value::Object(all)) => Map::Claim(all),
            _ => Map::Claim(&[]),
        }
    }

    /// The headers or the parameters, each with all its values.
    fn fields(&self, of: &'a OnceCell<Fields>, read: impl FnOnce() -> Fields, is_any_case: bool) -> Found<'a> {
        let is_new = of.get().is_none();
        let all = of.get_or_init(read);
        self.spend(if is_new { all.len() } else { 1 })?;
        Ok(Val::Map(Map::Fields(all, is_any_case)))
    }

    fn requested(&self, name: &str) -> Result<Option<Val<'a>>, Fault> {
        let sight = self.sight;
        Ok(Some(match name {
            "method" => text(sight.method),
            "path" => text(sight.path),
            "host" => text(sight.host),
            "query" => self.fields(&sight.read.query, || super::parameters(sight.query), false)?,
            "header" => self.fields(&sight.read.headers, || super::grouped((sight.headers)()), true)?,
            _ => return Ok(None),
        }))
    }

    /// All of the request, for who wants it as a value.
    fn request(&self) -> Found<'a> {
        let mut all = Vec::new();
        for name in ["method", "path", "host", "query", "header"] {
            all.extend(self.requested(name)?.map(|value| (text(name), value)));
        }
        Ok(Val::Map(Map::Made(Rc::new(all))))
    }

    fn field(&self, of: &'a Node, name: &str, items: &mut Vec<Val<'a>>) -> Result<Option<Val<'a>>, Fault> {
        if matches!(of, Node::Request) {
            return self.requested(name);
        }
        let Val::Map(map) = self.value(of, items)? else { return Err("only what has names has fields") };
        self.spend(map.len() / 8)?;
        Ok(map.get(name))
    }

    fn at(&self, of: &Val<'a>, at: &Val<'a>) -> Found<'a> {
        match (of, at) {
            (Val::List(list), Val::Whole(at)) => {
                usize::try_from(*at).ok().and_then(|at| list.get(at)).ok_or("there are fewer items than that")
            }
            (Val::Map(map), name) => {
                self.spend(map.len() / 8)?;
                map.at(name).ok_or("no such key")
            }
            _ => Err("this has no items"),
        }
    }

    fn is_same(&self, a: &Val<'a>, b: &Val<'a>) -> Result<bool, Fault> {
        self.spend(1)?;
        match (a, b) {
            (Val::List(a), Val::List(b)) => {
                if a.len() != b.len() {
                    return Ok(false);
                }
                for at in 0..a.len() {
                    let (Some(a), Some(b)) = (a.get(at), b.get(at)) else { return Ok(false) };
                    if !self.is_same(&a, &b)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            (Val::Map(a), Val::Map(b)) => {
                if a.len() != b.len() {
                    return Ok(false);
                }
                for at in 0..a.len() {
                    self.spend(b.len())?;
                    let Some(name) = a.name(at) else { return Ok(false) };
                    let (Some(a), Some(b)) = (a.at(&name), b.at(&name)) else { return Ok(false) };
                    if !self.is_same(&a, &b)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            (Val::Text(a), Val::Text(b)) => {
                self.spend(a.len().min(b.len()) / 16)?;
                Ok(a == b)
            }
            (a, b) => Ok(a.is_simply(b)),
        }
    }

    fn two(&self, op: Op, a: &Val<'a>, b: &Val<'a>) -> Found<'a> {
        let ordered = |which: fn(Ordering) -> bool| a.order(b).map(|order| Val::Bool(order.is_some_and(which)));
        match op {
            Op::Equal => is(self.is_same(a, b)?),
            Op::Unequal => is(!self.is_same(a, b)?),
            Op::Less => ordered(Ordering::is_lt),
            Op::LessOrEqual => ordered(Ordering::is_le),
            Op::More => ordered(Ordering::is_gt),
            Op::MoreOrEqual => ordered(Ordering::is_ge),
            Op::In => match b {
                Val::Map(map) => {
                    self.spend(map.len() / 8)?;
                    is(map.at(a).is_some())
                }
                Val::List(list) => {
                    for at in 0..list.len() {
                        if let Some(item) = list.get(at)
                            && self.is_same(a, &item)?
                        {
                            return is(true);
                        }
                    }
                    is(false)
                }
                _ => Err("this has no items"),
            },
            Op::Plus | Op::Minus | Op::Times | Op::Over | Op::Rest => self.reckon(op, a, b),
        }
    }

    fn reckon(&self, op: Op, a: &Val<'a>, b: &Val<'a>) -> Found<'a> {
        match (op, a, b) {
            (_, Val::Whole(a), Val::Whole(b)) => {
                let made = match op {
                    Op::Plus => a.checked_add(*b),
                    Op::Minus => a.checked_sub(*b),
                    Op::Times => a.checked_mul(*b),
                    Op::Over => a.checked_div(*b),
                    _ => a.checked_rem(*b),
                };
                made.map(Val::Whole).ok_or("a number is too large, or divided by nothing")
            }
            (Op::Plus, Val::Real(a), Val::Real(b)) => Ok(Val::Real(a + b)),
            (Op::Minus, Val::Real(a), Val::Real(b)) => Ok(Val::Real(a - b)),
            (Op::Times, Val::Real(a), Val::Real(b)) => Ok(Val::Real(a * b)),
            (Op::Over, Val::Real(a), Val::Real(b)) => Ok(Val::Real(a / b)),
            (Op::Plus, Val::Text(a), Val::Text(b)) => {
                self.spend(a.len() + b.len())?;
                Ok(Val::Text(Cow::Owned([&**a, &**b].concat())))
            }
            (Op::Plus, Val::List(a), Val::List(b)) => {
                self.spend((a.len() + b.len()) * 8)?;
                let all = |list: &List<'a>| (0..list.len()).filter_map(|at| list.get(at)).collect::<Vec<_>>();
                Ok(Val::List(List::Made(Rc::new([all(a), all(b)].concat()))))
            }
            _ => Err("these two cannot be reckoned with"),
        }
    }

    fn ask(&self, function: Function, of: &'a [Node], items: &mut Vec<Val<'a>>) -> Found<'a> {
        let mut all = of.iter().map(|node| self.value(node, items));
        let first = all.next().ok_or("there is nothing to ask of")??;
        let second = all.next().transpose()?;
        if let Val::Text(of) = &first {
            self.spend(of.len() / 8)?;
        }
        match (function, first, second) {
            (Function::Same, of, _) => Ok(of),
            (Function::Size, Val::Text(of), _) => whole(of.chars().count()),
            (Function::Size, Val::List(of), _) => whole(of.len()),
            (Function::Size, Val::Map(of), _) => whole(of.len()),
            (Function::StartsWith, Val::Text(of), Some(Val::Text(with))) => is(of.starts_with(&*with)),
            (Function::EndsWith, Val::Text(of), Some(Val::Text(with))) => is(of.ends_with(&*with)),
            (Function::Contains, Val::Text(of), Some(Val::Text(with))) => is(of.contains(&*with)),
            (Function::Matches, Val::Text(of), Some(Val::Text(with))) => {
                self.spend(of.len())?;
                self.left.set(self.left.get().checked_sub(COMPILED).ok_or("it takes too many steps")?);
                is(pattern(&with).ok_or("this is no pattern")?.is_match(&of))
            }
            (function, of, None) => convert(function, of),
            _ => Err("this cannot be asked of that"),
        }
    }

    fn each(&self, fold: Fold, of: &'a (Node, Option<Node>, Option<Node>), items: &mut Vec<Val<'a>>) -> Found<'a> {
        let (of, which, made) = of;
        let of = self.value(of, items)?;
        let (length, item): (_, &dyn Fn(usize) -> Option<Val<'a>>) = match &of {
            Val::List(list) => (list.len(), &|at| list.get(at)),
            Val::Map(map) => (map.len(), &|at| map.name(at)),
            _ => return Err("this has no items"),
        };
        let (mut all, mut count, mut failed) = (Vec::new(), 0, None);
        for item in (0..length).filter_map(item) {
            self.spend(4)?;
            items.push(item.clone());
            let is_it = which.as_ref().map_or(Ok(true), |which| self.decides(which, items));
            let value = match (made, is_it) {
                (Some(made), Ok(true)) => self.value(made, items),
                _ => Ok(item),
            };
            items.pop();
            match (fold, is_it) {
                (Fold::All, Ok(false)) => return is(false),
                (Fold::Exists, Ok(true)) => return is(true),
                // Another item may still settle these two.
                (Fold::All | Fold::Exists, Err(fault)) => failed = failed.or(Some(fault)),
                (_, Err(fault)) => return Err(fault),
                (Fold::Filter | Fold::Map, Ok(true)) => all.push(value?),
                (_, Ok(is_it)) => count += usize::from(is_it),
            }
        }
        match (fold, failed) {
            (_, Some(fault)) => Err(fault),
            (Fold::All, _) => is(true),
            (Fold::Exists, _) => is(false),
            (Fold::ExistsOne, _) => is(count == 1),
            _ => Ok(Val::List(List::Made(Rc::new(all)))),
        }
    }
}

fn convert(function: Function, of: Val<'_>) -> Found<'_> {
    Ok(match (function, of) {
        (Function::Int, Val::Whole(whole)) => Val::Whole(whole),
        #[expect(clippy::cast_possible_truncation, reason = "it is within the bounds")]
        (Function::Int, Val::Real(real)) if real.abs() < 9.2e18 => Val::Whole(real as i64),
        (Function::Int, Val::Text(text)) => Val::Whole(text.parse().map_err(|_| "this is no whole number")?),
        #[expect(clippy::cast_precision_loss, reason = "that is what was asked for")]
        (Function::Double, Val::Whole(whole)) => Val::Real(whole as f64),
        (Function::Double, Val::Real(real)) => Val::Real(real),
        (Function::Double, Val::Text(text)) => Val::Real(text.parse().map_err(|_| "this is no number")?),
        (Function::String, Val::Text(text)) => Val::Text(text),
        (Function::String, Val::Whole(whole)) => Val::Text(whole.to_string().into()),
        (Function::String, Val::Real(real)) => Val::Text(real.to_string().into()),
        (Function::String, Val::Bool(is)) => Val::Text(is.to_string().into()),
        (Function::Bool, Val::Bool(is)) => Val::Bool(is),
        (Function::Bool, Val::Text(text)) => Val::Bool(match &*text {
            "true" | "True" | "TRUE" | "t" | "1" => true,
            "false" | "False" | "FALSE" | "f" | "0" => false,
            _ => return Err("this is neither true nor false"),
        }),
        _ => return Err("this cannot be asked of that"),
    })
}
