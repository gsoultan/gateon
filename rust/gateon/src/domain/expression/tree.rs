// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What an expression says, as a tree.

use regex::{Regex, RegexBuilder};

use super::words::{Word, words};

/// How deep a tree may be. Reading and working out go as deep, and so does
/// the stack.
const DEPTH: u32 = 48;
/// The longest expression, in bytes.
const LONGEST: usize = 16 * 1024;
/// How large what a pattern is compiled to may be.
const PATTERN: usize = 1 << 20;

/// What two values are to each other, or make.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Equal,
    Unequal,
    Less,
    LessOrEqual,
    More,
    MoreOrEqual,
    In,
    Plus,
    Minus,
    Times,
    Over,
    Rest,
}

/// What can be asked of values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Function {
    Size,
    StartsWith,
    EndsWith,
    Contains,
    Matches,
    Int,
    Double,
    String,
    Bool,
    Same,
}

/// What is made of all items.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fold {
    All,
    Exists,
    ExistsOne,
    Filter,
    Map,
}

/// A part of an expression.
#[derive(Clone, Debug)]
pub enum Node {
    Null,
    Bool(bool),
    Whole(i64),
    Real(f64),
    Text(String),
    Request,
    Auth,
    /// What a fold is at, by how many folds it is in.
    Item(usize),
    List(Vec<Node>),
    Map(Vec<(Node, Node)>),
    Field(Box<Node>, String),
    Has(Box<Node>, String),
    At(Box<[Node; 2]>),
    Not(Box<Node>),
    Negative(Box<Node>),
    And(Vec<Node>),
    Or(Vec<Node>),
    /// The first says which of the others.
    Choose(Box<[Node; 3]>),
    Two(Op, Box<[Node; 2]>),
    Ask(Function, Vec<Node>),
    /// A pattern that is known beforehand.
    Matches(Box<Node>, Regex),
    /// Of what, whether an item is taken, and what is made of it.
    Each(Fold, Box<(Node, Option<Node>, Option<Node>)>),
}

/// A pattern, unless it would be too large.
pub fn pattern(text: &str) -> Option<Regex> {
    RegexBuilder::new(text).size_limit(PATTERN).build().ok()
}

/// A part, and how deep it is.
type Part = (Node, u32);

struct Reader {
    words: std::iter::Peekable<std::vec::IntoIter<Word>>,
    depth: u32,
    /// What the folds around call their items.
    items: Vec<String>,
}

fn over(depth: u32) -> Result<u32, String> {
    if depth < DEPTH { Ok(depth + 1) } else { Err("it is too deep".into()) }
}

fn join(make: impl Fn(Box<[Node; 2]>) -> Node, (a, x): Part, (b, y): Part) -> Result<Part, String> {
    Ok((make(Box::new([a, b])), over(x.max(y))?))
}

fn level(sign: &Word) -> Option<(u8, Op)> {
    Some(match sign {
        Word::Name(name) if name == "in" => (0, Op::In),
        Word::Sign("==") => (0, Op::Equal),
        Word::Sign("!=") => (0, Op::Unequal),
        Word::Sign("<") => (0, Op::Less),
        Word::Sign("<=") => (0, Op::LessOrEqual),
        Word::Sign(">") => (0, Op::More),
        Word::Sign(">=") => (0, Op::MoreOrEqual),
        Word::Sign("+") => (1, Op::Plus),
        Word::Sign("-") => (1, Op::Minus),
        Word::Sign("*") => (2, Op::Times),
        Word::Sign("/") => (2, Op::Over),
        Word::Sign("%") => (2, Op::Rest),
        _ => return None,
    })
}

impl Reader {
    fn is(&mut self, sign: &str) -> bool {
        self.words.next_if(|word| matches!(word, Word::Sign(s) if *s == sign)).is_some()
    }

    fn need(&mut self, sign: &str) -> Result<(), String> {
        if self.is(sign) {
            return Ok(());
        }
        let found = self.words.peek().map_or("the end".into(), |word| match word {
            Word::Name(name) => name.clone(),
            Word::Sign(sign) => (*sign).to_owned(),
            other => format!("{other:?}"),
        });
        Err(format!("{sign} is needed where {found} is"))
    }

    fn name(&mut self) -> Result<String, String> {
        match self.words.next() {
            Some(Word::Name(name)) => Ok(name),
            _ => Err("a name is needed after a dot".into()),
        }
    }

    fn whole(&mut self) -> Result<Part, String> {
        self.depth = over(self.depth)?;
        let first = self.any()?;
        let part = if self.is("?") {
            let yes = self.any()?;
            self.need(":")?;
            let no = self.whole()?;
            let depth = over(first.1.max(yes.1).max(no.1))?;
            (Node::Choose(Box::new([first.0, yes.0, no.0])), depth)
        } else {
            first
        };
        self.depth -= 1;
        Ok(part)
    }

    /// A row of parts with `sign` between them, which is as deep as one.
    fn row(
        &mut self,
        sign: &str,
        part: fn(&mut Self) -> Result<Part, String>,
        all: fn(Vec<Node>) -> Node,
    ) -> Result<Part, String> {
        let (first, mut depth) = part(self)?;
        let mut parts = vec![first];
        while self.is(sign) {
            let (next, deep) = part(self)?;
            parts.push(next);
            depth = depth.max(deep);
        }
        if parts.len() > 1 { Ok((all(parts), over(depth)?)) } else { Ok((parts.pop().unwrap_or(Node::Null), depth)) }
    }

    fn any(&mut self) -> Result<Part, String> {
        self.row("||", |r| r.row("&&", |r| r.two(0), Node::And), Node::Or)
    }

    fn two(&mut self, at: u8) -> Result<Part, String> {
        if at > 2 {
            return self.one();
        }
        let mut left = self.two(at + 1)?;
        while let Some((_, op)) = self.words.peek().and_then(level).filter(|(of, _)| *of == at) {
            self.words.next();
            let right = self.two(at + 1)?;
            left = join(|both| Node::Two(op, both), left, right)?;
        }
        Ok(left)
    }

    fn one(&mut self) -> Result<Part, String> {
        if self.is("!") {
            self.depth = over(self.depth)?;
            let (of, depth) = self.one()?;
            self.depth -= 1;
            return Ok((Node::Not(of.into()), over(depth)?));
        }
        if !self.is("-") {
            return self.after();
        }
        if let Some(Word::Whole(whole)) = self.words.next_if(|word| matches!(word, Word::Whole(_))) {
            return 0_i64.checked_sub_unsigned(whole).map(|whole| (Node::Whole(whole), 0)).ok_or("a number is too large".into());
        }
        self.depth = over(self.depth)?;
        let (of, depth) = self.one()?;
        self.depth -= 1;
        Ok((Node::Negative(of.into()), over(depth)?))
    }

    /// A part and what is asked of it.
    fn after(&mut self) -> Result<Part, String> {
        let mut part = self.first()?;
        loop {
            if self.is("[") {
                let at = self.whole()?;
                self.need("]")?;
                part = join(Node::At, part, at)?;
            } else if self.is(".") {
                let name = self.name()?;
                part = if self.is("(") { self.asked(part, &name)? } else { (Node::Field(part.0.into(), name), over(part.1)?) };
            } else {
                return Ok(part);
            }
        }
    }

    fn list(&mut self, end: &str) -> Result<(Vec<Node>, u32), String> {
        let (mut all, mut depth) = (Vec::new(), 0);
        while !self.is(end) {
            let (next, deep) = self.whole()?;
            all.push(next);
            depth = depth.max(deep);
            if !self.is(",") {
                self.need(end)?;
                break;
            }
        }
        Ok((all, depth))
    }

    /// `of.name(…)`.
    fn asked(&mut self, of: Part, name: &str) -> Result<Part, String> {
        let fold = match name {
            "all" => Fold::All,
            "exists" => Fold::Exists,
            "exists_one" => Fold::ExistsOne,
            "filter" => Fold::Filter,
            "map" => Fold::Map,
            _ => {
                let (mut all, depth) = self.list(")")?;
                all.insert(0, of.0);
                return Ok((function(name, all, true)?, over(depth.max(of.1))?));
            }
        };
        let item = self.name()?;
        self.need(",")?;
        self.items.push(item);
        let (mut all, depth) = self.list(")")?;
        self.items.pop();
        let (made, which) = match (fold, all.pop(), all.pop(), all.pop()) {
            (Fold::Map, made, which, None) => (made, which),
            (_, which, None, None) => (None, which),
            _ => return Err(format!("{name} has more in it than it takes")),
        };
        if made.is_none() && which.is_none() {
            return Err(format!("{name} says nothing of its items"));
        }
        Ok((Node::Each(fold, Box::new((of.0, which, made))), over(depth.max(of.1))?))
    }

    fn first(&mut self) -> Result<Part, String> {
        let simple = match self.words.next().ok_or("it ends too early")? {
            Word::Whole(whole) => Node::Whole(whole.try_into().map_err(|_| "a number is too large")?),
            Word::Real(real) => Node::Real(real),
            Word::Text(text) => Node::Text(text),
            Word::Sign("(") => {
                let part = self.whole()?;
                self.need(")")?;
                return Ok(part);
            }
            Word::Sign("[") => {
                let (all, depth) = self.list("]")?;
                return Ok((Node::List(all), over(depth)?));
            }
            Word::Sign("{") => return self.map(),
            Word::Sign(sign) => return Err(format!("there is a {sign} where a value should be")),
            Word::Name(name) => match name.as_str() {
                "null" => Node::Null,
                "true" => Node::Bool(true),
                "false" => Node::Bool(false),
                "has" if self.is("(") => {
                    let (of, depth) = self.whole()?;
                    self.need(")")?;
                    let Node::Field(of, name) = of else { return Err("has asks for a field, as in has(auth.role)".into()) };
                    return Ok((Node::Has(of, name), depth));
                }
                _ if self.is("(") => {
                    let (all, depth) = self.list(")")?;
                    return Ok((function(&name, all, false)?, over(depth)?));
                }
                _ => match self.items.iter().rposition(|item| *item == name) {
                    Some(at) => Node::Item(at),
                    None if name == "request" => Node::Request,
                    None if name == "auth" => Node::Auth,
                    None => return Err(format!("there is no {name}; there are request and auth")),
                },
            },
        };
        Ok((simple, 0))
    }

    fn map(&mut self) -> Result<Part, String> {
        let (mut pairs, mut depth) = (Vec::new(), 0);
        while !self.is("}") {
            let (name, a) = self.whole()?;
            self.need(":")?;
            let (value, b) = self.whole()?;
            pairs.push((name, value));
            depth = depth.max(a).max(b);
            if !self.is(",") {
                self.need("}")?;
                break;
            }
        }
        Ok((Node::Map(pairs), over(depth)?))
    }
}

fn function(name: &str, mut of: Vec<Node>, is_of: bool) -> Result<Node, String> {
    let (function, count) = match (name, is_of) {
        ("size", _) => (Function::Size, 1),
        ("startsWith", true) => (Function::StartsWith, 2),
        ("endsWith", true) => (Function::EndsWith, 2),
        ("contains", true) => (Function::Contains, 2),
        ("matches", _) => (Function::Matches, 2),
        ("int" | "uint", false) => (Function::Int, 1),
        ("double", false) => (Function::Double, 1),
        ("string", false) => (Function::String, 1),
        ("bool", false) => (Function::Bool, 1),
        ("dyn", false) => (Function::Same, 1),
        _ => return Err(format!("{name} cannot be asked here")),
    };
    if of.len() != count {
        return Err(format!("{name} takes {count} values, with what it is asked of"));
    }
    if let (Function::Matches, Some(Node::Text(text))) = (function, of.get(1)) {
        let pattern = pattern(text).ok_or_else(|| format!("{text:?} is no pattern, or one that is too large"))?;
        return Ok(Node::Matches(of.swap_remove(0).into(), pattern));
    }
    Ok(Node::Ask(function, of))
}

/// Whether a part may turn out to be a yes or a no.
fn may_decide(node: &Node) -> bool {
    match node {
        Node::Null | Node::Whole(_) | Node::Real(_) | Node::Text(_) | Node::Request | Node::Auth => false,
        Node::List(_) | Node::Map(_) | Node::Negative(_) | Node::Each(Fold::Filter | Fold::Map, _) => false,
        Node::Two(Op::Plus | Op::Minus | Op::Times | Op::Over | Op::Rest, _) => false,
        Node::Ask(Function::Size | Function::Int | Function::Double | Function::String, _) => false,
        Node::Choose(of) => {
            let [_, yes, no] = &**of;
            may_decide(yes) && may_decide(no)
        }
        _ => true,
    }
}

/// The tree of an expression that says yes or no.
///
/// # Errors
/// What is wrong with it.
pub fn read(text: &str) -> Result<Node, String> {
    if text.len() > LONGEST {
        return Err(format!("it is longer than {LONGEST} bytes"));
    }
    let mut reader = Reader { words: words(text)?.into_iter().peekable(), depth: 0, items: Vec::new() };
    let (node, _) = reader.whole()?;
    if let Some(word) = reader.words.next() {
        return Err(format!("it goes on after its end, with {word:?}"));
    }
    if may_decide(&node) { Ok(node) } else { Err("it has to say yes or no, and does not".into()) }
}
