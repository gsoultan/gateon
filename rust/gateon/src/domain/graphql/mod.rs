// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What a GraphQL query asks of a service.

use std::collections::HashMap;

use self::read::{Asked, Document, Prices, read};
use super::policy::Graphql;

mod read;

/// Why a query is refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// It is none.
    Broken(String),
    /// It asks for too much, or for what it may not.
    Forbidden(String),
}

/// What an operation comes to, with the fragments in it.
#[derive(Clone, Copy, Debug, Default)]
struct Sum<'a> {
    depth: u32,
    cost: u64,
    is_introspection: bool,
    denied: Option<&'a str>,
}

/// Where a fragment stands.
#[derive(Clone, Copy)]
enum State<'a> {
    New,
    /// It is being added up, so whoever spreads it is in it.
    Open,
    Done(Sum<'a>),
}

struct Adder<'d, 'a> {
    fragments: &'d [Asked<'a>],
    places: HashMap<&'a str, usize>,
    states: Vec<State<'a>>,
}

impl<'a> Adder<'_, 'a> {
    /// Adds the fragments of a selection to it. A fragment is added up once,
    /// however often it is spread: one in the other, a few lines would be
    /// billions of fields. It goes as deep as there are fragments in each
    /// other, which are few.
    fn sum(&mut self, asked: &Asked<'a>, level: usize) -> Result<Sum<'a>, Refusal> {
        let Asked { depth, cost, is_introspection, denied, .. } = *asked;
        let mut all = Sum { depth, cost, is_introspection, denied };
        if level > 250 {
            return Err(Refusal::Broken("the fragments are more than 250 in each other".into()));
        }
        for (name, at) in &asked.spreads {
            let missing = || Refusal::Broken(format!("there is no fragment {name}"));
            let place = *self.places.get(name).ok_or_else(missing)?;
            let inner = match self.states.get(place).copied().unwrap_or(State::New) {
                State::Done(sum) => sum,
                State::Open => return Err(Refusal::Broken(format!("the fragment {name} is in itself"))),
                State::New => {
                    self.set(place, State::Open);
                    let sum = self.sum(self.fragments.get(place).ok_or_else(missing)?, level + 1)?;
                    self.set(place, State::Done(sum));
                    sum
                }
            };
            all.depth = all.depth.max(at.saturating_add(inner.depth));
            all.cost = all.cost.saturating_add(inner.cost);
            all.is_introspection |= inner.is_introspection;
            all.denied = all.denied.or(inner.denied);
        }
        Ok(all)
    }

    fn set(&mut self, place: usize, state: State<'a>) {
        self.states.get_mut(place).into_iter().for_each(|of| *of = state);
    }
}

/// What the operation of a document comes to that comes to the most: only
/// one of them is run.
fn add_up<'a>(document: &Document<'a>) -> Result<Sum<'a>, Refusal> {
    let mut places = HashMap::with_capacity(document.fragments.len());
    for (place, fragment) in document.fragments.iter().enumerate() {
        if places.insert(fragment.name, place).is_some() {
            return Err(Refusal::Broken(format!("there are two fragments {}", fragment.name)));
        }
    }
    let states = vec![State::New; document.fragments.len()];
    let mut adder = Adder { fragments: &document.fragments, places, states };
    let mut most = Sum::default();
    for operation in &document.operations {
        let sum = adder.sum(operation, 0)?;
        most.depth = most.depth.max(sum.depth);
        most.cost = most.cost.max(sum.cost);
        most.is_introspection |= sum.is_introspection;
        most.denied = most.denied.or(sum.denied);
    }
    Ok(most)
}

/// Judges the queries of one request, all of which are run. `has` says
/// whether the caller has a claim.
///
/// # Errors
/// Why they are refused.
pub fn judge(how: &Graphql, queries: &[&str], has: &dyn Fn(&str) -> bool) -> Result<(), Refusal> {
    let price = |name: &str| how.costs.iter().find(|(of, _)| of == name).map_or(1, |(_, cost)| *cost);
    let claim = |name: &str| how.claims.iter().find(|(of, _)| of == name).map(|(_, claim)| claim.as_str());
    let prices = Prices { cost: &price, is_denied: &|name| claim(name).is_some_and(|claim| !has(claim)) };
    let mut cost = 0_u64;
    for query in queries {
        let sum = add_up(&read(query, &prices).map_err(Refusal::Broken)?)?;
        cost = cost.saturating_add(sum.cost);
        let forbidden = |why: String| Err(Refusal::Forbidden(why));
        if sum.is_introspection && !how.may_introspect {
            return forbidden("GraphQL introspection is disabled".into());
        }
        if let Some(most) = how.depth.filter(|most| sum.depth > *most) {
            return forbidden(format!("GraphQL query depth {} exceeds limit {most}", sum.depth));
        }
        if let Some(most) = how.cost.filter(|most| cost > u64::from(*most)) {
            return forbidden(format!("GraphQL query complexity {cost} exceeds limit {most}"));
        }
        if let Some(field) = sum.denied {
            return forbidden(format!("access denied for field: {field} (requires claim: {})", claim(field).unwrap_or_default()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn how(depth: u32, cost: u32) -> Graphql {
        Graphql {
            depth: Some(depth),
            cost: Some(cost),
            may_introspect: false,
            costs: vec![("dear".into(), 50), ("free".into(), 0)],
            claims: vec![("salary".into(), "hr".into())],
        }
    }

    fn said(query: &str) -> String {
        match judge(&how(4, 100), &[query], &|claim| claim == "staff") {
            Ok(()) => String::new(),
            Err(Refusal::Broken(why)) => format!("broken: {why}"),
            Err(Refusal::Forbidden(why)) => why,
        }
    }

    #[test]
    fn ordinary_queries_are_let_through() {
        for query in [
            "{a{b}}",
            "query Q($id: [ID!]! = [\"1\"], $x: In = {a: 1, b: [null, $y]}) @live { user(id: $id, f: 1.5e3) { ...on User @include(if: $x) { name } __typename } }",
            "query { a # }}}}} {{{{{{\n b(text: \"{{{{{{ \\\" \", more: \"\"\"{ \\\"\"\" {{{{ \"\"\") }",
            "mutation M { free } query Q { dear }",
            "{a{b{c{d}}}}",
            "{a{b{c{...F}}}} fragment F on X {d}",
            "\u{feff}subscription { a, b, c }",
            "\"what it is for\" query Q { x: a }",
        ] {
            assert_eq!(said(query), "", "{query}");
        }
    }

    #[test]
    fn what_is_hidden_in_fragments_counts() {
        for (query, why) in [
            ("{a{b{c{d{e}}}}}", "GraphQL query depth 5 exceeds limit 4"),
            ("{a{...F}} fragment F on A{b{c{d{e}}}}", "GraphQL query depth 5 exceeds limit 4"),
            ("{a{...F}} fragment G on A{d{e}} fragment F on A{b{c{...G}}}", "GraphQL query depth 5 exceeds limit 4"),
            ("{dear x: dear free y:dear}", "GraphQL query complexity 150 exceeds limit 100"),
            ("{...F ...F ...F} fragment F on A{dear}", "GraphQL query complexity 150 exceeds limit 100"),
            ("{__schema{types{name}}}", "GraphQL introspection is disabled"),
            ("{a{... @x {x:__type(name:\"A\")}}}", "GraphQL introspection is disabled"),
            ("{...F} fragment F on Q{__schema}", "GraphQL introspection is disabled"),
            ("{...F} fragment F on Q{pay:salary}", "access denied for field: salary (requires claim: hr)"),
        ] {
            assert_eq!(said(query), why, "{query}");
        }
        assert_eq!(said("{a} fragment F on Q{salary}"), "", "nobody asks for it");
        let both = judge(&how(4, 100), &["{dear}", "{dear a}"], &|_| true);
        assert!(matches!(both, Err(Refusal::Forbidden(why)) if why.contains("complexity 101")));
    }

    #[test]
    fn a_few_lines_are_not_billions_of_steps() {
        let mut query = "{...F0}".to_owned();
        for n in 0..200 {
            query.push_str(&format!("fragment F{n} on A{{...F{0} ...F{0}}}", n + 1));
        }
        query.push_str("fragment F200 on A{a}");
        assert!(said(&query).contains(&u64::MAX.to_string()), "{}", said(&query));
    }

    #[test]
    fn what_is_no_query_is_refused() {
        for query in [
            "",
            "{",
            "{}",
            "{a",
            "{a{}}",
            "{a}}",
            "a",
            "{a(b:)}",
            "{a()}",
            "{\"a\"}",
            "{a(b:\"c)}",
            "{...F}",
            "query Q(a:B){a}",
            "{...F} fragment F on A{...F}",
            "{...F} fragment F on A{...G} fragment G on A{...F}",
            "{a} fragment F on A{a} fragment F on A{b}",
            "fragment F on A{a}",
            "type A {a: B}",
            "{a;b}",
            "{\u{e9}}",
            "{a ..F}",
            "fragment on on A{a} {a}",
            "{a(b:\"\\",
            "{a(b:\"\"\"\\\"\"\"",
            "{a(b:{c:1)}",
            "{a(b:[1}",
        ] {
            assert!(said(query).starts_with("broken: "), "{query}: {}", said(query));
        }
        assert!(said(&"{a".repeat(1_000_000)).contains("levels deep"));
        assert!(said(&format!("{{a(b:{})}}", "[".repeat(1_000_000))).contains("levels deep"));
        assert!(said(&format!("query(${{a:{}", "[".repeat(1_000_000))).starts_with("broken"));
    }
}
