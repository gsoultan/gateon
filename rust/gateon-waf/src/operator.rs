// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Tests gwaf has no word for.

use std::borrow::Cow;
use std::sync::Arc;

use gwaf::{EvalContext, Operator, Span, cost, op};

/// A value is there at all.
#[derive(Debug)]
pub struct Present(pub String);

impl Operator for Present {
    fn name(&self) -> Cow<'_, str> {
        format!("present:{}", self.0).into()
    }

    fn eval(&self, _: &EvalContext<'_>, value: &[u8]) -> Option<Span> {
        Some(Span::new(0, value.len()))
    }

    fn cost(&self) -> u64 {
        cost::LITERAL_MATCH
    }
}

/// A value has `separator` at least `least` times.
pub fn segments(name: &str, separator: u8, least: usize) -> impl Operator {
    let many = move |value: &[u8]| value.iter().filter(|b| **b == separator).count() >= least;
    op::func(name, many).with_literals([[separator].as_slice()])
}

/// Another test, of the values alone whose key ends so.
#[derive(Debug)]
pub struct OfKey {
    /// How the key ends.
    pub suffix: String,
    /// The test.
    pub inner: Arc<dyn Operator>,
}

impl Operator for OfKey {
    fn name(&self) -> Cow<'_, str> {
        format!("key~{}:{}", self.suffix, self.inner.name()).into()
    }

    fn eval(&self, ctx: &EvalContext<'_>, value: &[u8]) -> Option<Span> {
        if ctx.key.ends_with(self.suffix.as_bytes()) { self.inner.eval(ctx, value) } else { None }
    }

    fn literals(&self) -> Vec<Cow<'_, [u8]>> {
        self.inner.literals()
    }

    fn cost(&self) -> u64 {
        self.inner.cost()
    }
}
