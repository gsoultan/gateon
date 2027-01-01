// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the bodies of a route have to be.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use beerus::Result;
use kinetio::spawn_blocking;
use kinetio_http::json::from_slice;

use crate::domain::json::is_ambiguous;
use crate::domain::policy;
use crate::domain::schema::{Fault, Schema, read};

/// What is looked through at once. More than that would keep the other
/// requests of the core waiting.
const SMALL: usize = 64 * 1024;

/// One of a route.
#[derive(Debug)]
pub struct Rule {
    schema: Arc<Schema>,
    /// The largest body it is for, where the route says.
    pub largest: Option<u64>,
    /// How many large bodies are looked through.
    busy: AtomicUsize,
}

/// What came of a body.
#[derive(Debug, PartialEq, Eq)]
pub enum Match {
    /// It is as it should be.
    Yes,
    /// It is no JSON.
    Broken,
    /// It says one thing twice.
    Ambiguous,
    /// It is not.
    No(Fault),
    /// There are too many large ones already.
    Busy,
}

fn look(schema: &Schema, body: &[u8]) -> Match {
    let Ok(value) = from_slice(body) else { return Match::Broken };
    if is_ambiguous(&value) {
        return Match::Ambiguous;
    }
    schema.check(&value, body.len()).map_or_else(Match::No, |()| Match::Yes)
}

impl Rule {
    pub(super) fn new(from: &policy::Schema) -> Result<Self> {
        Ok(Self { schema: Arc::new(read(&from.text)?), largest: from.largest, busy: AtomicUsize::new(0) })
    }

    /// Looks through a body. Of large ones `most` are at once.
    pub async fn check(&self, body: Vec<u8>, most: usize) -> (Vec<u8>, Match) {
        if body.len() <= SMALL {
            let found = look(&self.schema, &body);
            return (body, found);
        }
        let turn = Turn::of(&self.busy);
        if turn.0 >= most {
            return (body, Match::Busy);
        }
        let schema = self.schema.clone();
        spawn_blocking(move || {
            let found = look(&schema, &body);
            (body, found)
        })
        .await
    }
}

/// A place among those, and how many were there before.
struct Turn<'a>(usize, &'a AtomicUsize);

impl<'a> Turn<'a> {
    fn of(busy: &'a AtomicUsize) -> Self {
        Self(busy.fetch_add(1, Ordering::AcqRel), busy)
    }
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        self.1.fetch_sub(1, Ordering::AcqRel);
    }
}
