// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What a learned model on a mimir-server thinks of requests (ADR 0110).
//!
//! It is believed no further than the rules are. A request that it does not
//! answer for is left to them, so a model that is down costs an opinion its
//! precision, and nothing else.

use std::cell::{Cell, RefCell};
use std::time::{Duration, Instant};

use beerus::{Code, Error, Logger, Result};
use kinetio::future::join;
use kinetio::time::timeout;
use kinetio_http::Method;
use kinetio_http::json::{Number, Value, from_slice, to_vec};

use crate::data::remote::{Ask, Asker};
use crate::domain::fail::invalid;
use crate::domain::row::{COLUMNS, Row};
use crate::domain::settings::is_worker;
use crate::domain::verdict::Verdict;

/// How long one question may take, and how long all of them together: the
/// gateway waits for ten seconds.
const PATIENCE: (Duration, Duration) = (Duration::from_secs(2), Duration::from_secs(7));
/// The largest answer that is read.
const MOST: usize = 64 * 1024;
/// How many opinions are explained at once.
const EXPLAINED: u32 = 8;
/// How many columns an explanation names.
const NAMED: usize = 3;
const PREDICT: &str = "/mimir.v1.PredictService/Predict";
const EXPLAIN: &str = "/mimir.v1.PredictService/Explain";

/// Which model is asked, and when it is believed.
#[derive(Clone)]
pub struct Model {
    /// Where the server is.
    pub url: String,
    /// What it is called there.
    pub name: String,
    /// What the server knows the worker by.
    pub key: String,
    /// The score from which a request is an attack.
    pub threshold: u32,
}

impl std::fmt::Debug for Model {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Model").field("url", &self.url).field("name", &self.name).finish_non_exhaustive()
    }
}

/// Somebody who asks it.
#[derive(Debug)]
pub(super) struct Learned {
    model: Model,
    asker: Asker,
    log: Logger,
    is_silent: Cell<bool>,
    /// How long all questions together may take.
    pub(super) patience: Duration,
}

/// What came of a question.
pub(super) enum Said {
    /// It is an attack.
    Attack(Verdict),
    /// It is none.
    Clean,
    /// Nothing.
    Nothing,
}

fn object(members: Vec<(&str, Value)>) -> Value {
    Value::Object(members.into_iter().map(|(name, value)| (name.to_owned(), value)).collect())
}

fn text(of: &str) -> Value {
    Value::String(of.to_owned())
}

fn number(of: &Value, name: &str) -> f64 {
    of.get(name).and_then(Value::as_number).map_or(0.0, Number::as_f64)
}

/// How sure it is, from 0 to 100.
#[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss, reason = "it is from 0 to 100")]
fn score(answer: &Value) -> Result<u32> {
    let guesses = answer.get("guesses").and_then(Value::as_array).unwrap_or_default();
    if guesses.is_empty() {
        return Err(Error::new(Code::UNAVAILABLE, "it guesses nothing: is it taught on rows of export-waf-features?"));
    }
    let attack = guesses.iter().find(|guess| guess.get("label").and_then(Value::as_str) == Some("attack"));
    Ok((attack.map_or(0.0, |guess| number(guess, "probability")).clamp(0.0, 1.0) * 100.0).round() as u32)
}

/// What moved it most towards an attack. Only a column is named: the answer is
/// another host's.
fn turns_on(answer: &Value) -> Vec<&'static str> {
    let mut named = Vec::new();
    for one in answer.get("contributions").and_then(Value::as_array).unwrap_or_default() {
        let column = one.get("column").and_then(Value::as_str);
        let column = COLUMNS.into_iter().find(|known| Some(*known) == column && !named.contains(known));
        named.extend(column.filter(|_| number(one, "effect") > 0.0 && named.len() < NAMED));
    }
    named
}

impl Model {
    fn check(&self) -> Result<()> {
        let why = if !is_worker(&self.url) {
            "--mimir-url has to be https://, or http:// at a loopback address, without a password or a query"
        } else if self.name.is_empty() {
            "--mimir-model says which model is asked"
        } else if self.key.is_empty() {
            "the key of the mimir-server has to be in GATEON_MIMIR_API_KEY"
        } else if !(1..=100).contains(&self.threshold) {
            "--threshold is a score from 1 to 100"
        } else {
            return Ok(());
        };
        Err(invalid(why))
    }
}

impl Learned {
    pub(super) async fn new(model: Model, log: Logger) -> Result<Self> {
        model.check()?;
        let asker = Asker::new(MOST, PATIENCE.0).await?;
        Ok(Self { model, asker, log, is_silent: Cell::new(false), patience: PATIENCE.1 })
    }

    /// Asks about all of them, a few at a time.
    pub(super) async fn judge(&self, all: &[(&str, &Row)]) -> Vec<Said> {
        let until = Instant::now() + self.patience;
        let (waiting, explained) = (RefCell::new(all.iter().enumerate()), Cell::new(0));
        let said: Vec<_> = all.iter().map(|_| Cell::new(Said::Nothing)).collect();
        let some = async || {
            loop {
                // Not held while it is asked.
                let next = waiting.borrow_mut().next();
                let Some((at, (id, row))) = next else { return };
                let of_it = self.opinion((id, row), &explained, until).await;
                if let Some(said) = said.get(at) {
                    said.set(of_it);
                }
            }
        };
        join(join(some(), some()), join(some(), some())).await;
        said.into_iter().map(Cell::into_inner).collect()
    }

    async fn opinion(&self, (id, row): (&str, &Row), explained: &Cell<u32>, until: Instant) -> Said {
        let asked = self.ask(PREDICT, row, ("topK", Value::Number(Number::Int(2))), until).await;
        let score = match asked.and_then(|answer| score(&answer)) {
            Ok(score) => score,
            Err(e) => {
                self.miss(&e);
                return Said::Nothing;
            }
        };
        if self.is_silent.replace(false) {
            self.log.info("mimir answers again", &[("url", &self.model.url)]);
        }
        if score < self.model.threshold {
            return Said::Clean;
        }
        let mut reason = format!("the learned model scores this {score} of 100");
        if explained.replace(explained.get() + 1) < EXPLAINED {
            let why = self.ask(EXPLAIN, row, ("label", text("attack")), until).await;
            let columns = why.map(|why| turns_on(&why)).unwrap_or_default();
            if !columns.is_empty() {
                reason = format!("{reason}; it turns most on {}", columns.join(", "));
            }
        }
        Said::Attack(Verdict { id: id.to_owned(), label: "learned".into(), score, reason })
    }

    /// Says once that it does not answer.
    fn miss(&self, e: &Error) {
        if !self.is_silent.replace(true) {
            let about: [(&str, &dyn std::fmt::Display); 2] = [("url", &self.model.url), ("why", &e.message)];
            self.log.warn("mimir does not answer, and the rules alone judge until it does", &about);
        }
    }

    async fn ask(&self, path: &str, row: &Row, more: (&str, Value), until: Instant) -> Result<Value> {
        let fields = object(row.fields().map(|(name, value)| (name, text(value))).collect());
        let question = object(vec![("modelId", text(&self.model.name)), ("fields", fields), more]);
        let (url, key) = (format!("{}{path}", self.model.url.trim_end_matches('/')), format!("Bearer {}", self.model.key));
        let ask = Ask {
            url: &url,
            headers: &[("content-type", "application/json"), ("authorization", &key)],
            method: Method::Post,
            body: Some(to_vec(&question)),
            most: MOST,
            patience: PATIENCE.0,
        };
        let failed = |why: &str| Error::new(Code::UNAVAILABLE, why);
        let left = until.saturating_duration_since(Instant::now());
        let answer = timeout(left, self.asker.ask(&ask)).await.map_err(|_| failed("it takes too long"))??;
        if answer.status != 200 {
            return Err(failed(&format!("it answers with status {}", answer.status)));
        }
        from_slice(&answer.body).map_err(|_| failed("its answer cannot be read"))
    }
}
