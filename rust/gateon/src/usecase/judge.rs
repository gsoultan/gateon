// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The other side of a second opinion: who gives one.
//!
//! It is one of many that could. Whatever answers in the same way can stand
//! in its place.

use std::sync::Arc;

use beerus::{Logger, Result};
use kinetio::spawn_blocking;

use super::learned::{Learned, Model, Said};
use super::strict::Strict;
use crate::domain::example::Sample;
use crate::domain::fail::invalid;
use crate::domain::row::Row;
use crate::domain::secret::is_same;
use crate::domain::verdict::Verdict;

/// Who judges what gateways send.
pub struct Judge {
    token: String,
    rules: Arc<Strict>,
    /// A model that is asked first, and the rules that make its rows.
    learned: Option<(Learned, Arc<Strict>)>,
}

impl std::fmt::Debug for Judge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Judge").field("learned", &self.learned.as_ref().map(|(learned, _)| learned)).finish_non_exhaustive()
    }
}

impl Judge {
    /// One who judges for whoever knows `token`, by the rules of this paranoia
    /// level, or by a model.
    ///
    /// # Errors
    /// When there is no token, or what is asked for cannot be had.
    pub async fn new(token: &str, level: u8, model: Option<Model>, log: &Logger) -> Result<Self> {
        if token.is_empty() {
            return Err(invalid("the token that the gateway is given has to be in GATEON_WAF_ADVISORY_TOKEN here as well"));
        }
        let rules = Arc::new(Strict::new(level, false)?);
        let learned = match model {
            Some(model) => Some((Learned::new(model, log.clone()).await?, Arc::new(Strict::new(level, true)?))),
            None => None,
        };
        Ok(Self { token: token.to_owned(), rules, learned })
    }

    /// Whether this is who it judges for.
    pub fn knows(&self, token: &str) -> bool {
        is_same(token, &self.token)
    }

    /// Its opinion on those in which it finds something. That takes the time of
    /// a core, and others are heard meanwhile.
    pub async fn judge(&self, mut all: Vec<Sample>) -> Vec<Verdict> {
        all.retain(|one| !one.example.target.is_empty());
        let mut found = Vec::new();
        if let Some((learned, strict)) = &self.learned {
            let strict = strict.clone();
            let row = move |one: Sample| {
                let row = Row::of(&one.example, (&one.why, one.rules.len()), &strict.scan(&one.example));
                (one, row)
            };
            let rows: Vec<_> = spawn_blocking(move || all.into_iter().map(row).collect()).await;
            let asked: Vec<_> = rows.iter().map(|(one, row)| (one.id.as_str(), row)).collect();
            let said = learned.judge(&asked).await;
            all = Vec::new();
            for ((one, _), said) in rows.into_iter().zip(said) {
                match said {
                    Said::Attack(verdict) => found.push(verdict),
                    Said::Clean => {}
                    Said::Nothing => all.push(one),
                }
            }
        }
        if !all.is_empty() {
            let rules = self.rules.clone();
            found.extend(spawn_blocking(move || all.iter().filter_map(|one| rules.judge(one)).collect::<Vec<_>>()).await);
        }
        found
    }
}

#[cfg(test)]
#[path = "judge_tests.rs"]
mod tests;
