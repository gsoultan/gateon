// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! How often each thing was found in requests since the start.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use crate::domain::threat::{Finding, Outcome, Severity};

/// How many are told apart. Routes, rules and countries are few; only a
/// module of the operator's can make up more.
const MOST: usize = 4_096;

/// What was found, as far as it is told apart here: by nothing that whoever
/// sends a request can make up.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Mark {
    /// The route; empty where it was none.
    pub route: String,
    /// What kind it is.
    pub kind: Cow<'static, str>,
    /// The family of that.
    pub category: Cow<'static, str>,
    /// How bad it is.
    pub severity: Severity,
    /// What was done.
    pub outcome: Outcome,
    /// The rule of a firewall that decided it.
    pub rule: Option<u32>,
    /// The country, where that decided it.
    pub country: Option<[u8; 2]>,
}

/// How often each was found.
#[derive(Debug, Default)]
pub(super) struct Marks(Mutex<BTreeMap<Mark, u64>>);

impl Marks {
    /// One more.
    pub(super) fn add(&self, finding: &Finding, route: &str) {
        let mark = Mark {
            route: route.to_owned(),
            kind: finding.kind.clone(),
            category: finding.category.clone(),
            severity: finding.severity,
            outcome: finding.outcome,
            rule: finding.rules.first().copied(),
            country: finding.country,
        };
        let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if all.len() < MOST || all.contains_key(&mark) {
            *all.entry(mark).or_default() += 1;
        }
    }

    /// All of them.
    pub(super) fn all(&self) -> Vec<(Mark, u64)> {
        let all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        all.iter().map(|(mark, count)| (mark.clone(), *count)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn there_is_an_end_to_what_is_told_apart() {
        let marks = Marks::default();
        for n in 0..2 * MOST {
            marks.add(&Finding { kind: format!("made up {n}").into(), ..Finding::default() }, "");
        }
        marks.add(&Finding { kind: "made up 1".into(), ..Finding::default() }, "");
        assert_eq!(marks.all().len(), MOST);
        assert_eq!(marks.all().iter().map(|(_, count)| count).sum::<u64>(), MOST as u64 + 1);
    }
}
