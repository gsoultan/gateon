// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Who looks through the files that are uploaded.

use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use beerus::Result;
use kinetio::spawn_blocking;
use kinetio::time::sleep;

use super::super::files::Files;
use crate::data::clamav::{Scanner, Unknown};
use crate::domain::fail::invalid;
use crate::domain::policy::Uploads;
use crate::domain::upload::signature::Signatures;
use crate::domain::upload::{Refusal, files};

/// The largest file of signatures.
const MOST: u64 = 16 * 1024 * 1024;
/// What is looked through at once. More than that would keep the other
/// requests of the core waiting.
const SMALL: usize = 64 * 1024;
/// How long one waits for another to be done, and how often it looks.
const PATIENCE: Duration = Duration::from_secs(10);
const PAUSE: Duration = Duration::from_millis(10);

/// What it goes by.
#[derive(Debug)]
struct Rules {
    how: Uploads,
    signatures: Option<Signatures>,
}

/// One of a route.
#[derive(Debug)]
pub struct Inspector {
    rules: Arc<Rules>,
    scanner: Option<(Scanner, Duration)>,
    busy: AtomicUsize,
}

/// A place among those that are looked through.
struct Turn<'a>(&'a AtomicUsize);

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// What came of a form.
#[derive(Debug, PartialEq, Eq)]
pub enum Judgment {
    /// It is refused.
    Refused(Refusal),
    /// The scanner knows a file.
    Infected(String),
    /// Nobody could say.
    Unknown(String),
    /// There is nothing against it.
    Clean,
}

impl Inspector {
    /// One that goes by these. `scanner` is the one of the gateway's
    /// settings.
    ///
    /// # Errors
    /// When the signatures or the scanner cannot be had.
    pub(super) fn new(how: &Uploads, files: &Files<'_>, scanner: &str) -> Result<Self> {
        let more = how.more_signatures.as_deref().map(|name| {
            let path = files.find(name);
            let about = |why: &str| invalid(format!("signature_rules_path {name}: {why}"));
            let size = std::fs::metadata(&path).map_err(|e| about(&e.to_string()))?;
            if !size.is_file() || size.len() > MOST {
                return Err(about("it is no file, or is larger than 16 megabytes"));
            }
            std::fs::read(&path).map_err(|e| about(&e.to_string()))
        });
        let signatures = how.signatures.map(|_| Signatures::read(more.transpose()?.as_deref())).transpose()?;
        let scan = how.scan.as_ref();
        let scanner =
            scan.map(|scan| Ok::<_, beerus::Error>((Scanner::parse(scan.at.as_deref().unwrap_or(scanner))?, scan.patience)));
        Ok(Self {
            rules: Arc::new(Rules { how: how.clone(), signatures }),
            scanner: scanner.transpose()?,
            busy: AtomicUsize::new(0),
        })
    }

    async fn turn(&self, most: usize) -> Option<Turn<'_>> {
        let began = Instant::now();
        loop {
            let turn = (self.busy.fetch_add(1, Ordering::AcqRel), Turn(&self.busy));
            if turn.0 < most.max(1) {
                return Some(turn.1);
            }
            drop(turn);
            if began.elapsed() > PATIENCE {
                return None;
            }
            sleep(PAUSE).await;
        }
    }

    async fn look(&self, kind: &str, body: Vec<u8>) -> (Vec<u8>, Result<Vec<Range<usize>>, Refusal>) {
        let (rules, kind) = (self.rules.clone(), kind.to_owned());
        let is_short = body.len() <= SMALL;
        let look = move || {
            let found = files(&rules.how, rules.signatures.as_ref(), &kind, &body);
            (body, found)
        };
        if is_short { look() } else { spawn_blocking(look).await }
    }

    /// Looks through a form, of which there may be `most` at once.
    pub async fn inspect(&self, kind: &str, body: Vec<u8>, most: usize) -> (Vec<u8>, Judgment) {
        let Some(_turn) = self.turn(most).await else {
            return (body, Judgment::Unknown("too many others are looked through".into()));
        };
        let (body, files) = self.look(kind, body).await;
        let files = match files {
            Ok(files) => files,
            Err(refusal) => return (body, Judgment::Refused(refusal)),
        };
        let Some((scanner, patience)) = &self.scanner else { return (body, Judgment::Clean) };
        let (began, mut judgment) = (Instant::now(), Judgment::Clean);
        for file in files {
            let content = body.get(file).unwrap_or_default();
            match scanner.scan(content, patience.saturating_sub(began.elapsed())).await {
                Ok(None) => {}
                Ok(Some(name)) => return (body, Judgment::Infected(name)),
                // The next one may be known to be malware.
                Err(Unknown::Gone(why) | Unknown::Refused(why)) => judgment = Judgment::Unknown(why),
            }
        }
        (body, judgment)
    }
}
