// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Where the operator's own module runs.

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use beerus::Result;
use kinetio::spawn_blocking;

use super::turn::Turn;
use crate::domain::plugin::{Plugin, Seen, Stopped, Wish};

/// The steps it has where it keeps the other requests of the core waiting:
/// about a tenth of a millisecond.
const FEW: u64 = 100_000;
/// The steps it has altogether: about 50 milliseconds.
const ALL: u64 = 50_000_000;

/// One of a route.
#[derive(Debug)]
pub struct Runner {
    plugin: Arc<Plugin>,
    busy: AtomicUsize,
}

impl Runner {
    pub(super) fn new(blob: &[u8]) -> Result<Self> {
        Ok(Self { plugin: Arc::new(Plugin::new(blob)?), busy: AtomicUsize::new(0) })
    }

    /// Runs it. Of those that take long there are `most` at once.
    ///
    /// # Errors
    /// Why it did not do what it is for.
    pub async fn run(&self, seen: Seen, most: usize) -> Result<Wish, String> {
        let seen = Arc::new(seen);
        let found = match self.plugin.run(&seen, FEW) {
            // Nothing of it has been done yet, so it may begin again.
            Err(Stopped::Tired) => {
                let Some(_turn) = Turn::wait(&self.busy, most).await else {
                    return Err("too many others take long".into());
                };
                let plugin = self.plugin.clone();
                spawn_blocking(move || plugin.run(&seen, ALL)).await
            }
            found => found,
        };
        found.map_err(|stopped| match stopped {
            Stopped::Tired => "it takes too long".into(),
            Stopped::Failed(why) => why,
        })
    }
}
