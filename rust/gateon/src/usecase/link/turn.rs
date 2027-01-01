// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Who does something that only a few may do at once.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use kinetio::time::sleep;

/// How long one waits for another to be done, and how often it looks.
const PATIENCE: Duration = Duration::from_secs(10);
const PAUSE: Duration = Duration::from_millis(10);

/// A place among those that do it. It is free again when this is dropped.
pub struct Turn<'a>(&'a AtomicUsize);

impl<'a> Turn<'a> {
    /// One of `most`, if there is one.
    pub fn now(busy: &'a AtomicUsize, most: usize) -> Option<Self> {
        let (before, turn) = (busy.fetch_add(1, Ordering::AcqRel), Self(busy));
        (before < most.max(1)).then_some(turn)
    }

    /// One of `most`. `None` when there is none for a long time.
    pub async fn wait(busy: &'a AtomicUsize, most: usize) -> Option<Self> {
        Self::within(busy, most, PATIENCE).await
    }

    /// The same, if there is one before long.
    pub async fn within(busy: &'a AtomicUsize, most: usize, patience: Duration) -> Option<Self> {
        let began = Instant::now();
        loop {
            let turn = Self::now(busy, most);
            if turn.is_some() || began.elapsed() > patience {
                return turn;
            }
            sleep(PAUSE).await;
        }
    }
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}
