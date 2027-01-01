// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! How long the last few thousand answers took.

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

/// From a microsecond to more than an hour, in steps of a fifth.
const STEPS: usize = 128;
/// How many steps double the time.
const DOUBLING: f64 = 4.0;
/// How many are remembered before the old ones count for half.
const MOST: u32 = 8192;

/// Counts of answers, by how long they took. Any core adds to them, and none
/// waits for another.
#[derive(Debug)]
pub struct Times {
    counts: [AtomicU32; STEPS],
    all: AtomicU32,
}

impl Default for Times {
    fn default() -> Self {
        Self { counts: [const { AtomicU32::new(0) }; STEPS], all: AtomicU32::new(0) }
    }
}

impl Times {
    /// Counts one more.
    pub fn add(&self, took: Duration) {
        #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss, reason = "a logarithm of at least 1 is small")]
        let step = ((took.as_secs_f64() * 1e6).max(1.0).log2() * DOUBLING) as usize;
        if let Some(count) = self.counts.get(step.min(STEPS - 1)) {
            count.fetch_add(1, Ordering::Relaxed);
        }
        if self.all.fetch_add(1, Ordering::Relaxed) + 1 == MOST {
            // One that is added meanwhile may be lost, which a share survives.
            let halved = |count: &AtomicU32| {
                let half = count.load(Ordering::Relaxed) / 2;
                count.store(half, Ordering::Relaxed);
                half
            };
            self.all.store(self.counts.iter().map(halved).sum(), Ordering::Relaxed);
        }
    }

    /// Within which time this share of them was answered; zero when there
    /// was none.
    pub fn within(&self, share: f64) -> Duration {
        let counts = self.counts.each_ref().map(|count| count.load(Ordering::Relaxed));
        let all: u32 = counts.iter().sum();
        let (wanted, mut seen) = (f64::from(all) * share, 0.0);
        for (step, count) in (1u32..).zip(counts) {
            seen += f64::from(count);
            if count > 0 && seen >= wanted {
                return Duration::from_secs_f64((f64::from(step) / DOUBLING).exp2() / 1e6);
            }
        }
        Duration::ZERO
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_few_slow_answers_are_seen_and_old_ones_are_forgotten() {
        let times = Times::default();
        assert_eq!(times.within(0.99), Duration::ZERO);
        for n in 0..1000 {
            times.add(Duration::from_millis(if n % 50 == 0 { 800 } else { 10 }));
        }
        let (half, most) = (times.within(0.5).as_millis(), times.within(0.99).as_millis());
        assert!((10..13).contains(&half) && (800..1000).contains(&most), "{half} {most}");
        for _ in 0..40_000 {
            times.add(Duration::from_millis(1));
        }
        assert!(times.within(0.99).as_millis() < 2, "{:?}", times.within(0.99));
        for took in [Duration::ZERO, Duration::MAX] {
            times.add(took);
        }
    }
}
