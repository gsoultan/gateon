// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What requests cause to be written in the log, and how much of it.
//!
//! Whoever reads the log for a host drops lines of a service that writes too
//! many, and does not ask which. So one client that attacks could make the
//! gateway's own troubles go unseen. The first lines of a kind in a second are
//! written, and how many more there were is said later.

use std::collections::HashMap;
use std::fmt::Display;
use std::sync::{Mutex, PoisonError};

use beerus::Level;

use super::control::Control;

/// How many lines of a kind are written in a second.
const MOST: u32 = 10;
/// The kind that has a limit of its own: a line for every request, where
/// somebody asks for that.
const ACCESS: &str = "request";

/// How many lines of each kind there were. The kinds are texts of the program,
/// so nobody who sends requests can make more of them.
#[derive(Debug, Default)]
pub(super) struct Quota(Mutex<HashMap<&'static str, Kind>>);

#[derive(Debug, Default)]
struct Kind {
    /// The second that is counted.
    second: u64,
    count: u32,
    left_out: u64,
}

impl Quota {
    fn with<T>(&self, of: impl FnOnce(&mut HashMap<&'static str, Kind>) -> T) -> T {
        of(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Whether one more may be written in this second. `most` of none is no
    /// limit.
    fn admits(&self, what: &'static str, most: u32, second: u64) -> bool {
        most == 0
            || self.with(|kinds| {
                let kind = kinds.entry(what).or_default();
                // One that began a while ago does not open its second again.
                if second > kind.second {
                    (kind.second, kind.count) = (second, 0);
                }
                let has_room = kind.count < most;
                if has_room {
                    kind.count += 1
                } else {
                    kind.left_out += 1
                }
                has_room
            })
    }

    /// How many of each kind were not written since this was last asked.
    fn left_out(&self) -> Vec<(&'static str, u64)> {
        self.with(|kinds| {
            let all = kinds.iter_mut().map(|(what, kind)| (*what, std::mem::take(&mut kind.left_out)));
            all.filter(|(_, count)| *count > 0).collect()
        })
    }
}

impl Control {
    /// Writes a line that a request caused, unless there were too many of its
    /// kind in this second.
    pub fn log_of_request(&self, level: Level, what: &'static str, about: &[(&str, &dyn Display)]) {
        let most = if what == ACCESS { self.most_access_lines() } else { MOST };
        if self.quota.admits(what, most, self.started.elapsed().as_secs() + 1) {
            self.log(level, what, about);
        }
    }

    fn most_access_lines(&self) -> u32 {
        self.env().traffic.most_lines.unwrap_or_else(|| match self.tier().as_str() {
            "minimal" => 50,
            "enterprise" => 200,
            _ => 100,
        })
    }

    /// Says how many lines were not written.
    pub fn tell_left_out_lines(&self) {
        for (what, count) in self.quota.left_out() {
            self.log(Level::Warn, "there were too many lines to write them all", &[("line", &what), ("left_out", &count)]);
        }
    }
}

#[cfg(test)]
mod tests {
    use beerus::Result;

    use super::*;
    use crate::config::Env;
    use crate::scratch;
    use crate::usecase::first_run_tests::env;

    #[test]
    fn a_kind_has_its_share_of_a_second_and_no_more() {
        let quota = Quota::default();
        let admitted = |what, second| (0..30).filter(|_| quota.admits(what, 10, second)).count();
        assert_eq!((admitted("a", 5), admitted("b", 5), admitted("a", 6)), (10, 10, 10));
        assert_eq!(admitted("a", 5), 0, "a second that is over does not come again");
        let mut left = quota.left_out();
        left.sort_unstable();
        assert_eq!((left, quota.left_out()), (vec![("a", 70), ("b", 20)], vec![]));
        assert!((0..100).all(|_| quota.admits("a", 0, 7)));
    }

    #[test]
    fn what_is_left_out_is_said() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let mut env: Env = env(dir.path())?;
        env.traffic.most_lines = Some(3);
        let control = Control::open(env)?;
        let mut seen = control.log_begins();
        control.log_since(&mut seen);
        for _ in 0..100 {
            control.log_of_request(Level::Info, ACCESS, &[]);
        }
        control.tell_left_out_lines();
        let lines = control.log_since(&mut seen);
        // It may have taken from one second into the next.
        assert!((4..=7).contains(&lines.len()), "{}", lines.len());
        assert!(lines.last().is_some_and(|line| line.contains("line=request left_out=9")), "{:?}", lines.last());
        Ok(())
    }
}
