// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The gateway's log: written where its supervisor reads it, and kept for
//! whoever watches it in the dashboard.

use std::collections::VecDeque;
use std::fmt::Display;
use std::io::Write as _;
use std::sync::{Arc, Mutex, PoisonError};

use beerus::Logger;
use beerus::log::{Level, Log};

use super::control::Control;
use crate::domain::{audit, record};

/// The most lines, and bytes of them, that are kept.
const MOST: (usize, usize) = (1000, 1024 * 1024);
/// How many lines whoever begins to watch is shown.
const SHOWN: u64 = 100;

/// The latest lines.
#[derive(Debug, Default)]
pub(super) struct Journal(Mutex<Kept>);

#[derive(Debug, Default)]
struct Kept {
    lines: VecDeque<Arc<str>>,
    bytes: usize,
    /// How many there have been.
    count: u64,
}

impl Journal {
    fn with<T>(&self, of: impl FnOnce(&mut Kept) -> T) -> T {
        of(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn keep(&self, line: &str) {
        self.with(|kept| {
            kept.bytes += line.len();
            kept.count += 1;
            kept.lines.push_back(line.into());
            while kept.lines.len() > MOST.0 || kept.bytes > MOST.1 {
                let Some(gone) = kept.lines.pop_front() else { return };
                kept.bytes = kept.bytes.saturating_sub(gone.len());
            }
        });
    }

    /// The lines after the first `seen`, and how many of them are gone.
    fn after(&self, seen: u64) -> (Vec<Arc<str>>, u64) {
        self.with(|kept| {
            let first = kept.count.saturating_sub(kept.lines.len() as u64);
            let known = usize::try_from(seen.saturating_sub(first)).unwrap_or(usize::MAX);
            (kept.lines.iter().skip(known).cloned().collect(), first.saturating_sub(seen))
        })
    }
}

/// Writes to the log of a gateway.
struct Scribe(Arc<Control>);

impl Log for Scribe {
    fn log(&self, level: Level, message: &str, about: &[(&str, &dyn Display)]) {
        self.0.log(level, message, about);
    }
}

impl Control {
    /// What writes to this gateway's log.
    pub fn logger(self: &Arc<Self>) -> Logger {
        Logger::new(Scribe(self.clone()))
    }

    /// Writes a line, when the settings let its level through.
    pub fn log(&self, level: Level, message: &str, about: &[(&str, &dyn Display)]) {
        let (least, form) = record::rules(self.config().log.as_ref(), self.env().is_production);
        if level < least {
            return;
        }
        let mut line = record::line(form, &audit::written(audit::now()), level, message, about);
        self.journal.keep(&line);
        line.push('\n');
        if !cfg!(test) {
            // Nobody can be told that this failed.
            let _ = std::io::stdout().lock().write_all(line.as_bytes());
        }
    }

    /// Where whoever begins to watch the log begins.
    pub fn log_begins(&self) -> u64 {
        self.journal.with(|kept| kept.count.saturating_sub(SHOWN))
    }

    /// The lines since the first `seen` of them, which grows by theirs.
    /// Somebody too slow is told how many they missed.
    pub fn log_since(&self, seen: &mut u64) -> Vec<Arc<str>> {
        let (mut lines, missed) = self.journal.after(*seen);
        *seen += lines.len() as u64 + missed;
        if missed > 0 {
            let (_, form) = record::rules(self.config().log.as_ref(), self.env().is_production);
            let time = audit::written(audit::now());
            let told =
                record::line(form, &time, Level::Warn, "lines are missing here: there were too many", &[("lines", &missed)]);
            lines.insert(0, told.into());
        }
        lines
    }
}

#[cfg(test)]
mod tests {
    use beerus::Result;
    use gateon_proto::v1::LogConfig;

    use super::*;
    use crate::scratch;
    use crate::usecase::first_run_tests::env;

    #[test]
    fn a_watcher_sees_each_line_once_and_what_they_missed() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let control = Control::open(env(dir.path())?)?;
        let log = control.logger();
        for n in 0..150 {
            log.info("line", &[("n", &n)]);
        }
        let mut seen = control.log_begins();
        let first = control.log_since(&mut seen);
        assert!(first.len() == 100 && first.first().is_some_and(|l| l.ends_with(" n=50")), "{first:?}");
        assert!(control.log_since(&mut seen).is_empty());
        log.log(Level::Debug, "detail", &[]);
        log.warn("one more", &[]);
        assert!(matches!(&control.log_since(&mut seen)[..], [line] if line.contains("level=WARN msg=\"one more\"")));
        for n in 0..MOST.0 + 7 {
            log.info("line", &[("n", &n)]);
        }
        let rest = control.log_since(&mut seen);
        assert!(rest.len() == MOST.0 + 1 && rest.first().is_some_and(|l| l.ends_with(" lines=7")));
        assert!(rest.get(1).is_some_and(|l| l.ends_with(" n=7")) && control.log_since(&mut seen).is_empty());
        Ok(())
    }

    #[test]
    fn long_lines_do_not_fill_the_memory() {
        let journal = Journal::default();
        for _ in 0..MOST.0 {
            journal.keep(&"x".repeat(5000));
        }
        assert_eq!(journal.with(|kept| (kept.bytes <= MOST.1, kept.lines.len())), (true, MOST.1 / 5000));
    }

    #[test]
    fn a_level_that_is_saved_is_in_force_at_once() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let control = Control::open(env(dir.path())?)?;
        let mut seen = control.log_begins();
        control.globals.update(|config| {
            config.log = Some(LogConfig { level: "error".into(), format: "json".into(), ..LogConfig::default() });
            Ok(())
        })?;
        control.log(Level::Warn, "not this", &[]);
        control.log(Level::Error, "this", &[]);
        assert!(matches!(&control.log_since(&mut seen)[..], [line] if line.starts_with('{') && line.contains("\"this\"")));
        Ok(())
    }
}
