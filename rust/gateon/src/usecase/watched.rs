// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Files that nobody should change, and who was told when they did.

use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Mutex, PoisonError};

use beerus::{Level, Result};

use super::control::Control;
use crate::data::{Content, Files, look};
use crate::domain::audit::now;

/// How many changes are kept to be looked at.
const KEPT: usize = 256;
/// How many lines one turn writes: whoever changes very many files has changed
/// something on purpose.
const TOLD: usize = 50;

/// A file that is not as it was.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Drift {
    /// Which one.
    pub path: PathBuf,
    /// What became of it.
    pub change: &'static str,
    /// When that was seen.
    pub at: i64,
}

/// What is known of the files.
#[derive(Clone, Debug, Default)]
pub struct Watch {
    /// How many there are.
    pub files: usize,
    /// When they were last looked at; 0 when they were not yet.
    pub at: i64,
    /// How many changes there were since the start.
    pub changes: u64,
    /// The last of them.
    pub last: VecDeque<Drift>,
}

/// What they were like when they were last looked at.
#[derive(Debug, Default)]
pub(super) struct Watched {
    seen: Mutex<(Option<BTreeMap<PathBuf, Content>>, Watch)>,
    is_over: AtomicBool,
}

/// What is different, in the order of the paths.
fn drift(before: &BTreeMap<PathBuf, Content>, now: &BTreeMap<PathBuf, Content>) -> Vec<(PathBuf, &'static str)> {
    let changed = now.iter().filter_map(|(path, content)| {
        let change = match (before.get(path), content) {
            (None, _) => "added",
            (Some(before), content) if before == content => return None,
            (Some(_), None) => "unreadable",
            (Some(_), Some(_)) => "modified",
        };
        Some((path.clone(), change))
    });
    let gone = before.keys().filter(|path| !now.contains_key(*path)).map(|path| (path.clone(), "removed"));
    let mut all: Vec<_> = changed.chain(gone).collect();
    all.sort_unstable();
    all
}

impl Control {
    /// Looks at the files that are to be watched, and tells what is not as it
    /// was the last time.
    ///
    /// # Errors
    /// Never.
    pub fn look_at_files(&self) -> Result<()> {
        let paths = &self.env.threats.watched;
        if paths.is_empty() {
            return Ok(());
        }
        let Some(Files { all, is_cut }) = look(paths, &|| !self.found.files.is_over.load(Relaxed)) else { return Ok(()) };
        if is_cut {
            self.log(Level::Warn, "there are more files than can be watched", &[("watched", &all.len())]);
        }
        let mut seen = self.found.files.seen.lock().unwrap_or_else(PoisonError::into_inner);
        let (before, watch) = &mut *seen;
        let at = now();
        let changes = before.as_ref().map(|before| drift(before, &all)).unwrap_or_default();
        (watch.files, watch.at) = (all.len(), at);
        watch.changes = watch.changes.saturating_add(changes.len() as u64);
        *before = Some(all);
        for (path, change) in changes.iter().rev().take(KEPT).rev() {
            watch.last.push_back(Drift { path: path.clone(), change, at });
        }
        let old = watch.last.len().saturating_sub(KEPT);
        watch.last.drain(..old);
        drop(seen);
        for (path, change) in changes.iter().take(TOLD) {
            self.log(Level::Warn, "a file that is watched has changed", &[("path", &path.display()), ("change", change)]);
        }
        if let Some(more) = changes.len().checked_sub(TOLD).filter(|more| *more > 0) {
            self.log(Level::Warn, "more files that are watched have changed", &[("count", &more)]);
        }
        Ok(())
    }

    /// Nobody looks at files any more: the gateway stops.
    pub fn leave_files(&self) {
        self.found.files.is_over.store(true, Relaxed);
    }

    /// Where the files are that are watched, and what is known of them;
    /// nothing when none are.
    pub fn watched_files(&self) -> Option<(impl Iterator<Item = &Path>, Watch)> {
        let paths = &self.env.threats.watched;
        let watch = || self.found.files.seen.lock().unwrap_or_else(PoisonError::into_inner).1.clone();
        (!paths.is_empty()).then(|| (paths.iter().map(PathBuf::as_path), watch()))
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::scratch;
    use crate::usecase::object_tests::started_in;

    #[test]
    fn what_is_done_to_a_file_is_told_once() -> Result<()> {
        let (dir, files) = (scratch::Dir::new()?, scratch::Dir::new()?);
        let at = |name: &str| files.path().join(name);
        let control = started_in(&dir, |env| env.threats.watched = vec![files.path().to_owned()])?;
        let changes = || {
            control.look_at_files()?;
            let (_, watch) = control.watched_files().ok_or_else(|| beerus::Error::internal_msg("none are watched"))?;
            let last = watch.last.iter().map(|one| (one.path.clone(), one.change)).collect::<Vec<_>>();
            Ok::<_, beerus::Error>((watch.files, watch.changes, last))
        };
        fs::write(at("a"), "one")?;
        fs::write(at("b"), "two")?;
        assert_eq!(changes()?, (2, 0, vec![]), "what is there at first is right");
        fs::write(at("a"), "two")?;
        fs::remove_file(at("b"))?;
        fs::write(at("c"), "three")?;
        let all = vec![(at("a"), "modified"), (at("b"), "removed"), (at("c"), "added")];
        assert_eq!((changes()?, changes()?), ((2, 3, all.clone()), (2, 3, all)));
        (0..300).try_for_each(|n| fs::write(at(&format!("d{n}")), ""))?;
        let (files, changes, last) = changes()?;
        assert_eq!((files, changes, last.len()), (302, 303, KEPT));
        assert!(started_in(&scratch::Dir::new()?, |_| ())?.watched_files().is_none());
        Ok(())
    }

    #[test]
    fn a_file_that_can_no_longer_be_read_is_not_gone() {
        let of = |content: Content| BTreeMap::from([(PathBuf::from("a"), content)]);
        assert_eq!(drift(&of(Some([1; 32])), &of(None)), [(PathBuf::from("a"), "unreadable")]);
        assert_eq!(drift(&of(None), &of(Some([1; 32]))), [(PathBuf::from("a"), "modified")]);
        assert_eq!(drift(&of(None), &of(None)), []);
    }
}
