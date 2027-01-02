// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Writing down what was noted of requests, and letting go of it again.
//!
//! The cores hand over notes; one job at a time makes traces of them, in a
//! file for each hour. Another sees that they do not fill the disk, and puts
//! the hours that are over into the archive, if there is one.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, PoisonError};

use beerus::{Level, Result};

use super::control::Control;
use crate::data::host;
use crate::data::traces::{self, Line};
use crate::domain::audit::now;
use crate::domain::jot::Reader;
use crate::domain::trace::{HOUR, file, hour_of, node};
use crate::domain::traced::read;

const DAY: i64 = 24 * HOUR;
/// How long after an hour it is put into the archive: what began in it is
/// mostly over by then.
const SETTLED: i64 = 2 * 60 * 1_000_000;
/// How long an hour waits for the archive after its time is over.
const PATIENCE: i64 = DAY;
/// How long traces are kept, in days, where the settings do not say.
const USUAL_DAYS: i64 = 7;
/// How many buffers are kept to be used again.
const MOST_USED: usize = 64;
/// The most of a disk that has to stay free, in bytes.
const MOST_FREE: u64 = 1 << 30;

/// What the cores have noted.
#[derive(Debug, Default)]
struct Waiting {
    notes: Vec<Vec<u8>>,
    bytes: usize,
    used: Vec<Vec<u8>>,
}

/// How it went.
#[derive(Clone, Debug, Default)]
pub(super) struct Course {
    /// When an hour was archived last, 0 for never.
    pub archived_at: i64,
    /// What went wrong last, and when.
    pub trouble: (String, i64),
    /// When that was said in the log.
    told_at: i64,
}

/// The traces on their way to the disk.
#[derive(Debug, Default)]
pub(super) struct Tracing {
    waiting: Mutex<Waiting>,
    /// How many requests are in no file, since that was said.
    pub(super) lost: AtomicU64,
    course: Mutex<Course>,
    /// Those on their way to a collector.
    pub(super) spans: super::spans::Spans,
    /// Held by who looks through them: one at a time, for it takes memory.
    pub(super) looking: Arc<Mutex<()>>,
    /// Held by each who takes an archive away.
    pub(super) taken_away: Arc<()>,
}

/// Where the traces are, and for how long.
#[derive(Clone, Debug)]
pub(super) struct Keep {
    /// Those of the last days.
    pub dir: PathBuf,
    /// How many bytes they may take.
    pub most: u64,
    /// For how many days they are kept.
    pub days: i64,
    /// What this gateway is called.
    pub node: String,
    /// Whether hours are archived.
    pub is_archived: bool,
    /// Where.
    pub archive: PathBuf,
    /// For how many days.
    pub archive_days: i64,
    /// How many bytes that may take, of all nodes together.
    pub archive_most: u64,
}

impl Keep {
    /// Where the traces of the hour are that begins then, and where they are
    /// archived.
    pub fn paths(&self, hour: i64) -> (PathBuf, PathBuf) {
        let (name, dir) = file(hour, &self.node);
        (self.dir.join(&name), self.archive.join(dir).join(name))
    }

    /// The hours that are not only in the archive, from the oldest, and how
    /// many bytes each takes.
    pub fn hours(&self) -> Result<Vec<(i64, u64)>> {
        let found = traces::files(&self.dir, 0)?;
        let hour_of_mine = |(path, size): (PathBuf, u64)| {
            let (hour, node) = hour_of(path.file_name()?.to_str()?)?;
            (node == self.node).then_some((hour, size))
        };
        let mut hours: Vec<_> = found.into_iter().filter_map(hour_of_mine).collect();
        hours.sort_unstable();
        Ok(hours)
    }
}

/// How much is traced where nobody says: one in how many requests, how many
/// megabytes, and how many days and megabytes in the archive.
fn usual(tier: &str) -> (Option<u32>, u64, i64, u64) {
    match tier {
        "minimal" => (None, 256, 7, 256),
        "enterprise" => (Some(1), 20 << 10, 365, 20 << 10),
        _ => (Some(1), 2 << 10, 90, 2 << 10),
    }
}

/// How many bytes may wait to be written down.
fn room(tier: &str) -> usize {
    match tier {
        "minimal" => 4 << 20,
        "enterprise" => 64 << 20,
        _ => 16 << 20,
    }
}

impl Control {
    /// Of how many requests that went well one is traced, and with it every
    /// one that did not; none where none is.
    pub fn traces_one_in(&self) -> Option<u32> {
        self.env.traces.one_in.unwrap_or_else(|| usual(&self.tier()).0)
    }

    /// Takes what a core has noted, and gives it memory for more.
    pub fn hear_traces(&self, notes: Vec<u8>, count: u64) -> Vec<u8> {
        let most = room(&self.tier());
        let mut waiting = self.tracing.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        if waiting.bytes + notes.len() > most {
            self.tracing.lost.fetch_add(count, Relaxed);
            return notes;
        }
        waiting.bytes += notes.len();
        waiting.notes.push(notes);
        waiting.used.pop().unwrap_or_default()
    }

    /// Where the settings have the traces.
    pub(super) fn keep_traces(&self) -> Keep {
        let (env, log) = (&self.env.traces, self.config().log.clone().unwrap_or_default());
        let (_, most, days, archive_most) = usual(&self.tier());
        let set = |said: Option<usize>, stored: i32, usual: u64| {
            said.map(|n| n as u64).or_else(|| u64::try_from(stored).ok().filter(|n| *n > 0)).unwrap_or(usual)
        };
        let days_of = |n: u64| i64::try_from(n).unwrap_or(i64::MAX).min(100_000);
        Keep {
            dir: env.dir.clone().unwrap_or_else(|| self.env.data_dir.join("traces")),
            most: set(env.megabytes, 0, most) << 20,
            days: if log.access_log_retention_days > 0 { log.access_log_retention_days.into() } else { USUAL_DAYS },
            node: node(env.node.as_deref().unwrap_or(&host::name())),
            is_archived: env.is_archived.0.unwrap_or(log.trace_archive_enabled || self.archives_all()),
            archive: env.archive.clone().unwrap_or_else(|| self.env.data_dir.join("trace_archive")),
            archive_days: days_of(set(env.archive_keeps.0, log.trace_archive_retention_days, days.unsigned_abs())),
            archive_most: set(env.archive_keeps.1, log.trace_archive_max_size_mb, archive_most) << 20,
        }
    }

    /// How it went last.
    pub(super) fn traces_went(&self) -> Course {
        self.tracing.course.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Keeps what went wrong for the dashboard, and says it in the log, once
    /// a minute while it goes on.
    fn traces_failed(&self, what: &'static str, why: &str) {
        let at = now();
        let mut course = self.tracing.course.lock().unwrap_or_else(PoisonError::into_inner);
        course.trouble = (what.to_owned(), at);
        if at - course.told_at >= 60_000_000 {
            course.told_at = at;
            drop(course);
            self.log(Level::Error, what, &[("err", &why)]);
        }
    }

    /// Whether the disk has room for more. Others are on it too.
    fn has_room(&self, keep: &Keep) -> bool {
        let Some((size, free)) = host::room(&keep.dir) else { return true };
        free >= (size / 20).min(MOST_FREE)
    }

    /// Reads what was noted. Returns what is to be kept, by its hours; what
    /// somebody else gets waits for that now.
    fn sort_traces(&self, all: Vec<Vec<u8>>) -> BTreeMap<i64, Vec<Line>> {
        let (is_kept, is_sent, most) = (self.traces_one_in().is_some(), self.sends_spans(), room(&self.tier()) / 2);
        let mut hours = BTreeMap::<i64, Vec<Line>>::new();
        for notes in all {
            let mut reader = Reader(&notes);
            while let Some(trace) = read(&mut reader) {
                if is_sent {
                    self.tracing.spans.add(&trace, most);
                }
                let at = crate::domain::audit::read(&trace.timestamp).unwrap_or_default();
                if is_kept && let Ok(line) = gateon_proto::json::encode(&trace) {
                    hours.entry(at - at.rem_euclid(HOUR)).or_default().push((at, line));
                }
            }
            let mut waiting = self.tracing.waiting.lock().unwrap_or_else(PoisonError::into_inner);
            if waiting.used.len() < MOST_USED {
                waiting.used.push(notes);
            }
        }
        hours
    }

    /// Writes down what was noted.
    ///
    /// # Errors
    /// When the directory of the traces cannot be made.
    pub fn tend_traces(&self) -> Result<()> {
        let all = {
            let mut waiting = self.tracing.waiting.lock().unwrap_or_else(PoisonError::into_inner);
            waiting.bytes = 0;
            std::mem::take(&mut waiting.notes)
        };
        if all.is_empty() {
            return Ok(());
        }
        let hours = self.sort_traces(all);
        if hours.is_empty() {
            return Ok(());
        }
        let keep = self.keep_traces();
        std::fs::create_dir_all(&keep.dir)?;
        let has_room = self.has_room(&keep);
        if !has_room {
            self.traces_failed("the disk is nearly full, and no traces are written", "");
        }
        for (hour, mut lines) in hours {
            let (path, archived) = keep.paths(hour);
            // A file that holds the last of an hour alone would be taken for
            // all of it.
            let may_begin = !archived.exists();
            match if has_room { traces::add(&path, &mut lines, may_begin) } else { Ok(false) } {
                Ok(true) => continue,
                Ok(false) => {}
                Err(e) => self.traces_failed("traces could not be written", &e.to_string()),
            }
            self.tracing.lost.fetch_add(lines.len() as u64, Relaxed);
        }
        Ok(())
    }

    /// Archives the hours that are over, and lets go of what was kept long
    /// enough or takes too much room.
    ///
    /// # Errors
    /// When the directories cannot be read.
    pub fn tend_trace_files(&self) -> Result<()> {
        let lost = self.tracing.lost.swap(0, Relaxed);
        if lost > 0 {
            self.log(Level::Warn, "some requests are not among the traces: there was no room for them", &[("left_out", &lost)]);
        }
        let (keep, now) = (self.keep_traces(), now());
        let hours = keep.hours()?;
        let mut size: u64 = hours.iter().map(|(_, size)| size).sum();
        for (hour, bytes) in hours {
            let is_old = hour + HOUR <= now - keep.days * DAY;
            let is_due = is_old || size > keep.most;
            // The newest is written to, whatever it takes.
            let is_over = now >= hour + HOUR;
            let is_ready = is_over && (is_due || now - hour - HOUR >= SETTLED);
            let is_safe = !keep.is_archived || (is_ready && self.archive_hour(&keep, hour, is_due));
            let is_late = hour + HOUR + PATIENCE <= now - keep.days * DAY;
            if is_over && is_due && (is_safe || is_late || size > keep.most) {
                std::fs::remove_file(keep.paths(hour).0)?;
                size -= bytes;
            }
        }
        self.thin_archive(&keep, now)
    }

    /// Puts an hour into the archive, if it is not there. More may have come
    /// since it was: before the hour `is_due` to go, that is put there too.
    pub(super) fn archive_hour(&self, keep: &Keep, hour: i64, is_due: bool) -> bool {
        let (live, archived) = keep.paths(hour);
        let is_there = || {
            let Some(packed) = traces::packed(&archived)? else { return Ok(false) };
            Ok::<_, std::io::Error>(!is_due || packed.from == std::fs::metadata(&live)?.len())
        };
        let done = is_there()
            .and_then(|is_there| if is_there { Ok(false) } else { traces::pack(&live, &archived, now()).map(|()| true) });
        match done {
            Ok(is_new) => {
                if is_new {
                    self.tracing.course.lock().unwrap_or_else(PoisonError::into_inner).archived_at = now();
                }
                true
            }
            Err(e) => {
                self.traces_failed("an hour of traces could not be archived", &e.to_string());
                false
            }
        }
    }

    /// Every node does this for all of them: one that is gone leaves its
    /// hours behind.
    pub(super) fn thin_archive(&self, keep: &Keep, now: i64) -> Result<()> {
        let mut hours = self.archived_hours(keep)?;
        let mut size: u64 = hours.iter().map(|hour| hour.size).sum();
        hours.reverse();
        for hour in hours {
            if hour.at + HOUR <= now - keep.archive_days * DAY || size > keep.archive_most {
                // Another node may have been quicker.
                let _ = std::fs::remove_file(&hour.path);
                size -= hour.size;
            }
        }
        Ok(())
    }

    /// What is in the archive, from the newest.
    pub(super) fn archived_hours(&self, keep: &Keep) -> Result<Vec<Archived>> {
        let named = |(path, size): (PathBuf, u64)| {
            let name = path.file_name()?.to_str()?.to_owned();
            let (at, node) = hour_of(&name).map(|(at, node)| (at, node.to_owned()))?;
            Some(Archived { at, node, name, path, size })
        };
        // A node, a year, a month and a day.
        let mut found: Vec<_> = traces::files(&keep.archive, 4)?.into_iter().filter_map(named).collect();
        found.sort_by(|a, b| (b.at, &b.node).cmp(&(a.at, &a.node)));
        Ok(found)
    }
}

/// An hour in the archive.
#[derive(Clone, Debug)]
pub(super) struct Archived {
    /// When it began.
    pub at: i64,
    /// Whose it is.
    pub node: String,
    /// The name of its file.
    pub name: String,
    /// Where that is.
    pub path: PathBuf,
    /// How long it is.
    pub size: u64,
}
