// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Writing down who did what, and showing that nobody changed it since.

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use beerus::{Code, Error, Level, Result};
use gateon_proto::v1;
use kinetio_http::json::{self, FromJson, ToJson};

use super::control::Control;
use super::copies::{Copies, Kind};
use crate::data::{Archive, Before, Db, Filed, Line, Lines, Place, Start};
use crate::domain::audit::{now, read, storable, written};
use crate::domain::budget::Budget;
use crate::domain::{fail, secret};

/// The entries one call checks when it does not say, and at the most.
const CHECKED: u32 = 1_000;
const MOST_CHECKED: u32 = 5_000;
/// The entries that are let go at once, and how often in one go.
const RETIRED: u32 = 5_000;
const ROUNDS: usize = 200;
const DAY: i64 = 86_400 * 1_000_000;
/// The newest entries, for those who watch.
const WATCHED: usize = 1_000;
/// Refused sign-ins written down in a minute. Anybody can cause one, so the
/// rest are only counted.
const REFUSALS: u32 = 300;
/// How often a database that is down is tried again.
const AGAIN: Duration = Duration::from_secs(5);

/// What somebody did.
#[derive(Clone, Debug)]
pub struct Note {
    /// Their name, or the one they gave.
    pub who: String,
    /// Where they were.
    pub ip: IpAddr,
    /// What they did, such as `update`.
    pub action: &'static str,
    /// To what kind of thing.
    pub resource: &'static str,
    /// To which, and how.
    pub details: String,
}

/// An entry as it is listed, watched and archived.
#[derive(Clone, Debug, ToJson, FromJson)]
pub struct Entry {
    id: String,
    #[json(rename = "userId")]
    user_id: String,
    action: String,
    resource: String,
    details: String,
    timestamp: String,
    #[json(rename = "ipAddress")]
    ip_address: String,
    signature: String,
    #[json(rename = "previousHash")]
    previous_hash: String,
}

impl Entry {
    /// When it was made.
    pub fn timestamp(&self) -> &str {
        &self.timestamp
    }
}

impl From<&Line> for Entry {
    fn from(line: &Line) -> Self {
        let line = line.clone();
        Self {
            timestamp: line.time(),
            id: line.id,
            user_id: line.user_id,
            action: line.action,
            resource: line.resource,
            details: line.details,
            ip_address: line.ip_address,
            signature: line.signature,
            previous_hash: line.previous_hash,
        }
    }
}

impl From<Entry> for v1::AuditLog {
    fn from(entry: Entry) -> Self {
        Self {
            id: entry.id,
            user_id: entry.user_id,
            action: entry.action,
            resource: entry.resource,
            details: entry.details,
            timestamp: entry.timestamp,
            ip_address: entry.ip_address,
            signature: entry.signature,
        }
    }
}

/// What the gateway remembers of its trail while it runs.
#[derive(Debug)]
pub struct Trail {
    /// The trail's own database, when it has one.
    apart: Mutex<Apart>,
    /// The newest entry this gateway has seen, which must still be there. A
    /// chain that was cut off at its end is whole in itself.
    newest: Mutex<Option<Line>>,
    /// The newest entries with their numbers, which count up from 1.
    watched: Mutex<(u64, VecDeque<Arc<Entry>>)>,
    refusals: Budget,
    unlisted: AtomicU64,
    /// The copy on another host.
    copies: Option<Copies>,
}

#[derive(Debug, Default)]
struct Apart {
    at: Option<Place>,
    lines: Option<Lines>,
    tried: Option<Instant>,
}

impl Default for Trail {
    fn default() -> Self {
        Self {
            apart: Mutex::default(),
            newest: Mutex::default(),
            watched: Mutex::default(),
            refusals: Budget::new(REFUSALS),
            unlisted: AtomicU64::new(0),
            copies: None,
        }
    }
}

impl Trail {
    /// Has entries sent to another host too.
    pub(super) fn copy_to(&mut self, copies: Option<Copies>) {
        self.copies = copies;
    }

    /// The copy on another host, when there is one.
    pub(super) fn copies(&self) -> Option<&Copies> {
        self.copies.as_ref()
    }

    fn show(&self, entry: Arc<Entry>) {
        let mut watched = self.watched.lock().unwrap_or_else(PoisonError::into_inner);
        watched.0 += 1;
        watched.1.push_back(entry);
        if watched.1.len() > WATCHED {
            watched.1.pop_front();
        }
    }

    /// The entries after number `seen`, and the number of the last of them.
    /// Who falls behind by more than are kept misses some.
    pub fn since(&self, seen: u64) -> (Vec<Arc<Entry>>, u64) {
        let watched = self.watched.lock().unwrap_or_else(PoisonError::into_inner);
        let new = usize::try_from(watched.0.saturating_sub(seen)).unwrap_or(usize::MAX).min(watched.1.len());
        (watched.1.iter().skip(watched.1.len() - new).cloned().collect(), watched.0)
    }

    /// The number of the newest entry.
    pub fn latest(&self) -> u64 {
        self.watched.lock().unwrap_or_else(PoisonError::into_inner).0
    }
}

/// The key entries are signed with, unless they are not.
fn key(audit: Option<&v1::AuditConfig>) -> Option<&str> {
    audit.filter(|a| a.sign_entries && !a.signature_key.is_empty()).map(|a| a.signature_key.as_str())
}

/// The shorter of the two times entries are kept for that are set, in days.
fn days_kept(config: &v1::GlobalConfig) -> Option<i64> {
    let audit = config.audit.as_ref().map_or(0, |a| a.retention_days);
    let log = config.log.as_ref().map_or(0, |l| l.audit_log_retention_days);
    [audit, log].into_iter().filter(|days| *days > 0).min().map(i64::from)
}

impl Control {
    /// What watches the trail.
    pub fn trail(&self) -> &Trail {
        &self.trail
    }

    fn archive(&self) -> Archive {
        Archive::new(self.env.data_dir.join("audit").join("archives"))
    }

    fn lines(&self, config: &v1::GlobalConfig) -> Result<Lines> {
        let place = Place::of_trail(config.audit.as_ref(), config.auth.as_ref(), &self.env.data_dir)?;
        let mut apart = self.trail.apart.lock().unwrap_or_else(PoisonError::into_inner);
        if apart.at != place {
            *apart = Apart { at: place.clone(), ..Apart::default() };
            *self.trail.newest.lock().unwrap_or_else(PoisonError::into_inner) = None;
        }
        let Some(place) = place else {
            drop(apart);
            return self.database().map(Lines::new);
        };
        if apart.lines.is_none() {
            if apart.tried.is_some_and(|at| at.elapsed() < AGAIN) {
                return Err(Error::new(
                    Code::UNAVAILABLE,
                    "the audit trail's database cannot be used; the gateway's log says why",
                ));
            }
            apart.tried = Some(Instant::now());
            apart.lines = Some(Lines::new(Db::open_trail(&place, self)?));
        }
        apart.lines.clone().ok_or_else(|| Error::internal_msg("the audit trail was opened and is not there"))
    }

    /// Whether entries could be written under `config`.
    ///
    /// # Errors
    /// Why not.
    pub(super) fn try_trail(&self, config: &v1::GlobalConfig) -> Result<()> {
        match Place::of_trail(config.audit.as_ref(), config.auth.as_ref(), &self.env.data_dir)? {
            Some(place) => {
                let opened = Db::open_trail(&place, self).map(drop);
                opened.map_err(|e| fail::invalid(format!("audit: the database {place} cannot be used: {}", e.message)))
            }
            None => Ok(()),
        }
    }

    /// Writes down what somebody did. That it was done stands, whether or not
    /// it could be written down: the log says so when it could not.
    pub fn note(&self, note: Note) {
        let config = self.config();
        self.alarm(&config, &note);
        self.note_under(&config, note);
    }

    /// The same, and who should know at once is told by whoever calls this.
    pub(super) fn note_under(&self, config: &v1::GlobalConfig, note: Note) {
        self.note_of(Kind::Deed, config, note);
    }

    fn note_of(&self, kind: Kind, config: &v1::GlobalConfig, note: Note) {
        if config.audit.as_ref().is_some_and(|a| !a.enabled) && self.trail.copies().is_none() {
            return;
        }
        let (action, resource) = (note.action, note.resource);
        if let Err(e) = self.write(kind, config, note) {
            let about: [(&str, &dyn std::fmt::Display); 3] = [("action", &action), ("resource", &resource), ("err", &e)];
            self.log(Level::Error, "an entry is missing from the audit trail", &about);
        }
    }

    fn write(&self, kind: Kind, config: &v1::GlobalConfig, note: Note) -> Result<()> {
        let mut line = Line {
            id: secret::identifier()?,
            user_id: storable(&note.who),
            action: note.action.to_owned(),
            resource: note.resource.to_owned(),
            details: storable(&note.details),
            at: now(),
            ip_address: note.ip.to_string(),
            ..Line::default()
        };
        let is_kept = config.audit.as_ref().is_none_or(|a| a.enabled);
        let kept = if is_kept { self.chain(config, &mut line) } else { Ok(()) };
        let entry: Arc<Entry> = Arc::new((&line).into());
        // Whether the trail is on is asked of the dashboard, and whether
        // there is a copy is not.
        if let Some(copies) = self.trail.copies() {
            copies.add(entry.clone(), kind);
        }
        kept?;
        if is_kept {
            self.trail.show(entry);
        }
        Ok(())
    }

    fn chain(&self, config: &v1::GlobalConfig, line: &mut Line) -> Result<()> {
        self.lines(config)?.append(line, key(config.audit.as_ref()))?;
        let mut newest = self.trail.newest.lock().unwrap_or_else(PoisonError::into_inner);
        if newest.as_ref().is_none_or(|n| n.seq < line.seq) {
            *newest = Some(line.clone());
        }
        Ok(())
    }

    /// Writes down a sign-in that was refused.
    pub fn note_refusal(&self, mut note: Note) {
        if self.trail.refusals.take(IpAddr::V4(Ipv4Addr::UNSPECIFIED), Instant::now()).is_err() {
            self.trail.unlisted.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let unlisted = self.trail.unlisted.swap(0, Ordering::Relaxed);
        if unlisted > 0 {
            note.details = format!("{} ({unlisted} more refused sign-ins before this one are not listed)", note.details);
        }
        self.note_of(Kind::Refusal, &self.config(), note);
    }

    /// Entries that contain `search`, newest first, and how many there are.
    ///
    /// # Errors
    /// When the database cannot be read.
    pub fn entries(&self, page: i32, size: i32, search: &str) -> Result<(Vec<Entry>, i32)> {
        let (page, size) = (u32::try_from(page).unwrap_or(0), u32::try_from(size).unwrap_or(0));
        let (lines, total) = self.lines(&self.config())?.page(page, size, search)?;
        Ok((lines.iter().map(Entry::from).collect(), i32::try_from(total).unwrap_or(i32::MAX)))
    }

    /// Checks some of the chain, oldest first.
    ///
    /// # Errors
    /// [`fail::UNSIGNED`] when entries are not signed, [`Code::INVALID`] for
    /// a beginning or an end that is none.
    pub fn check_trail(&self, asked: &v1::VerifyAuditChainRequest) -> Result<v1::VerifyAuditChainResponse> {
        let config = self.config();
        let key = key(config.audit.as_ref()).ok_or_else(fail::unsigned)?;
        let bound = |name: &str, text: &str| match text {
            "" => Ok(None),
            text => read(text).map(Some).ok_or_else(|| fail::invalid(format!("{name} must be an RFC 3339 time"))),
        };
        let (from, until) = (bound("from", &asked.from)?, bound("to", &asked.to)?);
        let start = match from {
            _ if !asked.after_id.is_empty() => Start::After(&asked.after_id),
            Some(at) => Start::At(at),
            None => Start::First,
        };
        let most = u32::try_from(asked.limit).ok().filter(|n| *n > 0).unwrap_or(CHECKED).min(MOST_CHECKED);
        let lines = self.lines(&config)?;
        let found = lines.stretch(start, until, most + 1)?;
        let (before, mut entries) =
            found.ok_or_else(|| fail::invalid("after_id names no audit entry; start again from a time"))?;
        let has_more = entries.len() > most as usize;
        entries.truncate(most as usize);
        let mut answer = judge(&before, &entries, has_more, key);
        if answer.complete && until.is_none() {
            self.check_end(&lines, key, &mut answer)?;
        }
        Ok(answer)
    }

    /// Writes down that a check found the trail changed.
    pub fn note_check(&self, answer: &v1::VerifyAuditChainResponse, note: Note) {
        let details = match &answer.first_break {
            Some(found) => format!("The chain breaks at entry {}: {}", found.id, found.reason),
            None if answer.tail_missing => {
                format!("The newest entries were removed: the one of {} is gone", answer.tail_anchor_timestamp)
            }
            None => return,
        };
        self.note(Note { details, ..note });
    }

    /// Looks for the newest entry there has been since the gateway started.
    fn check_end(&self, lines: &Lines, key: &str, answer: &mut v1::VerifyAuditChainResponse) -> Result<()> {
        let held = self.trail.newest.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let Some(newest) = held.map_or_else(|| lines.newest(), |line| Ok(Some(line)))? else { return Ok(()) };
        answer.tail_anchor_timestamp = newest.time();
        if !lines.accounts_for(newest.seq, &newest.id, key)? {
            (answer.tail_missing, answer.intact) = (true, false);
        }
        Ok(())
    }

    /// The files of entries whose time was over.
    ///
    /// # Errors
    /// When they cannot be read.
    pub fn archives(&self) -> Result<Vec<v1::AuditArchive>> {
        let told = |file: Filed| v1::AuditArchive {
            filename: file.name,
            size: i64::try_from(file.size).unwrap_or(i64::MAX),
            created_at: written(file.at),
        };
        Ok(self.archive().list()?.into_iter().map(told).collect())
    }

    /// The entries in one file, as JSON.
    ///
    /// # Errors
    /// [`Code::NOT_FOUND`], or when it is damaged.
    pub fn archived(&self, name: &str) -> Result<Vec<u8>> {
        self.archive().read(name)
    }

    /// The entries in one file.
    ///
    /// # Errors
    /// As [`Control::archived`].
    pub fn archived_entries(&self, name: &str) -> Result<Vec<v1::AuditLog>> {
        let entries: Vec<Entry> = json::from_slice(&self.archived(name)?).map_err(Error::internal)?;
        Ok(entries.into_iter().map(Into::into).collect())
    }

    /// Remembers the newest entry there is, and lets go of those whose time
    /// is over. Called when the gateway starts, and every so often.
    ///
    /// # Errors
    /// When an entry could not be archived, and then it is still there.
    pub fn tend_trail(&self) -> Result<usize> {
        let config = self.config();
        let lines = self.lines(&config)?;
        {
            let mut newest = self.trail.newest.lock().unwrap_or_else(PoisonError::into_inner);
            if newest.is_none() {
                *newest = lines.newest()?;
            }
        }
        let Some(days) = days_kept(&config) else { return Ok(0) };
        let is_archived = config.audit.as_ref().is_some_and(|a| a.archive_on_retention) || self.archives_all();
        let archive = self.archive();
        let keep = |old: &[Line]| if is_archived { put_away(&archive, old) } else { Ok(()) };
        let cutoff = now() - days * DAY;
        let mut gone = 0;
        for _ in 0..ROUNDS {
            let round = lines.retire(cutoff, RETIRED, key(config.audit.as_ref()).unwrap_or_default(), keep)?;
            gone += round;
            if round < RETIRED as usize {
                break;
            }
        }
        Ok(gone)
    }
}

fn put_away(archive: &Archive, old: &[Line]) -> Result<()> {
    let day = |line: Option<&Line>| line.map(Line::time).unwrap_or_default().chars().take(10).collect::<String>();
    let entries: Vec<Entry> = old.iter().map(Entry::from).collect();
    archive.write(&format!("audit_archive_{}_to_{}", day(old.first()), day(old.last())), &json::to_vec(&entries)).map(drop)
}

/// Follows the chain through `entries`.
pub(super) fn judge(before: &Before, entries: &[Line], has_more: bool, key: &str) -> v1::VerifyAuditChainResponse {
    let mut answer = v1::VerifyAuditChainResponse { intact: true, ..v1::VerifyAuditChainResponse::default() };
    let (mut previous, is_known) = match before {
        Before::Nothing => ("", true),
        Before::Line(signature) => (signature.as_str(), true),
        Before::Gone(floor) => (floor.signature.as_str(), floor.is_intact(key)),
    };
    for line in entries {
        let reason = if line.signature.is_empty() {
            "the entry is not signed"
        } else if line.previous_hash != previous || !is_known && answer.checked == 0 {
            "the entry does not follow the one before it: one was added, removed or moved"
        } else if !line.is_intact(key) {
            "the entry is not what was signed: it was changed, or signed under another key"
        } else {
            answer.checked += 1;
            answer.last_timestamp = line.time();
            previous = &line.signature;
            continue;
        };
        answer.intact = false;
        answer.first_break = Some(v1::AuditChainBreak { id: line.id.clone(), timestamp: line.time(), reason: reason.into() });
        return answer;
    }
    answer.complete = !has_more;
    if has_more {
        answer.next_after_id = entries.last().map(|l| l.id.clone()).unwrap_or_default();
    }
    answer
}
