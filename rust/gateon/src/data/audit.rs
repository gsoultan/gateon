// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The audit trail: who did what, each entry chained to the one before.

use beerus::{Code, Error, Result};
use stormbreaker::prelude::*;
use stormbreaker::sql;

use super::db::{Db, claim, failed, on};
use crate::domain::audit::{is_signed, sign, written};

/// The most one page lists.
const MOST_LISTED: u32 = 1_000;
/// How often an entry is written again when another gateway took its number.
const TRIES: usize = 16;
/// What the signature of a [`Floor`] begins with, which no entry's does.
const FLOOR: &str = "floor";

/// An entry.
#[derive(Model, Clone, Debug, Default, PartialEq)]
#[storm(table = "audit_trail")]
pub struct Line {
    /// Its place in the trail. Two gateways on one database cannot both take
    /// one, so the chain never forks.
    #[storm(primary_key)]
    pub seq: i64,
    /// Names it to the outside.
    #[storm(unique)]
    pub id: String,
    /// Who did it.
    pub user_id: String,
    /// What they did.
    pub action: String,
    /// To what.
    pub resource: String,
    /// And exactly.
    pub details: String,
    /// Microseconds since 1970, later than the entry before.
    #[storm(index)]
    pub at: i64,
    /// Where they were.
    pub ip_address: String,
    /// Over everything else here but `seq`; empty when signing is off.
    pub signature: String,
    /// The signature of the entry before.
    pub previous_hash: String,
}

impl Line {
    fn sealed<T>(&self, with: impl FnOnce(&[&str]) -> T) -> T {
        let at = self.at.to_string();
        with(&[&self.id, &self.user_id, &self.action, &self.resource, &self.details, &at, &self.ip_address, &self.previous_hash])
    }

    /// Whether it is as it was when it was signed.
    pub fn is_intact(&self, key: &str) -> bool {
        self.sealed(|fields| is_signed(key, fields, &self.signature))
    }

    /// When, as the API writes it.
    pub fn time(&self) -> String {
        written(self.at)
    }
}

/// The last entry that was let go when its time had come: the first one that
/// is left follows it.
#[derive(Model, Clone, Debug, Default, PartialEq)]
#[storm(table = "audit_floor")]
pub struct Floor {
    /// There is one.
    #[storm(primary_key)]
    pub id: i64,
    /// The entry's place.
    pub seq: i64,
    /// Its signature.
    pub signature: String,
    /// Over the two, so that nobody else can let entries go.
    pub mark: String,
}

impl Floor {
    /// Whether the gateway wrote it.
    pub fn is_intact(&self, key: &str) -> bool {
        is_signed(key, &[FLOOR, &self.seq.to_string(), &self.signature], &self.mark)
    }
}

/// Where a check of the chain begins.
#[derive(Clone, Copy, Debug)]
pub enum Start<'a> {
    /// At the first entry there is.
    First,
    /// At the first since then.
    At(i64),
    /// After the one of this id.
    After(&'a str),
}

/// What the first entry of some follows.
#[derive(Clone, Debug, PartialEq)]
pub enum Before {
    /// Nothing ever.
    Nothing,
    /// This entry's signature.
    Line(String),
    /// What was let go.
    Gone(Floor),
}

/// The trail in one database.
#[derive(Clone, Debug)]
pub struct Lines(Db);

/// The same query's rows as entries, which are then read by their places.
macro_rules! numbers {
    ($db:expr, $query:expr) => {
        $query.query_as::<(i64,), _>($db).map_err(failed)?.into_iter().map(|(n,)| n)
    };
}

impl Lines {
    /// The trail in `db`.
    pub fn new(db: Db) -> Self {
        Self(db)
    }

    /// Adds an entry after the newest, signed when there is a key. Its place,
    /// time and signature are filled in.
    ///
    /// # Errors
    /// When the database cannot be written.
    pub fn append(&self, line: &mut Line, key: Option<&str>) -> Result<()> {
        let now = line.at;
        on!(&self.0, db => {
            for _ in 0..TRIES {
                let tx = db.begin().map_err(failed)?;
                claim(&tx, Line::TABLE)?;
                let last = Line::query().order_by(Line::SEQ.desc()).first(&tx).map_err(failed)?;
                let last = match last {
                    Some(last) => (last.seq, last.signature, last.at),
                    None => Floor::query().first(&tx).map_err(failed)?.map_or((0, String::new(), 0), |f| (f.seq, f.signature, 0)),
                };
                line.seq = last.0 + 1;
                line.previous_hash = last.1;
                line.at = now.max(last.2 + 1);
                line.signature = key.map_or_else(String::new, |key| line.sealed(|fields| sign(key, fields)));
                match line.insert(&tx).and_then(|()| tx.commit()) {
                    Ok(()) => return Ok(()),
                    Err(stormbreaker::Error::Constraint(_)) => {}
                    Err(e) => return Err(failed(e)),
                }
            }
            Err(Error::new(Code::UNAVAILABLE, "other gateways kept writing to the audit trail"))
        })
    }

    /// The entries that contain `search`, newest first, and how many there
    /// are.
    ///
    /// # Errors
    /// When the database cannot be read.
    pub fn page(&self, page: u32, size: u32, search: &str) -> Result<(Vec<Line>, i64)> {
        let size = size.clamp(1, MOST_LISTED);
        let literal = search.trim().to_lowercase().replace('!', "!!").replace('%', "!%").replace('_', "!_");
        let like = format!("%{literal}%");
        let count = sql!(
            "SELECT COUNT(*) FROM audit_trail WHERE LOWER(action) LIKE {} ESCAPE '!' OR LOWER(resource) LIKE {} ESCAPE '!' \
             OR LOWER(user_id) LIKE {} ESCAPE '!' OR LOWER(details) LIKE {} ESCAPE '!'",
            like.clone(),
            like.clone(),
            like.clone(),
            like.clone()
        );
        let found = sql!(
            "SELECT seq FROM audit_trail WHERE LOWER(action) LIKE {} ESCAPE '!' OR LOWER(resource) LIKE {} ESCAPE '!' \
             OR LOWER(user_id) LIKE {} ESCAPE '!' OR LOWER(details) LIKE {} ESCAPE '!' \
             ORDER BY seq DESC LIMIT {} OFFSET {}",
            like.clone(),
            like.clone(),
            like.clone(),
            like,
            i64::from(size),
            i64::from(page) * i64::from(size)
        );
        on!(&self.0, db => {
            let total = numbers!(db, count).next().unwrap_or(0);
            let places: Vec<i64> = numbers!(db, found).collect();
            let lines = Line::query().filter(Line::SEQ.is_in(places)).order_by(Line::SEQ.desc()).all(db).map_err(failed)?;
            Ok((lines, total))
        })
    }

    /// At most `most` entries from `start` to `until`, oldest first, and what
    /// the first of them follows. `None` when `start` names no entry.
    ///
    /// # Errors
    /// When the database cannot be read.
    pub fn stretch(&self, start: Start<'_>, until: Option<i64>, most: u32) -> Result<Option<(Before, Vec<Line>)>> {
        on!(&self.0, db => {
            let mut lines = Line::query().filter(Line::AT.le(until.unwrap_or(i64::MAX)));
            lines = match start {
                Start::First => lines,
                Start::At(at) => lines.filter(Line::AT.ge(at)),
                Start::After(id) => match Line::query().filter(Line::ID.eq(id)).first(db).map_err(failed)? {
                    Some(line) => lines.filter(Line::SEQ.gt(line.seq)),
                    None => return Ok(None),
                },
            };
            let lines = lines.order_by(Line::SEQ.asc()).limit(u64::from(most)).all(db).map_err(failed)?;
            let first = lines.first().map_or(i64::MAX, |l| l.seq);
            let before = Line::query().filter(Line::SEQ.lt(first)).order_by(Line::SEQ.desc()).first(db).map_err(failed)?;
            let before = match before {
                Some(line) => Before::Line(line.signature),
                None => Floor::query().first(db).map_err(failed)?.map_or(Before::Nothing, Before::Gone),
            };
            Ok(Some((before, lines)))
        })
    }

    /// Whether the entry at `seq` is there, or was let go in its time.
    ///
    /// # Errors
    /// When the database cannot be read.
    pub fn accounts_for(&self, seq: i64, id: &str, key: &str) -> Result<bool> {
        on!(&self.0, db => {
            let is_there = Line::query().filter(Line::SEQ.eq(seq).and(Line::ID.eq(id))).exists(db).map_err(failed)?;
            let floor = Floor::query().first(db).map_err(failed)?;
            Ok(is_there || floor.is_some_and(|f| f.seq >= seq && f.is_intact(key)))
        })
    }

    /// The newest entry.
    ///
    /// # Errors
    /// When the database cannot be read.
    pub fn newest(&self) -> Result<Option<Line>> {
        on!(&self.0, db => Line::query().order_by(Line::SEQ.desc()).first(db)).map_err(failed)
    }

    /// Lets go of the oldest entries from before `cutoff`, at most `most`,
    /// once `keep` has put them elsewhere. Returns how many.
    ///
    /// # Errors
    /// Those of `keep` and of the database, and then none is gone.
    pub fn retire(&self, cutoff: i64, most: u32, key: &str, keep: impl Fn(&[Line]) -> Result<()>) -> Result<usize> {
        on!(&self.0, db => {
            let old = Line::query().filter(Line::AT.lt(cutoff)).order_by(Line::SEQ.asc()).limit(u64::from(most));
            let old = old.all(db).map_err(failed)?;
            let Some(last) = old.last() else { return Ok(0) };
            keep(&old)?;
            let mark = sign(key, &[FLOOR, &last.seq.to_string(), &last.signature]);
            let tx = db.begin().map_err(failed)?;
            Floor::query().filter(Floor::SEQ.lt(last.seq)).delete(&tx).map_err(failed)?;
            // Another gateway that got further has its own, and this stops
            // here.
            Floor { id: 1, seq: last.seq, signature: last.signature.clone(), mark }.insert(&tx).map_err(failed)?;
            Line::query().filter(Line::SEQ.le(last.seq)).delete(&tx).map_err(failed)?;
            tx.commit().map_err(failed)?;
            Ok(old.len())
        })
    }
}
