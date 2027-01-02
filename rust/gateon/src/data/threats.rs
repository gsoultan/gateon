// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What was found out about the requests, a row for each finding.

use beerus::Result;
use stormbreaker::prelude::*;
use stormbreaker::sql;

use super::db::{Db, failed, on};
use crate::domain::threat::BLOCKED;

/// The most one page lists.
const MOST_LISTED: u32 = 1_000;
/// Microseconds in an hour.
const HOUR: i64 = 3_600_000_000;
/// How many of those who did most are told.
const TOP: i64 = 10;

/// A finding, which may stand for many requests like the first.
#[derive(Model, Clone, Debug, Default, PartialEq)]
#[storm(table = "threats")]
pub struct Threat {
    /// Names it to the outside.
    #[storm(primary_key)]
    pub id: String,
    /// When the first was, in microseconds since 1970.
    #[storm(index)]
    pub at: i64,
    /// When the last was.
    pub last_at: i64,
    /// How many there were.
    pub hits: i64,
    /// What kind it is.
    pub kind: String,
    /// The family of that.
    pub category: String,
    /// How bad it is, in a word.
    pub severity: String,
    /// The same as a number.
    pub score: f64,
    /// What it is.
    pub details: String,
    /// What to do about it.
    pub advice: String,
    /// The rules that matched, as an array in JSON.
    pub rules: String,
    /// What they would have to leave alone, as JSON; nothing when that cannot
    /// be told.
    pub place: String,
    /// What was done.
    pub outcome: String,
    /// The client's address; empty when it is nobody's doing.
    pub client: String,
    /// The block that would be for that: see [`super::Block::source`].
    pub who: String,
    /// The block that would be for its build on its network.
    pub build: String,
    /// What its requests look like.
    pub print: String,
    /// The route.
    pub route: String,
    /// The request's method.
    pub method: String,
    /// What was asked for.
    pub uri: String,
    /// What the client says to be.
    pub agent: String,
    /// The request's headers.
    pub headers: String,
    /// How good the client was.
    pub reputation: f64,
    /// Where it is: two letters, or nothing.
    pub country: String,
    /// The same as a place on a map.
    pub latitude: f64,
    /// The same as a place on a map.
    pub longitude: f64,
}

/// Which findings are asked for.
#[derive(Clone, Debug, Default)]
pub struct Asked {
    /// What is in them.
    pub search: String,
    /// Their family, or every one.
    pub category: String,
    /// Only those that nothing was done about.
    pub is_open: bool,
    /// Now, in Unix seconds.
    pub now: i64,
    /// How many of them are passed over.
    pub skip: u32,
    /// How many are listed.
    pub size: u32,
}

/// A name and how often it was.
pub type Counted = (String, i64);

/// How many findings there are, and of what.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Totals {
    /// All.
    pub all: i64,
    /// Those since a time that were only written down, and those something
    /// was done about.
    pub since: (i64, i64),
    /// How bad those are together: the sum of their scores.
    pub score: f64,
    /// The clients with the most.
    pub clients: Vec<Counted>,
    /// The kinds with the most.
    pub kinds: Vec<Counted>,
    /// The countries with the most.
    pub countries: Vec<Counted>,
    /// How many there were in each hour since then: its start in Unix
    /// seconds.
    pub hours: Vec<(i64, i64)>,
}

/// The table.
#[derive(Clone, Debug)]
pub struct Threats(Db);

/// A question with all that is asked, and `more` after it.
macro_rules! asked {
    ($text:literal, $of:expr $(, $more:expr)*) => {{
        let Asked { search, category, is_open, now, .. } = $of;
        let literal = search.trim().to_lowercase().replace('!', "!!").replace('%', "!%").replace('_', "!_");
        let (like, category) = (format!("%{literal}%"), category.trim().to_lowercase());
        sql!(
            $text, category.clone(), category, like.clone(), like.clone(), like.clone(), like.clone(), like.clone(),
            like.clone(), like, i64::from(*is_open), *now $(, $more)*
        )
    }};
}

impl Threats {
    /// The findings in `db`.
    pub fn new(db: Db) -> Self {
        Self(db)
    }

    /// Adds `new` and says of others how many there are by now: their id, the
    /// number, and when the last was. All or nothing.
    ///
    /// # Errors
    /// When the database cannot be written.
    pub fn add(&self, new: &mut [Threat], more: &[(String, i64, i64)]) -> Result<()> {
        on!(&self.0, db => {
            let tx = db.begin().map_err(failed)?;
            if !new.is_empty() {
                Threat::insert_many(new, &tx).map_err(failed)?;
            }
            for (id, hits, last) in more {
                let more = sql!("UPDATE threats SET hits = {}, last_at = {} WHERE id = {}", *hits, *last, id.clone());
                more.execute(&tx).map_err(failed)?;
            }
            tx.commit().map_err(failed)
        })
    }

    /// The findings that are asked for, newest first, and how many there are.
    ///
    /// # Errors
    /// When the database cannot be read.
    pub fn page(&self, asked: &Asked) -> Result<(Vec<Threat>, i64)> {
        let (size, skip) = (i64::from(asked.size.clamp(1, MOST_LISTED)), i64::from(asked.skip));
        let count = asked!(
            "SELECT COUNT(*) FROM threats WHERE ({} = '' OR LOWER(category) = {}) AND (LOWER(client) LIKE {} ESCAPE '!' \
             OR LOWER(print) LIKE {} ESCAPE '!' OR LOWER(details) LIKE {} ESCAPE '!' OR LOWER(kind) LIKE {} ESCAPE '!' \
             OR LOWER(category) LIKE {} ESCAPE '!' OR LOWER(route) LIKE {} ESCAPE '!' OR LOWER(uri) LIKE {} ESCAPE '!') \
             AND ({} = 0 OR (outcome = 'detected' AND NOT EXISTS (SELECT 1 FROM blocks WHERE blocks.ends_at > {} \
             AND blocks.source IN (threats.who, threats.build))))",
            asked
        );
        let found = asked!(
            "SELECT id FROM threats WHERE ({} = '' OR LOWER(category) = {}) AND (LOWER(client) LIKE {} ESCAPE '!' \
             OR LOWER(print) LIKE {} ESCAPE '!' OR LOWER(details) LIKE {} ESCAPE '!' OR LOWER(kind) LIKE {} ESCAPE '!' \
             OR LOWER(category) LIKE {} ESCAPE '!' OR LOWER(route) LIKE {} ESCAPE '!' OR LOWER(uri) LIKE {} ESCAPE '!') \
             AND ({} = 0 OR (outcome = 'detected' AND NOT EXISTS (SELECT 1 FROM blocks WHERE blocks.ends_at > {} \
             AND blocks.source IN (threats.who, threats.build)))) \
             ORDER BY at DESC, id LIMIT {} OFFSET {}",
            asked,
            size,
            skip
        );
        on!(&self.0, db => {
            let total = count.query_as::<(i64,), _>(db).map_err(failed)?.first().map_or(0, |(n,)| *n);
            let ids: Vec<String> = found.query_as::<(String,), _>(db).map_err(failed)?.into_iter().map(|(id,)| id).collect();
            let found = Threat::query().filter(Threat::ID.is_in(ids));
            let found = found.order_by(Threat::AT.desc()).order_by(Threat::ID.asc()).all(db).map_err(failed)?;
            Ok((found, total))
        })
    }

    /// The finding of this name.
    ///
    /// # Errors
    /// When the database cannot be read.
    pub fn one(&self, id: &str) -> Result<Option<Threat>> {
        on!(&self.0, db => Threat::query().filter(Threat::ID.eq(id)).first(db)).map_err(failed)
    }

    /// The numbers of all, and of those since `from`.
    ///
    /// # Errors
    /// When the database cannot be read.
    pub fn totals(&self, from: i64) -> Result<Totals> {
        let clients = sql!(
            "SELECT client, CAST(SUM(hits) AS BIGINT) FROM threats WHERE client <> '' GROUP BY client ORDER BY 2 DESC, 1 LIMIT {}",
            TOP
        );
        let kinds = sql!("SELECT kind, CAST(SUM(hits) AS BIGINT) FROM threats GROUP BY kind ORDER BY 2 DESC, 1 LIMIT {}", TOP);
        let countries = sql!(
            "SELECT country, CAST(SUM(hits) AS BIGINT) FROM threats WHERE country <> '' GROUP BY country \
             ORDER BY 2 DESC, 1 LIMIT {}",
            TOP
        );
        let all = sql!("SELECT CAST(COALESCE(SUM(hits), 0) AS BIGINT) FROM threats WHERE 1 = {}", 1_i64);
        let since = sql!(
            "SELECT at / {} AS hour, CASE WHEN outcome = {} THEN 1 ELSE 0 END AS is_done, CAST(SUM(hits) AS BIGINT), \
             CAST(SUM(score * hits) AS DOUBLE PRECISION) FROM threats WHERE at >= {} GROUP BY 1, 2 ORDER BY 1",
            HOUR,
            BLOCKED,
            from
        );
        on!(&self.0, db => {
            let mut totals = Totals {
                all: all.query_as::<(i64,), _>(db).map_err(failed)?.first().map_or(0, |(n,)| *n),
                clients: clients.query_as::<Counted, _>(db).map_err(failed)?,
                kinds: kinds.query_as::<Counted, _>(db).map_err(failed)?,
                countries: countries.query_as::<Counted, _>(db).map_err(failed)?,
                ..Totals::default()
            };
            for (hour, is_done, hits, score) in since.query_as::<(i64, i64, i64, f64), _>(db).map_err(failed)? {
                if is_done == 1 { totals.since.1 += hits } else { totals.since.0 += hits }
                totals.score += score;
                let start = hour * 3_600;
                match totals.hours.last_mut() {
                    Some((at, count)) if *at == start => *count += hits,
                    _ => totals.hours.push((start, hits)),
                }
            }
            Ok(totals)
        })
    }

    /// The oldest findings that [`Self::retire`] would let go, at most `size`.
    ///
    /// # Errors
    /// When the database cannot be read.
    pub fn expired(&self, cutoff: i64, most: u32, size: u32) -> Result<Vec<Threat>> {
        on!(&self.0, db => {
            let over = Threat::query().order_by(Threat::AT.desc()).offset(u64::from(most)).limit(1).all(db).map_err(failed)?;
            let over = over.first().map_or(i64::MIN, |last| last.at.saturating_add(1));
            let old = Threat::query().filter(Threat::AT.lt(cutoff.max(over)));
            old.order_by(Threat::AT.asc()).order_by(Threat::ID.asc()).limit(u64::from(size)).all(db).map_err(failed)
        })
    }

    /// Lets go of these and of no others.
    ///
    /// # Errors
    /// When the database cannot be written.
    pub fn forget(&self, these: &[Threat]) -> Result<()> {
        let ids: Vec<String> = these.iter().map(|one| one.id.clone()).collect();
        on!(&self.0, db => Threat::query().filter(Threat::ID.is_in(ids)).delete(db).map_err(failed).map(drop))
    }

    /// Lets go of the findings from before `cutoff`, and of the oldest when
    /// there are more than `most`. Returns how many.
    ///
    /// # Errors
    /// When the database cannot be written.
    pub fn retire(&self, cutoff: i64, most: u32) -> Result<u64> {
        on!(&self.0, db => {
            let over = Threat::query().order_by(Threat::AT.desc()).offset(u64::from(most)).limit(1).all(db).map_err(failed)?;
            let over = over.first().map_or(i64::MIN, |last| last.at.saturating_add(1));
            Threat::query().filter(Threat::AT.lt(cutoff.max(over))).delete(db).map_err(failed)
        })
    }
}
