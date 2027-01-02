// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! How much traffic there was: by host and hour, and by path and day.
//!
//! Several gateways may be on one database, so what each has counted is added
//! to what is there. Clients make up hosts and paths, so there is an end to
//! how many are kept; the rest is in the row without a name.

use beerus::Result;
use stormbreaker::dialect::Dialect;
use stormbreaker::prelude::*;
use stormbreaker::{Executor, sql};

use super::db::{Db, claim, failed, on};
use crate::domain::ranked::Sums;

/// The rows of hosts, each for an hour.
pub const HOSTS: i64 = 0;
/// The rows of paths, each for a day.
pub const PATHS: i64 = 1;

/// How many are kept for an hour or a day.
const MOST: i64 = 2_048;

/// What came for a host in an hour, or for a path in a day.
#[derive(Model, Clone, Debug, Default, PartialEq)]
#[storm(table = "traffic")]
pub struct Share {
    /// Of what it is: [`HOSTS`] or [`PATHS`].
    #[storm(primary_key)]
    pub kind: i64,
    /// When the hour or the day began, in Unix seconds.
    #[storm(primary_key)]
    pub since: i64,
    /// The host; empty for all others.
    #[storm(primary_key)]
    pub host: String,
    /// The path; empty for all others, and where it is not about paths.
    #[storm(primary_key)]
    pub path: String,
    /// The requests.
    pub requests: i64,
    /// The bytes of their bodies.
    pub taken: i64,
    /// The bytes of the answers.
    pub sent: i64,
    /// How long they took together, in microseconds.
    pub micros: i64,
}

/// A host and a path.
pub type Place = (String, String);

/// Requests, bytes taken, bytes sent and microseconds.
type Four = (i64, i64, i64, i64);

fn sums(of: Four) -> Sums {
    let whole = |n: i64| u64::try_from(n).unwrap_or(0);
    Sums { requests: whole(of.0), taken: whole(of.1), sent: whole(of.2), micros: whole(of.3) }
}

impl Share {
    /// What somebody did.
    pub fn new((kind, since): (i64, i64), (host, path): (&str, &str), sums: Sums) -> Self {
        let [requests, taken, sent, micros] =
            [sums.requests, sums.taken, sums.sent, sums.micros].map(|n| i64::try_from(n).unwrap_or(i64::MAX));
        Self { kind, since, host: host.to_owned(), path: path.to_owned(), requests, taken, sent, micros }
    }

    /// Adds it to what is there.
    fn add<E: Executor>(&self, tx: &E) -> Result<()> {
        let add = sql!(
            "INSERT INTO traffic (kind, since, host, path, requests, taken, sent, micros) \
             VALUES ({}, {}, {}, {}, {}, {}, {}, {}) ON CONFLICT (kind, since, host, path) DO UPDATE SET \
             requests = traffic.requests + excluded.requests, taken = traffic.taken + excluded.taken, \
             sent = traffic.sent + excluded.sent, micros = traffic.micros + excluded.micros",
            self.kind,
            self.since,
            self.host.clone(),
            self.path.clone(),
            self.requests,
            self.taken,
            self.sent,
            self.micros
        );
        add.execute(tx).map(drop).map_err(failed)
    }
}

/// Lets go of those that did least in an hour or a day, when there are too
/// many: what they did is added to the row without a name.
fn thin<E: Executor>(tx: &E, kind: i64, since: i64) -> Result<()>
where
    E::Dialect: Dialect,
{
    let count = sql!("SELECT COUNT(*) FROM traffic WHERE kind = {} AND since = {}", kind, since);
    let count = count.query_as::<(i64,), _>(tx).map_err(failed)?.first().map_or(0, |(n,)| *n);
    if count <= 2 * MOST {
        return Ok(());
    }
    let last = sql!(
        "SELECT requests FROM traffic WHERE kind = {} AND since = {} AND host <> '' ORDER BY requests DESC LIMIT 1 OFFSET {}",
        kind,
        since,
        MOST
    );
    // All that did as little go, or a flood of names that came once each
    // would be looked through every time.
    let last = last.query_as::<(i64,), _>(tx).map_err(failed)?.first().map_or(0, |(n,)| *n);
    let gone = sql!(
        "SELECT CAST(COALESCE(SUM(requests), 0) AS BIGINT), CAST(COALESCE(SUM(taken), 0) AS BIGINT), \
         CAST(COALESCE(SUM(sent), 0) AS BIGINT), CAST(COALESCE(SUM(micros), 0) AS BIGINT) \
         FROM traffic WHERE kind = {} AND since = {} AND host <> '' AND requests <= {}",
        kind,
        since,
        last
    );
    let gone = gone.query_as::<Four, _>(tx).map_err(failed)?;
    let delete = sql!("DELETE FROM traffic WHERE kind = {} AND since = {} AND host <> '' AND requests <= {}", kind, since, last);
    delete.execute(tx).map_err(failed)?;
    gone.into_iter().try_for_each(|gone| Share::new((kind, since), ("", ""), sums(gone)).add(tx))
}

/// The table.
#[derive(Clone, Debug)]
pub struct Traffic(Db);

impl Traffic {
    /// What `db` has of it.
    pub fn new(db: Db) -> Self {
        Self(db)
    }

    /// Adds what has come. All or nothing.
    ///
    /// # Errors
    /// When the database cannot be written.
    pub fn add(&self, shares: &[Share]) -> Result<()> {
        let mut spans: Vec<_> = shares.iter().map(|share| (share.kind, share.since)).collect();
        spans.sort_unstable();
        spans.dedup();
        on!(&self.0, db => {
            let tx = db.begin().map_err(failed)?;
            claim(&tx, Share::TABLE)?;
            shares.iter().try_for_each(|share| share.add(&tx))?;
            spans.iter().try_for_each(|(kind, since)| thin(&tx, *kind, *since))?;
            tx.commit().map_err(failed)
        })
    }

    /// What came in each hour since then, by when it began.
    ///
    /// # Errors
    /// When the database cannot be read.
    pub fn hours(&self, since: i64) -> Result<Vec<(i64, Sums)>> {
        let asked = sql!(
            "SELECT since, CAST(SUM(requests) AS BIGINT), CAST(SUM(taken) AS BIGINT), CAST(SUM(sent) AS BIGINT), \
             CAST(SUM(micros) AS BIGINT) FROM traffic WHERE kind = {} AND since >= {} GROUP BY since ORDER BY since",
            HOSTS,
            since
        );
        let found = on!(&self.0, db => asked.query_as::<(i64, i64, i64, i64, i64), _>(db)).map_err(failed)?;
        Ok(found.into_iter().map(|(at, a, b, c, d)| (at, sums((a, b, c, d)))).collect())
    }

    /// Those that did most since then, and what all did together.
    ///
    /// # Errors
    /// When the database cannot be read.
    pub fn top(&self, kind: i64, since: i64, most: i64) -> Result<(Vec<(Place, Sums)>, Sums)> {
        let top = sql!(
            "SELECT host, path, CAST(SUM(requests) AS BIGINT), CAST(SUM(taken) AS BIGINT), CAST(SUM(sent) AS BIGINT), \
             CAST(SUM(micros) AS BIGINT) FROM traffic WHERE kind = {} AND since >= {} AND host <> '' \
             GROUP BY host, path ORDER BY 3 DESC, 1, 2 LIMIT {}",
            kind,
            since,
            most
        );
        let all = sql!(
            "SELECT CAST(COALESCE(SUM(requests), 0) AS BIGINT), CAST(COALESCE(SUM(taken), 0) AS BIGINT), \
             CAST(COALESCE(SUM(sent), 0) AS BIGINT), CAST(COALESCE(SUM(micros), 0) AS BIGINT) \
             FROM traffic WHERE kind = {} AND since >= {}",
            kind,
            since
        );
        on!(&self.0, db => {
            let top = top.query_as::<(String, String, i64, i64, i64, i64), _>(db).map_err(failed)?;
            let all = all.query_as::<Four, _>(db).map_err(failed)?;
            let top = top.into_iter().map(|(host, path, a, b, c, d)| ((host, path), sums((a, b, c, d))));
            Ok((top.collect(), all.into_iter().next().map(sums).unwrap_or_default()))
        })
    }

    /// Lets go of what came before then.
    ///
    /// # Errors
    /// When the database cannot be written.
    pub fn retire(&self, before: i64) -> Result<u64> {
        on!(&self.0, db => Share::query().filter(Share::SINCE.lt(before)).delete(db)).map_err(failed)
    }
}
