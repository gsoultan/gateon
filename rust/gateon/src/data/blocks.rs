// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Whom the gateway turns away.

use beerus::{Code, Error, Result};
use stormbreaker::prelude::*;

use super::db::{Db, claim, failed, on};

/// How many blocks there may be: each request is looked up among them, and
/// every gateway on the database holds them in memory.
pub const MOST_BLOCKS: u32 = 100_000;
/// The end of a block that has none.
pub const NEVER: i64 = i64::MAX;
/// The most one page lists.
const MOST_LISTED: u32 = 1_000;

/// A block.
#[derive(Model, Clone, Debug, Default, PartialEq)]
#[storm(table = "blocks")]
pub struct Block {
    /// Whom it is for: [`Source::key`](crate::domain::source::Source::key).
    #[storm(primary_key)]
    pub source: String,
    /// The build of client; empty for an address.
    #[storm(index)]
    pub class: String,
    /// Why, in a word.
    pub category: String,
    /// Why.
    pub reason: String,
    /// Unix seconds.
    pub began_at: i64,
    /// Unix seconds, or [`NEVER`].
    #[storm(index)]
    pub ends_at: i64,
    /// The name this gateway has at the hub that asked for it; empty when
    /// none did.
    #[storm(default = "''")]
    pub asked_by: String,
    /// What the hub calls it.
    #[storm(default = "''")]
    pub asked_as: String,
}

/// What is known of somebody's blocks that are over, as far as it counts for
/// the next one that the gateway sets by itself.
#[derive(Model, Clone, Debug, Default, PartialEq)]
#[storm(table = "former_blocks")]
pub struct Former {
    /// As [`Block::source`]; for a build that was let back in everywhere, the
    /// build alone.
    #[storm(primary_key)]
    pub source: String,
    /// When the last one ends, in Unix seconds.
    pub ends_at: i64,
    /// How long it was, in seconds.
    pub seconds: i64,
    /// When somebody lifted it, in Unix seconds; 0 when nobody did.
    pub lifted_at: i64,
}

/// For how long the gateway turns somebody away by itself, in seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Terms {
    /// The first time.
    pub first: i64,
    /// At the most: each time is twice as long as the one before, as long as
    /// less than a day is between them.
    pub most: i64,
}

/// How long a block that is over counts, and for how long who was let back in
/// stays in, in seconds.
const DAY: i64 = 24 * 60 * 60;

/// Which blocks are asked for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Kind {
    /// All.
    #[default]
    Any,
    /// Those of addresses.
    Address,
    /// Those of builds.
    Build,
}

/// The table. A block that has ended is none, whether its row is there or
/// not.
#[derive(Clone, Debug)]
pub struct Blocks(Db);

impl Blocks {
    /// The blocks in `db`.
    pub fn new(db: Db) -> Self {
        Self(db)
    }

    /// Blocks somebody, in place of the block they had.
    ///
    /// # Errors
    /// [`Code::CONFLICT`] when there are [`MOST_BLOCKS`].
    pub fn put(&self, block: &mut Block) -> Result<()> {
        self.put_or_keep(block, false).map(drop)
    }

    /// Blocks somebody, unless they are blocked for as long or longer: then
    /// it is that block that comes back.
    ///
    /// # Errors
    /// As [`Self::put`].
    pub fn put_unless_longer(&self, block: &mut Block) -> Result<Option<Block>> {
        self.put_or_keep(block, true)
    }

    fn put_or_keep(&self, block: &mut Block, may_keep: bool) -> Result<Option<Block>> {
        on!(&self.0, db => {
            let tx = db.begin().map_err(failed)?;
            claim(&tx, Block::TABLE)?;
            if may_keep {
                let longer = Block::SOURCE.eq(block.source.as_str()).and(Block::ENDS_AT.ge(block.ends_at));
                let longer: Vec<Block> = Block::query().filter(longer).all(&tx).map_err(failed)?;
                if let Some(longer) = longer.into_iter().next() {
                    return Ok(Some(longer));
                }
            }
            let over = Block::ENDS_AT.le(block.began_at).or(Block::SOURCE.eq(block.source.as_str()));
            Block::query().filter(over).delete(&tx).map_err(failed)?;
            if Block::query().count(&tx).map_err(failed)? >= i64::from(MOST_BLOCKS) {
                return Err(Error::new(Code::CONFLICT, format!("there are {MOST_BLOCKS} blocks already; lift some first")));
            }
            block.insert(&tx).map_err(failed)?;
            tx.commit().map_err(failed)?;
            Ok(None)
        })
    }

    /// Blocks somebody because the gateway wants it, and returns for how many
    /// seconds. Not who is blocked already, and not who was let back in
    /// within a day.
    ///
    /// # Errors
    /// As [`Self::put`].
    pub fn put_by_itself(&self, mut block: Block, terms: Terms) -> Result<Option<i64>> {
        let now = block.began_at;
        on!(&self.0, db => {
            let tx = db.begin().map_err(failed)?;
            claim(&tx, Block::TABLE)?;
            let held = Block::SOURCE.eq(block.source.as_str()).and(Block::ENDS_AT.gt(now));
            let over = Former::ENDS_AT.le(now - DAY).and(Former::LIFTED_AT.le(now - DAY));
            Former::query().filter(over).delete(&tx).map_err(failed)?;
            let known = Former::SOURCE.eq(block.source.as_str()).or(Former::SOURCE.eq(block.class.as_str()));
            let known: Vec<Former> = Former::query().filter(known).all(&tx).map_err(failed)?;
            let is_let_in = known.iter().any(|one| one.lifted_at > now - DAY);
            if is_let_in || Block::query().filter(held).count(&tx).map_err(failed)? > 0 {
                return Ok(None);
            }
            let before = known.iter().find(|one| one.source == block.source).map_or(0, |one| one.seconds);
            let seconds = before.saturating_mul(2).clamp(terms.first, terms.most);
            block.ends_at = now.saturating_add(seconds);
            let over = Block::ENDS_AT.le(now);
            Block::query().filter(over).delete(&tx).map_err(failed)?;
            if Block::query().count(&tx).map_err(failed)? >= i64::from(MOST_BLOCKS) {
                return Err(Error::new(Code::CONFLICT, format!("there are {MOST_BLOCKS} blocks already; lift some first")));
            }
            let mut former = Former { source: block.source.clone(), ends_at: block.ends_at, seconds, lifted_at: 0 };
            Former::query().filter(Former::SOURCE.eq(block.source.as_str())).delete(&tx).map_err(failed)?;
            former.insert(&tx).map_err(failed)?;
            block.insert(&tx).map_err(failed)?;
            tx.commit().map_err(failed)?;
            Ok(Some(seconds))
        })
    }

    /// The blocks that a hub asked for under this name, and that are in force
    /// at `now`; `most` of them at the most.
    ///
    /// # Errors
    /// When the database cannot be read.
    pub fn asked_by(&self, name: &str, now: i64, most: usize) -> Result<Vec<Block>> {
        let asked = Block::ASKED_BY.eq(name).and(Block::ENDS_AT.gt(now));
        let asked = Block::query().filter(asked).order_by(Block::BEGAN_AT.asc()).limit(u64::try_from(most).unwrap_or(0));
        on!(&self.0, db => asked.all(db)).map_err(failed)
    }

    /// Lifts a block that a hub asked for, and none that took its place;
    /// false when it was gone at `now`.
    ///
    /// # Errors
    /// When the database cannot be written.
    pub fn lift_as_asked(&self, block: &Block, now: i64) -> Result<bool> {
        let held = Block::SOURCE.eq(block.source.as_str()).and(Block::ENDS_AT.gt(now));
        let held = held.and(Block::ASKED_BY.eq(block.asked_by.as_str())).and(Block::ASKED_AS.eq(block.asked_as.as_str()));
        on!(&self.0, db => Block::query().filter(held).delete(db)).map(|n| n > 0).map_err(failed)
    }

    /// The blocks that are in force at `now`, newest first, and how many
    /// there are.
    ///
    /// # Errors
    /// When the database cannot be read.
    pub fn page(&self, kind: Kind, now: i64, skip: u32, size: u32) -> Result<(Vec<Block>, i64)> {
        let asked = || {
            let blocks = Block::query().filter(Block::ENDS_AT.gt(now));
            match kind {
                Kind::Any => blocks,
                Kind::Address => blocks.filter(Block::CLASS.eq("")),
                Kind::Build => blocks.filter(Block::CLASS.ne("")),
            }
        };
        let page = asked().order_by(Block::BEGAN_AT.desc()).order_by(Block::SOURCE.asc());
        let page = page.limit(u64::from(size.min(MOST_LISTED))).offset(u64::from(skip));
        on!(&self.0, db => Ok((page.all(db).map_err(failed)?, asked().count(db).map_err(failed)?)))
    }

    /// Everybody who is blocked at `now`, and until when.
    ///
    /// # Errors
    /// When the database cannot be read.
    pub fn in_force(&self, now: i64) -> Result<Vec<(String, i64)>> {
        let held = Block::query().filter(Block::ENDS_AT.gt(now)).limit(u64::from(MOST_BLOCKS));
        let all = on!(&self.0, db => held.all(db)).map_err(failed)?;
        Ok(all.into_iter().map(|block: Block| (block.source, block.ends_at)).collect())
    }

    /// Lifts the block of one; false when there was none at `now`. The
    /// gateway does not block them by itself for a day.
    ///
    /// # Errors
    /// When the database cannot be written.
    pub fn lift(&self, source: &str, now: i64) -> Result<bool> {
        let held = || Block::SOURCE.eq(source).and(Block::ENDS_AT.gt(now));
        on!(&self.0, db => {
            let tx = db.begin().map_err(failed)?;
            claim(&tx, Block::TABLE)?;
            let is_lifted = Block::query().filter(held()).delete(&tx).map_err(failed)? > 0;
            if is_lifted {
                let mut former = Former { source: source.to_owned(), lifted_at: now, ..Former::default() };
                Former::query().filter(Former::SOURCE.eq(source)).delete(&tx).map_err(failed)?;
                former.insert(&tx).map_err(failed)?;
            }
            tx.commit().map_err(failed)?;
            Ok(is_lifted)
        })
    }

    /// Lifts the blocks of a build on every network; false when there were
    /// none at `now`.
    ///
    /// # Errors
    /// When the database cannot be written.
    pub fn lift_class(&self, class: &str, now: i64) -> Result<bool> {
        let held = || Block::CLASS.eq(class).and(Block::CLASS.ne("")).and(Block::ENDS_AT.gt(now));
        on!(&self.0, db => {
            let tx = db.begin().map_err(failed)?;
            claim(&tx, Block::TABLE)?;
            let is_lifted = Block::query().filter(held()).delete(&tx).map_err(failed)? > 0;
            if is_lifted {
                let mut former = Former { source: class.to_owned(), lifted_at: now, ..Former::default() };
                Former::query().filter(Former::SOURCE.eq(class)).delete(&tx).map_err(failed)?;
                former.insert(&tx).map_err(failed)?;
            }
            tx.commit().map_err(failed)?;
            Ok(is_lifted)
        })
    }
}
