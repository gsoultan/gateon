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
}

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
        on!(&self.0, db => {
            let tx = db.begin().map_err(failed)?;
            claim(&tx, Block::TABLE)?;
            let over = Block::ENDS_AT.le(block.began_at).or(Block::SOURCE.eq(block.source.as_str()));
            Block::query().filter(over).delete(&tx).map_err(failed)?;
            if Block::query().count(&tx).map_err(failed)? >= i64::from(MOST_BLOCKS) {
                return Err(Error::new(Code::CONFLICT, format!("there are {MOST_BLOCKS} blocks already; lift some first")));
            }
            block.insert(&tx).map_err(failed)?;
            tx.commit().map_err(failed)
        })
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

    /// Lifts the block of one; false when there was none at `now`.
    ///
    /// # Errors
    /// When the database cannot be written.
    pub fn lift(&self, source: &str, now: i64) -> Result<bool> {
        let held = Block::SOURCE.eq(source).and(Block::ENDS_AT.gt(now));
        on!(&self.0, db => Block::query().filter(held).delete(db)).map(|n| n > 0).map_err(failed)
    }

    /// Lifts the blocks of a build on every network; false when there were
    /// none at `now`.
    ///
    /// # Errors
    /// When the database cannot be written.
    pub fn lift_class(&self, class: &str, now: i64) -> Result<bool> {
        let held = Block::CLASS.eq(class).and(Block::CLASS.ne("")).and(Block::ENDS_AT.gt(now));
        on!(&self.0, db => Block::query().filter(held).delete(db)).map(|n| n > 0).map_err(failed)
    }
}
