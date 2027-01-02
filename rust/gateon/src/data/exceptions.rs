// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the firewall is to leave alone, because an operator said that it is
//! no attack.

use beerus::Result;
use stormbreaker::prelude::*;

use super::db::{Db, claim, failed, on};

/// How many there may be.
pub const MOST_EXCEPTIONS: usize = 1_000;

/// A rule that does not look at one field of the requests for one path.
#[derive(Model, Clone, Debug, Default, PartialEq)]
#[storm(table = "waf_exceptions")]
pub struct WafException {
    /// Names it.
    #[storm(primary_key)]
    pub id: String,
    /// The rule's number.
    pub rule: i64,
    /// The path, and no other.
    pub path: String,
    /// The field; none is what has no fields: the address as a whole, or such
    /// a body.
    pub field: String,
    /// Why, and who said so.
    pub note: String,
    /// Unix seconds.
    pub created_at: i64,
}

/// The table.
#[derive(Clone, Debug)]
pub struct Exceptions(Db);

impl Exceptions {
    /// Those in `db`.
    pub fn new(db: Db) -> Self {
        Self(db)
    }

    /// All of them.
    ///
    /// # Errors
    /// When the database cannot be read.
    pub fn all(&self) -> Result<Vec<WafException>> {
        on!(&self.0, db => WafException::query().order_by(WafException::ID.asc()).all(db)).map_err(failed)
    }

    /// Adds those of `new` that are not there; none of them, and false, when
    /// there would be too many.
    ///
    /// # Errors
    /// When the database cannot be written.
    pub fn add(&self, mut new: Vec<WafException>) -> Result<bool> {
        on!(&self.0, db => {
            let tx = db.begin().map_err(failed)?;
            claim(&tx, WafException::TABLE)?;
            let held = WafException::query().all(&tx).map_err(failed)?;
            new.retain(|one| !held.iter().any(|old| (old.rule, &old.path, &old.field) == (one.rule, &one.path, &one.field)));
            if held.len() + new.len() > MOST_EXCEPTIONS {
                return Ok(false);
            }
            if !new.is_empty() {
                WafException::insert_many(&mut new, &tx).map_err(failed)?;
            }
            tx.commit().map_err(failed)?;
            Ok(true)
        })
    }
}
