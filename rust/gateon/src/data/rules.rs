// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The rules of the firewall an operator wrote.

use beerus::Result;
use stormbreaker::prelude::*;

use super::db::{Db, claim, failed, on};

/// How many there may be. Each of them is work for every request.
pub const MOST_RULES: usize = 1_000;

/// A rule.
#[derive(Model, Clone, Debug, Default, PartialEq)]
#[storm(table = "waf_rules")]
pub struct WafRule {
    /// A number, or another name.
    #[storm(primary_key)]
    pub id: String,
    /// What it is for.
    pub name: String,
    /// What it does, as JSON.
    pub definition: String,
    /// Whether it runs.
    pub enabled: bool,
    /// The paranoia level from which it runs.
    pub paranoia_level: i32,
    /// For finding it again.
    pub category: String,
    /// Unix seconds.
    pub created_at: i64,
    /// Unix seconds.
    pub updated_at: i64,
}

/// What became of a rule that was to be added.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Added {
    /// It was.
    Yes,
    /// Another has its ID.
    Taken,
    /// There are [`MOST_RULES`] already.
    Full,
}

/// The table.
#[derive(Clone, Debug)]
pub struct Rules(Db);

impl Rules {
    /// The rules in `db`.
    pub fn new(db: Db) -> Self {
        Self(db)
    }

    /// All of them.
    ///
    /// # Errors
    /// When the database cannot be read.
    pub fn all(&self) -> Result<Vec<WafRule>> {
        on!(&self.0, db => WafRule::query().order_by(WafRule::ID.asc()).all(db)).map_err(failed)
    }

    /// Adds one. `is_same` is whether two IDs stand for one rule of the engine.
    ///
    /// # Errors
    /// When the database cannot be written.
    pub fn add(&self, new: &mut WafRule, is_same: &dyn Fn(&str, &str) -> bool) -> Result<Added> {
        on!(&self.0, db => {
            let tx = db.begin().map_err(failed)?;
            claim(&tx, WafRule::TABLE)?;
            let held = WafRule::query().all(&tx).map_err(failed)?;
            if held.iter().any(|rule| is_same(&rule.id, &new.id)) {
                return Ok(Added::Taken);
            }
            if held.len() >= MOST_RULES {
                return Ok(Added::Full);
            }
            new.insert(&tx).map_err(failed)?;
            tx.commit().map_err(failed)?;
            Ok(Added::Yes)
        })
    }

    /// Changes the one with the ID of `rule`; false when there is none.
    ///
    /// # Errors
    /// When the database cannot be written.
    pub fn change(&self, rule: &WafRule) -> Result<bool> {
        let new = vec![
            WafRule::NAME.set(rule.name.clone()),
            WafRule::DEFINITION.set(rule.definition.clone()),
            WafRule::ENABLED.set(rule.enabled),
            WafRule::PARANOIA_LEVEL.set(rule.paranoia_level),
            WafRule::CATEGORY.set(rule.category.clone()),
            WafRule::UPDATED_AT.set(rule.updated_at),
        ];
        let changed = on!(&self.0, db => WafRule::query().filter(WafRule::ID.eq(rule.id.as_str())).update(db, new));
        changed.map(|n| n > 0).map_err(failed)
    }

    /// Removes one; false when there is none.
    ///
    /// # Errors
    /// When the database cannot be written.
    pub fn delete(&self, id: &str) -> Result<bool> {
        on!(&self.0, db => WafRule::query().filter(WafRule::ID.eq(id)).delete(db)).map(|n| n > 0).map_err(failed)
    }
}
