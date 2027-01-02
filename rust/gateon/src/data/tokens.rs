// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The tokens programs read metrics with.

use beerus::{Code, Error, Result};
use stormbreaker::prelude::*;

use super::db::{Db, claim, failed, on};

/// How many there may be: one for each scraper is a handful.
pub const MOST: u32 = 50;

/// A token, without the secret: that is shown once and kept nowhere.
#[derive(Model, Clone, Debug, Default, PartialEq)]
#[storm(table = "api_tokens")]
pub struct ApiToken {
    /// Names it for as long as it exists.
    #[storm(primary_key)]
    pub id: String,
    /// What it is for.
    pub name: String,
    /// SHA-256 of the secret, which is random enough to need no slower one.
    #[storm(unique)]
    pub token_hash: String,
    /// The first characters of the secret.
    pub hint: String,
    /// What it may do, separated by commas.
    pub scopes: String,
    /// Whose it was to make.
    pub created_by: String,
    /// Unix seconds.
    pub created_at: i64,
    /// Unix seconds; 0 when it has not been used.
    #[storm(default = "0")]
    pub last_used_at: i64,
    /// Unix seconds; 0 when it does not expire.
    #[storm(default = "0")]
    pub expires_at: i64,
}

/// The tokens of one gateway.
#[derive(Clone, Debug)]
pub struct Tokens(Db);

impl Tokens {
    /// The tokens in `db`.
    pub fn new(db: Db) -> Self {
        Self(db)
    }

    /// A page of them, newest first, and how many there are.
    ///
    /// # Errors
    /// When the database cannot be read.
    pub fn list(&self, page: u32, size: u32) -> Result<(Vec<ApiToken>, usize)> {
        // There are so few that all of them are read.
        let all =
            on!(&self.0, db => ApiToken::query().order_by(ApiToken::CREATED_AT.desc()).order_by(ApiToken::ID.asc()).all(db));
        let all = all.map_err(failed)?;
        let size = if size == 0 { MOST } else { size.min(MOST) } as usize;
        let total = all.len();
        Ok((all.into_iter().skip((page as usize).saturating_mul(size)).take(size).collect(), total))
    }

    /// Adds one.
    ///
    /// # Errors
    /// [`Code::CONFLICT`] when there are [`MOST`].
    pub fn add(&self, token: &mut ApiToken) -> Result<()> {
        on!(&self.0, db => {
            let tx = db.begin().map_err(failed)?;
            claim(&tx, ApiToken::TABLE)?;
            if ApiToken::query().count(&tx).map_err(failed)? >= i64::from(MOST) {
                return Err(Error::new(Code::CONFLICT, format!("there are {MOST} API tokens already; revoke one first")));
            }
            token.insert(&tx).map_err(failed)?;
            tx.commit().map_err(failed)
        })
    }

    /// The one whose secret has this hash.
    ///
    /// # Errors
    /// When the database cannot be read.
    pub fn find(&self, hash: &str) -> Result<Option<ApiToken>> {
        on!(&self.0, db => ApiToken::query().filter(ApiToken::TOKEN_HASH.eq(hash)).first(db)).map_err(failed)
    }

    /// Writes down when it was used.
    ///
    /// # Errors
    /// When the database cannot be written.
    pub fn touch(&self, id: &str, at: i64) -> Result<()> {
        let now = vec![ApiToken::LAST_USED_AT.set(at)];
        on!(&self.0, db => ApiToken::query().filter(ApiToken::ID.eq(id)).update(db, now)).map(drop).map_err(failed)
    }

    /// Removes one; false when there was none.
    ///
    /// # Errors
    /// When the database cannot be written.
    pub fn delete(&self, id: &str) -> Result<bool> {
        on!(&self.0, db => ApiToken::query().filter(ApiToken::ID.eq(id)).delete(db)).map(|n| n > 0).map_err(failed)
    }
}
