// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The certificates the gateway had others sign. Every gateway on the
//! database serves them, and one of them renews each.

use beerus::{Code, Error, Result};
use stormbreaker::prelude::*;

use super::db::{claim, failed, on};
use super::trust::{ManagedCertificate, Trust};

/// How many there may be.
const MOST: i64 = 5_000;
/// One that could not be renewed is tried again this much later, in seconds.
const AGAIN: i64 = 3_600;

/// Who the gateway is to a certificate authority that speaks ACME.
#[derive(Model, Clone, Debug, Default, PartialEq)]
#[storm(table = "acme_accounts")]
pub struct AcmeAccount {
    /// Of which authority: its directory's URL.
    #[storm(primary_key)]
    pub directory: String,
    /// PKCS #8 in base64, encrypted when there is a key to do it with.
    pub key: String,
}

impl Trust {
    /// The account for `directory`, made with `new` when there is none.
    ///
    /// # Errors
    /// Those of `new`; when the database cannot be used.
    pub fn account(&self, directory: &str, new: &dyn Fn() -> Result<String>) -> Result<AcmeAccount> {
        let find = || on!(&self.0, db => AcmeAccount::query().filter(AcmeAccount::DIRECTORY.eq(directory)).first(db));
        if let Some(held) = find().map_err(failed)? {
            return Ok(held);
        }
        let mut made = AcmeAccount { directory: directory.to_owned(), key: new()? };
        match on!(&self.0, db => made.insert(db)) {
            Ok(()) => Ok(made),
            // Another gateway was faster.
            Err(stormbreaker::Error::Constraint(_)) => find().map_err(failed)?.ok_or_else(|| Error::internal_msg("it is gone")),
            Err(e) => Err(failed(e)),
        }
    }

    /// Adds a certificate. False when there is one with its id, which stays.
    ///
    /// # Errors
    /// When there are too many; when the database cannot be written.
    pub fn add_managed(&self, new: &mut ManagedCertificate) -> Result<bool> {
        on!(&self.0, db => {
            if ManagedCertificate::query().count(db).map_err(failed)? >= MOST {
                return Err(Error::new(Code::CONFLICT, format!("the gateway keeps at most {MOST} certificates of its own")));
            }
            match new.insert(db) {
                Ok(()) => Ok(true),
                Err(stormbreaker::Error::Constraint(_)) => Ok(false),
                Err(e) => Err(failed(e)),
            }
        })
    }

    /// Puts a renewed certificate in the place of the one it renews. False
    /// when that was removed meanwhile.
    ///
    /// # Errors
    /// When the database cannot be written.
    pub fn replace_managed(&self, new: &ManagedCertificate) -> Result<bool> {
        let changes = vec![
            ManagedCertificate::CERT_PEM.set(new.cert_pem.clone()),
            ManagedCertificate::KEY_PEM.set(new.key_pem.clone()),
            ManagedCertificate::NOT_AFTER.set(new.not_after),
            ManagedCertificate::RENEW_AFTER.set(new.renew_after),
            ManagedCertificate::PROVIDER_ID.set(new.provider_id.clone()),
            ManagedCertificate::LAST_ERROR.set(String::new()),
        ];
        let this = ManagedCertificate::query().filter(ManagedCertificate::ID.eq(new.id.as_str()));
        on!(&self.0, db => this.update(db, changes)).map(|count| count > 0).map_err(failed)
    }

    /// Writes down why one was not renewed.
    ///
    /// # Errors
    /// When the database cannot be written.
    pub fn blame_managed(&self, id: &str, why: &str) -> Result<()> {
        let this = ManagedCertificate::query().filter(ManagedCertificate::ID.eq(id));
        on!(&self.0, db => this.update(db, vec![ManagedCertificate::LAST_ERROR.set(why.to_owned())])).map(drop).map_err(failed)
    }

    /// Takes up to `most` certificates of these signers that are due, so that
    /// no other gateway renews them meanwhile.
    ///
    /// # Errors
    /// When the database cannot be used.
    pub fn take_due(&self, signers: &[&str], now: i64, most: u64) -> Result<Vec<ManagedCertificate>> {
        let due = || {
            let is_due = ManagedCertificate::RENEW_AFTER.le(now).and(ManagedCertificate::LAST_ATTEMPT_AT.le(now - AGAIN));
            let of = signers.iter().map(|s| ManagedCertificate::ISSUER.eq(*s)).reduce(|a, b| a.or(b));
            let all = ManagedCertificate::query().filter(is_due);
            of.map_or(all.clone(), |of| all.filter(of)).order_by(ManagedCertificate::RENEW_AFTER.asc()).limit(most)
        };
        // Looked at often, and nearly always there is none.
        if on!(&self.0, db => due().first(db)).map_err(failed)?.is_none() {
            return Ok(Vec::new());
        }
        on!(&self.0, db => {
            let tx = db.begin().map_err(failed)?;
            claim(&tx, ManagedCertificate::TABLE)?;
            let taken = due().all(&tx).map_err(failed)?;
            for one in &taken {
                let this = ManagedCertificate::query().filter(ManagedCertificate::ID.eq(one.id.as_str()));
                this.update(&tx, vec![ManagedCertificate::LAST_ATTEMPT_AT.set(now)]).map_err(failed)?;
            }
            tx.commit().map_err(failed)?;
            Ok(taken)
        })
    }

    /// Makes one due, as if its time had come.
    #[cfg(test)]
    pub(crate) fn make_due(&self, id: &str) -> Result<()> {
        let this = ManagedCertificate::query().filter(ManagedCertificate::ID.eq(id));
        let now = vec![ManagedCertificate::RENEW_AFTER.set(0), ManagedCertificate::LAST_ATTEMPT_AT.set(0)];
        on!(&self.0, db => this.update(db, now)).map(drop).map_err(failed)
    }

    /// Removes one; one that is not there is removed already.
    ///
    /// # Errors
    /// When the database cannot be written.
    pub fn remove_managed(&self, id: &str) -> Result<()> {
        on!(&self.0, db => ManagedCertificate::query().filter(ManagedCertificate::ID.eq(id)).delete(db)).map(drop).map_err(failed)
    }
}
