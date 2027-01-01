// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the gateway is configured with: routes, TLS options and the like,
//! each kept whole as the JSON the API speaks.

use beerus::Result;
use stormbreaker::prelude::*;

use super::db::{Db, failed, on};

/// The kind of the marks that a kind has had its first objects.
const BEGUN: &str = "begun";

/// One thing that is configured.
#[derive(Model, Clone, Debug, Default, PartialEq)]
#[storm(table = "config_objects")]
pub struct Object {
    /// `kind/id`.
    #[storm(primary_key)]
    pub key: String,
    /// What it is.
    #[storm(index)]
    pub kind: String,
    /// The object.
    pub body: String,
}

/// The objects of one gateway.
#[derive(Clone, Debug)]
pub struct Records(Db);

fn object(kind: &str, id: &str, body: &str) -> Object {
    Object { key: format!("{kind}/{id}"), kind: kind.into(), body: body.into() }
}

impl Records {
    /// The objects in `db`.
    pub fn new(db: Db) -> Self {
        Self(db)
    }

    /// Every object of a kind.
    ///
    /// # Errors
    /// When the database cannot be read.
    pub fn all(&self, kind: &str) -> Result<Vec<String>> {
        let found = on!(&self.0, db => Object::query().filter(Object::KIND.eq(kind)).all(db)).map_err(failed)?;
        Ok(found.into_iter().map(|o| o.body).collect())
    }

    /// Whether `kind` has had its first objects. All of them may have been
    /// deleted since, which does not bring the first ones back.
    ///
    /// # Errors
    /// When the database cannot be read.
    pub fn has_begun(&self, kind: &str) -> Result<bool> {
        let key = object(BEGUN, kind, "").key;
        on!(&self.0, db => Object::query().filter(Object::KEY.eq(key)).exists(db)).map_err(failed)
    }

    /// Writes the first objects of a kind, all or none.
    ///
    /// # Errors
    /// When the database cannot be written.
    pub fn begin(&self, kind: &str, first: &[(String, String)]) -> Result<()> {
        on!(&self.0, db => {
            let tx = db.begin().map_err(failed)?;
            for (id, body) in first {
                object(kind, id, body).insert(&tx).map_err(failed)?;
            }
            object(BEGUN, kind, "").insert(&tx).map_err(failed)?;
            tx.commit().map_err(failed)
        })
    }

    /// Keeps an object in place of the one with its id, if there is one.
    ///
    /// # Errors
    /// When the database cannot be written.
    pub fn put(&self, kind: &str, id: &str, body: &str) -> Result<()> {
        let mut new = object(kind, id, body);
        on!(&self.0, db => {
            let tx = db.begin().map_err(failed)?;
            let held = Object::query().filter(Object::KEY.eq(new.key.as_str()));
            if held.update(&tx, vec![Object::BODY.set(body)]).map_err(failed)? == 0 {
                new.insert(&tx).map_err(failed)?;
            }
            tx.commit().map_err(failed)
        })
    }

    /// Removes an object; false when there was none.
    ///
    /// # Errors
    /// When the database cannot be written.
    pub fn delete(&self, kind: &str, id: &str) -> Result<bool> {
        let key = object(kind, id, "").key;
        on!(&self.0, db => Object::query().filter(Object::KEY.eq(key)).delete(db)).map(|n| n > 0).map_err(failed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scratch;

    #[test]
    fn what_is_deleted_stays_deleted() -> Result<()> {
        let dir = scratch::Dir::new()?;
        for place in scratch::databases(dir.path())? {
            let records = Records::new(Db::open(&place)?);
            assert!(!records.has_begun("route")?);
            records.begin("route", &[("a".into(), "1".into()), ("b".into(), "2".into())])?;
            records.put("route", "a", "3")?;
            records.put("tls", "a", "4")?;
            let mut routes = records.all("route")?;
            routes.sort();
            assert_eq!(routes, ["2", "3"], "{place:?}");
            assert!(records.delete("route", "a")? && records.delete("route", "b")? && !records.delete("route", "b")?);
            assert!(records.has_begun("route")? && records.all("route")?.is_empty());
            assert_eq!(records.all("tls")?, ["4"]);
            assert!(records.begin("route", &[]).is_err(), "{place:?}: two gateways both wrote the first objects");
        }
        Ok(())
    }
}
