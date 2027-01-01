// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The gateway's own certificate authority, what it signed, and the
//! certificates the gateway renews itself. Every gateway on the database
//! shares them.

use beerus::{Code, Error, Result};
use stormbreaker::prelude::*;

use super::db::{Db, claim, failed, on};

/// How many certificates one service's instances may be given in all, the
/// revoked ones too: a few for each of its instances.
pub const MOST_ISSUED: u32 = 512;
/// How many a page has at most.
pub const MOST_LISTED: u32 = 100;
/// How many may be on the list of the revoked. None may fall off it.
const MOST_REVOKED: u64 = 10_000;
/// The one that signs for services.
const ONLY: &str = "default";
/// The one that signs for zones.
pub const ZONES: &str = "cloudflare-origin-pull";

/// The authority. Times are Unix seconds.
#[derive(Model, Clone, Debug, Default, PartialEq)]
#[storm(table = "service_ca")]
pub struct ServiceCa {
    /// What it signs for.
    #[storm(primary_key)]
    pub id: String,
    /// PEM.
    pub cert_pem: String,
    /// Encrypted.
    pub key_pem: String,
    /// The signed list of what is revoked.
    pub crl_pem: String,
    /// How many there have been.
    pub crl_number: i64,
    /// When the list ends.
    pub crl_next_update: i64,
}

/// A certificate one instance of a service was given. The key is not here.
#[derive(Model, Clone, Debug, Default, PartialEq)]
#[storm(table = "service_instance_certificates")]
pub struct InstanceCertificate {
    /// Hexadecimal.
    #[storm(primary_key)]
    pub serial: String,
    /// Whose instance.
    #[storm(index)]
    pub service_id: String,
    /// The instance's host.
    pub instance: String,
    /// SHA-256 of it.
    pub fingerprint: String,
    /// When it ends.
    pub not_after: i64,
    /// When it was signed.
    pub issued_at: i64,
    /// Who asked for it.
    pub issued_by: String,
    /// 0 unless it is revoked.
    #[storm(default = "0")]
    pub revoked_at: i64,
}

/// A certificate the gateway got itself and renews.
#[derive(Model, Clone, Debug, Default, PartialEq)]
#[storm(table = "managed_certificates")]
pub struct ManagedCertificate {
    /// Names it, and its files.
    #[storm(primary_key)]
    pub id: String,
    /// Its names, separated by commas.
    pub hosts: String,
    /// Who signs it.
    pub issuer: String,
    /// The kind of its key.
    pub key_type: String,
    /// PEM.
    pub cert_pem: String,
    /// Encrypted.
    pub key_pem: String,
    /// When it ends.
    pub not_after: i64,
    /// When it is to be renewed.
    pub renew_after: i64,
    /// 0 when it was not tried since.
    #[storm(default = "0")]
    pub last_attempt_at: i64,
    /// Why that failed.
    #[storm(default = "''")]
    pub last_error: String,
    /// The zone its host is in, when its signer needs to know.
    #[storm(default = "''")]
    pub zone_id: String,
    /// What the signer calls it, to revoke it by.
    #[storm(default = "''")]
    pub provider_id: String,
}

/// Signs a new list: of the authority, and what is revoked.
pub type Sign<'a> = &'a dyn Fn(&ServiceCa, &[InstanceCertificate]) -> Result<ServiceCa>;

/// The authority of one gateway, and what it signed.
#[derive(Clone, Debug)]
pub struct Trust(pub(super) Db);

fn none() -> Error {
    Error::new(Code::NOT_FOUND, "the gateway has no certificate authority yet")
}

/// The authority, kept from every other gateway until the transaction ends.
macro_rules! hold {
    ($db:expr, $tx:ident) => {{
        claim(&$tx, ServiceCa::TABLE)?;
        let only = ServiceCa::query().filter(ServiceCa::ID.eq(ONLY));
        // SQLite has one writer at a time and no such lock.
        let only = if matches!($db, Db::Postgres(_)) { only.for_update() } else { only };
        only.first(&$tx).map_err(failed)?
    }};
}

impl Trust {
    /// The authority in `db`.
    pub fn new(db: Db) -> Self {
        Self(db)
    }

    /// The authority, when there is one.
    ///
    /// # Errors
    /// When the database cannot be read.
    pub fn authority(&self) -> Result<Option<ServiceCa>> {
        self.authority_for(ONLY)
    }

    /// The one that signs for `what`, when there is one.
    ///
    /// # Errors
    /// When the database cannot be read.
    pub fn authority_for(&self, what: &str) -> Result<Option<ServiceCa>> {
        on!(&self.0, db => ServiceCa::query().filter(ServiceCa::ID.eq(what)).first(db)).map_err(failed)
    }

    /// Makes `new` the authority for what it says, unless another gateway was
    /// faster: answers the one there is.
    ///
    /// # Errors
    /// When the database cannot be written.
    pub fn found(&self, mut new: ServiceCa) -> Result<ServiceCa> {
        if new.id.is_empty() {
            new.id = ONLY.into();
        }
        match on!(&self.0, db => new.insert(db)) {
            Ok(()) => Ok(new),
            Err(stormbreaker::Error::Constraint(_)) => self.authority_for(&new.id)?.ok_or_else(none),
            Err(e) => Err(failed(e)),
        }
    }

    /// Writes down a certificate that was signed.
    ///
    /// # Errors
    /// [`Code::CONFLICT`] when the service was given [`MOST_ISSUED`].
    pub fn add(&self, new: &mut InstanceCertificate) -> Result<()> {
        on!(&self.0, db => {
            let tx = db.begin().map_err(failed)?;
            hold!(self.0, tx).ok_or_else(none)?;
            let given = InstanceCertificate::query().filter(InstanceCertificate::SERVICE_ID.eq(new.service_id.as_str()));
            if given.count(&tx).map_err(failed)? >= i64::from(MOST_ISSUED) {
                return Err(Error::new(
                    Code::CONFLICT,
                    format!("a service's instances may be given at most {MOST_ISSUED} certificates"),
                ));
            }
            new.insert(&tx).map_err(failed)?;
            tx.commit().map_err(failed)
        })
    }

    /// A page of what a service's instances were given, newest first, and
    /// how many there are.
    ///
    /// # Errors
    /// When the database cannot be read.
    pub fn issued(&self, service: &str, page: u32, size: u32) -> Result<(Vec<InstanceCertificate>, i64)> {
        let size = size.clamp(1, MOST_LISTED);
        let those = || InstanceCertificate::query().filter(InstanceCertificate::SERVICE_ID.eq(service));
        on!(&self.0, db => {
            let total = those().count(db).map_err(failed)?;
            let newest = those().order_by(InstanceCertificate::ISSUED_AT.desc()).order_by(InstanceCertificate::SERIAL.asc());
            let found = newest.limit(u64::from(size)).offset(u64::from(page) * u64::from(size)).all(db).map_err(failed)?;
            Ok((found, total))
        })
    }

    /// Revokes a certificate of `service`, and replaces the list by one that
    /// has it, both or neither. One that is revoked already stays as it is.
    ///
    /// # Errors
    /// [`Code::NOT_FOUND`]; those of `sign`.
    pub fn revoke(&self, service: &str, serial: &str, now: i64, sign: Sign<'_>) -> Result<InstanceCertificate> {
        on!(&self.0, db => {
            let tx = db.begin().map_err(failed)?;
            let authority = hold!(self.0, tx).ok_or_else(none)?;
            let this = || InstanceCertificate::query().filter(
                InstanceCertificate::SERIAL.eq(serial).and(InstanceCertificate::SERVICE_ID.eq(service)),
            );
            let found = this().first(&tx).map_err(failed)?;
            let mut found = found.ok_or_else(|| {
                Error::new(Code::NOT_FOUND, format!("service {service:?} has no certificate {serial:?}"))
            })?;
            if found.revoked_at != 0 {
                return Ok(found);
            }
            this().update(&tx, vec![InstanceCertificate::REVOKED_AT.set(now)]).map_err(failed)?;
            found.revoked_at = now;
            replace(&tx, &authority, now, sign)?;
            tx.commit().map_err(failed)?;
            Ok(found)
        })
    }

    /// Replaces the list when it ends before `due`.
    ///
    /// # Errors
    /// Those of `sign`.
    pub fn renew_list(&self, due: i64, now: i64, sign: Sign<'_>) -> Result<()> {
        // Every gateway asks often: this does not keep the others waiting.
        if self.authority()?.is_none_or(|a| a.crl_next_update > due) {
            return Ok(());
        }
        on!(&self.0, db => {
            let tx = db.begin().map_err(failed)?;
            let Some(authority) = hold!(self.0, tx).filter(|a| a.crl_next_update <= due) else { return Ok(()) };
            replace(&tx, &authority, now, sign)?;
            tx.commit().map_err(failed)
        })
    }

    /// The certificate `id` that the gateway renews, when there is one.
    ///
    /// # Errors
    /// When the database cannot be read.
    pub fn managed(&self, id: &str) -> Result<Option<ManagedCertificate>> {
        on!(&self.0, db => ManagedCertificate::query().filter(ManagedCertificate::ID.eq(id)).first(db)).map_err(failed)
    }

    /// That certificate, made by `make` when there is none or it is time to
    /// renew it. Only one gateway makes it.
    ///
    /// # Errors
    /// Those of `make`.
    pub fn renewed(
        &self,
        id: &str,
        now: i64,
        make: &dyn Fn(&ServiceCa) -> Result<ManagedCertificate>,
    ) -> Result<ManagedCertificate> {
        if let Some(held) = self.managed(id)?.filter(|c| c.renew_after > now) {
            return Ok(held);
        }
        on!(&self.0, db => {
            let tx = db.begin().map_err(failed)?;
            let authority = hold!(self.0, tx).ok_or_else(none)?;
            let this = || ManagedCertificate::query().filter(ManagedCertificate::ID.eq(id));
            if let Some(held) = this().first(&tx).map_err(failed)?.filter(|c| c.renew_after > now) {
                return Ok(held);
            }
            let mut new = make(&authority)?;
            new.id = id.into();
            this().delete(&tx).map_err(failed)?;
            new.insert(&tx).map_err(failed)?;
            tx.commit().map_err(failed)?;
            Ok(new)
        })
    }

    /// A page of the certificates the gateway renews, the next to be renewed
    /// first, and how many there are.
    ///
    /// # Errors
    /// When the database cannot be read.
    pub fn all_managed(&self, page: u32, size: u32) -> Result<(Vec<ManagedCertificate>, i64)> {
        let size = size.clamp(1, MOST_LISTED);
        on!(&self.0, db => {
            let total = ManagedCertificate::query().count(db).map_err(failed)?;
            let next = ManagedCertificate::query()
                .order_by(ManagedCertificate::RENEW_AFTER.asc())
                .order_by(ManagedCertificate::ID.asc());
            let found = next.limit(u64::from(size)).offset(u64::from(page) * u64::from(size)).all(db).map_err(failed)?;
            Ok((found, total))
        })
    }
}

/// Replaces the list of an authority that is held.
fn replace(tx: &impl Executor, authority: &ServiceCa, now: i64, sign: Sign<'_>) -> Result<()> {
    // One that has ended is refused for that.
    let revoked = InstanceCertificate::REVOKED_AT.gt(0).and(InstanceCertificate::NOT_AFTER.gt(now));
    let revoked = InstanceCertificate::query()
        .filter(revoked)
        .order_by(InstanceCertificate::SERIAL.asc())
        .limit(MOST_REVOKED + 1)
        .all(tx)
        .map_err(failed)?;
    if revoked.len() as u64 > MOST_REVOKED {
        return Err(Error::new(Code::CONFLICT, format!("the revocation list is full: it has {MOST_REVOKED} entries")));
    }
    let new = sign(authority, &revoked)?;
    let changes = vec![
        ServiceCa::CRL_PEM.set(new.crl_pem),
        ServiceCa::CRL_NUMBER.set(new.crl_number),
        ServiceCa::CRL_NEXT_UPDATE.set(new.crl_next_update),
    ];
    ServiceCa::query().filter(ServiceCa::ID.eq(ONLY)).update(tx, changes).map(drop).map_err(failed)
}
