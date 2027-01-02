// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The certificates the gateway has others sign: had, kept, renewed and
//! given back.

use std::sync::{Arc, PoisonError};
use std::time::Duration;

use beerus::{Code, Error, Level, Result};
use gateon_proto::v1;

use super::acme::{self, Account, Authority, Deadline, Prove};
use super::cloudflare::{Cloudflare, Record, ServicesAt};
use super::control::Control;
use super::trail::Note;
use super::trust::{MANAGED, seconds};
use crate::config::seal;
use crate::data::names::{self, look_up};
use crate::data::{MOST_LISTED, ManagedCertificate, Trust};
use crate::domain::certificate::{expiry, pair};
use crate::domain::fail::NOT_READY;
use crate::domain::managed::{PREFIX, RENEWED, Request, Signer, ZONE};
use crate::domain::secret;

/// How long renewing one may take.
const PATIENCE: Duration = Duration::from_secs(300);
/// How many are renewed in one round.
const MOST_RENEWED: u64 = 4;
/// How long Cloudflare takes at most to show a certificate it was given,
/// and how often it is asked.
const SHOWN: (Duration, Duration) = (Duration::from_secs(90), Duration::from_secs(3));
/// How often it is looked whether a record can be seen.
const SEEN: Duration = Duration::from_secs(2);

/// A certificate to have.
#[derive(Clone, Debug)]
pub(super) struct Wish {
    pub signer: Signer,
    /// The host, or the zone.
    pub host: String,
    pub is_rsa: bool,
    /// The zone's id.
    pub zone: String,
}

/// Who is at whose service here.
pub struct By<'a> {
    /// Whether an administrator asks.
    pub is_admin: bool,
    /// What the audit trail says of what they have changed.
    pub note: &'a Note,
}

pub(super) fn no_token() -> Error {
    Error::new(*NOT_READY, "no Cloudflare API token is saved; save one in Settings")
}

/// Shows a host to be ours by a record at Cloudflare.
struct Records<'a> {
    cloudflare: &'a Cloudflare,
    zone: &'a str,
    control: &'a Control,
    deadline: Deadline,
}

impl Prove for Records<'_> {
    const KIND: &str = "dns-01";

    async fn show(&self, host: &str, proof: &str) -> Result<String> {
        let (name, text) = (format!("_acme-challenge.{host}"), acme::recorded(proof));
        let record = Record { kind: "TXT".into(), name: name.clone(), content: text.clone(), is_proxied: false };
        let id = self.cloudflare.add_record(self.zone, &record).await?;
        let (at, longest, pause) = self.control.services(|at| (at.names(), at.patience, at.pause(SEEN)));
        let deadline = self.deadline.or_after(longest);
        // Only so that the authority does not look too early; it asks the
        // zone's own servers, and may see it where this host cannot.
        while !look_up(at, &name, names::Record::Texts).await.is_ok_and(|all| all.contains(&text)) {
            if deadline.pause(pause).await.is_err() {
                break;
            }
        }
        Ok(id)
    }

    async fn hide(&self, shown: String) {
        if let Err(e) = self.cloudflare.remove_record(self.zone, &shown).await {
            let why = "a record that showed a host to be ours was left behind; remove it by hand";
            self.control.log(Level::Warn, why, &[("record", &shown), ("err", &e.message)]);
        }
    }
}

impl Control {
    pub(super) fn services<T>(&self, of: impl FnOnce(&ServicesAt) -> T) -> T {
        of(&self.services_at.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// A key as it is stored: encrypted, when there is a key to do it with.
    fn closed(&self, key: &str) -> Result<String> {
        self.env().encryption_key.as_deref().map_or_else(|| Ok(key.to_owned()), |by| seal(by)?.close(key))
    }

    fn opened(&self, key: &str) -> Result<String> {
        if !key.starts_with("enc:") {
            return Ok(key.to_owned());
        }
        let refused =
            || Error::new(*NOT_READY, "a stored key does not decrypt: is GATEON_ENCRYPTION_KEY the key it was written with?");
        seal(self.env().encryption_key.as_deref().ok_or_else(refused)?)?.open(key).map_err(|_| refused())
    }

    /// Has the certificate signed. It is not kept yet.
    pub(super) async fn obtain(self: &Arc<Self>, wish: Wish, deadline: Deadline) -> Result<ManagedCertificate> {
        // Only what a host answers itself needs nobody else.
        let cloudflare = match self.cloudflare() {
            None if wish.signer == Signer::OverHttp => None,
            found => Some(found.ok_or_else(no_token)?),
        };
        if let (Signer::OriginPull, Some(cloudflare)) = (wish.signer, &cloudflare) {
            return self.obtain_for_zone(cloudflare, wish, deadline).await;
        }
        let (host, is_rsa) = (wish.host.clone(), wish.is_rsa);
        let request = self.run(move |_| Request::of(&host, is_rsa)).await?;
        let (host, signing) = (wish.host.as_str(), request.signing.der());
        let (provider_id, cert_pem) = match &cloudflare {
            Some(cloudflare) if wish.signer == Signer::Cloudflare => {
                let pem = request.signing.pem().map_err(Error::internal)?;
                cloudflare.sign(&pem, host, wish.is_rsa).await?
            }
            Some(cloudflare) if wish.signer != Signer::OverHttp => {
                let by = Records { cloudflare, zone: &wish.zone, control: self, deadline };
                (String::new(), self.sign_by_acme(host, signing, &by, deadline).await?)
            }
            _ => (String::new(), self.sign_for_itself(host, signing, deadline).await?),
        };
        let checked = pair(cert_pem.as_bytes(), request.key.as_bytes()).map(drop);
        let ends = checked.and_then(|()| {
            let ends = expiry(cert_pem.as_bytes()).map(|(_, ends)| ends);
            ends.ok_or_else(|| Error::new(Code::UNAVAILABLE, "the certificate that was signed cannot be read"))
        });
        let not_after = match ends {
            Ok(ends) => ends,
            Err(e) => {
                if let Some(cloudflare) = &cloudflare {
                    self.forget(cloudflare, &wish, &provider_id).await;
                }
                return Err(e);
            }
        };
        let left = not_after - seconds();
        // A year's is renewed a month before; shorter ones with a third to go.
        let renew_after = not_after - RENEWED.min(left / 3);
        self.made(&wish, provider_id, cert_pem, &request.key, (not_after, renew_after))
    }

    fn made(
        &self,
        wish: &Wish,
        provider_id: String,
        cert_pem: String,
        key: &str,
        (not_after, renew_after): (i64, i64),
    ) -> Result<ManagedCertificate> {
        Ok(ManagedCertificate {
            hosts: wish.host.clone(),
            issuer: wish.signer.name().into(),
            key_type: if wish.is_rsa { "rsa-2048" } else { "ecdsa-p256" }.into(),
            cert_pem,
            key_pem: self.closed(key)?,
            not_after,
            renew_after,
            zone_id: wish.zone.clone(),
            provider_id,
            ..ManagedCertificate::default()
        })
    }

    pub(super) async fn sign_by_acme(
        self: &Arc<Self>,
        host: &str,
        signing: &[u8],
        by: &impl Prove,
        deadline: Deadline,
    ) -> Result<String> {
        let (at, account) = self.run(|control| control.acme_account()).await?;
        let authority = Authority::meet(&at, &account, deadline, self.services(ServicesAt::is_test)).await?;
        authority.sign(host, signing, by).await
    }

    /// Who the gateway is to the authority that speaks ACME, and where that
    /// is.
    pub(super) fn acme_account(&self) -> Result<(String, Account)> {
        let tls = self.config().tls.clone().unwrap_or_default();
        let acme = tls.acme.unwrap_or_default();
        let at = if acme.ca_server.trim().is_empty() { acme::USUAL } else { acme.ca_server.trim() }.to_owned();
        let email = if acme.email.trim().is_empty() { tls.email } else { acme.email };
        let held = self.trust()?.account(&at, &|| self.closed(&acme::new_key()?))?;
        let account = Account::read(&self.opened(&held.key)?, &email)?;
        Ok((at, account))
    }

    /// Signs a zone's certificate and gives it to Cloudflare. It comes back
    /// once Cloudflare shows it: the one it replaces may be taken back then.
    async fn obtain_for_zone(
        self: &Arc<Self>,
        cloudflare: &Cloudflare,
        wish: Wish,
        deadline: Deadline,
    ) -> Result<ManagedCertificate> {
        let (zone, now) = (wish.host.clone(), seconds());
        let issued = self.run(move |control| control.zone_authority()?.sign_zone(&zone, now)).await?;
        let (id, mut is_shown) = cloudflare.give(&wish.zone, &issued.certificate, &issued.key).await?;
        let (longest, every) = self.services(|at| (SHOWN.0.min(at.patience * 2), at.pause(SHOWN.1)));
        let deadline = deadline.or_after(longest);
        while !is_shown {
            let looked = match deadline.pause(every).await {
                Ok(()) => cloudflare.is_shown(&wish.zone, &id).await,
                Err(_) => Err(Error::new(Code::TIMEOUT, "Cloudflare has not begun to show the zone's certificate")),
            };
            match looked {
                Ok(now) => is_shown = now,
                Err(e) => {
                    self.forget(cloudflare, &wish, &id).await;
                    return Err(e);
                }
            }
        }
        self.made(&wish, id, issued.certificate, &issued.key, (issued.ends_at, issued.ends_at - RENEWED))
    }

    async fn forget(&self, cloudflare: &Cloudflare, wish: &Wish, id: &str) {
        if let Err(e) = revoke(cloudflare, wish.signer, &wish.zone, id).await {
            let why = "a certificate that is not used could not be revoked; revoke it at Cloudflare";
            self.log(Level::Warn, why, &[("id", &id), ("host", &wish.host), ("err", &e.message)]);
        }
    }

    /// Has who signed a certificate no longer stand for it.
    pub(super) async fn give_back(&self, held: &ManagedCertificate) -> Result<()> {
        let Some(signer) = Signer::named(&held.issuer) else { return Ok(()) };
        if matches!(signer, Signer::LetsEncrypt | Signer::OverHttp) {
            return Ok(());
        }
        revoke(&self.cloudflare().ok_or_else(no_token)?, signer, &held.zone_id, &held.provider_id).await
    }

    /// Writes a certificate where listeners read it: first its key, so that
    /// who finds the two not to fit keeps what it had.
    fn keep_managed(&self, held: &ManagedCertificate) -> Result<()> {
        let key = self.opened(&held.key_pem)?;
        self.keep_if_new(MANAGED, &[(&format!("{}.key", held.id), &key), (&format!("{}.crt", held.id), &held.cert_pem)])
    }

    /// Has a certificate signed for a host and adds it to the settings, or
    /// leaves nothing of it. Answers what the settings call it.
    pub(super) async fn install(self: &Arc<Self>, wish: Wish, deadline: Deadline, by: &By<'_>) -> Result<String> {
        let (signer, host) = (wish.signer, wish.host.clone());
        let mut new = self.obtain(wish, deadline).await?;
        new.id = secret::identifier()?;
        let (id, kept, note, is_admin) = (format!("{PREFIX}{}", new.id), new.clone(), by.note.clone(), by.is_admin);
        let done = self.run(move |control| {
            control.trust()?.add_managed(&mut new)?;
            let listed = control.keep_managed(&new).and_then(|()| {
                let by = if signer == Signer::Cloudflare { "Cloudflare Origin CA" } else { "Let's Encrypt" };
                let file = |end: &str| format!("{MANAGED}/{}.{end}", new.id);
                let entry = v1::Certificate {
                    id: format!("{PREFIX}{}", new.id),
                    name: format!("{host} ({by})"),
                    cert_file: file("crt"),
                    key_file: file("key"),
                    ..v1::Certificate::default()
                };
                control.edit_settings(is_admin, note, |config| config.tls.get_or_insert_default().certificates.push(entry))
            });
            listed.inspect_err(|_| drop(control.trust().and_then(|trust| trust.remove_managed(&new.id))))
        });
        if let Err(e) = done.await {
            if let Err(more) = self.give_back(&kept).await {
                self.log(Level::Warn, "a certificate that is not used could not be revoked", &[("err", &more.message)]);
            }
            return Err(e);
        }
        Ok(id)
    }

    /// Takes a certificate out of the settings, and has nobody stand for it
    /// any longer.
    pub(super) async fn uninstall(self: &Arc<Self>, name: &str, by: &By<'_>) -> Result<()> {
        let Some(id) = name.strip_prefix(PREFIX).map(str::to_owned) else { return Ok(()) };
        let (name, note, is_admin) = (name.to_owned(), by.note.clone(), by.is_admin);
        let held = self.run(move |control| {
            control.edit_settings(is_admin, note, |config| {
                config.tls.get_or_insert_default().certificates.retain(|c| c.id != name);
            })?;
            let trust = control.trust()?;
            let held = trust.managed(&id)?;
            trust.remove_managed(&id)?;
            Ok(held)
        });
        match held.await? {
            Some(held) => self.give_back(&held).await,
            None => Ok(()),
        }
    }

    /// Renews what others signed and is due, a few at a time, each by one
    /// gateway alone.
    ///
    /// # Errors
    /// When the database cannot be used. What is not renewed says why, and
    /// is tried again.
    pub async fn renew_managed(self: &Arc<Self>) -> Result<()> {
        let names = Signer::ALL.map(Signer::name);
        let due = self.run(move |control| control.trust()?.take_due(&names, seconds(), MOST_RENEWED)).await?;
        for held in due {
            let (id, host) = (held.id.clone(), held.hosts.clone());
            if self.is_left_over(&held) {
                self.run(move |control| control.trust()?.remove_managed(&id)).await?;
                continue;
            }
            let is_new = held.cert_pem.is_empty();
            match self.renew_one(held).await {
                Ok(()) if is_new => self.log(Level::Info, "a host has its certificate", &[("host", &host)]),
                Ok(()) => self.log(Level::Info, "a certificate was renewed", &[("host", &host)]),
                Err(e) => {
                    let why = if is_new {
                        "a host could not be given a certificate; it is tried again in an hour"
                    } else {
                        "a certificate could not be renewed; the one there is serves until it ends"
                    };
                    self.log(Level::Warn, why, &[("host", &host), ("err", &e.message)]);
                    self.run(move |control| control.trust()?.blame_managed(&id, &e.message)).await?;
                }
            }
        }
        Ok(())
    }

    pub(super) async fn renew_one(self: &Arc<Self>, held: ManagedCertificate) -> Result<()> {
        let signer = Signer::named(&held.issuer).ok_or_else(|| Error::internal_msg("nobody signs it"))?;
        let (host, zone) = (held.hosts.clone(), held.zone_id.clone());
        let wish = Wish { signer, host, is_rsa: held.key_type == "rsa-2048", zone };
        let new = ManagedCertificate { id: held.id.clone(), ..self.obtain(wish, Deadline::after(PATIENCE)).await? };
        let kept = new.clone();
        let done = self.run(move |control| {
            if !control.trust()?.replace_managed(&new)? {
                return Ok((false, Ok(())));
            }
            Ok((true, if signer == Signer::OriginPull { Ok(()) } else { control.keep_managed(&new) }))
        });
        let (unused, done) = match done.await {
            // The old one is still presented, until the new one is written.
            Ok((true, Err(e))) => return Err(e),
            Ok((true, Ok(()))) => (held, Ok(())),
            // Removed meanwhile, or not written down: nobody has the new one.
            Ok((false, _)) => (kept, Ok(())),
            Err(e) => (kept, Err(e)),
        };
        // A key that leaked is of no use once what it was for is revoked.
        if let Err(e) = self.give_back(&unused).await {
            let why = "a certificate that was replaced could not be revoked";
            self.log(Level::Warn, why, &[("host", &unused.hosts), ("err", &e.message)]);
        }
        done
    }

    /// Writes what another gateway on the database had signed or renewed.
    ///
    /// # Errors
    /// When the database or the disk cannot be used.
    pub(super) fn keep_all_managed(&self, trust: &Trust) -> Result<()> {
        for page in 0.. {
            let (found, total) = trust.all_managed(page, MOST_LISTED)?;
            let served = |held: &&ManagedCertificate| {
                !held.cert_pem.is_empty() && Signer::named(&held.issuer).is_some_and(|signer| signer != Signer::OriginPull)
            };
            found.iter().filter(served).try_for_each(|held| self.keep_managed(held))?;
            if i64::from(page + 1) * i64::from(MOST_LISTED) >= total {
                break;
            }
        }
        Ok(())
    }
}

/// What a zone's certificate is stored as.
pub(super) fn zone_certificate(zone: &str) -> String {
    format!("{ZONE}{zone}")
}

async fn revoke(cloudflare: &Cloudflare, signer: Signer, zone: &str, id: &str) -> Result<()> {
    match signer {
        Signer::Cloudflare => cloudflare.revoke(id).await,
        Signer::OriginPull => cloudflare.take_back(zone, id).await,
        // It is never revoked for having been replaced.
        Signer::LetsEncrypt | Signer::OverHttp => Ok(()),
    }
}
