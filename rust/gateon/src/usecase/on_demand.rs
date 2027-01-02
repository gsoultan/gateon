// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The certificates of the hosts that are to have one without anybody
//! adding it.

use std::sync::{Arc, PoisonError, RwLock};

use beerus::{Level, Result};

use super::acme::{Deadline, Prove};
use super::control::Control;
use super::greeted::{Greeted, InHandshake};
use super::plan::Plan;
use crate::data::ManagedCertificate;
use crate::domain::managed::Signer;
use crate::domain::on_demand::{self, Way};
use crate::domain::publish::host_name;

/// What answers to an authority's tokens: the mark of the account's key. It
/// is the same for every host and every token, so any gateway on the
/// database can answer for the one that asked for the certificate.
#[derive(Debug, Default)]
pub struct Mark {
    mark: RwLock<Option<Arc<str>>>,
    /// What is presented to who looks in a handshake.
    pub(super) greeted: Greeted,
}

/// The answer is there before anybody asks.
pub(super) struct Answered;

impl Prove for Answered {
    const KIND: &str = "http-01";

    async fn show(&self, _: &str, _: &str) -> Result<String> {
        Ok(String::new())
    }

    async fn hide(&self, _: String) {}
}

impl Control {
    /// Puts down the hosts that lack their certificate, for one gateway to
    /// have it signed, and sees to it that this one can answer for them.
    ///
    /// # Errors
    /// When the database cannot be used, or there are too many.
    pub fn tend_hosts(&self) -> Result<()> {
        let plan = self.plan();
        if plan.wanted.is_empty() {
            return Ok(());
        }
        let mark = self.acme_account()?.1.mark();
        *self.mark.mark.write().unwrap_or_else(PoisonError::into_inner) = Some(mark.into());
        let trust = self.trust()?;
        for host in &plan.secured.lacking {
            let id = on_demand::id(host);
            if trust.managed(&id)?.is_none() {
                let (hosts, issuer) = (host.clone(), Signer::OverHttp.name().into());
                trust.add_managed(&mut ManagedCertificate { id, hosts, issuer, ..ManagedCertificate::default() })?;
            }
        }
        Ok(())
    }

    /// Has the request `signing` signed for a host that shows itself that it
    /// is ours, as the settings want it to.
    pub(super) async fn sign_for_itself(self: &Arc<Self>, host: &str, signing: &[u8], deadline: Deadline) -> Result<String> {
        let wanted = self.config().tls.as_ref().and_then(|tls| tls.acme.as_ref()).map(|acme| acme.challenge_type.clone());
        let wanted = wanted.unwrap_or_default();
        let way = Way::named(&wanted).unwrap_or_else(|| {
            // It came from a file or the environment.
            let why = "there is no such ACME challenge; hosts are shown to be ours by HTTP-01";
            self.log(Level::Warn, why, &[("challenge_type", &wanted)]);
            Way::Path
        });
        match way {
            Way::Path => self.sign_by_acme(host, signing, &Answered, deadline).await,
            Way::Handshake => self.sign_by_acme(host, signing, &InHandshake(&self.mark.greeted), deadline).await,
        }
    }

    /// Whether nobody wants a certificate any longer that was had unasked.
    pub(super) fn is_left_over(&self, held: &ManagedCertificate) -> bool {
        held.issuer == Signer::OverHttp.name() && !self.plan().wanted.contains(&held.hosts)
    }

    /// What `host` says at `path` when a certificate authority looks whether
    /// it is ours. None when it is not one of those that have their
    /// certificate from here: then the request is like any other.
    pub fn proof(&self, plan: &Plan, host: &str, path: &str) -> Option<String> {
        let token = on_demand::token(path)?;
        if !plan.wanted.contains(&host_name(host)) {
            return None;
        }
        let mark = self.mark.mark.read().unwrap_or_else(PoisonError::into_inner).clone()?;
        Some(format!("{token}.{mark}"))
    }
}
