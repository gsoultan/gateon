// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Changing the settings of the gateway as a whole.

use std::sync::PoisonError;

use beerus::Result;
use data_encoding::HEXLOWER;
use gateon_proto::v1;

use super::control::Control;
use super::store::server;
use super::trail::Note;
use crate::config::Management;
use crate::domain::fail::invalid;
use crate::domain::{boundary, policy, secret, settings};

fn session_key(config: &v1::GlobalConfig) -> &str {
    config.auth.as_ref().map_or("", |a| &a.paseto_secret)
}

/// What changed between the two, without the values: some are secret.
fn changes(stored: &v1::GlobalConfig, now: &v1::GlobalConfig) -> String {
    let sections = boundary::sections(stored, now);
    if sections.is_empty() {
        return "Saved the settings, with nothing changed".into();
    }
    let mut text = format!("Changed the settings: {}", sections.join(", "));
    let (was, is) = (stored.audit.clone().unwrap_or_default(), now.audit.clone().unwrap_or_default());
    let days = |a: &v1::AuditConfig| a.retention_days;
    for (what, was, is) in [
        ("audit.enabled", was.enabled.to_string(), is.enabled.to_string()),
        ("audit.sign_entries", was.sign_entries.to_string(), is.sign_entries.to_string()),
        ("audit.retention_days", days(&was).to_string(), days(&is).to_string()),
    ] {
        if was != is {
            text.push_str(&format!("; {what} from {was} to {is}"));
        }
    }
    if was.signature_key != is.signature_key {
        text.push_str("; the key entries are signed with was replaced");
    }
    text
}

impl Control {
    /// The settings as somebody who may change them sees them, or somebody
    /// who may only read.
    pub fn show_settings(&self, can_write: bool) -> v1::GlobalConfig {
        self.globals.show(can_write)
    }

    /// Replaces the settings. Sections that are left out stay as they are.
    ///
    /// # Errors
    /// What is not the caller's to change, or could not be carried out.
    pub fn save_settings(&self, update: v1::GlobalConfig, is_admin: bool, note: Note) -> Result<()> {
        let _one = self.saving.lock().unwrap_or_else(PoisonError::into_inner);
        self.settle(update, is_admin, note)
    }

    fn settle(&self, update: v1::GlobalConfig, is_admin: bool, note: Note) -> Result<()> {
        let stored = self.globals.get();
        self.replace_settings(&stored, update, is_admin)?;
        let now = self.globals.get();
        let note = Note { details: changes(&stored, &now), ..note };
        // Turning the trail off, or moving it, is the last thing it tells
        // where it was.
        let was_kept = stored.audit.as_ref().is_none_or(|a| a.enabled);
        self.note_under(if was_kept { &stored } else { &now }, note);
        Ok(())
    }

    /// Changes some of the settings as they are, with nobody else changing
    /// them meanwhile.
    ///
    /// # Errors
    /// As [`Control::save_settings`].
    pub(super) fn edit_settings(&self, is_admin: bool, note: Note, change: impl FnOnce(&mut v1::GlobalConfig)) -> Result<()> {
        let _one = self.saving.lock().unwrap_or_else(PoisonError::into_inner);
        let mut update = self.show_settings(true);
        change(&mut update);
        self.settle(update, is_admin, note)
    }

    fn replace_settings(&self, stored: &v1::GlobalConfig, update: v1::GlobalConfig, is_admin: bool) -> Result<()> {
        let mut received = self.globals.receive(update, is_admin)?;
        let proposed = &mut received.config;
        // What was found out about a certificate is no setting.
        proposed.tls.iter_mut().flat_map(|t| &mut t.certificates).for_each(|c| c.validation = None);
        if !is_admin {
            settings::authorize(stored, proposed)?;
        }
        let is_geoip = |config: &v1::GeoIPConfig| self.geoip(Some(config)).is_some();
        settings::check(stored, proposed, &settings::Host { clamav_images: &self.env.clamav_images, is_geoip: &is_geoip })?;
        if proposed.management != stored.management {
            // The next start would fail over it.
            Management::of(&self.env, proposed.management.as_ref())?;
        }
        if proposed.redis != stored.redis
            && server(proposed.redis.as_ref(), &self.env.redis)?.is_none()
            && proposed.redis.as_ref().is_some_and(|redis| redis.enabled)
        {
            return Err(invalid("redis.addr: it is switched on, and nothing says where it is"));
        }
        if proposed.security_advanced != stored.security_advanced {
            policy::check_everywhere(proposed.security_advanced.as_ref())?;
        }
        if let Some(waf) = proposed.waf.as_ref().filter(|waf| stored.waf.as_ref() != Some(waf)) {
            super::link::check(waf)?;
        }
        if let Some(audit) = proposed.audit.as_mut().filter(|a| a.sign_entries && a.signature_key.is_empty()) {
            audit.signature_key = HEXLOWER.encode(&secret::random::<32>()?);
        }
        let held = stored.tls.as_ref().map_or(&[][..], |t| &t.certificates);
        for one in proposed.tls.iter().flat_map(|t| &t.certificates).filter(|one| !held.contains(one)) {
            // One that is there already may have lost its files: that must not
            // keep anybody from changing something else.
            self.try_certificate(one).map_err(|e| invalid(format!("the certificate {:?}: {}", one.name, e.message)))?;
        }
        if proposed.audit != stored.audit {
            self.try_trail(proposed)?;
        }
        let (old, new) = (session_key(stored).to_owned(), session_key(proposed).to_owned());
        if new == old {
            return self.globals.replace(received);
        }
        if self.globals.has_session_key_reference() {
            return Err(invalid("auth.paseto_secret: the session key comes from the environment; change it there and restart"));
        }
        // Every session ends, which is what a key that may have leaked is
        // replaced for.
        let accounts = self.accounts()?;
        accounts.set_session_key(&new).map_err(|e| invalid(format!("auth.paseto_secret: {}", e.message)))?;
        self.globals.replace(received).inspect_err(|_| {
            // The gateway will start with the old one.
            let _ = accounts.set_session_key(&old);
        })
    }
}
