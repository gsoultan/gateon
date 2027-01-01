// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Changing the settings of the gateway as a whole.

use std::path::Path;
use std::sync::PoisonError;

use beerus::Result;
use data_encoding::HEXLOWER;
use gateon_proto::v1;

use super::control::Control;
use crate::config::Management;
use crate::data::geoip;
use crate::domain::fail::invalid;
use crate::domain::{secret, settings};

fn session_key(config: &v1::GlobalConfig) -> &str {
    config.auth.as_ref().map_or("", |a| &a.paseto_secret)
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
    pub fn save_settings(&self, update: v1::GlobalConfig, is_admin: bool) -> Result<()> {
        let _one = self.saving.lock().unwrap_or_else(PoisonError::into_inner);
        let stored = self.globals.get();
        let mut received = self.globals.receive(update, is_admin)?;
        let proposed = &mut received.config;
        // What was found out about a certificate is no setting.
        proposed.tls.iter_mut().flat_map(|t| &mut t.certificates).for_each(|c| c.validation = None);
        if !is_admin {
            settings::authorize(&stored, proposed)?;
        }
        let is_geoip = |path: &str| geoip::is_database(Path::new(path));
        settings::check(&stored, proposed, &settings::Host { clamav_images: &self.env.clamav_images, is_geoip: &is_geoip })?;
        if proposed.management != stored.management {
            // The next start would fail over it.
            Management::of(&self.env, proposed.management.as_ref())?;
        }
        if let Some(audit) = proposed.audit.as_mut().filter(|a| a.sign_entries && a.signature_key.is_empty()) {
            audit.signature_key = HEXLOWER.encode(&secret::random::<32>()?);
        }
        let (old, new) = (session_key(&stored).to_owned(), session_key(proposed).to_owned());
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
