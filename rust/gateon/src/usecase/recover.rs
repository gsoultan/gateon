// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Giving the gateway back to whoever has the host.

use std::path::PathBuf;

use beerus::{Code, Error, Result};
use data_encoding::BASE64URL_NOPAD;
use gateon_proto::v1;

use super::accounts::Accounts;
use super::control::Control;
use super::trail::Note;
use crate::config::{Env, Globals};
use crate::data::Place;
use crate::domain::{password, role, secret};

/// An account that somebody can sign in to again.
pub struct Recovered {
    /// Its new password, which is shown once.
    pub password: String,
    /// Whether there was no such account.
    pub is_new: bool,
    /// The accounts whose sessions were ended: all of them.
    pub ended: u64,
}

/// A random password that the rules let pass.
fn fresh(username: &str) -> Result<String> {
    for _ in 0..8 {
        let password = BASE64URL_NOPAD.encode(&secret::random::<18>()?);
        if password::check(&password, username).is_ok() {
            return Ok(password);
        }
    }
    Err(Error::internal_msg("no random password passes the rules"))
}

impl Accounts {
    /// Makes `username` an administrator who can sign in with a new password
    /// and has to enrol a second factor then, and ends every session of
    /// everybody.
    ///
    /// Who has an administrator's session can change every password and
    /// delete every other account, and the dashboard is then no way back in.
    ///
    /// # Errors
    /// [`Code::NOT_FOUND`] when there is no such account and `may_create` is
    /// not set.
    pub fn recover(&self, username: &str, may_create: bool) -> Result<Recovered> {
        let known = self.users.by_name(username)?;
        if known.is_none() && !may_create {
            return Err(Error::new(Code::NOT_FOUND, format!("there is no account {username:?}; --create makes it")));
        }
        let (password, is_new) = (fresh(username)?, known.is_none());
        let id = self.save(&v1::User {
            id: known.map(|user| user.id).unwrap_or_default(),
            username: username.to_owned(),
            password: password.clone(),
            role: role::ADMIN.to_owned(),
            two_factor_pending: true,
            ..v1::User::default()
        })?;
        self.reset_factor(&id)?;
        self.users.absolve(&id)?;
        Ok(Recovered { password, is_new, ended: self.end_all_sessions()? })
    }
}

impl Control {
    /// Recovers an account as [`Accounts::recover`] does, and writes down
    /// that it was done.
    ///
    /// # Errors
    /// Those, and when there are no accounts yet.
    pub fn recover(&self, username: &str, may_create: bool) -> Result<Recovered> {
        let recovered = self.accounts()?.recover(username, may_create)?;
        let verb = if recovered.is_new { "Created" } else { "Reset" };
        self.note(Note {
            who: "root@host".to_owned(),
            ip: std::net::Ipv4Addr::LOCALHOST.into(),
            action: "admin_reset",
            resource: "auth",
            details: format!(
                "{verb} administrator {username} from the host: new password, second factor owed, sessions of {} accounts ended",
                recovered.ended
            ),
        });
        self.send_last_copies();
        Ok(recovered)
    }
}

/// The files of the databases that the settings in `env` name, for those that
/// are files.
///
/// # Errors
/// When the settings cannot be read.
pub fn database_files(env: &Env) -> Result<Vec<PathBuf>> {
    let config = Globals::load(&env.files.global, env.encryption_key.as_deref())?.get();
    let places = [
        Some(Place::configured(config.auth.as_ref(), &env.data_dir)?),
        Place::of_trail(config.audit.as_ref(), config.auth.as_ref(), &env.data_dir)?,
    ];
    let file = |place| if let Place::Sqlite(path) = place { Some(path) } else { None };
    Ok(places.into_iter().flatten().filter_map(file).collect())
}
