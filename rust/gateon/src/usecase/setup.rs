// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The first run: the database, the session key and the first administrator.

use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::PoisonError;

use beerus::{Code, Error, Result};
use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use gateon_proto::v1;

use super::accounts::Accounts;
use super::control::{Control, Standing};
use crate::data::{Db, Place};
use crate::domain::{fail, password, role, secret};

/// Whoever completes setup owns the gateway, so it takes proof of access to
/// the host: a token from its log or its data directory.
#[derive(Debug)]
pub(super) struct Token {
    value: String,
    /// Where it was written; an operator's own is not.
    file: Option<PathBuf>,
}

impl Token {
    /// The operator's own token, or a random one written to `setup-token`.
    pub(super) fn issue(chosen: Option<&str>, data_dir: &Path) -> Result<Self> {
        if let Some(chosen) = chosen {
            return Ok(Self { value: chosen.to_owned(), file: None });
        }
        let value = BASE64URL_NOPAD.encode(&secret::random::<32>()?);
        let file = data_dir.join("setup-token");
        // One that was left behind may be somebody else's to read.
        remove(&file)?;
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        writeln!(options.open(&file)?, "{value}")?;
        Ok(Self { value, file: Some(file) })
    }

    fn retire(self) -> Result<()> {
        self.file.as_deref().map_or(Ok(()), remove)
    }
}

fn remove(file: &Path) -> Result<()> {
    match fs::remove_file(file) {
        Err(e) if e.kind() != ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

/// What the database form of setup asks for, when it asks for anything.
fn requested(request: &v1::SetupRequest, data_dir: &Path) -> Result<Option<Place>> {
    if !request.database_url.trim().is_empty() {
        return Place::parse(&request.database_url, data_dir).map(Some);
    }
    request.database_config.as_ref().map_or(Ok(None), |config| Place::structured(config, data_dir))
}

fn has_database(auth: Option<&v1::AuthConfig>) -> bool {
    auth.is_some_and(|a| {
        !a.database_url.is_empty()
            || !a.sqlite_path.is_empty()
            || a.database_config.as_ref().is_some_and(|c| !c.driver.is_empty())
    })
}

impl Control {
    /// Whether the gateway waits for its first administrator. A database
    /// that cannot be read is no reason to let somebody set it up again.
    pub fn is_setup_required(&self) -> bool {
        match &*self.standing.read().unwrap_or_else(PoisonError::into_inner) {
            Standing::Open(accounts, _) => accounts.is_empty().unwrap_or(false),
            Standing::New => true,
            Standing::Down(_) => false,
        }
    }

    /// Whether nobody has said yet where the gateway keeps what it learns.
    pub fn is_new(&self) -> bool {
        matches!(&*self.standing.read().unwrap_or_else(PoisonError::into_inner), Standing::New)
    }

    /// The token setup asks for, when it is a random one: the log is one of
    /// the places it is found.
    pub fn setup_token(&self) -> Option<String> {
        let token = self.token.lock().unwrap_or_else(PoisonError::into_inner);
        token.as_ref().filter(|t| t.file.is_some()).map(|t| t.value.clone())
    }

    /// What the setup page has to ask. Where the database is, it tells only
    /// somebody with the token.
    pub fn setup_status(&self, token: &str) -> v1::IsSetupRequiredResponse {
        let is_required = self.is_setup_required();
        let config = self.globals.get();
        let mut status = v1::IsSetupRequiredResponse {
            required: is_required,
            session_key_from_environment: self.globals.has_session_key_reference(),
            ..v1::IsSetupRequiredResponse::default()
        };
        if is_required && has_database(config.auth.as_ref()) {
            status.database_configured = true;
            if self.prove(token).is_ok()
                && let Ok(place) = Place::configured(config.auth.as_ref(), &self.env.data_dir)
            {
                status.database_driver = place.driver().into();
                status.database_description = place.to_string();
            }
        }
        status
    }

    fn prove(&self, token: &str) -> Result<()> {
        let held = self.token.lock().unwrap_or_else(PoisonError::into_inner);
        if held.as_ref().is_some_and(|held| secret::is_same(&held.value, token.trim())) { Ok(()) } else { Err(no_token()) }
    }

    /// Tries the database setup would use.
    ///
    /// # Errors
    /// [`Code::FORBIDDEN`] once set up or without the token;
    /// [`Code::INVALID`] when the database cannot be used.
    pub fn test_database(&self, request: &v1::SetupRequest) -> Result<()> {
        if !self.is_setup_required() {
            return Err(Error::new(Code::FORBIDDEN, "test-db is only allowed during initial setup"));
        }
        self.prove(&request.setup_token)?;
        let place = match requested(request, &self.env.data_dir)? {
            Some(place) => place,
            None => Place::configured(self.globals.get().auth.as_ref(), &self.env.data_dir)?,
        };
        place.confine(&self.env.data_dir)?;
        Db::connect(&place).map(drop).map_err(|e| fail::invalid(e.message))
    }

    /// Sets the gateway up. What fails half way can be done again.
    ///
    /// # Errors
    /// [`fail::SET_UP`] when it is set up already; otherwise why not.
    pub fn setup(&self, request: &v1::SetupRequest) -> Result<()> {
        let mut token = self.token.lock().unwrap_or_else(PoisonError::into_inner);
        if !self.is_setup_required() {
            return Err(Error::new(*fail::SET_UP, "setup already completed"));
        }
        let config = self.globals.get();
        let key = match &config.auth {
            Some(auth) if self.globals.has_session_key_reference() => auth.paseto_secret.clone(),
            _ if request.paseto_secret.len() == 32 => request.paseto_secret.clone(),
            _ => return Err(fail::invalid("paseto secret must be exactly 32 characters")),
        };
        if !token.as_ref().is_some_and(|held| secret::is_same(&held.value, request.setup_token.trim())) {
            return Err(no_token());
        }
        password::check(&request.admin_password, request.admin_username.trim())?;
        let (opened, is_new_place) = self.setup_database(request, &config, &key)?;
        let standing = self.standing.read().unwrap_or_else(PoisonError::into_inner);
        let accounts = match opened.as_ref().unwrap_or(&standing) {
            Standing::Open(accounts, _) => accounts.clone(),
            _ => return Err(Error::internal_msg("setup has no database")),
        };
        drop(standing);
        accounts.appoint(&request.admin_username, &request.admin_password)?;
        self.save_setup(request, &key, is_new_place)?;
        accounts.set_session_key(&key)?;
        if let Some(opened) = opened {
            self.stand(opened);
        }
        token.take().map_or(Ok(()), Token::retire)
    }

    /// The database setup writes to, unless it is the one that is open, and
    /// whether the configuration is still to be told where it is.
    fn setup_database(
        &self,
        request: &v1::SetupRequest,
        config: &v1::GlobalConfig,
        key: &str,
    ) -> Result<(Option<Standing>, bool)> {
        let wanted = requested(request, &self.env.data_dir)?;
        let configured = Place::configured(config.auth.as_ref(), &self.env.data_dir)?;
        let is_named = has_database(config.auth.as_ref());
        if let Some(wanted) = wanted.as_ref().filter(|w| is_named && **w != configured) {
            return Err(fail::invalid(format!(
                "this gateway's configuration already names its database, and setup keeps it: {configured}, not {wanted}"
            )));
        }
        let is_open = matches!(&*self.standing.read().unwrap_or_else(PoisonError::into_inner), Standing::Open(..));
        if is_open && wanted.as_ref().is_none_or(|w| *w == configured) {
            return Ok((None, false));
        }
        let is_new = !is_named && wanted.is_some();
        let place = wanted.unwrap_or(configured);
        if !is_named {
            place.confine(&self.env.data_dir)?;
        }
        let db = Db::open(&place, self).map_err(|e| fail::invalid(format!("the database cannot be used: {}", e.message)))?;
        Ok((Some(self.stand_in(db, key)?), is_new))
    }

    fn save_setup(&self, request: &v1::SetupRequest, key: &str, is_new_place: bool) -> Result<()> {
        if let Some(config) = &request.logging_database_config
            && let Some(place) = Place::structured(config, &self.env.data_dir)?
        {
            place.confine(&self.env.data_dir)?;
        }
        if !request.logging_database_url.trim().is_empty() {
            Place::parse(&request.logging_database_url, &self.env.data_dir)?.confine(&self.env.data_dir)?;
        }
        let signature_key = HEXLOWER.encode(&secret::random::<32>()?);
        self.globals.update(|config| {
            let auth = config.auth.get_or_insert_default();
            auth.enabled = true;
            key.clone_into(&mut auth.paseto_secret);
            if is_new_place {
                request.database_url.trim().clone_into(&mut auth.database_url);
                auth.database_config.clone_from(&request.database_config);
            }
            let management = config.management.get_or_insert_default();
            for (given, kept) in
                [(&request.management_bind, &mut management.bind), (&request.management_port, &mut management.port)]
            {
                if !given.trim().is_empty() {
                    given.trim().clone_into(kept);
                }
            }
            // What is saved here is what the next start listens on.
            crate::config::Management::of(&self.env, Some(management))?;
            let audit = config.audit.get_or_insert_default();
            (audit.enabled, audit.sign_entries) = (true, true);
            if audit.signature_key.is_empty() {
                audit.signature_key = signature_key;
            }
            if !request.logging_database_url.trim().is_empty() || request.logging_database_config.is_some() {
                request.logging_database_url.trim().clone_into(&mut audit.database_url);
                audit.database_config.clone_from(&request.logging_database_config);
            }
            Ok(())
        })
    }
}

fn no_token() -> Error {
    Error::new(
        Code::FORBIDDEN,
        "a setup token is required: it is printed in the gateway's log at startup and saved as setup-token in its data directory, \
         or it is the value of GATEON_SETUP_TOKEN",
    )
}

impl Accounts {
    /// Makes `username` an administrator with this password, whether or not
    /// there is such an account.
    fn appoint(&self, username: &str, password: &str) -> Result<()> {
        let username = username.trim();
        let mut user =
            v1::User { username: username.into(), password: password.into(), role: role::ADMIN.into(), ..v1::User::default() };
        if let Some(held) = self.users.by_name(username)? {
            user.id = held.id;
        }
        let id = self.save(&user)?;
        // The one it had was sealed under a key that may be gone.
        if user.id.is_empty() { Ok(()) } else { self.reset_factor(&id).map(drop) }
    }
}
