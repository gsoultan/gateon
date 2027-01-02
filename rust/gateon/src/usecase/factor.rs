// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The second factor: an authenticator app, and ten recovery codes.

use std::net::IpAddr;

use beerus::Result;
use gateon_proto::v1;

use super::accounts::Accounts;
use super::bindings;
use crate::data::User;
use crate::domain::{fail, secret, totp};

/// How long five wrong codes lock an account.
const LOCK: i64 = 15 * 60;

/// A factor to put into an authenticator app.
#[derive(Clone, Debug)]
pub struct Enrolment {
    /// The account.
    pub id: String,
    /// What the app is given.
    pub secret: String,
    /// The same as a picture.
    pub qr_code: String,
    /// Each signs in once without the app.
    pub recovery_codes: Vec<String>,
    /// Proves the password step to [`Accounts::verify`].
    pub challenge: String,
}

impl Accounts {
    /// Starts the first enrolment of an account, which has to have one before
    /// it gets a session.
    ///
    /// # Errors
    /// Those of [`Accounts::sign_in`]; an account that is enrolled is refused
    /// like a wrong password, so this does not tell which are.
    pub fn enrol(&self, username: &str, password: &str, from: IpAddr) -> Result<Enrolment> {
        let user = self.check_password(username, password, from)?;
        if user.two_factor_enabled {
            return Err(fail::credentials());
        }
        self.begin(&user)
    }

    /// Starts an enrolment from inside a session. An account that has a
    /// factor keeps it until a code from the new one is seen.
    ///
    /// # Errors
    /// Those of [`Accounts::confirm_password`].
    pub fn enrol_again(&self, id: &str, password: &str) -> Result<Enrolment> {
        let user = self.confirm_password(id, password)?;
        self.begin(&user)
    }

    fn begin(&self, user: &User) -> Result<Enrolment> {
        let secret = totp::new_secret()?;
        let (recovery_codes, hashes) = self.hashing(secret::recovery_codes)?;
        let (sealed, hashes) = (self.keys().seal.close(&secret)?, hashes.join(","));
        let challenge = if user.two_factor_enabled {
            self.challenge(&user.id, Some((sealed, hashes)))?
        } else {
            self.users.set(&user.id, vec![User::TWO_FACTOR_SECRET.set(sealed), User::RECOVERY_CODES.set(hashes)])?;
            self.challenge(&user.id, None)?
        };
        let qr_code = totp::qr_code(&user.username, &secret)?;
        Ok(Enrolment { id: user.id.clone(), secret, qr_code, recovery_codes, challenge })
    }

    /// Checks a code, which completes an enrolment or a sign-in and opens a
    /// session.
    ///
    /// # Errors
    /// [`fail::challenge`], [`fail::locked`], [`fail::code`] or
    /// [`fail::disabled`].
    pub fn verify(&self, challenge: &str, id: &str, code: &str) -> Result<(String, v1::User)> {
        let challenge = self.keys().signer.read_challenge(challenge, id)?;
        let user = self.users.by_id(id)?.ok_or_else(fail::challenge)?;
        if !bindings::of(&user).is_some_and(|b| secret::is_same(&b, &challenge.binding)) {
            return Err(fail::challenge());
        }
        self.users.charge(id, (self.clock)(), (self.clock)() + LOCK)?;
        match &challenge.replacement {
            Some((sealed, hashes)) => self.replace(&user, sealed, hashes, code)?,
            None => self.accept(&user, code)?,
        }
        self.users.absolve(id)?;
        self.bindings.forget(id);
        self.open_session(id)
    }

    fn accept(&self, user: &User, code: &str) -> Result<()> {
        if user.two_factor_secret.is_empty() {
            return Err(fail::code());
        }
        let secret = self.keys().seal.open(&user.two_factor_secret)?;
        if let Some(step) = totp::step_of(&secret, code, (self.clock)()) {
            if !self.users.spend_step(&user.id, step)? {
                return Err(fail::code());
            }
            if !user.two_factor_enabled {
                self.users.set(&user.id, vec![User::TWO_FACTOR_ENABLED.set(true), User::TWO_FACTOR_PENDING.set(false)])?;
            }
            return Ok(());
        }
        // A recovery code proves nothing about an app that was never set up.
        if !user.two_factor_enabled {
            return Err(fail::code());
        }
        let hashes: Vec<&str> = user.recovery_codes.split(',').filter(|h| !h.is_empty()).collect();
        let used = self.hashing(|| Ok(secret::find_recovery_code(&hashes, code)))?.ok_or_else(fail::code)?;
        let left: Vec<&str> = hashes.iter().enumerate().filter(|(i, _)| *i != used).map(|(_, h)| *h).collect();
        if self.users.spend_recovery_code(user, &left.join(","))? { Ok(()) } else { Err(fail::code()) }
    }

    fn replace(&self, user: &User, sealed: &str, hashes: &str, code: &str) -> Result<()> {
        let secret = self.keys().seal.open(sealed).map_err(|_| fail::challenge())?;
        let step = totp::step_of(&secret, code, (self.clock)()).ok_or_else(fail::code)?;
        if !self.users.spend_step(&user.id, step)? {
            return Err(fail::code());
        }
        // The challenge that brought this factor is worth nothing twice: the
        // step it needs is spent, and raising the epoch voids it altogether.
        self.users.set(
            &user.id,
            vec![
                User::TWO_FACTOR_ENABLED.set(true),
                User::TWO_FACTOR_SECRET.set(sealed),
                User::RECOVERY_CODES.set(hashes),
                User::TWO_FACTOR_PENDING.set(false),
                User::SESSION_EPOCH.set(user.session_epoch + 1),
            ],
        )?;
        Ok(())
    }

    /// The account, when `password` is its own. For a caller with a session,
    /// whose wrong guesses count like wrong codes.
    ///
    /// # Errors
    /// [`fail::credentials`], [`fail::locked`], [`fail::disabled`] or
    /// [`fail::busy`].
    pub(super) fn confirm_password(&self, id: &str, password: &str) -> Result<User> {
        let user = self.users.by_id(id)?.ok_or_else(fail::credentials)?;
        self.users.charge(id, (self.clock)(), (self.clock)() + LOCK)?;
        if !self.hashing(|| Ok(secret::is_password(Some(&user.password), password)))? {
            return Err(fail::credentials());
        }
        if user.disabled {
            return Err(fail::disabled());
        }
        self.users.absolve(id)?;
        Ok(user)
    }

    /// Removes an account's second factor and ends its sessions; it enrols
    /// again when it next signs in. False when there is no such account.
    ///
    /// # Errors
    /// When the database cannot be written.
    pub fn reset_factor(&self, id: &str) -> Result<bool> {
        let found = self.users.set(
            id,
            vec![
                User::TWO_FACTOR_ENABLED.set(false),
                User::TWO_FACTOR_SECRET.set(""),
                User::RECOVERY_CODES.set(""),
                User::TWO_FACTOR_PENDING.set(true),
            ],
        )?;
        self.sign_out(id)?;
        Ok(found)
    }
}
