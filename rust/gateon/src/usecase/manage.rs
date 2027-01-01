// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Managing accounts.

use beerus::{Code, Error, Result};
use gateon_proto::v1;

use super::accounts::{Accounts, public};
use crate::data::User;
use crate::domain::{fail, password, role, secret};

fn no_such_user() -> Error {
    Error::new(Code::NOT_FOUND, "no such user")
}

impl Accounts {
    /// Some of the accounts.
    ///
    /// # Errors
    /// When the database cannot be read.
    pub fn list(&self, request: &v1::ListUsersRequest) -> Result<v1::ListUsersResponse> {
        let (page, size) = (u32::try_from(request.page).unwrap_or(0), u32::try_from(request.page_size).unwrap_or(0));
        let found = self.users.list(page, size, &request.search)?;
        Ok(v1::ListUsersResponse {
            users: found.users.iter().map(public).collect(),
            total_count: i32::try_from(found.total).unwrap_or(i32::MAX),
            page: request.page,
            page_size: request.page_size,
        })
    }

    /// Adds an account, or changes the one `user` names. Returns its id.
    ///
    /// # Errors
    /// [`Code::INVALID`] for a role or password that will not do,
    /// [`Code::CONFLICT`] for a name that is taken or when nobody would be
    /// left to manage accounts, [`Code::NOT_FOUND`] for an id nobody has.
    pub fn save(&self, user: &v1::User) -> Result<String> {
        if !role::is_role(&user.role) {
            return Err(fail::invalid("invalid role: must be admin, operator, or viewer"));
        }
        let username = user.username.trim();
        if username.is_empty() || username.len() > 255 || username.contains(char::is_control) {
            return Err(fail::invalid("a username is required, of at most 255 bytes and no control characters"));
        }
        if user.id.is_empty() {
            return self.add(username, user);
        }
        let mut changes = vec![User::USERNAME.set(username)];
        if !user.password.is_empty() {
            password::check(&user.password, username)?;
            changes.push(User::PASSWORD.set(self.hashing(|| secret::hash(&user.password))?));
        }
        let held = self.users.by_id(&user.id)?.ok_or_else(no_such_user)?;
        if !held.two_factor_enabled {
            changes.push(User::TWO_FACTOR_PENDING.set(user.two_factor_pending));
        }
        let found = self.users.set_standing(&user.id, &user.role, user.disabled, changes)?;
        self.bindings.forget(&user.id);
        if found { Ok(user.id.clone()) } else { Err(no_such_user()) }
    }

    fn add(&self, username: &str, user: &v1::User) -> Result<String> {
        password::check(&user.password, username)?;
        let mut new = User {
            id: secret::identifier()?,
            username: username.to_owned(),
            password: self.hashing(|| secret::hash(&user.password))?,
            role: user.role.clone(),
            created_at: (self.clock)(),
            disabled: user.disabled,
            two_factor_pending: user.two_factor_pending,
            ..User::default()
        };
        self.users.add(&mut new)?;
        Ok(new.id)
    }

    /// Removes an account; false when there was none.
    ///
    /// # Errors
    /// [`Code::CONFLICT`] when it is the last administrator.
    pub fn delete(&self, id: &str) -> Result<bool> {
        let found = self.users.delete(id)?;
        self.bindings.forget(id);
        Ok(found)
    }

    /// Gives an account a new password, which ends its sessions. Its owner
    /// has to know the `current` one: a session alone is what a stolen
    /// laptop has.
    ///
    /// # Errors
    /// [`Code::INVALID`] for a password that will not do,
    /// [`Code::NOT_FOUND`], or those of confirming the current one.
    pub fn set_password(&self, id: &str, new: &str, current: Option<&str>) -> Result<()> {
        let user = self.users.by_id(id)?.ok_or_else(no_such_user)?;
        password::check(new, &user.username)?;
        if let Some(current) = current {
            self.confirm_password(id, current)?;
        }
        let hash = self.hashing(|| secret::hash(new))?;
        self.users.set(id, vec![User::PASSWORD.set(hash)])?;
        self.bindings.forget(id);
        Ok(())
    }
}
