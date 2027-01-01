// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Managing accounts.

use beerus::httpx::HttpInput;
use beerus::{Code, Error, Result};
use gateon_proto::v1;

use super::api::{Access, Api, At, json, may, number, text};
use super::sign_in::own_password;
use crate::domain::fail;
use crate::domain::role::{Action, Resource};

/// `{"success": true}`.
pub type Done = v1::DeleteUserResponse;

const WRITE: Access = Access::Role(Action::Write, Resource::Users);

/// Binds them.
pub fn bind(api: &mut Api) {
    api.op("ListUsers", Access::Role(Action::Read, Resource::Users))
        .rest("GET /v1/users", |input| {
            let size = number(input, "pageSize").max(number(input, "page_size"));
            Ok(v1::ListUsersRequest { page: number(input, "page"), page_size: size, search: text(input, "search") })
        })
        .run(async |at: At, request: v1::ListUsersRequest| at.run(move |c| c.accounts()?.list(&request)).await);
    api.op("UpdateUser", WRITE).rest("PUT /v1/users", |input| Ok(v1::UpdateUserRequest { user: Some(json(input)?) })).run(save);
    api.op("DeleteUser", WRITE).rest("DELETE /v1/users/{id}", |input| Ok(v1::DeleteUserRequest { id: id(input)? })).run(
        async |at: At, request: v1::DeleteUserRequest| {
            at.run(move |c| c.accounts()?.delete(&request.id)).await?;
            Ok(v1::DeleteUserResponse { success: true })
        },
    );
    api.op("ResetUserTwoFactor", WRITE)
        .rest("POST /v1/users/{id}/2fa/reset", |input| Ok(v1::ResetUserTwoFactorRequest { id: id(input)? }))
        .run(reset_factor);
    // Everybody changes their own; whose it is decides the rest.
    api.op("ChangePassword", Access::SignedIn).rest("POST /v1/users/password", json).run(change_password);
}

pub(super) fn id(input: &HttpInput<'_>) -> Result<String> {
    input
        .path("id")
        .filter(|id| !id.is_empty())
        .map(std::borrow::Cow::into_owned)
        .ok_or_else(|| fail::invalid("an id is required"))
}

async fn save(at: At, request: v1::UpdateUserRequest) -> Result<v1::UpdateUserResponse> {
    let user = request.user.ok_or_else(|| fail::invalid("a user is required"))?;
    if !user.password.is_empty() && user.id == at.caller.signed_in()?.id {
        return Err(Error::new(
            Code::FORBIDDEN,
            "change your own password with the password change, which asks for your current password",
        ));
    }
    at.run(move |c| c.accounts()?.save(&user)).await?;
    Ok(v1::UpdateUserResponse { success: true })
}

async fn reset_factor(at: At, request: v1::ResetUserTwoFactorRequest) -> Result<v1::ResetUserTwoFactorResponse> {
    if request.id == at.caller.signed_in()?.id {
        return Err(Error::new(
            Code::FORBIDDEN,
            "replace your own second factor from your profile, which asks for your password",
        ));
    }
    if !at.run(move |c| c.accounts()?.reset_factor(&request.id)).await? {
        return Err(Error::new(Code::NOT_FOUND, "no such user"));
    }
    Ok(v1::ResetUserTwoFactorResponse { success: true })
}

async fn change_password(at: At, request: v1::ChangePasswordRequest) -> Result<v1::ChangePasswordResponse> {
    if request.id.is_empty() || request.password.is_empty() {
        return Err(fail::invalid("id and password are required"));
    }
    let session = at.caller.signed_in()?;
    let is_own = session.id == request.id;
    if !is_own {
        may(&at.control, session, Action::Write, Resource::Users)?;
    } else if request.current_password.is_empty() {
        return Err(fail::invalid("your current password is required to change it"));
    }
    at.run(move |c| {
        let current = is_own.then_some(request.current_password.as_str());
        c.accounts()?.set_password(&request.id, &request.password, current)
    })
    .await
    .map_err(own_password)?;
    Ok(v1::ChangePasswordResponse { success: true })
}
