// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The first run, signing in and signing out.

use beerus::{Code, Ctx, Error, Result};
use gateon_proto::v1;
use kinetio_http::Request;
use kinetio_http::json::{self as writer, ToJson};

use super::accounts::Done;
use super::answer;
use super::api::{Access, Api, At, json, nothing, text};
use super::caller::Caller;
use crate::domain::fail;
use crate::domain::token::Session;

/// Binds them.
pub fn bind(api: &mut Api) {
    setup(api);
    api.op("Login", Access::Anyone).rest("POST /v1/login", json).status(login_status).run(
        async |at: At, request: v1::LoginRequest| {
            let from = at.caller.ip;
            let step = at.run(move |c| c.accounts()?.sign_in(&request.username, &request.password, from)).await?;
            let has_factor = step.user.two_factor_enabled;
            Ok(v1::LoginResponse {
                two_factor_required: has_factor,
                two_factor_setup_required: !has_factor,
                user: Some(step.user),
                two_factor_challenge: step.challenge,
                ..v1::LoginResponse::default()
            })
        },
    );
    api.op("Enroll2FA", Access::Anyone).rest("POST /v1/auth/2fa/enroll", json).run(
        async |at: At, request: v1::Enroll2FARequest| {
            let from = at.caller.ip;
            let made = at.run(move |c| c.accounts()?.enrol(&request.username, &request.password, from)).await?;
            Ok(v1::Enroll2FAResponse {
                id: made.id,
                secret: made.secret,
                qr_code_url: made.qr_code,
                recovery_codes: made.recovery_codes,
            })
        },
    );
    api.op("Verify2FA", Access::Anyone).rest("POST /v1/auth/2fa/verify", json).run(verify);
    api.op("Setup2FA", Access::SignedIn).rest("POST /v1/auth/2fa/setup", json).run_rest(enrol_again);
    api.op("Logout", Access::SignedIn).rest("POST /v1/logout", nothing).run_rest(async |at: At, _: Done| {
        let id = at.caller.signed_in()?.id.clone();
        at.caller.forget(&at.ctx);
        at.run(move |c| c.accounts()?.sign_out(&id)).await?;
        Ok(Done { success: true })
    });
    api.rest.handle_fn("GET /v1/me", async |ctx: Ctx, _: &Request<'_>| match me(&ctx) {
        Ok(body) => answer::json(200, body),
        Err(e) => answer::refusal(&ctx, &e, answer::status(&e)),
    });
}

/// The sign-in page shows any 401 where the password is asked for.
fn login_status(e: &Error) -> u16 {
    if e.code == *fail::LOCKED || e.code == *fail::DISABLED { 401 } else { answer::status(e) }
}

fn setup(api: &mut Api) {
    api.op("IsSetupRequired", Access::Anyone)
        .rest("GET /v1/setup/required", |input| Ok(v1::IsSetupRequiredRequest { setup_token: text(input, "setup_token") }))
        .run(async |at: At, request: v1::IsSetupRequiredRequest| at.run(move |c| Ok(c.setup_status(&request.setup_token))).await);
    api.op("Setup", Access::Anyone).rest("POST /v1/setup", json).run(async |at: At, request: v1::SetupRequest| {
        match at.run(move |c| c.setup(&request)).await {
            Ok(()) => Ok(v1::SetupResponse { success: true, ..v1::SetupResponse::default() }),
            // The setup page shows what it is told here.
            Err(e) if e.code != *fail::SET_UP && e.code != Code::INTERNAL => {
                Ok(v1::SetupResponse { success: false, error: e.message })
            }
            Err(e) => Err(e),
        }
    });
    api.op("TestSetupDatabase", Access::Anyone).rest("POST /v1/setup/test-db", json).run_rest(
        async |at: At, request: v1::SetupRequest| {
            at.run(move |c| c.test_database(&request)).await?;
            Ok(Done { success: true })
        },
    );
}

async fn verify(at: At, request: v1::Verify2FARequest) -> Result<v1::Verify2FAResponse> {
    let is_signed_in = match &at.caller.session {
        Some(session) if session.id != request.id => {
            return Err(Error::new(Code::FORBIDDEN, "2FA can only be verified for your own account"));
        }
        session => session.is_some(),
    };
    let checked = at.run(move |c| c.accounts()?.verify(&request.challenge, &request.id, &request.code)).await;
    let (token, user) = checked.map_err(|e| {
        // 401 would sign the dashboard out over a mistyped code.
        if is_signed_in && e.code == Code::UNAUTHORIZED { Error::new(Code::FORBIDDEN, e.message) } else { e }
    })?;
    at.caller.remember(&at.ctx, &token);
    // A script that can read the session can send it elsewhere.
    let token = if at.caller.is_browser || is_signed_in { String::new() } else { token };
    Ok(v1::Verify2FAResponse { success: true, token, user: Some(user) })
}

async fn enrol_again(at: At, request: v1::Setup2FARequest) -> Result<v1::Setup2FAResponse> {
    let own = at.caller.signed_in()?.id.clone();
    if !request.id.is_empty() && request.id != own {
        return Err(Error::new(Code::FORBIDDEN, "2FA can only be set up for your own account"));
    }
    if request.password.is_empty() {
        return Err(fail::invalid("your current password is required to set up 2FA"));
    }
    let made = at.run(move |c| c.accounts()?.enrol_again(&own, &request.password)).await.map_err(own_password)?;
    Ok(v1::Setup2FAResponse {
        secret: made.secret,
        qr_code_url: made.qr_code,
        recovery_codes: made.recovery_codes,
        challenge: made.challenge,
    })
}

/// A wrong password from somebody who is signed in: their session is fine.
pub(super) fn own_password(e: Error) -> Error {
    if e.code == Code::UNAUTHORIZED { Error::new(Code::FORBIDDEN, "the current password is incorrect") } else { e }
}

fn me(ctx: &Ctx) -> Result<Vec<u8>> {
    let caller = Caller::in_ctx(ctx)?;
    let session = caller.session.as_ref().ok_or_else(|| Error::new(Code::UNAUTHORIZED, "not authenticated"))?;
    Ok(writer::to_vec(&Me(session)))
}

struct Me<'a>(&'a Session);

impl ToJson for Me<'_> {
    fn write_json(&self, out: &mut Vec<u8>) {
        for (before, value) in
            [("{\"user\":{\"id\":", &self.0.id), (",\"username\":", &self.0.username), (",\"role\":", &self.0.role)]
        {
            out.extend_from_slice(before.as_bytes());
            value.write_json(out);
        }
        out.extend_from_slice(b"}}");
    }
}
