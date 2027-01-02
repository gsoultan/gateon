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
use crate::usecase::{Control, Note};

/// Binds them.
pub fn bind(api: &mut Api) {
    setup(api);
    api.op("Login", Access::Anyone).rest("POST /v1/login", json).status(login_status).run(
        async |at: At, request: v1::LoginRequest| {
            let from = at.caller.ip;
            let note = at.says("", "auth", String::new());
            let step = at
                .run(move |c| {
                    let step = c.accounts()?.sign_in(&request.username, &request.password, from);
                    note_password(c, Note { who: request.username, ..note }, step.as_ref().map(|s| s.is_new_place));
                    step
                })
                .await?;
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
    api.op("Enroll2FA", Access::Anyone).rest("POST /v1/auth/2fa/enroll", json).run(enrol);
    api.op("Verify2FA", Access::Anyone).rest("POST /v1/auth/2fa/verify", json).run(verify);
    api.op("Setup2FA", Access::SignedIn).rest("POST /v1/auth/2fa/setup", json).run_rest(enrol_again);
    api.op("Logout", Access::SignedIn).rest("POST /v1/logout", nothing).run_rest(async |at: At, _: Done| {
        let id = at.caller.signed_in()?.id.clone();
        at.caller.forget(&at.ctx);
        let details = |(): &()| "Signed out, which ended every session of the account".into();
        at.change(("logout", "auth"), details, move |c| c.accounts()?.sign_out(&id)).await?;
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
        let note = at.says("setup", "system", "Set the gateway up and made its first administrator".into());
        let work =
            move |c: &Control| c.setup(&request).inspect(|()| c.note(Note { who: request.admin_username.clone(), ..note }));
        match at.run(work).await {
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

async fn enrol(at: At, request: v1::Enroll2FARequest) -> Result<v1::Enroll2FAResponse> {
    let from = at.caller.ip;
    let note = at.says("enroll_2fa", "user", "Began enrolling a second factor at sign-in".into());
    let made = at
        .run(move |c| {
            let made = c.accounts()?.enrol(&request.username, &request.password, from);
            let note = Note { who: request.username, ..note };
            match &made {
                Ok(_) => c.note(note),
                Err(e) => note_password(c, note, Err(e)),
            }
            made
        })
        .await?;
    Ok(v1::Enroll2FAResponse { id: made.id, secret: made.secret, qr_code_url: made.qr_code, recovery_codes: made.recovery_codes })
}

async fn verify(at: At, request: v1::Verify2FARequest) -> Result<v1::Verify2FAResponse> {
    let is_signed_in = match &at.caller.session {
        Some(session) if session.id != request.id => {
            return Err(Error::new(Code::FORBIDDEN, "2FA can only be verified for your own account"));
        }
        session => session.is_some(),
    };
    let note = at.says("login", "auth", "Signed in with a second factor".into());
    let from = at.caller.ip;
    let work = move |c: &Control| {
        let checked = c.accounts()?.verify(&request.challenge, &request.id, &request.code);
        let checked = checked.and_then(|signed_in| c.let_in(&signed_in.1.id, from).map(|()| signed_in));
        match &checked {
            Ok((_, user)) => c.note(Note { who: user.username.clone(), ..note }),
            Err(e) if is_refusal(e) || e.code == Code::FORBIDDEN => {
                let details = format!("The second factor of user {} was refused: {}", request.id, e.message);
                c.note_refusal(Note { action: "2fa_failed", details, ..note });
            }
            Err(_) => {}
        }
        checked
    };
    let checked = at.run(work).await;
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
    if request.id != own {
        return Err(Error::new(Code::FORBIDDEN, "2FA can only be set up for your own account"));
    }
    if request.password.is_empty() {
        return Err(fail::invalid("your current password is required to set up 2FA"));
    }
    let done = at.says("setup_2fa", "user", "Began replacing the second factor".into());
    let refused = at.says("setup_2fa_refused", "user", "Wrong current password".into());
    let work = move |c: &Control| {
        let made = c.accounts()?.enrol_again(&own, &request.password);
        match &made {
            Ok(_) => c.note(done),
            Err(e) if is_refusal(e) => c.note_refusal(refused),
            Err(_) => {}
        }
        made
    };
    let made = at.run(work).await.map_err(own_password)?;
    Ok(v1::Setup2FAResponse {
        secret: made.secret,
        qr_code_url: made.qr_code,
        recovery_codes: made.recovery_codes,
        challenge: made.challenge,
    })
}

/// Whether it was the caller's password or code that would not do, and not
/// the gateway.
fn is_refusal(e: &Error) -> bool {
    [Code::UNAUTHORIZED, *fail::LOCKED, *fail::DISABLED, *fail::CHALLENGE].contains(&e.code)
}

/// Writes down what came of a password: refused, or right and from a network
/// the account was not seen on before.
fn note_password(c: &Control, note: Note, checked: Result<bool, &Error>) {
    match checked {
        Ok(true) => c.note(Note {
            action: "login_new_source",
            details: "The right password, from a network this account has not signed in from before".into(),
            ..note
        }),
        Err(e) if is_refusal(e) => c.note_refusal(Note { action: "login_failed", details: e.message.clone(), ..note }),
        Ok(false) | Err(_) => {}
    }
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
