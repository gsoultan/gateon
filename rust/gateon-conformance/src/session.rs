// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! First-run setup, accounts and sign-in.

use std::fs;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use crate::Result;
use crate::encoding::totp;
use crate::gateway::Gateway;
use crate::http::{Request, Response};

/// The password every test account has.
pub const PASSWORD: &str = "Conform-Passw0rd!";

/// A signed-in account.
#[derive(Clone, Debug)]
pub struct Session {
    /// The `Cookie` header a browser would send.
    pub cookie: String,
    /// The account.
    pub id: String,
    /// The authenticator secret it enrolled with.
    pub secret: String,
}

/// The accounts the gateway has after [`establish`].
#[derive(Clone, Debug)]
pub struct Sessions {
    /// May do everything.
    pub admin: Session,
    /// May change the configuration, and may not manage accounts.
    pub operator: Session,
    /// May only read.
    pub viewer: Session,
}

impl Sessions {
    /// Every caller the permission records cover, a stranger first.
    pub fn callers(&self) -> [(&'static str, Option<&Session>); 4] {
        [("anonymous", None), ("viewer", Some(&self.viewer)), ("operator", Some(&self.operator)), ("admin", Some(&self.admin))]
    }
}

/// Sends a management request as an account, or as nobody.
pub fn call(gateway: &Gateway, who: Option<&Session>, request: Request) -> Result<Response> {
    let request = match who {
        Some(session) => request.header("Cookie", &session.cookie),
        None => request,
    };
    request.send(&gateway.management)
}

/// Sends a management request and requires a 2xx answer.
pub fn expect_ok(gateway: &Gateway, who: Option<&Session>, request: Request) -> Result<Response> {
    let what = format!("{} {}", request.method, request.target);
    let response = call(gateway, who, request)?;
    if !(200..300).contains(&response.status) {
        return Err(format!("{what} answered {}: {}", response.status, response.text()).into());
    }
    Ok(response)
}

/// Completes first-run setup with the token the gateway left for its operator.
pub fn set_up(gateway: &Gateway) -> Result<()> {
    let token = fs::read_to_string(gateway.dir().join("setup-token")).map_err(|e| format!("the setup token: {e}"))?;
    let body = json!({"admin_username": "root", "admin_password": PASSWORD, "setup_token": token.trim(), "paseto_secret": "0123456789abcdef0123456789abcdef"});
    let answer = expect_ok(gateway, None, Request::new("POST", "/v1/setup").json(&body))?.json()?;
    if answer.get("success") != Some(&json!(true)) {
        return Err(format!("setup was refused: {answer}").into());
    }
    Ok(())
}

/// Sets the gateway up and signs in one account of each role.
pub fn establish(gateway: &Gateway) -> Result<Sessions> {
    set_up(gateway)?;
    let admin = enrol(gateway, "root")?;
    for (name, role) in [("olga", "operator"), ("vera", "viewer")] {
        let body = json!({"username": name, "password": PASSWORD, "role": role});
        expect_ok(gateway, Some(&admin), Request::new("PUT", "/v1/users").json(&body))?;
    }
    Ok(Sessions { operator: enrol(gateway, "olga")?, viewer: enrol(gateway, "vera")?, admin })
}

/// A request without a session, from an address no other has used: those that
/// reach a password check share a small budget per address.
fn stranger(path: &str, body: &Value) -> Request {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let [_, _, high, low] = NEXT.fetch_add(1, Ordering::Relaxed).to_be_bytes();
    Request::new("POST", path).json(body).header("X-Forwarded-For", &format!("198.18.{high}.{low}"))
}

/// Signs in an account that has no second factor yet, which enrols one.
pub fn enrol(gateway: &Gateway, username: &str) -> Result<Session> {
    let credentials = json!({"username": username, "password": PASSWORD});
    let login = expect_ok(gateway, None, stranger("/v1/login", &credentials))?;
    if login.header("Set-Cookie").is_some_and(|c| c.contains("gateon_session")) {
        return Err("a password alone opened a session".into());
    }
    let step = login.json()?;
    if step.get("twoFactorSetupRequired") != Some(&json!(true)) {
        return Err(format!("{username}: expected to be asked to enrol a second factor: {step}").into());
    }
    let enrolled = expect_ok(gateway, None, stranger("/v1/auth/2fa/enroll", &credentials))?.json()?;
    verify(gateway, &string(&enrolled, "id")?, &string(&enrolled, "secret")?, step.get("twoFactorChallenge"), now_step())
}

/// Sends the code of one time step, and keeps the session it opens.
pub fn verify(gateway: &Gateway, id: &str, secret: &str, challenge: Option<&Value>, step: u64) -> Result<Session> {
    let body = json!({"id": id, "code": totp(secret, step)?, "challenge": challenge});
    let response = expect_ok(gateway, None, stranger("/v1/auth/2fa/verify", &body))?;
    let cookie = response.header("Set-Cookie").ok_or("the second factor set no cookie")?;
    for attribute in ["HttpOnly", "SameSite=Strict"] {
        if !cookie.contains(attribute) {
            return Err(format!("the session cookie is not {attribute}: {cookie}").into());
        }
    }
    let cookie = cookie.split(';').next().unwrap_or_default().to_owned();
    Ok(Session { cookie, id: id.to_owned(), secret: secret.to_owned() })
}

/// The current 30-second step.
pub fn now_step() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() / 30)
}

/// A string field that has to be there.
pub fn string(value: &Value, name: &str) -> Result<String> {
    value
        .get(name)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| format!("no {name} in {value}").into())
}
