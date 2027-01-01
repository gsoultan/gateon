// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Opening a session, keeping it, and losing it.

use std::fs;

use serde_json::{Value, json};

use super::Run;
use crate::Result;
use crate::encoding::totp;
use crate::gateway::{Config, Gateway};
use crate::golden::outline;
use crate::http::{Request, Response};
use crate::session::{PASSWORD, Session, call, enrol, expect_ok, now_step, set_up, string, verify};
use crate::traffic::client;

/// Runs it.
pub fn run(run: &mut Run<'_>) -> Result<()> {
    let mut gateway = Gateway::start(run.binary, Config::default())?;
    first_run(run, &gateway)?;
    let admin = enrol(&gateway, "root")?;
    guesses(run, &gateway)?;
    second_factor(run, &gateway, &admin)?;
    accounts(run, &gateway, &admin)?;
    requests(run, &gateway, &admin)?;
    add(&gateway, &admin, "zed", "admin")?;
    let zed = enrol(&gateway, "zed")?;
    gateway.restart()?;
    let after = call(&gateway, Some(&admin), Request::new("GET", "/v1/users"))?;
    run.claim(after.status == 200, || format!("a session did not survive a restart: {}", after.status));
    sign_out(run, &gateway, &admin)?;
    last_administrator(run, &gateway, &zed, &admin.id)
}

/// A request from an address of its own, so that no case spends another's
/// sign-in budget.
fn from(name: &str, method: &str, path: &str) -> Request {
    Request::new(method, path).header("X-Forwarded-For", &client(name))
}

fn login(gateway: &Gateway, name: &str, user: &str, password: &str) -> Result<Response> {
    call(gateway, None, from(name, "POST", "/v1/login").json(&json!({"username": user, "password": password})))
}

/// Setup says no in the body of a 200.
fn refused(response: &Response) -> bool {
    response.status >= 400 || response.json().is_ok_and(|b| b.get("success") == Some(&json!(false)))
}

/// An answer's text without the request's own number.
fn text(response: &Response) -> String {
    response.header("X-Request-Id").map_or_else(|| response.text(), |id| response.text().replace(id, "<varies>"))
}

fn first_run(run: &mut Run<'_>, gateway: &Gateway) -> Result<()> {
    for (name, request) in [
        ("before setup: the configuration", from("s1", "GET", "/v1/global")),
        ("before setup: a sign-in", from("s2", "POST", "/v1/login").json(&json!({"username": "root", "password": PASSWORD}))),
        ("before setup: setup without the token", from("s3", "POST", "/v1/setup").json(&json!({"admin_username": "eve", "admin_password": PASSWORD, "paseto_secret": "0123456789abcdef0123456789abcdef"}))),
        ("before setup: setup with a guessed token", from("s4", "POST", "/v1/setup").json(&json!({"admin_username": "eve", "admin_password": PASSWORD, "setup_token": "guess", "paseto_secret": "0123456789abcdef0123456789abcdef"}))),
    ] {
        let response = call(gateway, None, request)?;
        run.claim(refused(&response), || format!("{name} was answered {}: {}", response.status, response.text()));
        run.records.add(name, outline(&response))?;
    }
    let token = fs::read_to_string(gateway.dir().join("setup-token"))?;
    set_up(gateway)?;
    let again = json!({"admin_username": "eve", "admin_password": PASSWORD, "setup_token": token.trim(), "paseto_secret": "0123456789abcdef0123456789abcdef"});
    let response = call(gateway, None, from("s5", "POST", "/v1/setup").json(&again))?;
    run.claim(refused(&response), || format!("setup ran twice: {}", response.text()));
    run.claim(!gateway.dir().join("setup-token").exists(), || "the setup token outlived setup".into());
    run.records.add("after setup: setup again", outline(&response))
}

fn guesses(run: &mut Run<'_>, gateway: &Gateway) -> Result<()> {
    let wrong = login(gateway, "g1", "root", "not-it")?;
    let unknown = login(gateway, "g2", "nobody", "not-it")?;
    let same = wrong.status == unknown.status && text(&wrong) == text(&unknown);
    run.claim(same, || {
        format!(
            "a wrong password and an unknown name are told apart: {} {} / {} {}",
            wrong.status,
            wrong.text(),
            unknown.status,
            unknown.text()
        )
    });
    run.records.add("sign-in: a wrong password", json!({"answer": outline(&wrong), "text": text(&wrong)}))?;

    // From one address, whatever the name.
    let mut statuses = Vec::new();
    for attempt in 0..12 {
        statuses.push(login(gateway, "one address", &format!("nobody-{attempt}"), "x")?.status);
    }
    run.claim(statuses.contains(&429), || format!("one address may guess without end: {statuses:?}"));
    run.records.add("sign-in: twelve guesses from one address", json!(statuses))?;
    let other = login(gateway, "another address", "root", PASSWORD)?;
    run.claim(other.status == 200, || format!("one address's guesses shut another out: {}", other.status));
    Ok(())
}

fn second_factor(run: &mut Run<'_>, gateway: &Gateway, admin: &Session) -> Result<()> {
    add(gateway, admin, "tom", "viewer")?;
    let step = now_step();
    let tom = enrol(gateway, "tom")?;
    let asked = login(gateway, "f1", "tom", PASSWORD)?;
    run.claim(asked.header("Set-Cookie").is_none_or(|c| !c.contains("gateon_session=v4")), || {
        "a password alone opened a session".into()
    });
    let answer = asked.json()?;
    run.records.add("sign-in: a password asks for the second factor", outline(&asked))?;
    let attempt = |name: &str, code: &str, challenge: Option<&Value>| -> Result<Response> {
        call(
            gateway,
            None,
            from(name, "POST", "/v1/auth/2fa/verify").json(&json!({"id": tom.id, "code": code, "challenge": challenge})),
        )
    };
    let challenge = answer.get("twoFactorChallenge");
    for (name, code, challenge) in [
        ("second factor: a code already used", totp(&tom.secret, step)?, challenge),
        ("second factor: a wrong code", "000000".to_owned(), challenge),
        ("second factor: a code with no password first", totp(&tom.secret, step + 1)?, None),
        ("second factor: a challenge that was not issued", totp(&tom.secret, step + 1)?, Some(&json!("x"))),
    ] {
        let response = attempt(name, &code, challenge)?;
        run.claim(response.status >= 400 && response.header("Set-Cookie").is_none(), || {
            format!("{name} was answered {}: {}", response.status, response.text())
        });
        run.records.add(name, json!({"answer": outline(&response), "text": text(&response)}))?;
    }
    // A browser gets its session as a cookie and never as text a script reads.
    let fresh = login(gateway, "f2", "tom", PASSWORD)?.json()?;
    let body = json!({"id": tom.id, "code": totp(&tom.secret, now_step() + 1)?, "challenge": fresh.get("twoFactorChallenge")});
    let request = from("f3", "POST", "/v1/auth/2fa/verify")
        .json(&body)
        .header("Sec-Fetch-Site", "same-origin")
        .header("Sec-Fetch-Mode", "cors");
    let response = expect_ok(gateway, None, request)?;
    run.claim(!response.text().contains("v4."), || format!("a browser was given the session as text: {}", response.text()));
    run.records.add("second factor: what a browser is told", outline(&response))
}

fn add(gateway: &Gateway, admin: &Session, name: &str, role: &str) -> Result<()> {
    expect_ok(
        gateway,
        Some(admin),
        Request::new("PUT", "/v1/users").json(&json!({"username": name, "password": PASSWORD, "role": role})),
    )?;
    Ok(())
}

fn status(gateway: &Gateway, who: &Session, path: &str) -> Result<u16> {
    Ok(call(gateway, Some(who), Request::new("GET", path))?.status)
}

fn accounts(run: &mut Run<'_>, gateway: &Gateway, admin: &Session) -> Result<()> {
    add(gateway, admin, "uma", "viewer")?;
    let uma = enrol(gateway, "uma")?;
    let promote = Request::new("PUT", "/v1/users").json(&json!({"id": uma.id, "username": "uma", "role": "admin"}));
    let response = call(gateway, Some(&uma), promote)?;
    run.claim(response.status == 403, || format!("a viewer's own promotion was answered {}", response.status));
    let other = Request::new("POST", "/v1/users/password").json(&json!({"id": admin.id, "password": "Other-Passw0rd!"}));
    let response = call(gateway, Some(&uma), other)?;
    run.claim(response.status == 403, || format!("a viewer changing another's password was answered {}", response.status));

    let listed = expect_ok(gateway, Some(admin), Request::new("GET", "/v1/users"))?.text();
    run.claim(!listed.contains("$2") && !listed.contains(&uma.secret), || {
        "the list of accounts carries hashes or authenticator secrets".into()
    });

    // What a change to an account does to the sessions it already has.
    let changed = Request::new("PUT", "/v1/users").json(&json!({"id": uma.id, "username": "uma", "role": "operator"}));
    let answer = expect_ok(gateway, Some(admin), changed)?;
    run.records.add(
        "accounts: a changed role",
        json!({"answer": outline(&answer), "the session it had": status(gateway, &uma, "/v1/routes")?}),
    )?;

    add(gateway, admin, "vic", "viewer")?;
    let vic = enrol(gateway, "vic")?;
    let disabled =
        Request::new("PUT", "/v1/users").json(&json!({"id": vic.id, "username": "vic", "role": "viewer", "disabled": true}));
    expect_ok(gateway, Some(admin), disabled)?;
    let left = status(gateway, &vic, "/v1/routes")?;
    run.claim(left == 401, || format!("a disabled account's session still works: {left}"));
    let response = login(gateway, "a1", "vic", PASSWORD)?;
    run.claim(response.status >= 400, || format!("a disabled account signed in: {}", response.text()));
    run.records.add("accounts: a disabled account signs in", json!({"answer": outline(&response), "text": text(&response)}))?;

    passwords_changed(run, gateway, admin)?;
    add(gateway, admin, "xia", "viewer")?;
    let xia = enrol(gateway, "xia")?;
    expect_ok(gateway, Some(admin), Request::new("DELETE", &format!("/v1/users/{}", xia.id)))?;
    let left = status(gateway, &xia, "/v1/routes")?;
    run.claim(left == 401, || format!("a deleted account's session still works: {left}"));
    Ok(())
}

fn passwords_changed(run: &mut Run<'_>, gateway: &Gateway, admin: &Session) -> Result<()> {
    add(gateway, admin, "wes", "viewer")?;
    let wes = enrol(gateway, "wes")?;
    for (name, body) in [
        ("accounts: a new password without the old one", json!({"id": wes.id, "password": "Fresh-Passw0rd!"})),
        (
            "accounts: a new password with the old one",
            json!({"id": wes.id, "password": "Fresh-Passw0rd!", "currentPassword": PASSWORD}),
        ),
    ] {
        let response = call(gateway, Some(&wes), from(name, "POST", "/v1/users/password").json(&body))?;
        run.records
            .add(name, json!({"answer": outline(&response), "the session it had": status(gateway, &wes, "/v1/routes")?}))?;
    }
    Ok(())
}

/// Recorded, not claimed: the Go gateway deletes its last administrator, and
/// only `gateon admin reset` on the host brings one back.
fn last_administrator(run: &mut Run<'_>, gateway: &Gateway, zed: &Session, root: &str) -> Result<()> {
    expect_ok(gateway, Some(zed), Request::new("DELETE", &format!("/v1/users/{root}")))?;
    let response = call(gateway, Some(zed), Request::new("DELETE", &format!("/v1/users/{}", zed.id)))?;
    run.records.add("accounts: the last administrator deleted", json!({"answer": outline(&response), "text": text(&response)}))
}

fn requests(run: &mut Run<'_>, gateway: &Gateway, admin: &Session) -> Result<()> {
    let token = admin.cookie.split_once('=').map(|(_, v)| v.to_owned()).unwrap_or_default();
    let mut forged = token.clone();
    let last = if forged.pop() == Some('A') { 'B' } else { 'A' };
    forged.push(last);
    let middle = token.len() / 2;
    let flipped: String =
        token.chars().enumerate().map(|(i, c)| if i == middle { if c == 'A' { 'B' } else { 'A' } } else { c }).collect();
    let read = || Request::new("GET", "/v1/users");
    for (name, request, refused) in [
        ("requests: the token as a bearer", read().header("Authorization", &format!("Bearer {token}")), false),
        ("requests: the token in the address", Request::new("GET", &format!("/v1/users?token={token}")), true),
        ("requests: a token with a changed middle", read().header("Cookie", &format!("gateon_session={flipped}")), true),
        ("requests: an empty session", read().header("Cookie", "gateon_session="), true),
        ("requests: a token of no kind", read().header("Authorization", "Bearer x"), true),
    ] {
        let response = call(gateway, None, request)?;
        run.claim(!refused || response.status == 401, || format!("{name} was answered {}", response.status));
        run.records.add(name, outline(&response))?;
    }
    // The dashboard's cookie, sent by a page that is not the dashboard.
    let here = gateway.management.addr.to_string();
    let save = || Request::new("PUT", "/v1/tls-options").json(&json!({"id": "t", "name": "t", "min_tls_version": "TLS1.2"}));
    for (name, request, refused) in [
        ("another site: a write", save().header("Origin", "https://evil.example"), true),
        ("another site: a write with no origin but a hint", save().header("Sec-Fetch-Site", "cross-site"), true),
        ("another site: a write from a page with no origin", save().header("Origin", "null"), true),
        (
            "another site: a form's content type",
            save().header("Content-Type", "text/plain").header("Origin", "https://evil.example"),
            true,
        ),
        ("another site: a read", Request::new("GET", "/v1/routes").header("Origin", "https://evil.example"), false),
        (
            "another site: a preflight",
            Request::new("OPTIONS", "/v1/routes")
                .header("Origin", "https://evil.example")
                .header("Access-Control-Request-Method", "PUT"),
            false,
        ),
        ("the dashboard: a write", save().header("Origin", &format!("http://{here}")), false),
    ] {
        let response = call(gateway, Some(admin), request)?;
        run.claim(!refused || response.status == 403, || format!("{name} was answered {}", response.status));
        let granted = response.header("Access-Control-Allow-Origin").is_some_and(|o| o == "*" || o.contains("evil"));
        run.claim(!granted, || format!("{name}: the other site may read the answer"));
        run.records.add(name, outline(&response))?;
    }
    Ok(())
}

fn sign_out(run: &mut Run<'_>, gateway: &Gateway, admin: &Session) -> Result<()> {
    let answer = login(gateway, "o1", "root", PASSWORD)?.json()?;
    let second = verify(
        gateway,
        &string(&answer, "twoFactorUserId").unwrap_or_else(|_| admin.id.clone()),
        &admin.secret,
        answer.get("twoFactorChallenge"),
        now_step() + 1,
    )?;
    expect_ok(gateway, Some(&second), Request::new("POST", "/v1/logout"))?;
    for (name, session) in [("the one that signed out", &second), ("the other one", admin)] {
        let left = status(gateway, session, "/v1/users")?;
        run.claim(left == 401, || format!("after signing out, {name} still works: {left}"));
    }
    Ok(())
}
