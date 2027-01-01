// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Requests somebody else decides about before they go on.

use kinetio_http::json::{Value, from_slice};
use kinetio_http::{HeaderList, StatusCode};

use super::chain::{Passage, no_body};
use super::guards::parameter;
use super::reply::Said;
use crate::domain::form::form;
use crate::domain::forward::is_hop;
use crate::domain::multipart::{boundary, is_form, parts};
use crate::domain::policy::{Change, Forward, Turnstile};
use crate::transport::caller::SESSIONS;
use crate::usecase::{Asked, Body, Trouble};

/// The largest refusal that is passed on.
const REFUSAL: usize = 1 << 20;

/// What the gateway tells them itself.
const TOLD: [&str; 5] = ["X-Forwarded-Method", "X-Forwarded-Proto", "X-Forwarded-Host", "X-Forwarded-Uri", "X-Forwarded-For"];

/// The largest form a token is looked for in.
const FORM: u64 = 1024 * 1024;
/// The field of a form it is in.
const FIELD: &str = "cf-turnstile-response";

impl<'a> Passage<'a> {
    /// What they are told of the request.
    fn told(&self, how: &Forward) -> Vec<(String, String)> {
        let connection = self.req.header("connection");
        let is_told = |name: &str| {
            let is_own = TOLD.iter().any(|told| crate::domain::forward::is_alike(told, name))
                || ["host", "content-length", "expect"].iter().any(|own| own.eq_ignore_ascii_case(name));
            let is_wanted = how.tell.is_empty() || how.tell.iter().any(|tell| tell.eq_ignore_ascii_case(name));
            // The dashboard's credentials are not theirs to see.
            let is_secret = self.draft.has_credential && name.eq_ignore_ascii_case("authorization");
            is_wanted && !is_own && !is_secret && !is_hop(name, connection)
        };
        let mut all: Vec<_> = self.draft.headers().into_iter().filter(|(name, _)| is_told(name)).collect();
        for (name, value) in &mut all {
            if name.eq_ignore_ascii_case("cookie")
                && let Some(kept) = crate::domain::forward::without_session(value, &SESSIONS)
            {
                *value = kept;
            }
        }
        all.retain(|(_, value)| !value.contains(['\r', '\n', '\0']));
        let query = self.draft.query().map(|query| format!("?{query}")).unwrap_or_default();
        let client = || self.draft.client.to_string();
        let through = super::first(self.req, "x-forwarded-for").filter(|_| how.is_forwarded);
        let values = [
            self.draft.method().to_owned(),
            if self.draft.is_secure { "https" } else { "http" }.to_owned(),
            self.req.header("host").unwrap_or_default().to_owned(),
            format!("{}{query}", self.draft.path.sent),
            through.map_or_else(client, str::to_owned),
        ];
        all.extend(TOLD.iter().map(|name| (*name).to_owned()).zip(values));
        all
    }

    /// Passes `forwardauth`.
    pub(super) async fn forwarded(&mut self, how: &'a Forward, asked: &Asked) -> Result<(), Said> {
        // What the backend reads there is from them or from nobody.
        how.take.iter().for_each(|name| self.draft.set_named(name, Change::Remove));
        let refused = || Said::text(StatusCode::BAD_GATEWAY, "auth service unavailable\n");
        if self.is_asking {
            return self.refuse(Said::nothing(StatusCode::UNAUTHORIZED));
        }
        let method = if how.is_same_method { self.draft.method() } else { "GET" };
        let headers = self.told(how);
        let most = how.body.filter(|_| matches!(self.draft.method(), "POST" | "PUT" | "PATCH") && self.draft.body != Body::None);
        let mut body: &[u8] = b"";
        if let Some(most) = most {
            let held = self.body.hold(most).await.map_err(|trouble| no_body(&trouble, &self.draft))?;
            // They would decide about something else than what is sent on.
            let held = held.ok_or_else(|| no_body(&Trouble::TooLarge, &self.draft))?;
            self.draft.hold(held.len());
            body = held;
        }
        let reply = asked.ask(&self.traffic.forwarder, method, &headers, body, REFUSAL).await.ok_or_else(refused)?;
        if !(200..300).contains(&reply.status.as_u16()) {
            let mut headers = HeaderList::new();
            let connection = reply.headers.get("connection");
            for (name, value) in reply.headers.iter() {
                if !is_hop(name, connection) && !name.eq_ignore_ascii_case("content-length") {
                    let _ = headers.insert(name.to_owned(), value.to_owned());
                }
            }
            return Err(Said { status: reply.status, headers, body: reply.body.into(), drip: None });
        }
        for (name, value) in reply.headers.iter() {
            if let Some(name) = how.take.iter().find(|take| take.eq_ignore_ascii_case(name)) {
                self.draft.set(name, Change::Set(value.to_owned()));
            }
        }
        Ok(())
    }

    /// The token that says that a person sent this, from where the page put
    /// it.
    async fn token(&mut self, header: &str) -> Result<Option<String>, Said> {
        if let Some(token) = super::first(self.req, header).filter(|token| !token.is_empty()) {
            return Ok(Some(token.to_owned()));
        }
        let kind = self.draft.header("content-type").unwrap_or_default().to_owned();
        let is_plain = kind.to_ascii_lowercase().starts_with("application/x-www-form-urlencoded");
        if self.draft.body == Body::None || !(is_plain || is_form(&kind)) {
            return Ok(None);
        }
        let Some(held) = self.body.hold(FORM).await.map_err(|trouble| no_body(&trouble, &self.draft))? else { return Ok(None) };
        self.draft.hold(held.len());
        if is_plain {
            return Ok(std::str::from_utf8(held).ok().and_then(|form| parameter(form, FIELD)));
        }
        let all = boundary(&kind).and_then(|boundary| parts(held, &boundary)).unwrap_or_default();
        let found = all.iter().find(|part| part.name().as_deref() == Some(FIELD));
        Ok(found.and_then(|part| std::str::from_utf8(part.body).ok()).map(str::to_owned))
    }

    /// Passes `turnstile`.
    pub(super) async fn personal(&mut self, how: &Turnstile, (asked, secret): &(Asked, String)) -> Result<(), Said> {
        if !how.methods.iter().any(|method| method == self.draft.method()) {
            return Ok(());
        }
        let missing = || Said::text(StatusCode::BAD_REQUEST, "Turnstile token required\n");
        if self.is_asking {
            return self.refuse(missing());
        }
        let token = self.token(&how.header).await?.ok_or_else(missing)?;
        let body = form(&[("secret", secret), ("response", &token), ("remoteip", &self.draft.client.to_string())]);
        let headers = [("Content-Type".to_owned(), "application/x-www-form-urlencoded".to_owned())];
        let reply = asked.ask(&self.traffic.forwarder, "POST", &headers, body.as_bytes(), REFUSAL).await;
        let said: Option<Value> = reply.and_then(|reply| from_slice(&reply.body).ok());
        let Some(said) = said else {
            self.told.push(("nobody can show that they are a person", "Cloudflare's Turnstile does not answer".into()));
            return Err(Said::text(StatusCode::BAD_GATEWAY, "verification service unavailable\n"));
        };
        if said.get("success").and_then(Value::as_bool) == Some(true) {
            return Ok(());
        }
        let why: Vec<_> =
            said.get("error-codes").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).collect();
        // Only that is not the client's doing.
        if why.iter().any(|why| why.ends_with("-input-secret")) {
            self.told.push(("nobody can show that they are a person", "Turnstile does not know the secret".into()));
        }
        Err(Said::text(StatusCode::BAD_REQUEST, "Turnstile verification failed\n"))
    }
}
