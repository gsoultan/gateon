// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The middlewares that turn away whoever may not come in.

use std::net::IpAddr;

use aws_lc_rs::hmac;
use beerus::httpx::percent_decode;
use data_encoding::{BASE64, HEXLOWER_PERMISSIVE};
use kinetio_http::StatusCode;

use super::chain::{Passage, no_body};
use super::notes::refused;
use super::outlet::After;
use super::reply::Said;
use crate::domain::cause::Cause;
use crate::domain::claims::Claims;
use crate::domain::expression::Sight;
use crate::domain::geofence::{Countries, NOWHERE};
use crate::domain::policy::{Auth, Change, Rule, Shows, Signature};
use crate::domain::threat::{Finding, Outcome, Severity};
use crate::domain::{bound, secret};
use crate::transport::caller::SESSIONS;
use crate::usecase::{Atlas, Body, Caller, Trouble, Who, leapt};

/// Whether a list of countries lets an address in.
pub fn admits(list: &Countries, atlas: Option<&Atlas>, ip: IpAddr) -> bool {
    let country = atlas.and_then(|atlas| atlas.country(ip));
    list.admits(country.as_ref().and_then(|code| std::str::from_utf8(code).ok()).unwrap_or(NOWHERE))
}

/// Who comes from a country nobody may come from.
pub fn abroad(atlas: Option<&Atlas>, ip: IpAddr) -> Finding {
    let country = atlas.and_then(|atlas| atlas.country(ip));
    let named = country.as_ref().and_then(|code| std::str::from_utf8(code).ok()).unwrap_or(NOWHERE);
    let why = format!("It came from {named}, from where nobody may come.");
    Finding { country, ..refused("geoip_block", "geofencing", Severity::Medium, why) }
}

/// The value of a parameter, if it has one.
pub fn parameter(query: &str, name: &str) -> Option<String> {
    let mut pairs = query.split('&').filter_map(|pair| pair.split_once('='));
    let found = pairs.find_map(|(of, value)| (percent_decode(of, true).as_deref() == Some(name)).then_some(value))?;
    percent_decode(found, true).filter(|value| !value.is_empty()).map(Into::into)
}

/// All cookies of a name.
pub fn cookies<'a>(line: Option<&'a str>, name: &'a str) -> impl Iterator<Item = &'a str> {
    let pairs = line.unwrap_or_default().split(';').filter_map(|pair| pair.split_once('='));
    pairs.filter(move |(of, _)| of.trim() == name).map(|(_, value)| value.trim())
}

/// The name and the password in `Authorization`.
fn password(shown: &str) -> Option<(String, String)> {
    let (scheme, rest) = shown.split_once(' ')?;
    let text = String::from_utf8(BASE64.decode(rest.trim().as_bytes()).ok()?).ok()?;
    let (name, password) = text.split_once(':').filter(|_| scheme.eq_ignore_ascii_case("basic"))?;
    Some((name.to_owned(), password.to_owned()))
}

/// The token in `Authorization`.
fn bearer(shown: &str) -> Option<String> {
    let (scheme, token) = shown.split_once(' ')?;
    (scheme.eq_ignore_ascii_case("bearer") && !token.trim().is_empty()).then(|| token.trim().to_owned())
}

impl<'a> Passage<'a> {
    /// A parameter of a request for a `WebSocket`, which a browser lets
    /// nobody add a header to. In any other it would end up in logs.
    fn socket_parameter(&self, names: &[&str]) -> Option<String> {
        let is_socket = self.draft.is_upgrade && super::first(self.req, "upgrade")?.trim().eq_ignore_ascii_case("websocket");
        let query = self.req.query().filter(|_| is_socket)?;
        names.iter().find_map(|name| parameter(query, name))
    }

    /// What the caller shows, and who that is.
    async fn known(&self, auth: &Auth, caller: &Caller) -> Result<Claims, (String, Option<String>)> {
        let told = |why: &str| (why.to_owned(), None);
        let shown = super::first(self.req, "authorization").unwrap_or_default();
        let (token, missing) = match &auth.shows {
            Shows::Basic { .. } => {
                let (name, password) = password(shown).ok_or_else(|| told("Unauthorized"))?;
                return caller.password(&name, &password).map_err(|why| (why, None));
            }
            Shows::ApiKey { header, parameter, .. } => {
                let key = super::first(self.req, header).map(str::trim).filter(|key| !key.is_empty()).map(str::to_owned);
                let name = parameter.as_deref().unwrap_or("api_key");
                (key.or_else(|| self.socket_parameter(&[name])), "API key missing")
            }
            Shows::Opaque { .. } => {
                // What opens the dashboard is not told to anybody.
                let token = bearer(shown).or_else(|| self.socket_parameter(&["token", "access_token", "auth"]));
                let token = token.filter(|token| !self.traffic.control.is_credential(token));
                (token, "authorization header or token query required")
            }
            shows => {
                // The dashboard's own session is a token as well, where the
                // route has the same key.
                let cookie = || SESSIONS.iter().find_map(|name| cookies(super::first(self.req, "cookie"), name).next());
                let token = bearer(shown).or_else(|| self.socket_parameter(&["token", "access_token", "auth"]));
                let missing = if matches!(shows, Shows::Paseto { .. }) {
                    "authorization header, session cookie, or token/access_token/auth query required"
                } else {
                    "authorization header, session cookie, or token query param required"
                };
                (token.or_else(|| cookie().filter(|c| !c.is_empty()).map(str::to_owned)), missing)
            }
        };
        let token = token.ok_or_else(|| told(missing))?;
        let (forwarder, store) = (&self.traffic.forwarder, &self.traffic.store);
        let claims = caller.bearer(&token, forwarder, store).await?;
        let id = claims.text("jti").filter(|id| !id.is_empty());
        if let (Some(prefix), Some(id)) = (auth.shows.revoked(), id) {
            match store.is_revoked(prefix, id).await {
                Ok(false) => {}
                Ok(true) => return Err(told("token revoked")),
                // It is asked for when something has happened, which is no
                // time to let everybody in.
                Err(()) => {
                    return Err(("token revocation status unavailable".to_owned(), Some("Redis does not answer".to_owned())));
                }
            }
        }
        Ok(claims)
    }

    /// Refuses a request, unless a browser asks whether it may send it.
    pub(super) fn refuse(&mut self, said: Said) -> Result<(), Said> {
        if !self.is_asking {
            return Err(said);
        }
        self.owed.get_or_insert(said);
        Ok(())
    }

    /// Whoever these are of is here. A program that signs in as itself may
    /// run in many places at once, and is not asked how it came.
    pub(super) fn arrive(&mut self, claims: &Claims, is_dry_run: bool) -> Result<(), Said> {
        let Some(who) = claims.text("sub").filter(|who| !who.is_empty()) else { return Ok(()) };
        if ["client_id", "azp"].iter().any(|name| claims.text(name) == Some(who)) {
            return Ok(());
        }
        let name = || format!("{}\n{who}", claims.text("iss").unwrap_or_default());
        let Err(leap) = self.traffic.control.arrive(name, self.draft.client) else { return Ok(()) };
        let mut finding = refused("impossible_travel", "access", Severity::High, leapt(&leap));
        if is_dry_run {
            finding.outcome = Outcome::Detected;
            self.told.find(finding);
            return Ok(());
        }
        self.told.find(finding);
        Err(Said::text(StatusCode::FORBIDDEN, "Forbidden\n").because(Cause::Leap))
    }

    /// Passes `auth`.
    pub(super) async fn sign_in(&mut self, auth: &'a Auth, caller: &Caller) -> Result<(), Said> {
        let known = self.known(auth, caller).await.map_err(|(why, more)| {
            more.into_iter().for_each(|more| self.told.push(("a credential could not be checked", more)));
            why
        });
        let known = known.and_then(|claims| claims.meet(&auth.scopes, &auth.roles).map(|()| claims));
        // What the backend reads there is from here or from nobody.
        for (claim, header) in &auth.claims {
            let value = known.as_ref().ok().and_then(|claims| claims.shown(claim));
            self.draft.set_named(header, value.map_or(Change::Remove, Change::Set));
        }
        match known {
            Ok(claims) => {
                if !matches!(auth.shows, Shows::ApiKey { .. }) {
                    self.arrive(&claims, auth.is_dry_run)?;
                }
                self.tenant = claims.tenant().map(Who::known_by).or(self.tenant);
                self.claims = Some(claims);
                Ok(())
            }
            Err(why) if auth.is_dry_run => {
                self.told.push(("a request without the right credentials was let through: its auth middleware only tries", why));
                Ok(())
            }
            Err(why) => {
                let said = Said::json(StatusCode::UNAUTHORIZED, self.draft.id, auth.refusal.as_deref().unwrap_or(&why));
                self.refuse(match &auth.shows {
                    Shows::Basic { realm, .. } => said.with("WWW-Authenticate", format!("Basic realm=\"{realm}\"")),
                    _ => said,
                })
            }
        }
    }

    /// Passes `hmac`.
    pub(super) async fn signed(&mut self, how: &Signature, key: &hmac::Key) -> Result<(), Said> {
        let is_free = !how.methods.is_empty() && !how.methods.iter().any(|m| m == self.draft.method());
        if is_free {
            return Ok(());
        }
        if self.is_asking {
            return self.refuse(Said::text(StatusCode::UNAUTHORIZED, "Missing signature\n"));
        }
        let refused = |why| Said::text(StatusCode::UNAUTHORIZED, why);
        let shown = super::first(self.req, &how.header).map(str::trim).filter(|shown| !shown.is_empty());
        let shown = shown.ok_or_else(|| refused("Missing signature\n"))?;
        let shown = shown.strip_prefix(how.prefix.as_str()).unwrap_or(shown).trim();
        let shown = HEXLOWER_PERMISSIVE.decode(shown.as_bytes()).ok().filter(|shown| shown.len() == 32);
        let shown = shown.ok_or_else(|| refused("Invalid signature format\n"))?;
        let too_large = || Said::text(StatusCode::PAYLOAD_TOO_LARGE, "Request body too large to verify\n");
        let mut body: &[u8] = b"";
        if self.draft.body != Body::None {
            let held = self.body.hold(how.largest).await.map_err(|trouble| match trouble {
                Trouble::TooLarge => too_large(),
                _ => no_body(&trouble, &self.draft),
            })?;
            body = held.ok_or_else(too_large)?;
            self.draft.hold(body.len());
        }
        hmac::verify(key, body, &shown).map_err(|_| refused("Invalid signature\n"))
    }

    /// Passes `policy`.
    pub(super) fn ruled(&mut self, rules: &[Rule], steps: u64) -> Result<(), Said> {
        let headers = || self.draft.headers();
        let mut sight = Sight::new(self.draft.method(), &self.draft.path.routed, &headers);
        sight.host = self.req.header("host").unwrap_or_default();
        sight.query = self.draft.query().unwrap_or_default();
        sight.auth = self.claims.as_ref();
        let said = |status, why| Said::json(status, self.draft.id, why);
        for rule in rules {
            match rule.expression.is_met(&sight, steps) {
                Ok(Some(true)) => {}
                Ok(Some(false)) => {
                    return Err(said(StatusCode::FORBIDDEN, rule.message.as_deref().unwrap_or("Access denied by policy")));
                }
                Ok(None) => return Err(said(StatusCode::INTERNAL_SERVER_ERROR, "Policy must return boolean")),
                // What the rule reads is not the client's business.
                Err(why) => {
                    self.told.push(("a policy could not be worked out, so a request was refused", why.to_owned()));
                    return Err(said(StatusCode::INTERNAL_SERVER_ERROR, "Policy evaluation error"));
                }
            }
        }
        Ok(())
    }

    /// The certificate that the client showed this gateway, and has the key
    /// to.
    pub(super) fn certificate(&self) -> Option<&'a [u8]> {
        self.req.tls()?.certificates.first().map(Vec::as_slice)
    }

    /// Passes `tls_binding`. A session that began with a certificate is no
    /// good without that one.
    pub(super) fn bound(&mut self, cookie: &'a str, key: &'a hmac::Key) -> Result<(), Said> {
        let (line, beside) = (super::first(self.req, "cookie"), bound::name(cookie));
        let (sessions, proofs) = (cookies(line, cookie).collect::<Vec<_>>(), cookies(line, &beside).collect::<Vec<_>>());
        let refused = |why: &str| refused("tls_binding_mismatch", "auth", Severity::High, why);
        let found = match (self.certificate(), sessions.as_slice(), proofs.as_slice()) {
            (_, [], _) => None,
            (None, ..) => Some(refused("It brought a session and showed no certificate, and a session belongs to one.")),
            (Some(_), [_], []) => Some(refused("It brought a session that belongs to no certificate.")),
            (Some(shown), [session], [proof]) => (!secret::is_same(&bound::proof(key, cookie, (shown, session)), proof))
                .then(|| refused("It brought a session that belongs to another certificate.")),
            // Which of them the backend would read is not known. A browser
            // sends two after the path of a cookie has changed, which is no
            // attack.
            (Some(_), ..) => {
                Some(Finding { score: 0.0, ..refused("It brought a session, or what it belongs to, more than once.") })
            }
        };
        if let Some(shown) = self.certificate() {
            self.after.push(After::Bound { cookie, key, shown });
        }
        let Some(found) = found else { return Ok(()) };
        self.told.find(found);
        Err(Said::text(StatusCode::FORBIDDEN, "Forbidden\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_shown_is_found_where_it_is() {
        assert_eq!(parameter("a=1&to%6ben=x%2By&token=z", "token"), Some("x+y".into()));
        assert_eq!((parameter("token=&token=z", "token"), parameter("tokens=1", "token")), (None, None));
        assert_eq!(cookies(Some("a=1; b=2;a = 3"), "a").collect::<Vec<_>>(), ["1", "3"]);
        assert_eq!(password("bAsic YTpiOmM="), Some(("a".into(), "b:c".into())));
        assert_eq!((password("Basic YQ=="), password("Bearer YTpi"), password("Basic")), (None, None, None));
        assert_eq!((bearer("bearer  x "), bearer("Bearer "), bearer("Basic x")), (Some("x".into()), None, None));
    }
}
