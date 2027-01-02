// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Browsers that have to sign in before they get through.

use std::time::{SystemTime, UNIX_EPOCH};

use data_encoding::BASE64URL_NOPAD;
use kinetio_http::StatusCode;

use super::chain::Passage;
use super::guards::{cookies, parameter};
use super::reply::Said;
use crate::domain::policy::Change;
use crate::usecase::{Login, Who};

/// How long a browser has to sign in, in seconds.
const SIGNING_IN: i64 = 300;
/// The longest place a browser is sent back to, as its cookie has it.
const PLACE: usize = 2048;
/// A browser keeps no larger cookie.
const COOKIE: usize = 4096;

/// What the backend is told of who signed in.
const WHO: [(&str, &str); 3] = [("X-Forwarded-User", "sub"), ("X-Forwarded-Email", "email"), ("X-Forwarded-Name", "name")];

/// Whether a path leads nowhere but to the host it is on. A browser reads a
/// backslash as a slash, and leaves out what is no text.
fn is_here(path: &str) -> bool {
    path.starts_with('/') && !path.starts_with("//") && path.bytes().all(|b| b.is_ascii_graphic() && b != b'\\')
}

impl Passage<'_> {
    pub(super) fn cookie(&self, said: Said, name: &str, value: &str, seconds: i64) -> Said {
        let secure = if self.draft.is_secure { "; Secure" } else { "" };
        said.with("Set-Cookie", format!("{name}={value}; Path=/; Max-Age={seconds}; HttpOnly{secure}; SameSite=Lax"))
    }

    fn sent(&self, name: &str) -> String {
        cookies(super::first(self.req, "cookie"), name).next().unwrap_or_default().to_owned()
    }

    /// Passes `oidc`.
    pub(super) async fn signed_in(&mut self, login: &Login) -> Result<(), Said> {
        WHO.iter().for_each(|(name, _)| self.draft.set_named(*name, Change::Remove));
        if self.is_asking {
            return self.refuse(Said::nothing(StatusCode::UNAUTHORIZED));
        }
        if let Err(why) = login.is_ready().await {
            self.told.push(("nobody can sign in, for the identity provider cannot be used", why));
            let text = "Service Unavailable: identity provider unreachable\n";
            return Err(Said::text(StatusCode::SERVICE_UNAVAILABLE, text));
        }
        if self.draft.path.routed == login.back_path {
            return Err(self.back(login).await);
        }
        let [_, _, session] = &login.cookies;
        let token = self.sent(session);
        let known = if token.is_empty() { None } else { login.session(&token).await };
        let Some(claims) = known else { return Err(self.away(login).await) };
        self.arrive(&claims, false)?;
        for (name, claim) in WHO {
            self.draft.set_named(name, claims.shown(claim).map_or(Change::Remove, Change::Set));
        }
        self.tenant = claims.tenant().map(Who::known_by).or(self.tenant);
        self.claims = Some(claims);
        Ok(())
    }

    /// Sends a browser to the provider.
    async fn away(&mut self, login: &Login) -> Said {
        let (to, seed) = match login.begin().await {
            Ok(begun) => begun,
            Err(why) => return self.failed(why),
        };
        let query = self.draft.query().map(|query| format!("?{query}")).unwrap_or_default();
        let place = BASE64URL_NOPAD.encode(format!("{}{query}", self.draft.path.sent).as_bytes());
        let [state, origin, _] = &login.cookies;
        let said = Said::nothing(StatusCode::FOUND).with("Location", to).with("Cache-Control", "no-store");
        let said = self.cookie(said, state, &seed, SIGNING_IN);
        if place.len() > PLACE { said } else { self.cookie(said, origin, &place, SIGNING_IN) }
    }

    fn failed(&mut self, why: String) -> Said {
        self.told.push(("a browser could not sign in", why));
        Said::text(StatusCode::INTERNAL_SERVER_ERROR, "Authentication failed\n")
    }

    /// Takes one that comes back.
    async fn back(&mut self, login: &Login) -> Said {
        let [state, origin, session] = &login.cookies;
        let query = self.draft.query().unwrap_or_default().to_owned();
        let of = |name: &str| parameter(&query, name).unwrap_or_default();
        let seed = self.sent(state);
        if !login.is_back(&seed, &of("state")) {
            return Said::text(StatusCode::BAD_REQUEST, "Invalid state\n");
        }
        if !of("error").is_empty() {
            self.told.push(("the identity provider let nobody in", of("error")));
            return Said::text(StatusCode::FORBIDDEN, "Authentication failed\n");
        }
        let (token, end) = match login.finish(&seed, &of("code")).await {
            Ok(found) => found,
            Err(why) => return self.failed(why),
        };
        if token.len() + session.len() > COOKIE {
            return self.failed("the provider's token is longer than a cookie can be: ask for fewer scopes".into());
        }
        let place = BASE64URL_NOPAD.decode(self.sent(origin).as_bytes()).ok().and_then(|place| String::from_utf8(place).ok());
        let place = place.filter(|place| is_here(place)).unwrap_or_else(|| "/".into());
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |now| now.as_secs().cast_signed());
        let said = Said::nothing(StatusCode::FOUND).with("Location", place).with("Cache-Control", "no-store");
        let said = self.cookie(said, session, &token, (end - now).max(0));
        let said = self.cookie(said, state, "", 0);
        self.cookie(said, origin, "", 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_browser_is_sent_back_to_where_it_was_and_nowhere_else() {
        for (path, is) in [
            ("/", true),
            ("/a?b=//c", true),
            ("//evil", false),
            ("/\\evil", false),
            ("https://evil", false),
            ("/\t/evil", false),
            ("", false),
        ] {
            assert_eq!(is_here(path), is, "{path:?}");
        }
    }
}
