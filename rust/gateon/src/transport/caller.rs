// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Who sent a request, and how.

use std::cell::RefCell;
use std::net::{IpAddr, Ipv4Addr};
use std::rc::Rc;
use std::sync::Arc;

use beerus::{Ctx, Result, grpcx};
use kinetio_http::Request;

use crate::domain::token::{SESSION, Session};
use crate::domain::{fail, network, role};
use crate::usecase::Control;

/// The names its cookie has.
pub const SESSIONS: [&str; 2] = [PLAIN, HOST];

const PLAIN: &str = "gateon_session";
/// A browser takes this name only over HTTPS and only for this host, so a
/// neighbour on another subdomain cannot plant one.
const HOST: &str = "__Host-gateon_session";

/// What the operations know of a request.
#[derive(Clone, Debug)]
pub struct Caller {
    /// The client, behind the proxies that are trusted.
    pub ip: IpAddr,
    /// Its session, when it has one.
    pub session: Option<Session>,
    /// Whether it came over HTTPS.
    is_secure: bool,
    /// Whether a page sent it, whose scripts are not to see the session.
    pub is_browser: bool,
    /// The cookies the answer sets.
    cookies: Rc<RefCell<Vec<String>>>,
}

/// The client's address.
pub fn address(req: &Request<'_>, control: &Control) -> IpAddr {
    let peer = req.peer().map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |p| p.ip());
    let hops: Vec<&str> = req
        .headers()
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("x-forwarded-for"))
        .filter_map(|h| std::str::from_utf8(h.value).ok())
        .collect();
    let (hops, trusted) = (hops.join(","), &control.env().trusted_proxies);
    match req.header("cf-connecting-ip").filter(|_| control.trusts_cloudflare()) {
        Some(said) => network::through_cloudflare(peer, Some(&hops), said, trusted),
        None => network::forwarded(peer, Some(&hops), trusted),
    }
}

/// Whether Cloudflare sent it, and the settings say that it is believed. What
/// it passes on is still the word of the client, but for what it always says
/// itself.
fn is_by_cloudflare(req: &Request<'_>, control: &Control) -> bool {
    req.peer().is_some_and(|p| network::is_cloudflare(p.ip())) && control.trusts_cloudflare()
}

/// Whether a proxy sent it whose word is believed.
pub fn is_by_proxy(req: &Request<'_>, control: &Control) -> bool {
    req.peer().is_some_and(|p| control.env().trusted_proxies.iter().any(|n| n.contains(p.ip())))
}

/// Whether it came over HTTPS, which a proxy in front may have ended.
pub fn is_secure(req: &Request<'_>, control: &Control) -> bool {
    let is_believed = || is_by_proxy(req, control) || is_by_cloudflare(req, control);
    let scheme = req.header("x-forwarded-proto").filter(|_| is_believed()).and_then(|p| p.split(',').next());
    scheme.is_some_and(|s| s.trim().eq_ignore_ascii_case("https"))
}

/// The session a request brings: the cookie of a browser, or a bearer.
pub fn token<'a>(req: &Request<'a>) -> Option<&'a str> {
    let cookie = |wanted: &str| {
        req.headers()
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case("cookie"))
            .filter_map(|h| std::str::from_utf8(h.value).ok())
            .flat_map(|h| h.split(';'))
            .filter_map(|pair| pair.trim().split_once('='))
            .find_map(|(name, value)| (name == wanted && !value.is_empty()).then_some(value))
    };
    let bearer = || {
        let (scheme, token) = req.header("authorization")?.split_once(' ')?;
        scheme.eq_ignore_ascii_case("bearer").then(|| token.trim()).filter(|t| !t.is_empty())
    };
    cookie(HOST).or_else(|| cookie(PLAIN)).or_else(bearer)
}

impl Caller {
    /// Whether it is an administrator.
    pub fn is_admin(&self) -> bool {
        self.session.as_ref().is_some_and(|s| s.role == role::ADMIN)
    }

    /// Reads `req`. A session that is over counts as none.
    ///
    /// # Errors
    /// When the accounts cannot be reached to tell.
    pub async fn of(req: &Request<'_>, control: &Arc<Control>) -> Result<Self> {
        let session = match token(req) {
            Some(token) => match control.authenticate(token).await {
                Ok(session) => Some(session),
                Err(e) if e.code == beerus::Code::UNAUTHORIZED => None,
                Err(e) => return Err(e),
            },
            None => None,
        };
        Ok(Self {
            ip: address(req, control),
            session,
            is_secure: is_secure(req, control),
            is_browser: req.header("sec-fetch-mode").is_some(),
            cookies: Rc::default(),
        })
    }

    /// The caller of the request `ctx` belongs to.
    ///
    /// # Errors
    /// When there is none, which is a mistake in this program.
    pub fn in_ctx(ctx: &Ctx) -> Result<&Self> {
        ctx.value().ok_or_else(|| beerus::Error::internal_msg("an operation was called without its caller"))
    }

    /// The session.
    ///
    /// # Errors
    /// [`fail::session`].
    pub fn signed_in(&self) -> Result<&Session> {
        self.session.as_ref().ok_or_else(fail::session)
    }

    /// Gives the browser its session.
    pub fn remember(&self, ctx: &Ctx, token: &str) {
        let age = SESSION.as_secs();
        if self.is_secure {
            self.set_cookie(ctx, format!("{HOST}={token}; Path=/; Max-Age={age}; HttpOnly; Secure; SameSite=Strict"));
            self.set_cookie(ctx, format!("{PLAIN}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict"));
        } else {
            self.set_cookie(ctx, format!("{PLAIN}={token}; Path=/; Max-Age={age}; HttpOnly; SameSite=Strict"));
        }
    }

    /// Takes it away.
    pub fn forget(&self, ctx: &Ctx) {
        let secure = if self.is_secure { " Secure;" } else { "" };
        self.set_cookie(ctx, format!("{PLAIN}=; Path=/; Max-Age=0; HttpOnly;{secure} SameSite=Strict"));
        if self.is_secure {
            self.set_cookie(ctx, format!("{HOST}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict"));
        }
    }

    fn set_cookie(&self, ctx: &Ctx, cookie: String) {
        if !grpcx::add_header(ctx, "set-cookie", &cookie) {
            self.cookies.borrow_mut().push(cookie);
        }
    }

    /// The cookies for a REST answer; an RPC's are on their way already.
    pub fn take_cookies(&self) -> Vec<String> {
        self.cookies.take()
    }
}
