// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Whoever signs tokens and publishes the keys they are checked with.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use beerus::Result;
use kinetio::time::sleep;
use kinetio_http::Method;
use kinetio_http::json::{Value, from_slice};

use crate::data::remote::{Ask, ask};
use crate::domain::claims::Claims;
use crate::domain::fail::invalid;
use crate::domain::jwt::{Flaw, Keys};
use crate::domain::policy::{Issuer, Url};
use crate::domain::secret::is_same;
use crate::domain::target::{Scheme, Target};

/// How long what was published is good for.
const FRESH: Duration = Duration::from_secs(60 * 60);
/// How long it is used when there is nothing newer to be had. A key that
/// leaked and was withdrawn is not to be good for ever because its issuer
/// cannot be reached.
const STALE: Duration = Duration::from_secs(24 * 60 * 60);
/// How long until it is tried again after it failed, and after a token named
/// a key nobody knew: anybody can send such a token.
const AGAIN: Duration = Duration::from_secs(5);
const UNKNOWN: Duration = Duration::from_secs(30);
/// How long all of it may take.
const PATIENCE: Duration = Duration::from_secs(10);
const MOST: usize = 1 << 20;

/// What an issuer has published.
#[derive(Debug)]
pub struct Known {
    keys: Keys,
    issuer: Option<String>,
    /// Where browsers sign in, and where what they bring back is exchanged.
    pub login: Option<(String, String)>,
    /// Whether a password goes into the form and not into a header.
    pub is_by_form: bool,
    since: Instant,
}

#[derive(Debug, Default)]
struct State {
    known: Option<Arc<Known>>,
    tried: Option<Instant>,
    why: String,
}

/// An issuer. What it published is fetched when it is first needed.
#[derive(Debug)]
pub struct Published {
    /// Its keys, or the description that says where those are.
    at: String,
    is_provider: bool,
    /// Who the tokens have to be from, if that was set.
    issuer: Option<String>,
    /// Who they have to be for.
    audience: Option<String>,
    management: u16,
    state: Mutex<State>,
    is_busy: AtomicBool,
}

/// Marks that somebody fetches, until it is over or was given up.
struct Busy<'a>(&'a AtomicBool);

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

async fn get(url: &str) -> Result<Vec<u8>> {
    let question = Ask { url, headers: &[], method: Method::Get, body: None, most: MOST, patience: PATIENCE };
    let answer = ask(question).await?;
    if answer.status == 200 { Ok(answer.body) } else { Err(invalid(format!("it answered with status {}", answer.status))) }
}

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(i64::MAX, |now| now.as_secs().cast_signed())
}

impl Published {
    /// One that publishes its keys, for an audience. Nothing is asked of the
    /// management listener at port `management`.
    pub fn new(by: &Issuer, audience: Option<String>, management: u16) -> Option<Self> {
        let (at, is_provider, issuer) = match by {
            Issuer::Secret(..) => return None,
            Issuer::Keys(at, issuer) => (at, false, issuer.clone()),
            Issuer::Provider(at) => (at, true, None),
        };
        let (at, state, is_busy) = (at.text.clone(), Mutex::default(), AtomicBool::new(false));
        Some(Self { at, is_provider, issuer, audience, management, state, is_busy })
    }

    /// The provider at an address, for one of its applications.
    pub fn provider(at: &Url, client: &str, management: u16) -> Option<Self> {
        Self::new(&Issuer::Provider(at.clone()), Some(client.to_owned()), management)
    }

    /// Fetches what is published at an address that somebody else named.
    fn place(&self, document: &Value, name: &str) -> Result<String> {
        let text = document.get(name).and_then(Value::as_str).filter(|text| {
            let is_plain = text.bytes().all(|b| b.is_ascii_graphic() && !b"\"\\<>#".contains(&b));
            is_plain && (text.starts_with("https://") || text.starts_with("http://"))
        });
        let text = text.ok_or_else(|| invalid(format!("its description has no {name} that can be used")))?;
        let place = Target::parse(text.split('?').next().unwrap_or_default(), Scheme::Https)?;
        place.check(self.management, false)?;
        // What a provider says over TLS is not to be had without it.
        if self.at.starts_with("https://") && place.scheme != Scheme::Https {
            return Err(invalid(format!("its {name} has no TLS")));
        }
        Ok(text.to_owned())
    }

    async fn fetch(&self) -> Result<Known> {
        let keys = |set: &[u8]| Keys::published(set).ok_or_else(|| invalid("what it publishes is no set of keys"));
        let since = Instant::now();
        if !self.is_provider {
            let keys = keys(&get(&self.at).await?)?;
            return Ok(Known { keys, issuer: self.issuer.clone(), login: None, is_by_form: false, since });
        }
        let at = self.at.trim_end_matches('/');
        let document = get(&format!("{at}/.well-known/openid-configuration")).await?;
        let document: Value = from_slice(&document).map_err(|_| invalid("its description is no JSON"))?;
        let issuer = document.get("issuer").and_then(Value::as_str).filter(|of| of.trim_end_matches('/') == at);
        let issuer = issuer.ok_or_else(|| invalid("its description is another issuer's"))?.to_owned();
        let keys = keys(&get(&self.place(&document, "jwks_uri")?).await?)?;
        let login = self.place(&document, "authorization_endpoint").ok();
        let login = login.zip(self.place(&document, "token_endpoint").ok());
        let ways = document.get("token_endpoint_auth_methods_supported").and_then(Value::as_array).unwrap_or_default();
        let has = |way: &str| ways.iter().any(|of| of.as_str() == Some(way));
        let is_by_form = !has("client_secret_basic") && has("client_secret_post");
        Ok(Known { keys, issuer: Some(issuer), login, is_by_form, since })
    }

    /// What is known now, whether to fetch it anew, and whether to wait for
    /// that.
    fn look(&self, is_unknown: bool) -> (Option<Arc<Known>>, bool) {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let known = state.known.clone().filter(|known| known.since.elapsed() < STALE);
        let is_due = !is_unknown && known.as_ref().is_some_and(|known| known.since.elapsed() < FRESH);
        let wait = if is_unknown && known.is_some() { UNKNOWN } else { AGAIN };
        let may = state.tried.is_none_or(|tried| tried.elapsed() >= wait);
        (known, !is_due && may)
    }

    /// What is published, fetched by one request for all that need it.
    ///
    /// # Errors
    /// Why it cannot be had, for the operator.
    pub async fn known(&self, is_unknown: bool) -> Result<Arc<Known>, String> {
        let begun = Instant::now();
        loop {
            let (known, is_due) = self.look(is_unknown);
            if !is_due {
                let why = || self.state.lock().unwrap_or_else(PoisonError::into_inner).why.clone();
                return known.ok_or_else(why);
            }
            if !self.is_busy.swap(true, Ordering::Acquire) {
                let _busy = Busy(&self.is_busy);
                let found = self.fetch().await;
                let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                state.tried = Some(Instant::now());
                match found {
                    Ok(found) => state.known = Some(Arc::new(found)),
                    Err(e) => state.why = format!("{} cannot be used: {}", self.at, e.message),
                }
                continue;
            }
            match known {
                // The old is good while somebody fetches the new.
                Some(known) if !is_unknown => return Ok(known),
                _ if begun.elapsed() > PATIENCE => return Err("its issuer does not answer".into()),
                _ => sleep(Duration::from_millis(20)).await,
            }
        }
    }

    /// What a token says, when it is theirs, current, and for this gateway.
    ///
    /// # Errors
    /// What its bearer is told, and what the operator is when it is not the
    /// bearer's doing.
    pub async fn read(&self, token: &str) -> Result<Claims, (String, Option<String>)> {
        let nothing = |why| ("the keys of its issuer are not to be had".to_owned(), Some(why));
        let mut known = self.known(false).await.map_err(nothing)?;
        let mut found = known.keys.read(token, now());
        if matches!(found, Err(Flaw::Unknown)) {
            // It may be newer than what is known.
            known = self.known(true).await.map_err(nothing)?;
            found = known.keys.read(token, now());
        }
        let claims = found.map_err(|flaw| (flaw.to_string(), None))?;
        fits(&claims, known.issuer.as_deref(), self.audience.as_deref()).map_err(|why| (why.to_owned(), None))?;
        Ok(claims)
    }
}

/// What a token signed with a secret says.
///
/// # Errors
/// What its bearer is told.
pub fn current(keys: &Keys, token: &str) -> Result<Claims, String> {
    keys.read(token, now()).map_err(|flaw| flaw.to_string())
}

/// Whether claims are by an issuer and for an audience.
///
/// # Errors
/// What its bearer is told.
pub fn fits(claims: &Claims, issuer: Option<&str>, audience: Option<&str>) -> Result<(), &'static str> {
    if !issuer.is_none_or(|issuer| claims.text("iss").is_some_and(|by| is_same(by, issuer))) {
        return Err("invalid issuer");
    }
    let is_for = |audience: &str| match claims.get("aud") {
        Some(Value::String(of)) => of == audience,
        Some(Value::Array(all)) => all.iter().any(|of| of.as_str() == Some(audience)),
        _ => false,
    };
    if audience.is_none_or(is_for) { Ok(()) } else { Err("invalid audience") }
}
