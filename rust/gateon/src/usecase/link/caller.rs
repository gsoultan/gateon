// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Callers who show who they are, and what they are checked with.

use std::collections::HashMap;

use aws_lc_rs::digest::{SHA256, digest};
use beerus::Result;
use data_encoding::HEXLOWER_PERMISSIVE;
use kinetio_http::json::{Value, from_slice};

use super::super::asked::Asked;
use super::super::forward::Forwarder;
use super::super::store::Store;
use super::Around;
use super::issuer::{Published, current, fits};
use crate::domain::claims::Claims;
use crate::domain::fail::invalid;
use crate::domain::form::form;
use crate::domain::jwt;
use crate::domain::policy::{Auth, Issuer, KeyList, Secret, Shows, Users, listed};
use crate::domain::token::Signer;

/// The most that is said of a token.
const INTROSPECTED: usize = 64 * 1024;

/// A SHA-256.
type Hash = [u8; 32];

fn hash(text: &str) -> Hash {
    let mut hash = [0; 32];
    hash.copy_from_slice(digest(&SHA256, text.as_bytes()).as_ref());
    hash
}

/// What is behind a setting nobody reads back.
///
/// # Errors
/// When it is kept where this gateway cannot look.
pub fn reveal(secret: &Secret) -> Result<String> {
    let reference = match secret {
        Secret::Value(value) => return Ok(value.clone()),
        Secret::Reference(reference) => reference,
    };
    let Some(name) = reference.strip_prefix("$env:") else {
        return Err(invalid(format!("{reference} is in a store this gateway cannot read yet; $env: can be used")));
    };
    let found = std::env::var(name).ok().filter(|value| !value.is_empty());
    found.ok_or_else(|| invalid(format!("the environment has nothing under {name}")))
}

/// What credentials are checked with.
pub enum Caller {
    /// Who there is, and their passwords.
    Basic(HashMap<String, Hash>),
    /// Hashes of keys, and whose each is.
    Keys(HashMap<Hash, String>),
    /// Where all nodes look keys up, by their SHA-256 or as they are.
    SharedKeys { prefix: String, is_hashed: bool },
    /// What JWTs are signed with, by whom and for whom.
    Jwt { keys: jwt::Keys, issuer: Option<String>, audience: Option<String> },
    /// What PASETOs are sealed with.
    Paseto(Box<Signer>),
    /// Keys that are published, and who the tokens are for.
    Published(Published),
    /// Who is asked about a token, and what is said of who asks.
    Opaque { asked: Box<Asked>, form: String },
}

impl std::fmt::Debug for Caller {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Caller(..)")
    }
}

impl Caller {
    /// What `auth` checks with; nothing when this gateway cannot do that
    /// yet.
    ///
    /// # Errors
    /// When a secret is not to be had.
    pub fn new(auth: &Auth, around: &Around<'_>) -> Result<Option<Self>> {
        Ok(Some(match &auth.shows {
            Shows::Basic { users, .. } => {
                let users = match users {
                    Users::Listed(users) => users,
                    Users::Elsewhere(list) => &listed(&reveal(list)?)?,
                };
                // One that is compared as a hash says nothing by how long
                // that takes.
                let all = users.iter().map(|(name, password)| Ok((name.clone(), hash(&reveal(password)?))));
                Self::Basic(all.collect::<Result<_>>()?)
            }
            Shows::ApiKey { keys: KeyList::Listed(keys), is_hashed, .. } => {
                let read = |key: &str| {
                    let hash = HEXLOWER_PERMISSIVE.decode(key.trim().as_bytes()).ok().and_then(|hash| hash.try_into().ok());
                    hash.ok_or_else(|| invalid("a key is no SHA-256, and the middleware says that all of them are"))
                };
                let all = keys.iter().map(|(key, of)| Ok((if *is_hashed { read(key)? } else { hash(key) }, of.clone())));
                Self::Keys(all.collect::<Result<_>>()?)
            }
            Shows::Jwt { by: Issuer::Secret(secret, issuer), audience, .. } => Self::Jwt {
                keys: jwt::Keys::Secret(reveal(secret)?.into_bytes()),
                issuer: issuer.clone(),
                audience: audience.clone(),
            },
            Shows::Paseto { secret, .. } => {
                let secret = reveal(secret)?;
                let key = secret.as_bytes().first_chunk().ok_or_else(|| invalid("secret: at least 32 bytes are needed"))?;
                Self::Paseto(Box::new(Signer::new(key)?))
            }
            Shows::Jwt { by, audience, .. } => match Published::new(by, audience.clone(), around.management) {
                Some(published) => Self::Published(published),
                None => return Ok(None),
            },
            Shows::Opaque { at, client_id, secret, hint } => {
                let secret = reveal(secret)?;
                let mut who = vec![("client_id", client_id.as_str()), ("client_secret", &secret)];
                who.extend(hint.as_deref().map(|hint| ("token_type_hint", hint)));
                Self::Opaque { asked: Box::new(Asked::new(at, false, around.files)?), form: format!("&{}", form(&who)) }
            }
            Shows::ApiKey { keys: KeyList::Shared(prefix), is_hashed, .. } => {
                Self::SharedKeys { prefix: prefix.clone(), is_hashed: *is_hashed }
            }
        }))
    }

    /// Who signs in with a name and a password.
    ///
    /// # Errors
    /// What they are told when they do not.
    pub fn password(&self, name: &str, password: &str) -> Result<Claims, String> {
        let Self::Basic(users) = self else { return Err("Unauthorized".into()) };
        // A name that is not there takes as long as one that is.
        let (given, nobody) = (hash(password), [0; 32]);
        let known = users.get(name).unwrap_or(&nobody);
        if given == *known && !password.is_empty() { Ok(Claims::one("sub", name)) } else { Err("Unauthorized".into()) }
    }

    /// Who a key or a token is from.
    ///
    /// # Errors
    /// What its bearer is told when it is no good, and what the operator is
    /// when that is not the bearer's doing.
    pub async fn bearer(&self, shown: &str, forwarder: &Forwarder, store: &Store) -> Result<Claims, (String, Option<String>)> {
        let told = |why: &str| (why.to_owned(), None);
        match self {
            Self::Basic(_) => Err(told("Unauthorized")),
            Self::Keys(keys) => match keys.get(&hash(shown)) {
                Some(tenant) => Ok(Claims::one("tenant_id", tenant)),
                None => Err(told("invalid API key")),
            },
            Self::SharedKeys { prefix, is_hashed } => {
                let key = if *is_hashed { &HEXLOWER_PERMISSIVE.encode(&hash(shown)) } else { shown };
                match store.owner(prefix, key).await {
                    Ok(Some(tenant)) => Ok(Claims::one("tenant_id", &tenant)),
                    Ok(None) => Err(told("invalid API key")),
                    Err(()) => Err(("API keys are unavailable".to_owned(), Some("Redis does not answer".to_owned()))),
                }
            }
            Self::Paseto(signer) => signer.claims(shown).map(Claims::of).ok_or_else(|| told("invalid or expired token")),
            Self::Jwt { keys, issuer, audience } => {
                let claims = current(keys, shown).map_err(|why| (why, None))?;
                fits(&claims, issuer.as_deref(), audience.as_deref()).map_err(told)?;
                Ok(claims)
            }
            Self::Published(published) => published.read(shown).await,
            Self::Opaque { asked, form: who } => {
                let body = form(&[("token", shown)]) + who;
                let headers = [("Content-Type", "application/x-www-form-urlencoded"), ("Accept", "application/json")]
                    .map(|(name, value)| (name.to_owned(), value.to_owned()));
                let unavailable = |why: &str| ("token introspection unavailable".to_owned(), Some(why.to_owned()));
                let reply = asked.ask(forwarder, "POST", &headers, body.as_bytes(), INTROSPECTED).await;
                let reply = reply.ok_or_else(|| unavailable("the introspection service does not answer"))?;
                if reply.status.as_u16() != 200 {
                    return Err(unavailable(&format!(
                        "the introspection service answered with status {}",
                        reply.status.as_u16()
                    )));
                }
                let claims: Value = from_slice(&reply.body).map_err(|_| unavailable("the introspection service said no JSON"))?;
                let is_active = matches!(claims.get("active"), Some(Value::Bool(true)));
                if is_active { Ok(Claims::of(claims)) } else { Err(told("token inactive or invalid")) }
            }
        }
    }
}
