// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The secrets in a middleware's settings, which nobody reads back.
//!
//! Who may write middlewares sees a placeholder for each and sends it back to
//! keep it; who may only read sees less still. A secret is kept only for the
//! middleware, the kind of sign-in and the destination it was entered for:
//! otherwise it could be sent somewhere else unread.

use std::collections::{HashMap, HashSet};

use aws_lc_rs::hmac;
use beerus::Result;
use data_encoding::HEXLOWER;
use gateon_proto::v1::Middleware;

use super::fail::invalid;

/// Stands for a stored secret.
pub const PLACEHOLDER: &str = "__gateon_redacted__";
/// What follows is an API key, and its value is whose it is.
const KEY: &str = "key_";
/// Settings that are not secret, though they are named like it.
const PUBLIC: [&str; 4] = ["site_key", "public_key", "token_type_hint", "allow_credentials"];
const SECRET_PARTS: [&str; 7] = ["secret", "password", "passwd", "passphrase", "private_key", "api_key", "credential"];
/// What a header or a query parameter is called when it holds a credential.
const CREDENTIAL_PARTS: [&str; 11] =
    ["token", "secret", "passw", "key", "auth", "session", "credential", "signature", "bearer", "jwt", "cookie"];

/// What a setting holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Plain,
    Secret,
    /// `name:password,…`
    Users,
    /// The setting's own name.
    ApiKey,
}

fn kind(of: &str, name: &str) -> Kind {
    let lower = name.trim().to_ascii_lowercase();
    if name.strip_prefix(KEY).is_some_and(|key| !key.is_empty()) {
        Kind::ApiKey
    } else if name == "users" {
        Kind::Users
    } else if PUBLIC.contains(&lower.as_str()) {
        Kind::Plain
    } else if SECRET_PARTS.iter().any(|p| lower.contains(p))
        || lower == "token"
        || lower.ends_with("_token")
        || sets(of, name).is_some_and(|(field, _)| is_credential(field))
    {
        Kind::Secret
    } else {
        Kind::Plain
    }
}

/// The header or query parameter a setting gives a value, and whether it
/// goes to the backend.
fn sets<'a>(of: &str, name: &'a str) -> Option<(&'a str, bool)> {
    let prefixes: &[(&str, bool)] = match of.trim().to_ascii_lowercase().as_str() {
        "headers" => &[("add_request_", true), ("set_request_", true), ("add_response_", false), ("set_response_", false)],
        "rewrite" => &[("query_", true)],
        _ => return None,
    };
    prefixes.iter().find_map(|(p, is_sent)| name.strip_prefix(p).filter(|n| !n.is_empty()).map(|n| (n, *is_sent)))
}

fn is_credential(field: &str) -> bool {
    let lower = field.to_ascii_lowercase();
    CREDENTIAL_PARTS.iter().any(|p| lower.contains(p))
}

/// Whether the value is looked up elsewhere, and only says where.
pub fn is_reference(value: &str) -> bool {
    ["$env:", "$vault:", "$aws-sm:"].iter().any(|p| value.trim_start().starts_with(p))
}

/// Whether a middleware gives the backend a credential. Who points a route
/// that has one at a server of theirs reads it there.
pub fn carries_credential(middleware: &Middleware) -> bool {
    middleware.config.iter().any(|(name, value)| {
        !value.trim().is_empty() && sets(&middleware.r#type, name).is_some_and(|(field, is_sent)| is_sent && is_credential(field))
    })
}

/// Whether a middleware sends requests, or what is in them, where its own
/// settings say.
pub fn is_forwarder(middleware: &Middleware) -> bool {
    match middleware.r#type.trim().to_ascii_lowercase().as_str() {
        "forwardauth" | "wasm" => true,
        "auth" => sign_in(middleware).starts_with("oauth2"),
        _ => false,
    }
}

fn setting<'a>(middleware: &'a Middleware, name: &str) -> &'a str {
    middleware.config.get(name).map_or("", |v| v.trim())
}

fn sign_in(middleware: &Middleware) -> String {
    setting(middleware, "type").to_ascii_lowercase()
}

/// Where a middleware sends its secret, when its settings choose.
fn destination(middleware: &Middleware) -> Option<&'static str> {
    match middleware.r#type.as_str() {
        "auth" if sign_in(middleware).starts_with("oauth2") => Some("introspection_url"),
        "oidc" => Some("issuer"),
        "forwardauth" => Some("address"),
        _ => None,
    }
}

/// The names of the settings that hold a placeholder. No stored middleware
/// may: as a value it would be a secret anyone can look up here.
pub fn held(middleware: &Middleware) -> Vec<&str> {
    let of = middleware.config.iter().filter(|(k, v)| k.contains(PLACEHOLDER) || v.contains(PLACEHOLDER));
    let mut names: Vec<&str> = of.map(|(k, _)| k.as_str()).collect();
    names.sort_unstable();
    names
}

/// Names an API key without showing it. The key is public: what this has to
/// be is the same after a restart, and it identifies among the few keys of
/// one middleware, which only who may write it sees.
fn fingerprint(id: &str, api_key: &str) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, b"gateon/middleware/api-key-fingerprint/v1");
    let tag = hmac::sign(&key, format!("{id}\0{api_key}").as_bytes());
    HEXLOWER.encode(tag.as_ref().get(..8).unwrap_or_default())
}

/// A middleware as it is shown to who may write it, or only read.
pub fn mask(mut middleware: Middleware, can_write: bool) -> Middleware {
    let (of, id) = (middleware.r#type.clone(), middleware.id.clone());
    let hide = |value: String| match value.as_str() {
        "" => value,
        _ if can_write && is_reference(&value) => value,
        _ => PLACEHOLDER.into(),
    };
    let shown = middleware.config.into_iter().map(|(name, value)| match kind(&of, &name) {
        Kind::ApiKey => {
            let print = fingerprint(&id, name.strip_prefix(KEY).unwrap_or_default());
            (format!("{KEY}{PLACEHOLDER}_{print}"), value)
        }
        Kind::Users => match users(&value).filter(|_| can_write) {
            Some(users) => (name, join(users.into_iter().map(|(n, p)| (n, if p.is_empty() { p } else { PLACEHOLDER })))),
            None => (name, hide(value)),
        },
        Kind::Secret => (name, hide(value)),
        Kind::Plain if !can_write && sets(&of, &name).is_some() => (name, hide(value)),
        Kind::Plain => (name, value),
    });
    middleware.config = shown.collect();
    middleware
}

/// The users of a list, unless it is read whole from elsewhere or is none.
fn users(list: &str) -> Option<Vec<(&str, &str)>> {
    if is_reference(list) || list.starts_with("enc:") {
        return None;
    }
    list.split(',').map(str::trim).filter(|u| !u.is_empty()).map(|u| u.split_once(':')).collect()
}

fn join<'a>(users: impl Iterator<Item = (&'a str, &'a str)>) -> String {
    users.map(|(name, password)| format!("{name}:{password}")).collect::<Vec<_>>().join(",")
}

/// The settings that say where a secret is instead of what it is, with what
/// they say.
pub fn references(middleware: &Middleware) -> impl Iterator<Item = (&str, &str)> {
    let pairs = middleware.config.iter().map(|(name, value)| (name.as_str(), value.trim()));
    pairs.filter(|(_, value)| is_reference(value))
}

/// A setting that says so and holds no secret.
pub fn misplaced_reference(middleware: &Middleware) -> Option<&str> {
    references(middleware).map(|(name, _)| name).find(|name| matches!(kind(&middleware.r#type, name), Kind::Plain | Kind::ApiKey))
}

/// Puts the stored secrets back where `new` holds their placeholder.
///
/// # Errors
/// When one stands for nothing that is stored, or what is stored was entered
/// for another use.
pub fn restore(new: &mut Middleware, stored: Option<&Middleware>) -> Result<()> {
    let names = held(new).join(", ");
    if names.is_empty() {
        return Ok(());
    }
    let refused = |why: &str| invalid(format!("{names}: {why}"));
    let stored = stored.ok_or_else(|| refused("no stored middleware has this id, so no secret is kept; enter it"))?;
    if new.r#type != stored.r#type || (new.r#type == "auth" && sign_in(new) != sign_in(stored)) {
        return Err(refused("the stored secret was entered for another kind of middleware; enter it again"));
    }
    if let Some(name) = destination(new).filter(|name| setting(new, name) != setting(stored, name)) {
        return Err(refused(&format!("the stored secret was entered for another {name}; enter it again")));
    }
    let mut kept = HashMap::with_capacity(new.config.len());
    for (name, value) in &new.config {
        let (name, value) = restored(new, &stored.config, name, value)?;
        if kept.insert(name, value).is_some() {
            return Err(invalid("the same API key is sent twice"));
        }
    }
    new.config = kept;
    Ok(())
}

fn restored(new: &Middleware, stored: &HashMap<String, String>, name: &str, value: &str) -> Result<(String, String)> {
    let refused = |why: &str| invalid(format!("{name}: {why}"));
    if name.contains(PLACEHOLDER) {
        let print = name.strip_prefix(KEY).and_then(|n| n.strip_prefix(PLACEHOLDER)).and_then(|n| n.strip_prefix('_'));
        let is_it = |key: &&String| {
            key.strip_prefix(KEY).is_some_and(|key| print.is_some_and(|print| fingerprint(&new.id, key) == print))
        };
        let key = stored.keys().find(is_it).filter(|_| !value.contains(PLACEHOLDER));
        let gone = || refused("no stored API key is this one; it was replaced since, so enter it again");
        return Ok((key.ok_or_else(gone)?.clone(), value.into()));
    }
    if !value.contains(PLACEHOLDER) {
        return Ok((name.into(), value.into()));
    }
    let old = stored.get(name).map_or("", String::as_str);
    let kind = kind(&new.r#type, name);
    if kind == Kind::Users && value != PLACEHOLDER {
        return Ok((
            name.into(),
            restored_users(value, old).map_err(|user| {
                refused(&format!("user {user:?} has no stored password to keep; a renamed user needs theirs entered again"))
            })?,
        ));
    }
    match kind {
        Kind::Plain | Kind::ApiKey => Err(refused("this is no secret, so the placeholder stands for nothing; send its value")),
        _ if value != PLACEHOLDER => Err(refused("the placeholder is part of this value; send it alone, or the whole value")),
        _ if old.is_empty() => Err(refused("nothing is stored here to keep; enter it")),
        _ => Ok((name.into(), old.into())),
    }
}

/// The list with its kept passwords, or the user who has none.
fn restored_users(list: &str, old: &str) -> Result<String, String> {
    let old: HashMap<&str, &str> = users(old).unwrap_or_default().into_iter().collect();
    let new = users(list).ok_or_else(|| list.to_owned())?;
    let mut seen = HashSet::new();
    let whole = new.into_iter().map(|(name, password)| {
        let password = if password == PLACEHOLDER { old.get(name).copied().unwrap_or_default() } else { password };
        let is_whole = !password.is_empty() && !password.contains(PLACEHOLDER) && !name.contains(PLACEHOLDER);
        if is_whole && seen.insert(name) { Ok((name, password)) } else { Err(name.to_owned()) }
    });
    Ok(join(whole.collect::<Result<Vec<_>, _>>()?.into_iter()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn middleware(of: &str, config: &[(&str, &str)]) -> Middleware {
        let config = config.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect();
        Middleware { id: "m".into(), r#type: of.into(), config, ..Middleware::default() }
    }

    fn stored() -> [Middleware; 6] {
        [
            middleware("auth", &[("type", "basic"), ("users", "ann:pw1, bob:p:w2")]),
            middleware("auth", &[("type", "oauth2"), ("introspection_url", "https://a"), ("client_secret", "s3cret")]),
            middleware("apikey", &[("key_partner-2024", "acme"), ("key_other", "acme")]),
            middleware("headers", &[("set_request_Authorization", "Bearer s3cret"), ("set_request_X-Env", "prod")]),
            middleware("hmac", &[("secret", "$env:HMAC_KEY"), ("header", "X-Sig")]),
            middleware("turnstile", &[("site_key", "public"), ("secret_key", "s3cret")]),
        ]
    }

    #[test]
    fn no_secret_is_shown_and_every_one_survives_being_sent_back() {
        for stored in stored() {
            for can_write in [true, false] {
                let shown = format!("{:?}", mask(stored.clone(), can_write).config);
                for secret in ["pw1", "p:w2", "s3cret", "partner-2024", "key_other"] {
                    assert!(!shown.contains(secret), "{shown}");
                }
                assert!(can_write || !(shown.contains("HMAC_KEY") || shown.contains("prod") || shown.contains("ann")), "{shown}");
            }
            let mut sent_back = mask(stored.clone(), true);
            sent_back.name = "renamed".into();
            assert_eq!(restore(&mut sent_back, Some(&stored)).map_err(|e| e.message), Ok(()));
            let same = |config: &HashMap<String, String>| config.get("users").map(|u| u.replace(", ", ","));
            assert_eq!(same(&sent_back.config), same(&stored.config));
            for (name, value) in stored.config.iter().filter(|(n, _)| *n != "users") {
                assert_eq!(sent_back.config.get(name), Some(value), "{name}");
            }
        }
        assert!(format!("{:?}", mask(middleware("turnstile", &[("site_key", "public")]), false).config).contains("public"));
    }

    #[test]
    fn a_secret_is_not_moved_to_another_use() {
        let [basic, oauth, keys, headers, ..] = stored();
        let change = |of: &Middleware, name: &str, value: &str| {
            let mut new = mask(of.clone(), true);
            new.config.insert(name.into(), value.into());
            new
        };
        let other_kind = Middleware { r#type: "rewrite".into(), ..mask(headers.clone(), true) };
        for (why, mut new, stored) in [
            ("a new middleware", mask(oauth.clone(), true), None),
            ("another destination", change(&oauth, "introspection_url", "https://evil"), Some(&oauth)),
            ("another sign-in", change(&oauth, "type", "basic"), Some(&oauth)),
            ("another kind", other_kind, Some(&headers)),
            ("no secret", change(&headers, "set_request_X-Env", PLACEHOLDER), Some(&headers)),
            ("part of a value", change(&headers, "set_request_Authorization", "Bearer __gateon_redacted__"), Some(&headers)),
            ("a renamed user", change(&basic, "users", "eve:__gateon_redacted__"), Some(&basic)),
            ("a user twice", change(&basic, "users", "ann:x,ann:__gateon_redacted__"), Some(&basic)),
            ("nothing stored", change(&basic, "password", PLACEHOLDER), Some(&basic)),
            ("an unknown key", change(&keys, "key___gateon_redacted___0000000000000000", "x"), Some(&keys)),
            ("a key sent and kept", change(&keys, "key_other", "x"), Some(&keys)),
        ] {
            assert!(restore(&mut new, stored).is_err(), "{why}: {:?}", new.config);
        }
        let mut new = change(&basic, "users", "bob:__gateon_redacted__,eve:new");
        assert!(restore(&mut new, Some(&basic)).is_ok());
        assert_eq!(new.config.get("users").map(String::as_str), Some("bob:p:w2,eve:new"));
    }

    #[test]
    fn what_gives_a_credential_away_is_known() {
        for (of, name, value, is_it) in [
            ("headers", "set_request_Authorization", "x", true),
            ("Headers", "add_request_X-Api-Key", "$env:K", true),
            ("rewrite", "query_access_token", "x", true),
            ("headers", "set_request_Authorization", " ", false),
            ("headers", "set_response_Set-Cookie", "x", false),
            ("headers", "del_request_Authorization", "", false),
            ("headers", "set_request_X-Env", "x", false),
            ("cors", "set_request_Authorization", "x", false),
        ] {
            assert_eq!(carries_credential(&middleware(of, &[(name, value)])), is_it, "{of} {name}");
        }
        for (of, kind, is_it) in
            [("forwardauth", "", true), ("wasm", "", true), ("auth", "oauth2_introspection", true), ("auth", "jwt", false)]
        {
            assert_eq!(is_forwarder(&middleware(of, &[("type", kind)])), is_it, "{of} {kind}");
        }
    }
}
