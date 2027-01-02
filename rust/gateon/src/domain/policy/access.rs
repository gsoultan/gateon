// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Who may reach a route.

use std::net::IpAddr;

use beerus::Result;

use super::super::expression::Expression;
use super::super::fail::invalid;
use super::super::geofence;
use super::super::network::Network;
use super::super::withheld::is_reference;
use super::Needs;
use super::fields::{Fields, Secret, Url, is_token};

/// The shortest key that is as strong as the hash it is used with.
const KEY: usize = 32;

/// `auth`.
#[derive(Clone, Debug)]
pub struct Auth {
    /// What a caller shows.
    pub shows: Shows,
    /// What they have to be allowed.
    pub scopes: Vec<String>,
    /// What they have to be, one of these.
    pub roles: Vec<String>,
    /// Claims the backend is told, and in which header.
    pub claims: Vec<(String, String)>,
    /// Whether a refusal is only recorded.
    pub is_dry_run: bool,
    /// What a refusal looks like.
    pub refusal: Option<String>,
}

/// What a caller shows.
#[derive(Clone, Debug)]
pub enum Shows {
    /// A JWT.
    Jwt {
        /// What it is checked with.
        by: Issuer,
        /// Who it is for.
        audience: Option<String>,
        /// Where revoked ones are listed, and under what prefix.
        revoked: Option<String>,
    },
    /// A PASETO.
    Paseto {
        /// Its key.
        secret: Secret,
        /// As of a JWT.
        revoked: Option<String>,
    },
    /// One of a list of keys.
    ApiKey {
        /// The keys, and whose each is.
        keys: Keys,
        /// Whether the list has their SHA-256 instead.
        is_hashed: bool,
        /// The header it is in.
        header: String,
        /// The query parameter it may be in.
        parameter: Option<String>,
    },
    /// A name and a password.
    Basic {
        /// Who there is.
        users: Users,
        /// What the browser says this is.
        realm: String,
    },
    /// A token its issuer is asked about.
    Opaque {
        /// Where it is asked.
        at: Url,
        /// Who asks.
        client_id: String,
        /// With what password.
        secret: Secret,
        /// What kind of token it says it is.
        hint: Option<String>,
    },
}

/// What a JWT is checked with.
#[derive(Clone, Debug)]
pub enum Issuer {
    /// A secret shared with whoever issues them.
    Secret(Secret, Option<String>),
    /// The keys published at an address.
    Keys(Url, Option<String>),
    /// The keys an OpenID provider says are its own.
    Provider(Url),
}

/// Where API keys are.
#[derive(Clone, Debug)]
pub enum Keys {
    /// Here.
    Listed(Vec<(String, String)>),
    /// In Redis, under this prefix.
    Shared(String),
}

/// Who may sign in with a password.
#[derive(Clone, Debug)]
pub enum Users {
    /// These.
    Listed(Vec<(String, Secret)>),
    /// Such a list, kept elsewhere.
    Elsewhere(Secret),
}

/// Settings of every kind of sign-in: the dashboard keeps those of a kind
/// when another is chosen.
const ALL: [&str; 24] = [
    "type",
    "secret",
    "issuer",
    "audience",
    "allow_any_audience",
    "jwks_url",
    "enable_revocation",
    "revocation_prefix",
    "hashed",
    "use_redis",
    "redis_prefix",
    "header",
    "query_param",
    "users",
    "username",
    "password",
    "realm",
    "introspection_url",
    "client_id",
    "client_secret",
    "token_type_hint",
    "dry_run",
    "error_template",
    "required_scopes",
];

impl Shows {
    /// Where revoked ones are listed, if they are.
    pub fn revoked(&self) -> Option<&str> {
        match self {
            Self::Jwt { revoked, .. } | Self::Paseto { revoked, .. } => revoked.as_deref(),
            _ => None,
        }
    }
}

pub fn auth(f: &Fields<'_>, needs: &mut Needs) -> Result<Auth> {
    f.pass(&ALL);
    let of = f.text("type");
    let shows = match of {
        "jwt" | "oidc" => jwt(f, needs, of == "oidc")?,
        "paseto" => {
            let secret = f.secret("secret", KEY)?;
            Shows::Paseto { secret: needs.or(secret, "secret", "GATEON_PASETO_SECRET"), revoked: revoked(f, needs)? }
        }
        "apikey" => api_key(f, needs)?,
        "basic" => basic(f)?,
        "oauth2" | "oauth2_introspection" => opaque(f, needs)?,
        _ => return Err(f.refuse("type", "is none of jwt, paseto, apikey, basic, oidc, oauth2")),
    };
    f.named("key_");
    let claims = f.named("map_claim_");
    if let Some((claim, _)) = claims.iter().find(|(claim, header)| claim.is_empty() || !is_token(header)) {
        return Err(invalid(format!("map_claim_{claim}: a claim is given to a header, by its name")));
    }
    Ok(Auth {
        shows,
        scopes: f.text("required_scopes").split([',', ' ', '\t', '\n']).filter(|s| !s.is_empty()).map(str::to_owned).collect(),
        roles: f.list("required_roles"),
        claims: claims.into_iter().map(|(claim, header)| (claim.to_owned(), header.to_owned())).collect(),
        is_dry_run: f.flag("dry_run", false)?,
        refusal: f.exactly("error_template"),
    })
}

fn or(said: &str, usual: &str) -> String {
    if said.is_empty() { usual } else { said }.to_owned()
}

fn revoked(f: &Fields<'_>, needs: &mut Needs) -> Result<Option<String>> {
    if !f.flag("enable_revocation", false)? {
        return Ok(None);
    }
    needs.redis = Some("enable_revocation");
    Ok(Some(or(f.text("revocation_prefix"), "revoked_jti:")))
}

fn jwt(f: &Fields<'_>, needs: &mut Needs, is_oidc: bool) -> Result<Shows> {
    let issuer = Some(f.text("issuer").to_owned()).filter(|i| !i.is_empty());
    let by = if is_oidc {
        Issuer::Provider(f.url("issuer")?.ok_or_else(|| invalid("issuer: the address of the OpenID provider"))?)
    } else if let Some(keys) = f.url("jwks_url")? {
        Issuer::Keys(keys, issuer)
    } else {
        let secret = f.secret("secret", KEY)?;
        Issuer::Secret(needs.or(secret, "secret", "GATEON_JWT_SECRET"), issuer)
    };
    let audience = Some(f.text("audience").to_owned()).filter(|a| !a.is_empty());
    let is_any = f.flag("allow_any_audience", false)?;
    if audience.is_none() && !is_any && !matches!(by, Issuer::Secret(..)) {
        return Err(invalid(
            "audience: a provider signs tokens for every application it serves, and without an audience this route would take \
             those of all of them; name it, or turn on allow_any_audience",
        ));
    }
    Ok(Shows::Jwt { by, audience, revoked: revoked(f, needs)? })
}

fn api_key(f: &Fields<'_>, needs: &mut Needs) -> Result<Shows> {
    let keys = if f.flag("use_redis", false)? {
        needs.redis = Some("use_redis");
        Keys::Shared(or(f.text("redis_prefix"), "apikey:"))
    } else {
        let keys: Vec<(String, String)> = f.named("key_").into_iter().map(|(k, v)| (k.to_owned(), v.to_owned())).collect();
        if keys.is_empty() || keys.iter().any(|(key, _)| key.trim().is_empty()) {
            return Err(invalid("at least one API key is needed, as key_<the key> and whose it is"));
        }
        Keys::Listed(keys)
    };
    let header = Some(f.text("header")).filter(|h| !h.is_empty()).unwrap_or("X-API-Key");
    if !is_token(header) {
        return Err(f.refuse("header", "is no name of a header"));
    }
    let parameter = Some(f.text("query_param").to_owned()).filter(|p| !p.is_empty());
    Ok(Shows::ApiKey { keys, is_hashed: f.flag("hashed", false)?, header: header.to_owned(), parameter })
}

fn basic(f: &Fields<'_>) -> Result<Shows> {
    let realm = Some(f.text("realm")).filter(|r| !r.is_empty()).unwrap_or("Gateon");
    if realm.contains(|c: char| c == '"' || c == '\\' || c.is_control()) {
        return Err(f.refuse("realm", "has a quote or a control character"));
    }
    let users = match f.exactly("users") {
        Some(text) if is_reference(&text) => Users::Elsewhere(Secret::Reference(text.trim().to_owned())),
        Some(text) => Users::Listed(listed(&text)?),
        None => {
            let (name, password) = (f.text("username"), f.secret("password", 1)?);
            let password = password.filter(|_| !name.is_empty() && !name.contains(':'));
            let password = password
                .ok_or_else(|| invalid("users: name:password pairs are needed, or a username without a colon and a password"))?;
            Users::Listed(vec![(name.to_owned(), password)])
        }
    };
    Ok(Shows::Basic { users, realm: realm.to_owned() })
}

/// The users in a list of them.
///
/// # Errors
/// Which entry is none.
pub fn listed(text: &str) -> Result<Vec<(String, Secret)>> {
    let mut users: Vec<(String, Secret)> = Vec::new();
    for (at, entry) in text.split(',').map(str::trim).filter(|entry| !entry.is_empty()).enumerate() {
        let at = at + 1;
        let (name, password) = entry.split_once(':').ok_or_else(|| invalid(format!("users: entry {at} is not name:password")))?;
        if name.is_empty() || password.trim().is_empty() {
            return Err(invalid(format!("users: entry {at} has no name or no password, and would let anyone in")));
        }
        if users.iter().any(|(known, _)| known == name) {
            return Err(invalid(format!("users: {name:?} is there twice")));
        }
        users.push((name.to_owned(), Secret::Value(password.to_owned())));
    }
    if users.is_empty() { Err(invalid("users: nobody is listed")) } else { Ok(users) }
}

fn opaque(f: &Fields<'_>, needs: &mut Needs) -> Result<Shows> {
    let at = f.url("introspection_url")?.ok_or_else(|| invalid("introspection_url: where the issuer is asked about a token"))?;
    let client_id = f.text("client_id").to_owned();
    if client_id.is_empty() {
        return Err(invalid("client_id: who this gateway is to the issuer"));
    }
    let secret = f.secret("client_secret", 1)?;
    let secret = needs.or(secret, "client_secret", "GATEON_OAUTH2_CLIENT_SECRET");
    Ok(Shows::Opaque { at, client_id, secret, hint: Some(f.text("token_type_hint").to_owned()).filter(|h| !h.is_empty()) })
}

/// `forwardauth`.
#[derive(Clone, Debug)]
pub struct Forward {
    /// Who decides.
    pub at: Url,
    /// What of the request they are told; all of it when this is empty.
    pub tell: Vec<String>,
    /// What of their answer the backend is told.
    pub take: Vec<String>,
    /// Whether they get the body, and how much of it at most.
    pub body: Option<u64>,
    /// Whether they are asked with the request's own method.
    pub is_same_method: bool,
    /// Whether the client's own forwarding headers are believed.
    pub is_forwarded: bool,
    /// Whether any certificate of theirs will do.
    pub is_unverified: bool,
}

pub fn forward(f: &Fields<'_>) -> Result<Forward> {
    let most = f.number("max_body_size", 0..=1 << 30)?.filter(|most| *most > 0).unwrap_or(1 << 20);
    Ok(Forward {
        at: f.url("address")?.ok_or_else(|| invalid("address: who decides about a request"))?,
        tell: f.headers("auth_request_headers")?,
        take: f.headers("auth_response_headers")?,
        body: f.flag("forward_body", false)?.then_some(most),
        is_same_method: f.flag("preserve_request_method", false)?,
        is_forwarded: f.flag("trust_forward_header", false)?,
        is_unverified: f.flag("tls_insecure_skip_verify", false)?,
    })
}

/// `oidc`: browsers sign in at a provider.
#[derive(Clone, Debug)]
pub struct Login {
    /// The provider.
    pub issuer: Url,
    /// Who this gateway is to it.
    pub client_id: String,
    /// Its password there. One that has none proves itself otherwise.
    pub secret: Option<Secret>,
    /// Where browsers come back to.
    pub back: Url,
    /// What it asks for.
    pub scopes: Vec<String>,
}

pub fn login(f: &Fields<'_>) -> Result<Login> {
    let client_id = f.text("client_id").to_owned();
    if client_id.is_empty() {
        return Err(invalid("client_id: who this gateway is to the provider"));
    }
    let mut scopes = f.list("scopes");
    if scopes.is_empty() {
        scopes = ["openid", "profile", "email"].map(str::to_owned).into();
    } else if !scopes.iter().any(|s| s == "openid") {
        // Without it the provider says nothing about who signed in.
        scopes.insert(0, "openid".into());
    }
    Ok(Login {
        issuer: f.url("issuer")?.ok_or_else(|| invalid("issuer: the address of the OpenID provider"))?,
        client_id,
        secret: f.secret("client_secret", 1)?,
        back: f.url("redirect_url")?.ok_or_else(|| invalid("redirect_url: where a browser comes back to"))?,
        scopes,
    })
}

/// `hmac`.
#[derive(Clone, Debug)]
pub struct Signature {
    /// What is signed with.
    pub secret: Secret,
    /// Where the signature is.
    pub header: String,
    /// What it starts with.
    pub prefix: String,
    /// Which methods need one; all when this is empty.
    pub methods: Vec<String>,
    /// The largest body that is signed, in bytes.
    pub largest: u64,
}

pub fn signature(f: &Fields<'_>, needs: &mut Needs) -> Result<Signature> {
    let header = Some(f.text("header")).filter(|h| !h.is_empty()).unwrap_or("X-Signature-256");
    if !is_token(header) {
        return Err(f.refuse("header", "is no name of a header"));
    }
    let secret = f.secret("secret", 1)?;
    Ok(Signature {
        secret: needs.or(secret, "secret", "GATEON_HMAC_SECRET"),
        header: header.to_owned(),
        prefix: f.exactly("prefix").unwrap_or_else(|| "sha256=".into()),
        methods: f.methods("methods")?,
        largest: f.number("body_limit", 1..=1 << 30)?.unwrap_or(1 << 20),
    })
}

/// `tls_binding`.
#[derive(Clone, Debug)]
pub struct Binding {
    /// The cookie that is bound.
    pub cookie: String,
    /// What proves it.
    pub secret: Secret,
}

pub fn binding(f: &Fields<'_>) -> Result<Binding> {
    let cookie = Some(f.text("cookie_name")).filter(|c| !c.is_empty()).unwrap_or("session");
    if !is_token(cookie) {
        return Err(f.refuse("cookie_name", "is no name of a cookie"));
    }
    let secret = f.secret("secret", KEY)?;
    let secret =
        secret.ok_or_else(|| invalid("secret: one of at least 32 bytes, the same on every gateway that serves the route"))?;
    Ok(Binding { cookie: cookie.to_owned(), secret })
}

/// `xfcc`: what of a client's certificate the backend is told.
#[derive(Clone, Debug)]
pub struct Certificate {
    /// Who tells it: this gateway's own name.
    pub by: Option<String>,
    /// Its hash.
    pub has_hash: bool,
    /// Its subject.
    pub has_subject: bool,
    /// Its URIs.
    pub has_uri: bool,
    /// Its names.
    pub has_dns: bool,
}

pub fn certificate(f: &Fields<'_>) -> Result<Certificate> {
    let by = f.text("by");
    let by = f.flag("forward_by", false)?.then_some(by);
    let is_uri = |by: &str| {
        let scheme = by.split_once(':').filter(|(_, rest)| !rest.is_empty()).map_or("", |(scheme, _)| scheme);
        let is_scheme = scheme.bytes().all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b));
        is_scheme
            && scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && !by.contains(|c: char| c.is_whitespace() || ";,\"".contains(c))
    };
    if by.is_some_and(|by| !is_uri(by)) {
        return Err(f.refuse("by", "is not the URI of this gateway's certificate, such as spiffe://example.org/gateway"));
    }
    Ok(Certificate {
        by: by.map(str::to_owned),
        has_hash: f.flag("forward_hash", false)?,
        has_subject: f.flag("forward_subject", false)?,
        has_uri: f.flag("forward_uri", false)?,
        has_dns: f.flag("forward_dns", false)?,
    })
}

/// `ipfilter`. Who is denied is, whether allowed or not.
#[derive(Clone, Debug)]
pub struct Addresses {
    /// Only these, when there are any.
    pub allow: Vec<Network>,
    /// Never these.
    pub deny: Vec<Network>,
}

impl Addresses {
    /// Whether a client may come in.
    pub fn admits(&self, ip: IpAddr) -> bool {
        let is_in = |list: &[Network]| list.iter().any(|network| network.contains(ip));
        !is_in(&self.deny) && (self.allow.is_empty() || is_in(&self.allow))
    }
}

pub fn addresses(f: &Fields<'_>, needs: &mut Needs) -> Result<Addresses> {
    needs.cloudflare(f)?;
    Ok(Addresses { allow: f.networks("allow_list")?, deny: f.networks("deny_list")? })
}

/// `geoip`.
#[derive(Clone, Debug)]
pub struct Countries {
    /// Its own database, if not the gateway's.
    pub database: Option<String>,
    /// Who may come in.
    pub list: geofence::Countries,
}

pub fn countries(f: &Fields<'_>, needs: &mut Needs) -> Result<Countries> {
    needs.cloudflare(f)?;
    let codes = |name: &str| {
        let list: Vec<String> = f.list(name).iter().map(|code| code.to_ascii_uppercase()).collect();
        match list.iter().find(|code| code.len() != 2 || !code.bytes().all(|b| b.is_ascii_uppercase())) {
            Some(code) => Err(invalid(format!("{name}: {code:?} is no two-letter country code, and would match nobody"))),
            None => Ok(list),
        }
    };
    Ok(Countries {
        database: Some(f.text("db_path").to_owned()).filter(|p| !p.is_empty()),
        list: geofence::Countries { allow: codes("allow_countries")?, deny: codes("deny_countries")? },
    })
}

/// `policy`: an expression each request has to satisfy, and what one that
/// does not is told.
#[derive(Clone, Debug)]
pub struct Rule {
    /// The expression.
    pub expression: Expression,
    /// The refusal.
    pub message: Option<String>,
}

pub fn rules(f: &Fields<'_>) -> Result<Vec<Rule>> {
    let (rules, messages) = (f.named("rule_"), f.named("message_"));
    if let Some((name, _)) = messages.iter().find(|(name, text)| !text.is_empty() && !rules.iter().any(|(rule, _)| rule == name))
    {
        return Err(invalid(format!("message_{name}: there is no rule_{name}")));
    }
    if rules.is_empty() || rules.iter().any(|(_, expression)| expression.trim().is_empty()) {
        return Err(invalid("at least one rule is needed, and each an expression, as rule_<name>"));
    }
    let message =
        |name: &str| messages.iter().find(|(of, text)| *of == name && !text.is_empty()).map(|(_, text)| (*text).to_owned());
    let read = |(name, text): (&str, &str)| {
        let expression = Expression::read(text).map_err(|why| invalid(format!("rule_{name}: {why}")))?;
        Ok(Rule { expression, message: message(name) })
    };
    rules.into_iter().map(read).collect()
}
