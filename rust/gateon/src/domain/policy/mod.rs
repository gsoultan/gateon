// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What a middleware does, read from its settings once.
//!
//! A middleware is saved as text under names. Here each kind's text becomes
//! the values its work needs, and whatever could not be put in force is
//! refused with the name of the setting. The data plane works from these
//! values, so nothing can be saved that it would then read otherwise.

mod access;
mod cross;
mod everywhere;
mod fields;
mod limits;
mod message;
mod protect;

use std::path::{Component, Path};

use beerus::{Error, Result};
use gateon_proto::v1::Middleware;

pub use access::{Auth, Certificate, Forward, Issuer, Keys as KeyList, Login, Rule, Shows, Signature, Users, listed};
pub use cross::{Refusal, Ruling};
pub use everywhere::{check_everywhere, decoys, everywhere};
pub use fields::{Secret, Url, duration, is_token};
pub use limits::{Breaker, Cache, Coding, Compress, Counted, InFlight, Rate};
pub use message::{Change, Changes, Cors, Headers, Proto, Reroute, Rewrite, Transform, for_anybody, is_framing};
pub use protect::{Bots, Crawlers, Firewall, Graphql, Leak, Schema, Severity, Tarpit, Turnstile, Uploads, Work as Effort, leak};

use self::fields::Fields;
use super::fail::invalid;
use super::{plugin, withheld};

/// What a middleware does.
#[derive(Clone, Debug)]
pub enum Work {
    /// `accesslog`, under a name of its own if it has one.
    Log(Option<String>),
    /// `metrics`, as above.
    Measure(Option<String>),
    /// `addprefix`, `stripprefix`, `stripprefixregex`, `replacepath`,
    /// `replacepathregex`.
    Path(Reroute),
    /// `auth`.
    Auth(Box<access::Auth>),
    /// `bot_management`.
    Bots(protect::Bots),
    /// `buffering`: the largest body.
    Body(u64),
    /// `cache`.
    Cache(limits::Cache),
    /// `circuit_breaker`.
    Breaker(limits::Breaker),
    /// `compress`.
    Compress(limits::Compress),
    /// `cors`; the backend's own when there is none.
    Cors(Option<message::Cors>),
    /// `deception`.
    Decoys(super::trap::Decoys),
    /// `entropy`.
    Entropy(f64),
    /// `errors`.
    Errors(Vec<(u16, Option<String>)>),
    /// `file_security`.
    Uploads(protect::Uploads),
    /// `forwardauth`.
    Forward(Box<access::Forward>),
    /// `forwardedheaders`.
    Proto(message::Proto),
    /// `geoip`.
    Countries(access::Countries),
    /// `graphql_firewall`.
    Graphql(protect::Graphql),
    /// `grpcweb`.
    GrpcWeb(message::Cors),
    /// `headers`.
    Headers(message::Headers),
    /// `hmac`.
    Signature(access::Signature),
    /// `honeypot`.
    Honeypot(Vec<String>),
    /// `inflightreq`.
    InFlight(limits::InFlight),
    /// `ipfilter`.
    Addresses(access::Addresses),
    /// `oidc`.
    Login(Box<access::Login>),
    /// `policy`.
    Rules(Vec<access::Rule>),
    /// `pow`.
    Pow(protect::Work),
    /// `ratelimit`.
    Rate(limits::Rate),
    /// `request_id`.
    RequestId,
    /// `retry`: how often a request is sent at most.
    Retry(u32),
    /// `rewrite`.
    Rewrite(message::Rewrite),
    /// `schema_validation`.
    Schema(protect::Schema),
    /// `security_headers`.
    Shield(message::Shield),
    /// `sqli_recognition`, `xss_recognition`, `threat_recognition`.
    Recognition(Recognition),
    /// `tarpit`.
    Tarpit(protect::Tarpit),
    /// `tls_binding`.
    Binding(access::Binding),
    /// `transform`.
    Transform(message::Transform),
    /// `turnstile`.
    Turnstile(protect::Turnstile),
    /// `waf`.
    Firewall(Box<Firewall>),
    /// `wasm`: a module of the operator's.
    Module(Vec<u8>),
    /// `xfcc`.
    Certificate(access::Certificate),
}

/// What is looked for in parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recognition {
    /// SQL.
    Sql,
    /// Scripts.
    Scripts,
    /// Every known pattern.
    Threats,
}

/// What a middleware needs of the gateway it runs in.
#[derive(Clone, Debug, Default)]
pub struct Needs {
    /// The setting that needs a Redis.
    redis: Option<&'static str>,
    /// What the middleware says about believing Cloudflare's headers.
    cloudflare: Option<bool>,
    /// Secrets it did not name: the setting, and the variable that may have
    /// it.
    variables: Vec<(&'static str, &'static str)>,
    /// Whether it needs the gateway's `ClamAV`.
    scanner: bool,
    /// Where it writes what it found.
    log: Option<String>,
}

impl Needs {
    /// A secret, or the variable of the gateway's environment that has it.
    fn or(&mut self, secret: Option<Secret>, setting: &'static str, variable: &'static str) -> Secret {
        secret.unwrap_or_else(|| {
            self.variables.push((setting, variable));
            Secret::Reference(format!("$env:{variable}"))
        })
    }

    fn cloudflare(&mut self, f: &Fields<'_>) -> Result<()> {
        self.cloudflare = f.switch("trust_cloudflare_headers")?;
        Ok(())
    }
}

/// What the gateway has that a middleware may need.
pub struct Host<'a> {
    /// Whether it has a Redis.
    pub has_redis: bool,
    /// Whether it believes Cloudflare's headers.
    pub trusts_cloudflare: bool,
    /// Whether its settings say where `ClamAV` is.
    pub has_scanner: bool,
    /// Whether a variable of its environment is set.
    pub has_variable: &'a dyn Fn(&str) -> bool,
    /// The references a middleware may use.
    pub references: &'a [String],
    /// Where routes write what they found.
    pub audit: &'a Path,
}

/// A middleware as it was read.
#[derive(Clone, Debug)]
pub struct Policy {
    /// What it does.
    pub work: Work,
    /// What it needs for it.
    needs: Needs,
}

fn named(f: &Fields<'_>) -> Option<String> {
    Some(f.text("route").to_owned()).filter(|name| !name.is_empty())
}

/// What answers and paths look like.
fn message(kind: &str, f: &Fields<'_>) -> Result<Option<Work>> {
    Ok(Some(match kind {
        "accesslog" => Work::Log(named(f)),
        "metrics" => Work::Measure(named(f)),
        "request_id" => Work::RequestId,
        "addprefix" => Work::Path(message::add_prefix(f)?),
        "stripprefix" => Work::Path(message::strip_prefix(f)?),
        "stripprefixregex" => Work::Path(message::cut(f)?),
        "replacepath" => Work::Path(message::replace(f)?),
        "replacepathregex" => Work::Path(message::replace_matches(f)?),
        "rewrite" => Work::Rewrite(message::rewrite(f)?),
        "headers" => Work::Headers(message::headers(f)?),
        "forwardedheaders" => Work::Proto(message::forwarded(f)?),
        "cors" => Work::Cors(message::cors(f)?),
        "grpcweb" => Work::GrpcWeb(message::grpc_web(f)?),
        "errors" => Work::Errors(message::errors(f)?),
        "security_headers" => Work::Shield(message::shield(f)?),
        "transform" => Work::Transform(message::transform(f)?),
        "compress" => Work::Compress(limits::compress(f)?),
        "retry" => Work::Retry(limits::retry(f)?),
        "buffering" => Work::Body(limits::body(f)?),
        "inflightreq" => Work::InFlight(limits::in_flight(f)?),
        "circuit_breaker" => Work::Breaker(limits::breaker(f)?),
        _ => return Ok(None),
    }))
}

/// Who and what gets through.
fn guard(kind: &str, f: &Fields<'_>, needs: &mut Needs) -> Result<Option<Work>> {
    Ok(Some(match kind {
        "ratelimit" => Work::Rate(limits::rate(f, needs)?),
        "cache" => Work::Cache(limits::cache(f, needs)?),
        "auth" => Work::Auth(Box::new(access::auth(f, needs)?)),
        "forwardauth" => Work::Forward(Box::new(access::forward(f)?)),
        "oidc" => Work::Login(Box::new(access::login(f)?)),
        "hmac" => Work::Signature(access::signature(f, needs)?),
        "tls_binding" => Work::Binding(access::binding(f)?),
        "xfcc" => Work::Certificate(access::certificate(f)?),
        "ipfilter" => Work::Addresses(access::addresses(f, needs)?),
        "geoip" => Work::Countries(access::countries(f, needs)?),
        "policy" => Work::Rules(access::rules(f)?),
        "waf" => Work::Firewall(Box::new(protect::firewall(f, needs)?)),
        "bot_management" => Work::Bots(protect::bots(f)?),
        "turnstile" => Work::Turnstile(protect::turnstile(f, needs)?),
        "pow" => Work::Pow(protect::work(f)?),
        "file_security" => Work::Uploads(protect::uploads(f, needs)?),
        "graphql_firewall" => Work::Graphql(protect::graphql(f)?),
        "schema_validation" => Work::Schema(protect::schema(f)?),
        "honeypot" => Work::Honeypot(protect::honeypot(f)?),
        "deception" => Work::Decoys(protect::decoys(f)?),
        "tarpit" => Work::Tarpit(protect::tarpit(f)?),
        "entropy" => Work::Entropy(protect::entropy(f)?),
        "sqli_recognition" => Work::Recognition(Recognition::Sql),
        "xss_recognition" => Work::Recognition(Recognition::Scripts),
        "threat_recognition" => Work::Recognition(Recognition::Threats),
        _ => return Ok(None),
    }))
}

fn module(middleware: &Middleware) -> Result<Work> {
    if middleware.wasm_blob.is_empty() {
        return Err(invalid("wasmBlob: a WebAssembly module is needed"));
    }
    plugin::check(&middleware.wasm_blob)?;
    Ok(Work::Module(middleware.wasm_blob.to_vec()))
}

impl Policy {
    /// Reads a middleware.
    ///
    /// # Errors
    /// Which setting could not be put in force, and why.
    pub fn read(middleware: &Middleware) -> Result<Self> {
        let kind = middleware.r#type.as_str();
        if let Some(name) = withheld::misplaced_reference(middleware) {
            return Err(invalid(format!(
                "{name}: a reference to a secret stands only where a secret does; anywhere else it could be read back"
            )));
        }
        let fields = Fields::new(&middleware.config);
        let mut needs = Needs::default();
        let work = match kind {
            "wasm" => Some(module(middleware)?),
            _ => match message(kind, &fields)? {
                None => guard(kind, &fields, &mut needs)?,
                found => found,
            },
        };
        let work = work.ok_or_else(|| invalid(format!("unknown middleware type: {kind}")))?;
        fields.finish()?;
        Ok(Self { work, needs })
    }

    /// Where the gateway sends requests for it, and under which setting.
    pub fn addresses(&self) -> Vec<(&'static str, &Url)> {
        match &self.work {
            Work::Forward(forward) => vec![("address", &forward.at)],
            Work::Login(login) => vec![("issuer", &login.issuer)],
            Work::Auth(auth) => match &auth.shows {
                access::Shows::Jwt { by: access::Issuer::Keys(at, _), .. } => vec![("jwks_url", at)],
                access::Shows::Jwt { by: access::Issuer::Provider(at), .. } => vec![("issuer", at)],
                access::Shows::Opaque { at, .. } => vec![("introspection_url", at)],
                _ => Vec::new(),
            },
            _ => Vec::new(),
        }
    }

    /// The setting that needs a Redis, if one does.
    pub fn shares(&self) -> Option<&'static str> {
        self.needs.redis
    }

    /// Refuses what this gateway lacks something for.
    ///
    /// # Errors
    /// What it lacks.
    pub fn check(&self, middleware: &Middleware, host: &Host<'_>) -> Result<()> {
        let needs = &self.needs;
        if let Some(setting) = needs.redis.filter(|_| !host.has_redis) {
            return Err(invalid(format!(
                "{setting}: this gateway has no Redis, so each of its nodes would be on its own; name one in the settings first"
            )));
        }
        if let Some(said) = needs.cloudflare.filter(|said| *said != host.trusts_cloudflare) {
            return Err(invalid(format!(
                "trust_cloudflare_headers: {said} here, and not in the gateway's settings, which decide for every middleware \
                 which address a client has; leave it out"
            )));
        }
        if let Some((setting, variable)) = needs.variables.iter().find(|(_, variable)| !(host.has_variable)(variable)) {
            return Err(invalid(format!("{setting}: a secret is needed, here or in {variable}")));
        }
        if needs.scanner && !host.has_scanner {
            return Err(invalid(
                "clamav_addr: enable_clamav is on, and neither this nor the gateway's settings say where ClamAV is",
            ));
        }
        if needs.log.as_deref().is_some_and(|log| !is_inside(log, host.audit)) {
            return Err(invalid("audit_log_path: a route's log is a file below the gateway's audit directory"));
        }
        for (name, reference) in withheld::references(middleware) {
            if !host.references.iter().any(|known| known == reference) {
                return Err(unlisted(name, reference));
            }
        }
        Ok(())
    }
}

fn unlisted(name: &str, reference: &str) -> Error {
    invalid(format!(
        "{name}: {reference} is not in GATEON_MIDDLEWARE_SECRET_REFS, where the host says which secrets a middleware may use"
    ))
}

/// Whether a path is below `dir`, or stays below it from there.
fn is_inside(path: &str, dir: &Path) -> bool {
    let path = Path::new(path);
    let path = path.strip_prefix(dir).unwrap_or(path);
    let is_plain = |part| matches!(part, Component::Normal(_) | Component::CurDir);
    path.file_name().is_some() && path.components().all(is_plain)
}

#[cfg(test)]
pub(crate) mod tests;
