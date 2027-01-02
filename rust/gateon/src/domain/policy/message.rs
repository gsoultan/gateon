// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What a request and its answer look like on the way through.

use beerus::Result;
use regex::Regex;

use super::super::fail::invalid;
use super::fields::{Fields, is_token};

/// What is done to a header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    /// One more of it.
    Add(String),
    /// This instead of what there is.
    Set(String),
    /// None of it.
    Remove,
}

/// Changes to headers, by name.
pub type Changes = Vec<(String, Change)>;

/// `headers`.
#[derive(Clone, Debug)]
pub struct Headers {
    /// On the request.
    pub request: Changes,
    /// On the answer.
    pub response: Changes,
    /// That browsers come back over TLS only.
    pub transport_security: Option<String>,
    /// Said over plaintext too.
    pub is_forced: bool,
}

/// Headers that say where a message ends or where its connection does. The
/// gateway writes them itself; changed here, backend and client would
/// disagree about it, which is how requests are smuggled.
const FRAMING: [&str; 8] =
    ["connection", "content-length", "keep-alive", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade"];

/// Whether it is one of those.
pub fn is_framing(name: &str) -> bool {
    FRAMING.iter().any(|framing| framing.eq_ignore_ascii_case(name))
}

fn changes(f: &Fields<'_>, of: &str) -> Result<Changes> {
    let mut found = Vec::new();
    for (word, change) in
        [("add", (|v| Change::Add(v)) as fn(String) -> Change), ("del", |_| Change::Remove), ("set", |v| Change::Set(v))]
    {
        for (name, value) in f.named(&format!("{word}_{of}_")) {
            let setting = format!("{word}_{of}_{name}");
            if !is_token(name) {
                return Err(invalid(format!("{setting}: {name:?} is no name of a header")));
            }
            if is_framing(name) || (of == "request" && name.eq_ignore_ascii_case("host")) {
                return Err(invalid(format!("{setting}: the gateway itself decides about this header")));
            }
            if value.contains(|c: char| c.is_control() && c != '\t') {
                return Err(invalid(format!("{setting}: the value has a control character")));
            }
            found.push((name.to_owned(), change(value.trim().to_owned())));
        }
    }
    Ok(found)
}

pub fn headers(f: &Fields<'_>) -> Result<Headers> {
    let seconds = f.number("sts_seconds", 0..=u64::from(u32::MAX))?.filter(|s| *s > 0);
    let (has_subdomains, is_preloaded) = (f.flag("sts_include_subdomains", false)?, f.flag("sts_preload", false)?);
    let transport_security = seconds.map(|seconds| {
        let subdomains = if has_subdomains { "; includeSubDomains" } else { "" };
        let preload = if is_preloaded { "; preload" } else { "" };
        format!("max-age={seconds}{subdomains}{preload}")
    });
    Ok(Headers {
        request: changes(f, "request")?,
        response: changes(f, "response")?,
        transport_security,
        is_forced: f.flag("force_sts_header", false)?,
    })
}

/// What a route does about the scheme a client says it used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proto {
    /// The gateway finds out itself.
    Found,
    /// The client is believed.
    Believed,
    /// It was HTTPS.
    Https,
    /// It was plaintext.
    Http,
}

/// `forwardedheaders`.
pub fn forwarded(f: &Fields<'_>) -> Result<Proto> {
    let is_believed = f.flag("trust_forward_header", false)?;
    let found = f.one_of("proto", &[("https", Proto::Https), ("http", Proto::Http)])?;
    Ok(found.unwrap_or(if is_believed { Proto::Believed } else { Proto::Found }))
}

/// A change to a request's path.
#[derive(Clone, Debug)]
pub enum Reroute {
    /// It starts with this too.
    Add(String),
    /// It starts with none of these any more.
    Strip(Vec<String>),
    /// What matches is taken out.
    Cut(Regex),
    /// It is this.
    Replace(String),
    /// What matches is replaced.
    Rewrite(Regex, String),
}

fn path(f: &Fields<'_>, name: &str) -> Result<String> {
    let text = f.text(name);
    if text.contains(|c: char| c == '?' || c == '#' || c == '\\' || c.is_whitespace() || c.is_control()) {
        return Err(f.refuse(name, "is no path"));
    }
    if text.is_empty() || text.starts_with('/') { Ok(text.to_owned()) } else { Ok(format!("/{text}")) }
}

fn needed(name: &str, what: &str) -> beerus::Error {
    invalid(format!("{name}: {what}"))
}

pub fn add_prefix(f: &Fields<'_>) -> Result<Reroute> {
    let prefix = path(f, "prefix")?;
    let prefix = prefix.trim_end_matches('/');
    if prefix.is_empty() { Err(needed("prefix", "what to put before the path")) } else { Ok(Reroute::Add(prefix.to_owned())) }
}

pub fn strip_prefix(f: &Fields<'_>) -> Result<Reroute> {
    let prefixes: Vec<String> = f.list("prefixes").iter().map(|p| format!("/{}", p.trim_matches('/'))).collect();
    if prefixes.iter().all(|p| p == "/") {
        return Err(needed("prefixes", "what to take off the front of the path"));
    }
    Ok(Reroute::Strip(prefixes))
}

pub fn cut(f: &Fields<'_>) -> Result<Reroute> {
    f.pattern("regex")?.map(Reroute::Cut).ok_or_else(|| needed("regex", "a pattern for what to take out of the path"))
}

pub fn replace(f: &Fields<'_>) -> Result<Reroute> {
    let path = path(f, "path")?;
    if path.is_empty() { Err(needed("path", "the path every request gets")) } else { Ok(Reroute::Replace(path)) }
}

pub fn replace_matches(f: &Fields<'_>) -> Result<Reroute> {
    let pattern = f.pattern("pattern")?.ok_or_else(|| needed("pattern", "what to replace in the path"))?;
    Ok(Reroute::Rewrite(pattern, f.text("replacement").to_owned()))
}

/// `rewrite`.
#[derive(Clone, Debug)]
pub struct Rewrite {
    /// What happens to the path, if anything.
    pub path: Option<Reroute>,
    /// Parameters the query gets.
    pub query: Vec<(String, String)>,
}

pub fn rewrite(f: &Fields<'_>) -> Result<Rewrite> {
    let (whole, pattern) = (path(f, "path")?, f.pattern("pattern")?);
    let replacement = f.text("replacement").to_owned();
    let path = match pattern {
        Some(pattern) => Some(Reroute::Rewrite(pattern, replacement)),
        None => Some(whole).filter(|p| !p.is_empty()).map(Reroute::Replace),
    };
    let query: Vec<_> = f.named("query_").into_iter().map(|(name, value)| (name.to_owned(), value.to_owned())).collect();
    if path.is_none() && query.is_empty() {
        return Err(invalid("a path, a pattern or a query_<name> is needed, or nothing is rewritten"));
    }
    Ok(Rewrite { path, query })
}

/// Which sites' pages may read a route's answers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cors {
    /// These; every one when it is `*`, none when it is empty.
    pub origins: Vec<String>,
    /// With these methods.
    pub methods: Vec<String>,
    /// With these headers.
    pub headers: Vec<String>,
    /// And read these.
    pub exposed: Vec<String>,
    /// Whether with the user's cookies.
    pub has_credentials: bool,
    /// How many seconds a browser remembers all this.
    pub age: u32,
}

const EVERY: &[&str] = &["*"];

/// Name, origins, methods, headers, exposed headers and age.
type Preset =
    (&'static str, &'static [&'static str], &'static [&'static str], &'static [&'static str], &'static [&'static str], u32);

/// Without a preset: what a page sends most.
const USUAL: Preset = ("", &[], &["GET", "HEAD", "POST"], &["Accept", "Content-Type", "X-Requested-With"], &[], 0);

const PRESETS: [Preset; 4] = [
    ("permissive", EVERY, &["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"], EVERY, EVERY, 86_400),
    (
        "standard",
        EVERY,
        &["GET", "POST", "OPTIONS"],
        &["Content-Type", "Authorization", "Accept"],
        &["Content-Length", "Content-Type"],
        3600,
    ),
    (
        "grpc-web",
        EVERY,
        &["POST", "OPTIONS"],
        &["Content-Type", "X-User-Agent", "X-Grpc-Web", "Grpc-Timeout"],
        &[
            "Grpc-Status",
            "Grpc-Message",
            "Grpc-Encoding",
            "Grpc-Accept-Encoding",
            "X-Grpc-Web",
            "X-Accept-Content-Transfer-Encoding",
            "X-Accept-Response-Streaming",
        ],
        86_400,
    ),
    ("restricted", &[], &["GET"], &["Accept"], &[], 600),
];

fn origins(f: &Fields<'_>) -> Result<Vec<String>> {
    let list: Vec<String> = f.list("allowed_origins").iter().map(|o| o.to_ascii_lowercase()).collect();
    let is_origin = |origin: &str| {
        origin == "*"
            || origin == "null"
            || origin.split_once("://").is_some_and(|(scheme, host)| {
                !scheme.is_empty() && !host.is_empty() && !host.contains(['/', '?', '#', '@']) && host.matches('*').count() <= 1
            })
    };
    match list.iter().find(|origin| !is_origin(origin)) {
        Some(origin) => Err(invalid(format!(
            "allowed_origins: {origin:?} is no origin: a scheme and a host, such as https://app.example.com, with no path"
        ))),
        None => Ok(list),
    }
}

/// For a page of another site, where neither the route nor its backend says
/// anything about those: it may read what anybody may, and not as its user.
pub fn for_anybody(origin: &str) -> Cors {
    let owned = |list: &[&str]| list.iter().map(|item| (*item).to_owned()).collect::<Vec<_>>();
    let [(_, _, methods, headers, ..), _, (.., exposed, age), _] = PRESETS;
    let mut exposed = owned(exposed);
    exposed.extend(owned(&["Authorization", "Content-Type"]));
    // The page is named, since caches keep one answer for each.
    Cors {
        origins: vec![origin.to_owned()],
        methods: owned(methods),
        headers: owned(headers),
        exposed,
        has_credentials: false,
        age,
    }
}

/// `cors`; none when the backend decides itself.
pub fn cors(f: &Fields<'_>) -> Result<Option<Cors>> {
    let preset = f.text("preset").to_ascii_lowercase();
    let found = PRESETS.iter().find(|(name, ..)| *name == preset);
    if found.is_none() && !preset.is_empty() && preset != "backend" {
        return Err(f.refuse("preset", "is none of permissive, standard, grpc-web, restricted, backend"));
    }
    let owned = |list: &[&str]| list.iter().map(|item| (*item).to_owned()).collect::<Vec<_>>();
    let (_, all, methods, headers, exposed, age) = found.copied().unwrap_or(USUAL);
    // A list left blank next to a preset is the preset's.
    let or = |list: Vec<String>, usual: &[&str]| if list.is_empty() { owned(usual) } else { list };
    let cors = Cors {
        origins: or(origins(f)?, all),
        methods: or(f.methods("allowed_methods")?, methods),
        headers: or(f.headers("allowed_headers")?, headers),
        exposed: or(f.headers("exposed_headers")?, exposed),
        has_credentials: f.flag("allow_credentials", false)?,
        age: f.number("max_age", 0..=31_536_000)?.filter(|age| *age > 0).unwrap_or(age),
    };
    if preset == "backend" {
        return Ok(None);
    }
    if cors.has_credentials && cors.origins.iter().any(|origin| origin == "*") {
        return Err(invalid(
            "allow_credentials: browsers refuse an answer with credentials that is for every origin; name the origins that send \
             cookies or an Authorization header, or turn it off",
        ));
    }
    Ok(Some(cors))
}

/// `grpcweb`: whose pages may call; anybody's when nothing is said.
pub fn grpc_web(f: &Fields<'_>) -> Result<Cors> {
    let is_plain = ["preset", "allowed_origins"].iter().all(|name| f.text(name).is_empty());
    let cors = cors(f)?.ok_or_else(|| f.refuse("preset", "is for a cors middleware"))?;
    let usual = PRESETS.iter().find(|(name, ..)| *name == "grpc-web");
    let Some((_, all, methods, headers, exposed, age)) = usual.filter(|_| f.text("preset").is_empty()) else { return Ok(cors) };
    let owned = |list: &[&str]| list.iter().map(|item| (*item).to_owned()).collect::<Vec<_>>();
    Ok(Cors {
        origins: if is_plain { owned(all) } else { cors.origins },
        methods: owned(methods),
        headers: owned(headers),
        exposed: owned(exposed),
        has_credentials: cors.has_credentials && !is_plain,
        age: if cors.age == 0 { *age } else { cors.age },
    })
}

/// `errors`: statuses that get a page of the operator's, and the page. A
/// status without one gets none of the backend's text.
pub fn errors(f: &Fields<'_>) -> Result<Vec<(u16, Option<String>)>> {
    let pages = f.named("page_");
    let mut found: Vec<(u16, Option<String>)> = Vec::new();
    for status in f.list("status_codes") {
        let number = status.parse::<u16>().ok().filter(|n| (400..=599).contains(n));
        let number = number.ok_or_else(|| invalid(format!("status_codes: {status:?} is no status of an error, 400 to 599")))?;
        let page = pages.iter().find(|(of, _)| *of == status).map(|(_, page)| (*page).to_owned());
        if !found.iter().any(|(known, _)| *known == number) {
            found.push((number, page));
        }
    }
    if let Some((of, _)) = pages.iter().find(|(of, page)| !page.is_empty() && !found.iter().any(|(s, _)| s.to_string() == *of)) {
        return Err(invalid(format!("page_{of}: {of} is not one of status_codes")));
    }
    if found.is_empty() { Err(needed("status_codes", "which statuses get a page of yours")) } else { Ok(found) }
}

/// The headers that tell browsers to protect their user.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shield {
    /// As it always was.
    Legacy,
    /// What suits nearly every site.
    Recommended,
    /// All there is.
    Strict,
    /// None.
    Off,
}

impl Shield {
    /// The headers every answer gets.
    pub fn headers(self, is_secure: bool) -> Vec<(&'static str, &'static str)> {
        const CAREFUL: &str = "strict-origin-when-cross-origin";
        // Over plain HTTP a browser would ask for what the page names at a
        // port where nobody speaks TLS.
        let content = if is_secure { SAME_SITE_UPGRADED } else { SAME_SITE };
        let (frames, referrer, permissions, transport) = match self {
            Self::Off => return Vec::new(),
            Self::Legacy => ("SAMEORIGIN", CAREFUL, None, None),
            Self::Recommended => (
                "SAMEORIGIN",
                CAREFUL,
                Some("geolocation=(), microphone=(), camera=()"),
                Some("max-age=31536000; includeSubDomains"),
            ),
            Self::Strict => (
                "DENY",
                "no-referrer",
                Some(
                    "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()",
                ),
                Some("max-age=63072000; includeSubDomains; preload"),
            ),
        };
        let mut all = vec![
            ("X-Content-Type-Options", "nosniff"),
            ("X-Frame-Options", frames),
            // The auditor this turned on is gone from browsers, and in old
            // ones it told other sites what a page says.
            ("X-Xss-Protection", "0"),
            ("Referrer-Policy", referrer),
        ];
        if let Some(permissions) = permissions {
            all.extend([("Permissions-Policy", permissions), ("Content-Security-Policy", content)]);
        }
        all.extend(transport.filter(|_| is_secure).map(|value| ("Strict-Transport-Security", value)));
        all
    }
}

const SAME_SITE: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; \
    connect-src 'self' wss: https:; font-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; \
    frame-ancestors 'none';";
const SAME_SITE_UPGRADED: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; \
    connect-src 'self' wss: https:; font-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; \
    frame-ancestors 'none'; upgrade-insecure-requests;";

/// `security_headers`.
pub fn shield(f: &Fields<'_>) -> Result<Shield> {
    let words =
        [("legacy", Shield::Legacy), ("recommended", Shield::Recommended), ("strict", Shield::Strict), ("none", Shield::Off)];
    Ok(f.one_of("preset", &words)?.unwrap_or(Shield::Legacy))
}

/// `transform`: text replaced in bodies.
#[derive(Clone, Debug)]
pub struct Transform {
    /// What in a request, and by what.
    pub request: Option<(String, String)>,
    /// What in an answer, and by what.
    pub response: Option<(String, String)>,
    /// Only in bodies of this type.
    pub of_type: Option<String>,
}

pub fn transform(f: &Fields<'_>) -> Result<Transform> {
    let pair = |search: &str, replace: &str| {
        let replace = f.exactly(replace).unwrap_or_default();
        f.exactly(search).map(|search| (search, replace))
    };
    let (request, response) = (pair("request_search", "request_replace"), pair("response_search", "response_replace"));
    if request.is_none() && response.is_none() {
        return Err(invalid("request_search or response_search is needed, or nothing is replaced"));
    }
    Ok(Transform { request, response, of_type: Some(f.text("content_type").to_ascii_lowercase()).filter(|t| !t.is_empty()) })
}
