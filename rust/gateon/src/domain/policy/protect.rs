// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is refused as an attack.

use std::time::Duration;

use beerus::Result;
use gateon_proto::json::read_members;

use super::super::fail::invalid;
use super::super::network::Network;
use super::Needs;
use super::fields::{Fields, Secret, is_token};

/// `waf`. What is not set is as the gateway's own settings have it.
#[derive(Clone, Debug)]
pub struct Firewall {
    /// Which kinds of rules run, where the route says so.
    pub kinds: Vec<(&'static str, bool)>,
    /// How much is taken for an attack, 1 to 4.
    pub paranoia: Option<u8>,
    /// Whether attacks are only recorded.
    pub is_audit: bool,
    /// Whether a request is let through that could not be judged.
    pub is_open: bool,
    /// The score that refuses a request.
    pub threshold: Option<u32>,
    /// The entropy above which a value is suspect; zero for never.
    pub entropy: Option<f64>,
    /// How much of a request's body is read, in bytes.
    pub request_body: Option<u64>,
    /// How much of an answer's.
    pub response_body: Option<u64>,
    /// What happens to an answer that leaks.
    pub leak: Option<Leak>,
    /// Who may reach the administration of an application behind it.
    pub administrators: Vec<Network>,
    /// The applications behind it, whose usual requests look like attacks.
    pub applications: Vec<Application>,
    /// Where those are: their paths and fields.
    pub scope: (Vec<String>, Vec<String>),
    /// The methods there are; the usual when this is empty.
    pub methods: Vec<String>,
    /// The hosts a request may name without it being a forgery.
    pub origins: Vec<String>,
    /// Whether pushes of git are let through unread.
    pub has_git: Option<bool>,
    /// The API's description, and whether what it does not describe is
    /// refused.
    pub openapi: Option<(String, bool)>,
    /// Whether messages of WebSockets are read, and how much of each.
    pub socket: (Option<bool>, Option<u64>),
    /// Whether a description is learnt from what passes.
    pub is_learning: Option<bool>,
    /// One in how many requests is kept as a sample.
    pub samples: Option<u32>,
    /// Whether a second opinion is asked for, and on one in how many more.
    pub advice: (Option<bool>, Option<u32>),
    /// Where it writes what it found.
    pub log: Option<String>,
    /// Whether it writes only that.
    pub is_log_relevant: Option<bool>,
}

/// What happens to an answer that leaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Leak {
    /// It is not sent.
    Block,
    /// It is sent without that.
    Redact,
    /// It is recorded.
    Record,
}

/// An application whose usual requests look like attacks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Application {
    /// WordPress.
    WordPress,
    /// Drupal.
    Drupal,
    /// Laravel.
    Laravel,
    /// A tracker, in which people write about code.
    IssueTracker,
}

const KINDS: [&str; 20] = [
    "sqli",
    "xss",
    "lfi",
    "rce",
    "php",
    "scanner",
    "protocol",
    "java",
    "nodejs",
    "wordpress",
    "ip_reputation",
    "dos_protection",
    "malware_detection",
    "ransomware_detection",
    "dlp",
    "enable_body_entropy",
    "enable_fingerprint_validation",
    "enable_confidence_scoring",
    "ssrf_protection",
    "disable_entropy",
];

fn applications(f: &Fields<'_>) -> Result<Vec<Application>> {
    let of = |name: &String| match name.to_ascii_lowercase().replace(['-', '_', ' '], "").as_str() {
        "wordpress" => Ok(Application::WordPress),
        "drupal" => Ok(Application::Drupal),
        "laravel" => Ok(Application::Laravel),
        "issuetracker" => Ok(Application::IssueTracker),
        _ => Err(invalid(format!("app_profiles: {name:?} is none of wordpress, drupal, laravel, issue_tracker"))),
    };
    f.list("app_profiles").iter().map(of).collect()
}

pub fn firewall(f: &Fields<'_>, needs: &mut Needs) -> Result<Firewall> {
    needs.cloudflare(f)?;
    let mut kinds = Vec::new();
    for name in KINDS {
        kinds.extend(f.switch(name)?.map(|is_on| (name, is_on)));
    }
    let leak = [
        ("block", Leak::Block),
        ("redact", Leak::Redact),
        ("audit", Leak::Record),
        ("log", Leak::Record),
        ("detect", Leak::Record),
    ];
    let is_enforced = f.one_of("openapi_mode", &[("record", false), ("enforce", true)])?.unwrap_or(false);
    // An entropy is at most 8 bits in a byte.
    let entropy = f.number("entropy_threshold", 0.0..=8.0)?.filter(|entropy| *entropy > 0.0);
    let limit = |name: &str| Ok::<_, beerus::Error>(f.number(name, 0..=1 << 30)?.filter(|most| *most > 0));
    let log = Some(f.text("audit_log_path").to_owned()).filter(|p| !p.is_empty());
    needs.log = log.clone();
    Ok(Firewall {
        kinds,
        paranoia: f.number("paranoia_level", 1..=4)?,
        is_audit: f.flag("audit_only", false)?,
        is_open: f.flag("fail_open", false)?,
        threshold: f.number("anomaly_threshold", 0..=10_000)?.filter(|threshold| *threshold > 0),
        entropy,
        request_body: limit("request_body_limit")?,
        response_body: limit("response_body_limit")?,
        leak: f.one_of("dlp_action", &leak)?,
        administrators: f.networks("allowed_admin_ips")?,
        applications: applications(f)?,
        scope: (f.list("app_profile_scope_paths"), f.list("app_profile_scope_fields")),
        methods: f.methods("allowed_methods")?,
        origins: f.list("origins").iter().map(|origin| origin.to_ascii_lowercase()).collect(),
        has_git: f.switch("git_smart_http")?,
        openapi: f.exactly("openapi_spec").map(|text| (text, is_enforced)),
        socket: (f.switch("websocket_inspection")?, limit("websocket_message_limit")?),
        is_learning: f.switch("schema_learning")?,
        samples: f.number("corpus_sample_rate", 0..)?.filter(|rate| *rate > 0),
        advice: (f.switch("advisory_review")?, f.number("advisory_sample_rate", 0..)?.filter(|rate| *rate > 0)),
        log,
        is_log_relevant: f.switch("audit_log_relevant_only")?,
    })
}

/// What is done about a crawler of an AI vendor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Crawlers {
    /// Nothing.
    Ignored,
    /// Who only says to be one is refused.
    Verified,
    /// All are refused.
    Refused,
    /// They are led in circles.
    Misled,
}

/// `bot_management`. What is not set is as the gateway's own settings have
/// it.
#[derive(Clone, Debug)]
pub struct Bots {
    /// Whether anything is done.
    pub is_on: Option<bool>,
    /// Whether a browser has to run a script first.
    pub has_script: Option<bool>,
    /// Whether what it sends has to look like a browser's.
    pub has_integrity: Option<bool>,
    /// What is done about crawlers.
    pub crawlers: Crawlers,
    /// How long one who passed is let through.
    pub life: Option<Duration>,
    /// What a pass is signed with.
    pub secret: Option<Secret>,
}

pub fn bots(f: &Fields<'_>) -> Result<Bots> {
    let words =
        [("off", Crawlers::Ignored), ("verify", Crawlers::Verified), ("refuse", Crawlers::Refused), ("maze", Crawlers::Misled)];
    let (script, integrity) = (f.switch("enable_js_challenge")?, f.switch("enable_browser_integrity")?);
    let crawlers = f.one_of("ai_agents", &words)?.unwrap_or(Crawlers::Ignored);
    // A route that turns a check on means it to run.
    let is_wanted = script == Some(true) || integrity == Some(true) || crawlers != Crawlers::Ignored;
    Ok(Bots {
        is_on: f.switch("enabled")?.or(is_wanted.then_some(true)),
        has_script: script,
        has_integrity: integrity,
        crawlers,
        life: f.number("challenge_timeout", 0..=31_536_000)?.filter(|s| *s > 0).map(Duration::from_secs),
        secret: f.secret("secret_key", 1)?,
    })
}

/// `turnstile`.
#[derive(Clone, Debug)]
pub struct Turnstile {
    /// What the site shares with Cloudflare.
    pub secret: Secret,
    /// The header the token is in.
    pub header: String,
    /// The methods that need one.
    pub methods: Vec<String>,
}

pub fn turnstile(f: &Fields<'_>, needs: &mut Needs) -> Result<Turnstile> {
    // The page's own half, which nothing here uses.
    f.pass(&["site_key"]);
    let header = Some(f.text("header")).filter(|h| !h.is_empty()).unwrap_or("CF-Turnstile-Response");
    if !is_token(header) {
        return Err(f.refuse("header", "is no name of a header"));
    }
    let mut methods = f.methods("methods")?;
    if methods.is_empty() {
        methods = ["POST", "PUT", "PATCH", "DELETE"].map(str::to_owned).into();
    }
    let secret = f.secret("secret", 1)?;
    Ok(Turnstile { secret: needs.or(secret, "secret", "GATEON_TURNSTILE_SECRET"), header: header.to_owned(), methods })
}

/// `pow`.
#[derive(Clone, Debug)]
pub struct Work {
    /// How much, in zeros.
    pub difficulty: u8,
    /// The threat score that asks for it.
    pub score: f64,
    /// What a pass is signed with; one this process makes up, if none.
    pub secret: Option<Secret>,
}

pub fn work(f: &Fields<'_>) -> Result<Work> {
    Ok(Work {
        // More than that, no browser finishes.
        difficulty: f.number("difficulty", 1..=8)?.unwrap_or(4),
        score: score(f)?.unwrap_or(20.0),
        secret: f.secret("secret", 1)?,
    })
}

/// A threat score. Everybody has one of zero.
fn score(f: &Fields<'_>) -> Result<Option<f64>> {
    let score = f.number("threshold", 0.0..=f64::MAX)?;
    match score {
        Some(score) if score <= 0.0 => Err(f.refuse("threshold", "is a threat score everybody has; it is above 0")),
        score => Ok(score),
    }
}

/// `file_security`.
#[derive(Clone, Debug)]
pub struct Uploads {
    /// The largest file, in bytes.
    pub largest: Option<u64>,
    /// Only these types, when there are any.
    pub only: Vec<String>,
    /// Never these.
    pub never: Vec<String>,
    /// The least that refuses a file by its signature; none looks for none.
    pub signatures: Option<Severity>,
    /// Signatures beside the gateway's own.
    pub more_signatures: Option<String>,
    /// Whether `ClamAV` is asked.
    pub scan: Option<Scan>,
    /// Whether a file is let through that could not be judged.
    pub is_open: bool,
}

/// How bad a finding is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// Hardly.
    Low,
    /// Somewhat.
    Medium,
    /// Very.
    High,
    /// As bad as it gets.
    Critical,
}

/// How `ClamAV` is asked.
#[derive(Clone, Debug)]
pub struct Scan {
    /// Where it is, if not where the gateway's settings say.
    pub at: Option<String>,
    /// How long it may take.
    pub patience: Duration,
    /// How many files at once.
    pub at_once: Option<u32>,
    /// How much of a file, in bytes.
    pub most: Option<u64>,
}

pub fn uploads(f: &Fields<'_>, needs: &mut Needs) -> Result<Uploads> {
    let types = |name: &str| {
        // A parameter is no part of a type.
        let bare = |t: &String| t.split(';').next().unwrap_or_default().trim().to_ascii_lowercase();
        let list: Vec<String> = f.list(name).iter().map(bare).collect();
        match list.iter().find(|t| !t.split_once('/').is_some_and(|(a, b)| is_token(a) && is_token(b))) {
            Some(t) => Err(invalid(format!("{name}: {t:?} is no type of a file, such as application/pdf"))),
            None => Ok(list),
        }
    };
    let limit = |name: &str| Ok::<_, beerus::Error>(f.number(name, 0..=1 << 40)?.filter(|most| *most > 0));
    let at = Some(f.text("clamav_addr").to_owned()).filter(|at| !at.is_empty());
    if at.as_deref().is_some_and(|at| !is_local(at)) {
        return Err(f.refuse(
            "clamav_addr",
            "is not on this host; every upload is sent there and it says which are clean, so only an administrator names one \
             elsewhere, in the gateway's settings",
        ));
    }
    let patience = f.time("scan_timeout")?.unwrap_or(Duration::from_secs(30));
    let at_once = f.number("max_concurrent_scans", 0..=10_000)?.filter(|n| *n > 0);
    let scan = Scan { at, patience, at_once, most: limit("max_scan_bytes")? };
    let scan = f.flag("enable_clamav", false)?.then_some(scan);
    needs.scanner = scan.as_ref().is_some_and(|scan| scan.at.is_none());
    let words =
        [("low", Severity::Low), ("medium", Severity::Medium), ("high", Severity::High), ("critical", Severity::Critical)];
    let least = f.one_of("signature_block_severity", &words)?.unwrap_or(Severity::High);
    Ok(Uploads {
        largest: limit("max_file_size")?,
        only: types("allowed_mime_types")?,
        never: types("blocked_mime_types")?,
        signatures: f.flag("enable_signature_scan", true)?.then_some(least),
        more_signatures: Some(f.text("signature_rules_path").to_owned()).filter(|p| !p.is_empty()),
        scan,
        is_open: f.flag("fail_open", false)?,
    })
}

fn is_local(at: &str) -> bool {
    let Some((scheme, rest)) = at.split_once("://").or_else(|| at.split_once(':')) else { return false };
    match scheme {
        "unix" => !rest.is_empty(),
        "tcp" => super::super::target::split(rest).is_some_and(|(host, port)| {
            port.is_some() && (host == "localhost" || host.parse().is_ok_and(|ip: std::net::IpAddr| ip.is_loopback()))
        }),
        _ => false,
    }
}

/// `graphql_firewall`.
#[derive(Clone, Debug)]
pub struct Graphql {
    /// How deep a query goes at most.
    pub depth: Option<u32>,
    /// How much it costs at most.
    pub cost: Option<u32>,
    /// Whether it may ask what there is to ask.
    pub may_introspect: bool,
    /// What a field costs, if not one.
    pub costs: Vec<(String, u32)>,
    /// The claim a field needs.
    pub claims: Vec<(String, String)>,
}

pub fn graphql(f: &Fields<'_>) -> Result<Graphql> {
    let limit = |name: &str| Ok::<_, beerus::Error>(f.number(name, 0..)?.filter(|most| *most > 0));
    let members = |name: &str| {
        let text = f.text(name);
        if text.is_empty() {
            return Ok(Vec::new());
        }
        read_members(text.as_bytes()).map_err(|e| f.refuse(name, &format!("is no JSON object of plain values: {e}")))
    };
    let cost = |(field, cost): (String, String)| {
        let number =
            cost.parse::<u32>().map_err(|_| invalid(format!("field_costs: {field} costs {cost:?}, which is no number")))?;
        Ok((field, number))
    };
    Ok(Graphql {
        depth: limit("max_depth")?,
        cost: limit("max_complexity")?,
        may_introspect: f.flag("introspection", false)?,
        costs: members("field_costs")?.into_iter().map(cost).collect::<Result<_>>()?,
        claims: members("field_claims")?,
    })
}

/// `schema_validation`.
#[derive(Clone, Debug)]
pub struct Schema {
    /// What a body has to be.
    pub text: String,
    /// The largest that is read, in bytes.
    pub largest: Option<u64>,
}

pub fn schema(f: &Fields<'_>) -> Result<Schema> {
    let text = f.exactly("schema").ok_or_else(|| invalid("schema: the JSON Schema a body has to match"))?;
    if !gateon_proto::json::is_json(text.as_bytes()) {
        return Err(f.refuse("schema", "is no JSON"));
    }
    Ok(Schema { text, largest: f.number("max_body_bytes", 1..=1 << 30)? })
}

fn paths(f: &Fields<'_>, name: &str) -> Result<Vec<String>> {
    let list: Vec<String> = f.list(name).iter().map(|p| format!("/{}", p.trim_start_matches('/'))).collect();
    // Who asks for a trap is banned.
    match list.iter().find(|path| *path == "/") {
        Some(_) => Err(invalid(format!("{name}: \"/\" is where everybody starts, and no trap"))),
        None => Ok(list),
    }
}

/// `honeypot`: paths nobody has business with.
pub fn honeypot(f: &Fields<'_>) -> Result<Vec<String>> {
    let found = paths(f, "paths")?;
    let usual = ["/.env", "/.git", "/config.php", "/backup.sql", "/.aws", "/.ssh"];
    Ok(if found.is_empty() { usual.map(str::to_owned).into() } else { found })
}

/// `deception`.
#[derive(Clone, Debug)]
pub struct Decoys {
    /// Paths nobody has business with.
    pub traps: Vec<String>,
    /// Links nobody sees, put in pages.
    pub links: Option<Vec<String>>,
    /// Fields of forms nobody sees.
    pub fields: Vec<String>,
    /// Whether who falls for one gets nonsense.
    pub is_teasing: bool,
    /// A header with a token that only a thief would use.
    pub canary: Option<(String, String)>,
}

pub fn decoys(f: &Fields<'_>) -> Result<Decoys> {
    // Two of them had other names before.
    let either = |name: &str, old: &str| {
        let old = paths(f, old)?;
        paths(f, name).map(|new| if new.is_empty() { old } else { new })
    };
    let links = either("invisible_link_paths", "honey_links")?;
    let (header, token) = (f.text("canary_header"), f.text("canary_token"));
    if header.is_empty() != token.is_empty() || (!header.is_empty() && !is_token(header)) {
        return Err(invalid("canary_header and canary_token: the name of a header and its value, or neither"));
    }
    Ok(Decoys {
        traps: either("honeypot_paths", "paths")?,
        links: f.flag("inject_invisible_links", true)?.then_some(links),
        fields: f.list("honey_forms"),
        is_teasing: f.flag("enable_troll_response", false)?,
        canary: Some((header.to_owned(), token.to_owned())).filter(|(header, _)| !header.is_empty()),
    })
}

/// `tarpit`.
#[derive(Clone, Debug)]
pub struct Tarpit {
    /// How long a client waits whose score is the threshold.
    pub wait: Duration,
    /// How long any waits at most.
    pub longest: Duration,
    /// The threat score it begins at.
    pub score: f64,
}

pub fn tarpit(f: &Fields<'_>) -> Result<Tarpit> {
    let score = score(f)?.ok_or_else(|| invalid("threshold: the threat score above which a client has to wait"))?;
    let longest = f.time("max_delay")?.ok_or_else(|| invalid("max_delay: how long a client waits at most"))?;
    let wait = f.time("base_delay")?.unwrap_or(Duration::from_millis(500));
    Ok(Tarpit { wait: wait.min(longest), longest, score })
}

/// `entropy`: the bits in a byte above which a body is suspect.
pub fn entropy(f: &Fields<'_>) -> Result<f64> {
    match f.number("threshold", 0.0..=8.0)? {
        Some(bits) if bits <= 0.0 => Err(f.refuse("threshold", "suspects every body; it is above 0 and at most 8")),
        bits => Ok(bits.unwrap_or(7.5)),
    }
}
