// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The firewall where a route has it: how it is set up, and what it makes of
//! a request.

use std::cell::{OnceCell, RefCell};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;

use beerus::Result;
use gateon_proto::v1::WafConfig;
use gateon_waf::applications::{Application, Scope};
use gateon_waf::builtin::built_in;
use gateon_waf::definition::{rule, rule_id};
use gateon_waf::gwaf::{Decision, Exception, RuleId, Transaction, Waf};
use gateon_waf::policy::{Policy, THRESHOLD};
use gateon_waf::switches::Switches;
use gateon_waf::{api, resolved};
use kinetio::spawn_blocking;

use super::turn::Turn;
use crate::config::WafEnv;
use crate::data::{WafException, WafRule};
use crate::domain::fail::invalid;
use crate::domain::network::Network;
use crate::domain::policy::{Firewall, Leak, Recognition, leak};
use crate::domain::suspicion::ENTROPY;
use crate::usecase::ledgers::{Book, Shelf};
use crate::usecase::lessons::{Lesson, Lessons};

/// How much of a body is read, and of an answer.
const MOST: usize = 1 << 20;
/// A body that is looked through at once. Longer ones would keep the other
/// requests of the core waiting, and take several times their length of memory
/// as long as they are looked through.
const SMALL: usize = 64 * 1024;
/// How long a large one waits for its turn.
const PATIENCE: Duration = Duration::from_secs(2);

/// What the engine is made of. Two firewalls of which this is the same share
/// one.
#[derive(Clone, Debug, PartialEq)]
pub struct Engine {
    switches: Switches,
    threshold: i32,
    is_open: bool,
    most: usize,
    is_narrow: bool,
    refuses_addresses: bool,
    origins: Vec<String>,
    applications: (Vec<Application>, Scope),
    rules: Arc<[WafRule]>,
    exceptions: Arc<[WafException]>,
    openapi: Option<(String, bool)>,
}

/// How a firewall is set up.
#[derive(Clone, Debug, PartialEq)]
pub struct Settings {
    engine: Engine,
    /// The methods there are; the usual when there are none.
    pub methods: Vec<String>,
    /// Whether what is wrong with a request as such is looked for.
    pub checks_form: bool,
    /// The entropy above which a header is no text; none for never.
    pub entropy: Option<f64>,
    /// Whether that holds for bodies too.
    pub measures_bodies: bool,
    /// Whether who says to be a browser has to be like one.
    pub checks_browsers: bool,
    /// The most of a request's body that is read.
    pub request_body: usize,
    /// The most of an answer's body that is, if answers are read.
    pub response_body: Option<usize>,
    /// What happens to one that leaks.
    pub leak: Leak,
    /// Whether pushes of git are let through unread.
    pub has_git: bool,
    /// The largest message of a `WebSocket` that is read, if they are.
    pub socket: Option<usize>,
    /// Who may reach the administration of an application.
    administrators: Vec<Network>,
}

/// What a firewall is made from besides its own settings.
pub struct Ground<'a> {
    /// The gateway's settings for it, when it is on.
    pub waf: Option<&'a WafConfig>,
    /// The gateway's tier.
    pub tier: &'a str,
    /// What the environment says.
    pub env: &'a WafEnv,
    /// The hosts that routes name.
    pub hosts: &'a [String],
    /// The rules the operator wrote.
    pub rules: &'a Arc<[WafRule]>,
    /// What an operator said is no attack.
    pub exceptions: &'a Arc<[WafException]>,
    /// The firewall that every request passes.
    pub first: OnceCell<Settings>,
    /// Where they write what they decide.
    pub shelf: Shelf<'a>,
    /// What the gateway learns.
    pub lessons: &'a Lessons,
    /// The engines there were.
    pub before: &'a [(Engine, Arc<Waf>)],
    /// Those that are used.
    pub engines: RefCell<Vec<(Engine, Arc<Waf>)>>,
}

/// Whether the gateway's own settings can be put in force.
///
/// # Errors
/// What cannot.
pub fn check(waf: &WafConfig) -> Result<()> {
    Usual::of(waf).map(drop)
}

/// What is set of the firewall and changes nothing, so that nobody takes it
/// for protection.
pub fn unused(waf: &WafConfig) -> impl Iterator<Item = String> {
    let directives = "the rules are not written in SecLang; write them under Security, Rules";
    let all = [
        (!waf.custom_directives.trim().is_empty(), "custom_directives", directives),
        (waf.auto_update_rules, "auto_update_rules", "no rules are read from files; write them under Security, Rules"),
        (waf.dos_protection, "dos_protection", "requests of that kind are the protocol category's"),
    ];
    let is_on = waf.enabled;
    all.into_iter()
        .filter(move |(is_set, ..)| is_on && *is_set)
        .map(|(_, name, why)| format!("the firewall's {name} is set and does nothing: {why}"))
}

/// One of a route.
#[derive(Debug)]
pub struct Wall {
    /// How it is set up.
    pub how: Settings,
    /// Whether it is what every request has passed already.
    pub is_passed: bool,
    /// Where it writes what it decides.
    pub book: Book,
    /// What the gateway learns from what it lets through.
    pub lesson: Lesson,
    /// Whether somebody else is asked about what it lets through: about what
    /// it noticed something in, and about one of so many of the others.
    pub advice: Option<u32>,
    waf: Arc<Waf>,
}

/// A request as the firewall is given it.
pub struct Head<'a> {
    /// Its method.
    pub method: &'a str,
    /// What is asked for, as it was sent.
    pub target: &'a [u8],
    /// The same as an application reads it, without the query.
    pub path: &'a str,
    /// The version of HTTP.
    pub protocol: &'a str,
    /// Who sent it.
    pub client: IpAddr,
    /// How good a client that is, from 0 to 100.
    pub reputation: f64,
    /// Its headers.
    pub headers: &'a mut dyn Iterator<Item = (&'a str, &'a [u8])>,
    /// The host it is for.
    pub host: &'a str,
    /// The site a page of AMP says to be of.
    pub amp: &'a str,
}

/// What came of a body.
pub enum Read<'a> {
    /// This was decided.
    Done(Box<Transaction>, Decision, Option<Turn<'a>>),
    /// Too many others are looked through.
    Busy,
}

fn host(name: &str) -> String {
    let name = name.trim().to_ascii_lowercase();
    crate::domain::target::split(&name).map_or(name.clone(), |(host, _)| host.to_owned())
}

/// What the gateway's settings say that a route's may leave out.
#[derive(Default)]
struct Usual {
    threshold: Option<i32>,
    entropy: Option<f64>,
    bodies: (Option<usize>, Option<usize>),
    leak: Option<Leak>,
    administrators: Vec<Network>,
    applications: Vec<Application>,
    origins: Vec<String>,
}

impl Usual {
    fn of(waf: &WafConfig) -> Result<Self> {
        let size = |size: i32| usize::try_from(size).ok().filter(|size| *size > 0);
        let application =
            |name: &String| Application::named(name).ok_or_else(|| invalid(format!("waf.app_profiles: {name:?} is none")));
        let network = |at: &String| {
            Network::parse(at).ok_or_else(|| invalid(format!("waf.allowed_admin_ips: {at:?} is no address or network")))
        };
        let leak = match waf.dlp_action.trim() {
            "" => None,
            name => Some(leak(name).ok_or_else(|| invalid(format!("waf.dlp_action: {name:?} is none of block, redact, audit")))?),
        };
        Ok(Self {
            threshold: Some(waf.anomaly_threshold).filter(|threshold| *threshold > 0),
            entropy: Some(waf.entropy_threshold).filter(|entropy| *entropy > 0.0),
            bodies: (size(waf.request_body_limit), size(waf.response_body_limit)),
            leak,
            administrators: waf.allowed_admin_ips.iter().map(network).collect::<Result<_>>()?,
            applications: waf
                .app_profiles
                .iter()
                .filter(|name| !name.trim().is_empty())
                .map(application)
                .collect::<Result<_>>()?,
            origins: waf.origins.clone(),
        })
    }
}

fn or<T>(own: Vec<T>, usual: Vec<T>) -> Vec<T> {
    if own.is_empty() { usual } else { own }
}

/// The largest message of a `WebSocket` that is read, if they are. The engine
/// reads no more than `most`, and what it did not read is not let through as
/// read.
fn messages(own: &Firewall, ground: &Ground<'_>, most: usize) -> Option<usize> {
    let usual = match ground.tier {
        "minimal" => 16 << 10,
        "enterprise" => 256 << 10,
        _ => 64 << 10,
    };
    let largest = own.socket.1.and_then(|largest| usize::try_from(largest).ok()).or(ground.env.socket.1).unwrap_or(usual);
    own.socket.0.unwrap_or(ground.env.socket.0).then(|| largest.min(most))
}

impl Settings {
    /// What a route says and, for the rest, what the gateway does. `text` is
    /// the route's settings as they are written.
    ///
    /// # Errors
    /// When the gateway's settings cannot be read.
    pub fn of<'a>(own: &Firewall, text: impl Fn(&str) -> Option<&'a str>, ground: &Ground<'_>) -> Result<Self> {
        let gateway = ground.waf.and_then(|waf| Switches::of_gateway(waf, ground.tier));
        let mut switches = Switches::of_route(text, gateway.as_ref());
        switches.is_audit_only |= own.is_audit;
        let usual = ground.waf.map(Usual::of).transpose()?.unwrap_or_default();
        let is = |name: &str, usual: fn(&WafConfig) -> bool| {
            let said = own.kinds.iter().find(|(kind, _)| *kind == name).map(|(_, is_on)| *is_on);
            said.unwrap_or_else(|| ground.waf.is_some_and(usual))
        };
        let size =
            |own: Option<u64>, usual: Option<usize>| own.and_then(|most| usize::try_from(most).ok()).or(usual).unwrap_or(MOST);
        let request_body = size(own.request_body, usual.bodies.0);
        let response_body = switches.is_on("dlp").then(|| size(own.response_body, usual.bodies.1));
        let (applications, scope) = own.applications.clone();
        let (paths, fields) = (or(scope.paths, ground.env.scope.0.clone()), or(scope.fields, ground.env.scope.1.clone()));
        let mut origins: Vec<_> =
            or(own.origins.clone(), usual.origins).iter().chain(ground.hosts).map(|name| host(name)).collect();
        origins.sort();
        origins.dedup();
        let threshold = own.threshold.and_then(|threshold| i32::try_from(threshold).ok());
        let entropy = own.entropy.or(usual.entropy).unwrap_or(ENTROPY);
        let engine = Engine {
            threshold: threshold.or(usual.threshold).unwrap_or(THRESHOLD),
            is_open: own.is_open,
            most: request_body.max(response_body.unwrap_or(0)),
            is_narrow: false,
            refuses_addresses: is("ssrf_protection", |waf| waf.ssrf_protection),
            origins,
            applications: (or(applications, usual.applications), Scope { paths, fields }),
            rules: ground.rules.clone(),
            exceptions: ground.exceptions.clone(),
            openapi: own.openapi.clone(),
            switches,
        };
        Ok(Self {
            methods: own.methods.clone(),
            checks_form: engine.switches.is_on("protocol"),
            entropy: (!is("disable_entropy", |waf| waf.disable_entropy)).then_some(entropy),
            measures_bodies: is("enable_body_entropy", |waf| waf.enable_body_entropy),
            checks_browsers: is("enable_fingerprint_validation", |waf| waf.enable_fingerprint_validation),
            request_body,
            response_body,
            leak: own.leak.or(usual.leak).or_else(|| leak(ground.env.leak.as_deref()?)).unwrap_or(Leak::Block),
            has_git: own.has_git.unwrap_or(ground.env.has_git),
            socket: messages(own, ground, request_body),
            administrators: or(own.administrators.clone(), usual.administrators),
            engine,
        })
    }

    /// Those of somebody who only watches for one kind of attack.
    pub fn watching(of: Recognition, ground: &Ground<'_>) -> Self {
        let switches = Switches::only(match of {
            Recognition::Sql => &["sqli"],
            Recognition::Scripts => &["xss"],
            Recognition::Threats => &["sqli", "xss", "lfi", "rce", "php", "java", "nodejs", "scanner"],
        });
        let engine = Engine {
            switches,
            threshold: THRESHOLD,
            is_open: true,
            most: MOST,
            is_narrow: true,
            refuses_addresses: false,
            origins: ground.hosts.to_vec(),
            applications: <_>::default(),
            rules: Arc::new([]),
            exceptions: ground.exceptions.clone(),
            openapi: None,
        };
        Self {
            engine,
            methods: Vec::new(),
            checks_form: false,
            entropy: None,
            measures_bodies: false,
            checks_browsers: false,
            request_body: MOST,
            response_body: None,
            leak: Leak::Record,
            has_git: false,
            socket: None,
            administrators: Vec::new(),
        }
    }

    /// Whether it refuses nothing.
    pub fn is_watching(&self) -> bool {
        self.engine.switches.is_audit_only
    }

    /// Whether it looks for one kind of attack and for nothing else.
    pub fn is_narrow(&self) -> bool {
        self.engine.is_narrow
    }

    /// Whether a request is let through that could not be judged.
    pub fn is_open(&self) -> bool {
        self.engine.is_open
    }

    /// Its paranoia level.
    pub fn level(&self) -> u8 {
        self.engine.switches.level
    }
}

fn exception(of: &WafException) -> Option<Exception> {
    Some(Exception {
        rule: Some(RuleId(u32::try_from(of.rule).ok()?)),
        path: Some(of.path.clone().into_bytes()),
        target: None,
        key: Some(of.field.clone().into_bytes()),
        note: of.note.clone(),
    })
}

impl Engine {
    fn build(&self) -> Result<Waf> {
        let level = i32::from(self.switches.level);
        let is_run = |rule: &&WafRule| rule.enabled && rule.paranoia_level <= level;
        // One that cannot be run was refused when it was saved.
        let read = |of: &WafRule| rule(rule_id(&of.id).ok()?, of.paranoia_level, &of.definition).ok();
        let schema = self.openapi.as_ref().map(|(document, is_enforced)| {
            api::read(document).map(|schema| (Arc::new(schema), *is_enforced && !self.switches.is_audit_only))
        });
        let policy = Policy {
            threshold: self.threshold,
            is_open: self.is_open,
            most: self.most,
            is_narrow: self.is_narrow,
            reads_answers: self.switches.is_on("dlp"),
            refuses_addresses: self.refuses_addresses,
            origins: self.origins.clone(),
            applications: self.applications.clone(),
            rules: self.rules.iter().filter(is_run).filter_map(read).collect(),
            exceptions: self.exceptions.iter().filter_map(exception).collect(),
            schema: schema.transpose().map_err(invalid)?,
            ..Policy::new(self.switches.clone())
        };
        policy.build().map_err(invalid)
    }
}

impl Ground<'_> {
    fn engine(&self, of: &Engine) -> Result<Arc<Waf>> {
        if let Some((_, waf)) = self.engines.borrow().iter().find(|(known, _)| known == of) {
            return Ok(waf.clone());
        }
        let known = self.before.iter().find(|(known, _)| known == of).map(|(_, waf)| waf.clone());
        let waf = known.map_or_else(|| of.build().map(Arc::new), Ok)?;
        self.engines.borrow_mut().push((of.clone(), waf.clone()));
        Ok(waf)
    }
}

impl Wall {
    /// One that is set up so.
    ///
    /// # Errors
    /// When the engine cannot be built.
    pub fn new(
        how: Settings,
        is_first: bool,
        (book, lesson, advice): (Book, Lesson, Option<u32>),
        ground: &Ground<'_>,
    ) -> Result<Self> {
        let waf = ground.engine(&how.engine)?;
        // The one before asks nobody.
        let is_passed = !is_first && !book.is_own && advice.is_none() && ground.first.get() == Some(&how);
        if is_first {
            // There is one.
            let _ = ground.first.set(how.clone());
        }
        Ok(Self { how, is_passed, book, lesson, advice, waf })
    }

    /// Looks at all of a request but its body.
    pub fn begin(&self, head: Head<'_>) -> (Transaction, Decision) {
        let mut transaction = self.waf.transaction();
        let is_admin = |ip| self.how.administrators.iter().any(|network| network.contains(ip));
        let known = [
            resolved::reputation(head.reputation, false),
            resolved::administration(head.path, head.client, is_admin),
            resolved::amp(head.amp, head.host),
        ];
        known.into_iter().flatten().for_each(|known| transaction.add_resolver(Arc::new(known)));
        transaction.set_remote_addr(head.client.to_string());
        transaction.set_request_line(head.method, head.target, head.protocol);
        head.headers.for_each(|(name, value)| transaction.add_request_header(name, value));
        let decision = transaction.process_request_headers();
        (transaction, decision)
    }

    /// Looks at its body. Of large ones `most` are at once in the gateway,
    /// and one counts until what comes back with it is dropped.
    pub async fn read<'a>(
        &self,
        mut seen: Box<Transaction>,
        body: Vec<u8>,
        busy: &'a AtomicUsize,
        most: usize,
    ) -> (Vec<u8>, Read<'a>) {
        let is_short = body.len() <= SMALL;
        let turn = if is_short { None } else { Turn::within(busy, most, PATIENCE).await };
        if !is_short && turn.is_none() {
            return (body, Read::Busy);
        }
        let look = move || {
            if !body.is_empty() {
                seen.set_request_body(&body);
            }
            let decision = seen.process_request_body();
            (body, seen, decision)
        };
        let (body, seen, decision) = if is_short { look() } else { spawn_blocking(look).await };
        (body, Read::Done(seen, decision, turn))
    }
}

/// Whether a decision repeats what was held against the client before.
pub fn is_repeated(decision: &Decision) -> bool {
    let id = decision.finding().map_or(0, |finding| finding.rule().id.0);
    built_in(id).is_some_and(|rule| rule.category == "Reputation")
}
