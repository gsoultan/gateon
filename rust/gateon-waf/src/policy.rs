// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Which rules one firewall runs, and the engine that runs them.

use std::sync::Arc;

use gwaf::rulesets::core;
use gwaf::schema::Schema;
use gwaf::{Action, Confidence, Exception, FailMode, Limits, Mode, Phase, Rule, RuleId, SchemaMode, Waf};

use crate::applications::{self, Application, Scope};
use crate::builtin::{BuiltIn, built_ins};
use crate::switches::Switches;

/// The score that refuses a request, where nothing else is said.
pub const THRESHOLD: i32 = 5;

/// What a switch turns off besides what it is named after: the gateway's rules
/// of a category, those with a tag, and the engine's own with a tag.
struct Family {
    switch: &'static str,
    category: &'static str,
    /// Its own rules can be filed under this one. Rules for a language are all
    /// for running code.
    of: &'static str,
    tags: &'static [&'static str],
    core: &'static [&'static str],
}

const fn family(
    switch: &'static str,
    category: &'static str,
    of: &'static str,
    tags: &'static [&'static str],
    core: &'static [&'static str],
) -> Family {
    Family { switch, category, of, tags, core }
}

const FAMILIES: [Family; 14] = [
    family("sqli", "SQLi", "SQLi", &["attack-sqli"], &["sqli"]),
    family("xss", "XSS", "XSS", &["attack-xss"], &["xss"]),
    family("rce", "RCE", "RCE", &["attack-rce", "rce"], &["rce"]),
    family("php", "", "RCE", &["php"], &["php"]),
    family("java", "", "RCE", &["java"], &["java", "jndi", "ognl", "spel"]),
    family("nodejs", "", "RCE", &["nodejs"], &["nodejs", "prototype-pollution"]),
    family("scanner", "Scanner", "Scanner", &["scanner"], &["scanner"]),
    family("protocol", "Protocol", "Protocol", &["protocol"], &[]),
    family("wordpress", "WordPress", "WordPress", &["wp_scan"], &["wordpress"]),
    family("lfi", "", "", &["lfi"], &["lfi", "traversal", "rfi"]),
    family("malware_detection", "Malware", "Malware", &["malware"], &[]),
    family("ransomware_detection", "Ransomware", "Ransomware", &["ransomware"], &[]),
    family("dlp", "DLP", "DLP", &["dlp"], &[]),
    family("ip_reputation", "Reputation", "Reputation", &["reputation"], &[]),
];

fn has_tag(rule: &Rule, tags: &[&str]) -> bool {
    tags.iter().any(|tag| rule.has_tag(tag))
}

impl Family {
    /// Whether the gateway's rule goes when this is off. A rule that belongs
    /// to another family stays: a shell in an upload is malware, and is looked
    /// for though nobody looks for commands.
    fn has(&self, rule: &BuiltIn) -> bool {
        let is_named = |category: &str| !category.is_empty() && rule.category == category;
        let is_anothers = FAMILIES.iter().any(|family| is_named(family.category));
        is_named(self.category) || (has_tag(&rule.rule, self.tags) && (!is_anothers || is_named(self.of) || self.of.is_empty()))
    }
}

/// How a firewall is set up.
#[derive(Clone, Debug)]
pub struct Policy {
    /// What it looks for, and whether it refuses.
    pub switches: Switches,
    /// The score that refuses.
    pub threshold: i32,
    /// Whether a request is let through that could not be judged.
    pub is_open: bool,
    /// How much of a body it reads, in bytes.
    pub most: usize,
    /// Whether nothing else is looked for than what the switches name.
    pub is_narrow: bool,
    /// Whether it reads answers.
    pub reads_answers: bool,
    /// Whether the application fetches no address that it is sent, so that
    /// one is an attack.
    pub refuses_addresses: bool,
    /// Whether it goes on after a rule that refuses, to find all that match
    /// rather than the first. Then it refuses nothing.
    pub finds_all: bool,
    /// The hosts that are the site's own.
    pub origins: Vec<String>,
    /// The applications behind it, and where they are.
    pub applications: (Vec<Application>, Scope),
    /// What the operator wrote.
    pub rules: Vec<Rule>,
    /// What the operator does not want looked for.
    pub exceptions: Vec<Exception>,
    /// What the API takes, and whether all else is refused.
    pub schema: Option<(Arc<Schema>, bool)>,
}

impl Policy {
    /// One with these switches and nothing else said.
    pub fn new(switches: Switches) -> Self {
        Self {
            switches,
            threshold: THRESHOLD,
            is_open: false,
            most: Limits::default().body,
            is_narrow: false,
            reads_answers: false,
            refuses_addresses: false,
            finds_all: false,
            origins: Vec::new(),
            applications: <_>::default(),
            rules: Vec::new(),
            exceptions: Vec::new(),
            schema: None,
        }
    }

    /// Whether a rule runs that is of these families.
    fn has(&self, is_of: impl Fn(&Family) -> bool) -> bool {
        let is_one = |is_on| FAMILIES.iter().any(|family| self.switches.is_on(family.switch) == is_on && is_of(family));
        !is_one(false) && (!self.is_narrow || is_one(true))
    }

    /// The gateway's own rules that run.
    fn own(&self) -> Result<impl Iterator<Item = Rule> + '_, String> {
        let is_run = |rule: &&BuiltIn| {
            rule.level <= self.switches.level
                && (self.reads_answers || rule.rule.phase != Phase::ResponseBody)
                && self.has(|family| family.has(rule))
        };
        Ok(built_ins()?.iter().filter(is_run).map(|rule| rule.rule.clone()))
    }

    /// Rules of the engine that are wrong for some sites, and so run only
    /// where the settings say that this is none of those.
    fn stricter(&self) -> Vec<Rule> {
        if self.is_narrow {
            return Vec::new();
        }
        let level = self.switches.level;
        let mut rules = Vec::new();
        if level >= 2 {
            rules.push(core::crlf_header(1007));
            if self.switches.is_on("wordpress") {
                rules.push(core::wordpress_hardening(1011));
            }
        }
        if level >= 3 {
            rules.push(core::loopback_ssrf(11_003));
        }
        if self.refuses_addresses {
            rules.push(core::ssrf_parameter(1016));
        }
        rules
    }

    /// The engine's rules that run.
    fn core(&self) -> impl Iterator<Item = Rule> + '_ {
        core::rules().into_iter().filter(|rule| self.has(|family| has_tag(rule, family.core)))
    }

    /// The engine.
    ///
    /// # Errors
    /// When an exception is too broad or a rule cannot be built.
    pub fn build(self) -> Result<Waf, String> {
        let limits = Limits::default();
        let limits = Limits {
            body: self.most,
            // A body is one value at most, and is kept as it came and decoded.
            value_len: limits.value_len.max(self.most.saturating_mul(2)),
            memory: limits.memory.max(self.most.saturating_mul(4)),
            ..limits
        };
        let (of, scope) = &self.applications;
        let mut exceptions = usual_exceptions();
        exceptions.extend(applications::exceptions(of, scope)?);
        let mut rules: Vec<_> = self.core().chain(self.own()?).chain(self.stricter()).collect();
        if self.finds_all {
            rules.iter_mut().for_each(only_told);
        }
        let mut builder = Waf::builder()
            .mode(if self.switches.is_audit_only { Mode::DetectionOnly } else { Mode::Blocking })
            .fail_mode(if self.is_open { FailMode::Open } else { FailMode::Closed })
            .limits(limits)
            .threshold(self.threshold)
            .min_confidence(Confidence::from_paranoia_level(i32::from(self.switches.level)))
            .without_core_rules()
            .rules(rules)
            .rules(self.rules)
            .origins(&self.origins);
        for exception in exceptions.into_iter().chain(self.exceptions) {
            builder = builder.exception(exception);
        }
        if let Some((schema, is_enforced)) = self.schema {
            let mode = if is_enforced { SchemaMode::Enforce } else { SchemaMode::Observe };
            builder = builder.schema(schema).schema_mode(mode);
        }
        builder.build().map_err(|e| e.to_string())
    }
}

/// Has a rule that refuses say what it found, and no more.
fn only_told(rule: &mut Rule) {
    if rule.actions.iter().any(|action| matches!(action, Action::Block | Action::BlockWithStatus(_))) {
        rule.actions = vec![Action::Log];
    }
}

/// What is never looked for: a library asked for under such a path is an API.
fn usual_exceptions() -> Vec<Exception> {
    let of = |path: String| Exception {
        rule: Some(RuleId(1_110_003)),
        path: Some(path.into_bytes()),
        target: None,
        key: None,
        note: "a program that asks for an API says that it is one".into(),
    };
    std::iter::once("/api/*".to_owned()).chain((0..10).map(|version| format!("/v{version}/*"))).map(of).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use gwaf::{EvalContext, TargetKind};

    /// Everything on but what is named.
    fn policy(level: &'static str, off: &[&str]) -> Policy {
        let setting = |name: &str| match name {
            "paranoia_level" => Some(level),
            _ if off.contains(&name) => Some("false"),
            _ => Some("true"),
        };
        let mut policy = Policy::new(Switches::of_route(setting, None));
        policy.switches.is_audit_only = false;
        policy
    }

    fn own(policy: &Policy) -> Result<Vec<u32>, String> {
        Ok(policy.own()?.map(|rule| rule.id.0).collect())
    }

    #[test]
    fn a_switch_turns_off_its_family_and_no_other() -> Result<(), String> {
        let all = Policy { reads_answers: true, ..policy("4", &[]) };
        let (own_all, core_all) = (own(&all)?, all.core().count());
        assert_eq!((own_all.len(), core_all), (built_ins()?.len(), core::rules().len()));
        for family in &FAMILIES {
            let less = Policy { reads_answers: true, ..policy("4", &[family.switch]) };
            let left = own(&less)?;
            for rule in built_ins()?.iter().filter(|rule| !left.contains(&rule.rule.id.0)) {
                let is_its =
                    (!family.category.is_empty() && rule.category == family.category) || has_tag(&rule.rule, family.tags);
                assert!(is_its, "{} went with {}", rule.rule.id.0, family.switch);
            }
            assert!(less.core().all(|rule| !has_tag(&rule, family.core)));
            let is_less = left.len() < own_all.len() || less.core().count() < core_all;
            assert!(is_less, "{} turns nothing off", family.switch);
        }
        let narrow = Policy { is_narrow: true, switches: Switches::only(&["sqli"]), ..policy("1", &[]) };
        assert!(narrow.core().all(|rule| rule.has_tag("sqli")) && narrow.core().count() > 0);
        let of_sql = |id: &u32| crate::builtin::built_in(*id).is_some_and(|rule| rule.category == "SQLi");
        assert!(own(&narrow)?.iter().all(of_sql));
        // A shell in an upload is malware.
        let shells = built_ins()?.iter().filter(|rule| rule.category == "Malware" && has_tag(&rule.rule, &["rce"]));
        let without = own(&policy("4", &["rce"]))?;
        assert!(shells.map(|rule| rule.rule.id.0).inspect(|id| assert!(without.contains(id))).count() > 0);
        Ok(())
    }

    #[test]
    fn a_level_and_what_is_read_decide_the_rest() -> Result<(), String> {
        let low = policy("1", &[]);
        assert!(own(&low)?.iter().all(|id| crate::builtin::built_in(*id).is_some_and(|rule| rule.level == 1)));
        assert!(low.own()?.all(|rule| rule.phase != Phase::ResponseBody));
        let ids = |policy: &Policy| policy.stricter().iter().map(|rule| rule.id.0).collect::<Vec<_>>();
        assert_eq!(ids(&low), [0; 0]);
        assert_eq!(ids(&policy("2", &[])), [1007, 1011]);
        assert_eq!(ids(&policy("3", &["wordpress"])), [1007, 11_003]);
        assert_eq!(ids(&Policy { refuses_addresses: true, ..low }), [1016]);
        Ok(())
    }

    fn status(waf: &Waf, target: &[u8], body: &[u8]) -> Option<u16> {
        let mut transaction = waf.transaction();
        transaction.set_request_line(b"POST", target, b"HTTP/1.1");
        for (name, value) in
            [("Host", "shop.example"), ("User-Agent", "Mozilla/5.0"), ("Content-Type", "application/x-www-form-urlencoded")]
        {
            transaction.add_request_header(name.as_bytes(), value.as_bytes());
        }
        transaction.process_request_headers();
        transaction.set_request_body(body);
        transaction.process_request_body();
        let decision = transaction.decision();
        decision.is_blocked().then_some(decision.status())
    }

    #[test]
    fn what_is_set_is_what_happens() -> Result<(), String> {
        const ATTACK: &[u8] = b"text=1%27+UNION+SELECT+password+FROM+users--+";
        let waf = policy("1", &[]).build()?;
        assert_eq!(status(&waf, b"/", ATTACK), Some(403));
        assert_eq!(status(&waf, b"/", b"text=a+union+of+states"), None);
        let mut audit = policy("1", &[]);
        audit.switches.is_audit_only = true;
        assert_eq!(status(&audit.build()?, b"/", ATTACK), None);
        // Where an application keeps what people write, and nowhere else.
        let scope = Scope { paths: vec!["/notes/*".into()], fields: vec!["text".into()] };
        let of = vec![Application::IssueTracker];
        let waf = Policy { applications: (of.clone(), scope), ..policy("1", &[]) }.build()?;
        assert_eq!((status(&waf, b"/notes/1", ATTACK), status(&waf, b"/", ATTACK)), (None, Some(403)));
        let broken = Scope { paths: vec!["/*".into()], fields: vec!["text".into()] };
        assert!(Policy { applications: (of, broken), ..policy("1", &[]) }.build().is_err());
        // More than is read is refused, or let through where that is asked for.
        let long = [b"text=".as_slice(), &[b'a'; 2000]].concat();
        let short = Policy { most: 1000, ..policy("1", &[]) };
        assert!(status(&short.clone().build()?, b"/", &long).is_some());
        assert_eq!(status(&Policy { is_open: true, ..short }.build()?, b"/", &long), None);
        Ok(())
    }

    #[test]
    fn a_program_may_ask_an_api() -> Result<(), String> {
        let rule = built_ins()?.iter().find(|rule| rule.rule.id.0 == 1_110_003).ok_or("the rule is gone")?;
        let context = EvalContext::new(TargetKind::RequestHeaders);
        assert!(rule.rule.op.eval(&context, b"python-requests/2.31").is_some());
        let paths: Vec<_> = usual_exceptions().into_iter().filter_map(|one| one.path).collect();
        assert!(paths.contains(&b"/api/*".to_vec()) && paths.contains(&b"/v9/*".to_vec()) && paths.len() == 11);
        Ok(())
    }
}
