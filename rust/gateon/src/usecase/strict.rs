// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The gateway's own rules with nothing switched off.
//!
//! No site could live behind this. It looks at requests that were answered
//! already, and says what it would have refused.

use std::collections::HashMap;

use beerus::{Error, Result};
use gateon_waf::builtin::built_in;
use gateon_waf::gwaf::{Confidence, Decision, Match, Severity, Transaction, Waf};
use gateon_waf::policy::Policy;
use gateon_waf::switches::Switches;

use super::link::is_repeated;
use crate::domain::example::{Example, Sample};
use crate::domain::fail::invalid;
use crate::domain::row::{Family, Hit};
use crate::domain::verdict::Verdict;

/// A firewall that looks for everything.
#[derive(Debug)]
pub struct Strict {
    waf: Waf,
    /// What each rule looks for. One that is not here says what somebody did
    /// before, and nothing of the request.
    families: HashMap<u32, Family>,
}

/// How sure a rule is, as a number.
const fn surety(confidence: Confidence) -> u8 {
    match confidence {
        Confidence::Heuristic => 0,
        Confidence::Low => 1,
        Confidence::Medium => 2,
        Confidence::High => 3,
        Confidence::Certain => 4,
    }
}

/// How sure an opinion is that names a rule as grave as this.
const fn certainty(severity: Severity) -> u32 {
    match severity {
        Severity::Critical => 90,
        Severity::Error => 70,
        Severity::Warning => 50,
        Severity::Notice => 30,
    }
}

impl Strict {
    /// One of this paranoia level. It stops at the first rule that refuses,
    /// unless it `finds_all`.
    ///
    /// # Errors
    /// When there is no such level, or the rules cannot be built.
    pub fn new(level: u8, finds_all: bool) -> Result<Self> {
        if !(1..=4).contains(&level) {
            return Err(invalid("the paranoia level is a number from 1 to 4"));
        }
        let level = level.to_string();
        let setting = |name: &str| Some(if name == "paranoia_level" { level.as_str() } else { "true" });
        let mut switches = Switches::of_route(setting, None);
        switches.is_audit_only = finds_all;
        let waf = Policy { is_open: true, finds_all, ..Policy::new(switches) }.build().map_err(Error::internal_msg)?;
        let mut families = HashMap::new();
        for rule in waf.rules().rules() {
            let category = built_in(rule.id.0).map_or("", |rule| rule.category);
            if category != "Reputation" && !rule.has_tag("reputation") {
                families.insert(rule.id.0, Family::of(rule.tags.iter().map(AsRef::as_ref), category));
            }
        }
        Ok(Self { waf, families })
    }

    fn asked(&self, of: &Example) -> Transaction {
        let mut asked = self.waf.transaction();
        asked.set_request_line(of.verb(), of.uri(), "HTTP/1.1");
        for (name, value) in &of.headers {
            asked.add_request_header(name, value);
        }
        asked
    }

    /// Every rule that finds something, once.
    pub fn scan(&self, of: &Example) -> Vec<Hit> {
        if of.target.is_empty() {
            return Vec::new();
        }
        let mut asked = self.asked(of);
        let mut hits = Vec::new();
        asked.process_request_headers();
        self.add(&asked, &mut hits);
        asked.process_request_body();
        self.add(&asked, &mut hits);
        hits
    }

    /// Adds what was found last.
    fn add(&self, asked: &Transaction, hits: &mut Vec<Hit>) {
        for found in asked.matches() {
            let id = found.rule.id.0;
            if let Some(family) = self.families.get(&id).filter(|_| hits.iter().all(|hit| hit.rule != id)) {
                hits.push(hit(&found, *family));
            }
        }
    }

    /// What it says of a request that was let through, if it would refuse it.
    /// A rule that matched before is known, and is not told twice.
    pub fn judge(&self, of: &Sample) -> Option<Verdict> {
        if of.example.target.is_empty() {
            return None;
        }
        let mut asked = self.asked(&of.example);
        let mut decision = asked.process_request_headers();
        if !decision.is_blocked() {
            decision = asked.process_request_body();
        }
        if !decision.is_blocked() || is_repeated(&decision) {
            return None;
        }
        let (id, label, score, reason) = self.named(&decision);
        (!of.rules.contains(&id)).then(|| Verdict { id: of.id.clone(), label, score, reason })
    }

    /// The rule that refused, what it looks for, how grave that is, and why.
    fn named(&self, decision: &Decision) -> (u32, String, u32, String) {
        let Some(finding) = decision.finding() else {
            let why = decision.detail().unwrap_or(decision.reason().name());
            return (0, "waf_rule".into(), certainty(Severity::Notice), format!("the strict rules cannot judge this: {why}"));
        };
        let (rule, key) = (finding.rule(), String::from_utf8_lossy(finding.key()));
        let mut reason = format!("rule {} refuses this with every rule family on", rule.id.0);
        if !rule.msg.is_empty() {
            reason = format!("{reason}: {}", rule.msg);
        }
        if !key.is_empty() {
            reason = format!("{reason} (in {key})");
        }
        let family = self.families.get(&rule.id.0).copied().unwrap_or(Family::Other);
        let label = built_in(rule.id.0).map_or_else(|| family.label().to_owned(), |rule| rule.category.to_ascii_lowercase());
        (rule.id.0, label, certainty(rule.severity), reason)
    }
}

fn hit(found: &Match<'_>, family: Family) -> Hit {
    let score = if found.score == 0 { found.rule.severity.score() } else { found.score };
    Hit { rule: found.rule.id.0, family, confidence: surety(found.rule.confidence), score }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_scan_goes_on_after_a_rule_that_would_refuse() -> Result<()> {
        let (all, first) = (Strict::new(4, true)?, Strict::new(4, false)?);
        let count = |strict: &Strict, line: &str, family| -> Result<usize> {
            Ok(strict.scan(&Example::read(line)?).iter().filter(|hit| hit.family == family).count())
        };
        let both = r#"{"target":"/","args":{"a":"1' UNION SELECT password FROM users--","b":"<script>alert(1)</script>"}}"#;
        assert!(count(&all, both, Family::Sqli)? > 1 && count(&all, both, Family::Xss)? > 1);
        assert_eq!(first.scan(&Example::read(both)?).len(), 1);
        // What a request says of itself is not hidden by who sends it.
        let tool = r#"{"target":"/","headers":{"User-Agent":"Nikto"}}"#;
        assert_eq!(count(&all, tool, Family::Scanner)?, 1);
        let hits = all.scan(&Example::read(both)?);
        assert!(hits.iter().all(|hit| hit.score > 0) && hits.iter().any(|hit| hit.confidence == 4));
        let mut rules: Vec<_> = hits.iter().map(|hit| hit.rule).collect();
        rules.sort_unstable();
        rules.dedup();
        assert_eq!(rules.len(), hits.len(), "a rule counts once");
        assert!(all.scan(&Example::read(r#"{"target":"/","args":{"q":"boots"}}"#)?).is_empty());
        assert!(all.scan(&Example::default()).is_empty());
        Ok(())
    }
}
