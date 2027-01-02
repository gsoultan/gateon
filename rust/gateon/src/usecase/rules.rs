// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The rules of the firewall: those the gateway has, those an operator
//! wrote, and what is switched on.

use std::collections::BTreeSet;
use std::sync::Arc;

use beerus::{Code, Error, Result};
use gateon_proto::v1;
use gateon_waf::builtin::{BuiltIn, built_ins};
use gateon_waf::definition::{rule, rule_id};
use gateon_waf::switches::Switches;

use super::control::Control;
use crate::data::{Added, Exceptions, MOST_RULES, Rules, WafException, WafRule};
use crate::domain::audit::{now, written};
use crate::domain::fail::invalid;
use crate::domain::secret;

/// How many rules a page has when nobody says, and at the most.
const PAGE: usize = 50;
const MOST_LISTED: usize = 200;
const LONGEST_ID: usize = 64;
const LONGEST_NAME: usize = 200;
const SECOND: i64 = 1_000_000;

/// Which rules are asked for.
#[derive(Clone, Debug, Default)]
pub struct Wanted {
    /// So many of them; 0 is the usual number.
    pub limit: i32,
    /// After so many.
    pub offset: i32,
    /// With this in them somewhere.
    pub search: String,
    /// Of this category alone; none, or "all", is any.
    pub category: String,
}

impl Wanted {
    fn is(&self, category: &str, texts: &[&str]) -> bool {
        let wanted = self.category.trim();
        let search = self.search.trim().to_lowercase();
        (wanted.is_empty() || wanted == "all" || wanted.eq_ignore_ascii_case(category))
            && (search.is_empty() || texts.iter().any(|text| text.to_lowercase().contains(&search)))
    }

    /// The page of `all`, and how many there are.
    fn page<T>(&self, all: Vec<T>) -> (Vec<T>, i32) {
        let size = usize::try_from(self.limit).ok().filter(|n| *n > 0).unwrap_or(PAGE).min(MOST_LISTED);
        let total = i32::try_from(all.len()).unwrap_or(i32::MAX);
        (all.into_iter().skip(usize::try_from(self.offset).unwrap_or(0)).take(size).collect(), total)
    }
}

/// A WAF of one route, and what it runs.
#[derive(Clone, Debug)]
pub struct RouteWaf {
    /// The middleware's ID.
    pub id: String,
    /// Its name.
    pub name: String,
    /// What it runs.
    pub switches: Switches,
}

fn time(seconds: i64) -> String {
    written(seconds.saturating_mul(SECOND)).replacen('T', " ", 1).chars().take(19).collect()
}

fn shown(rule: WafRule) -> v1::WafRule {
    v1::WafRule {
        id: rule.id,
        name: rule.name,
        directive: rule.definition,
        enabled: rule.enabled,
        paranoia_level: rule.paranoia_level,
        category: rule.category,
        created_at: time(rule.created_at),
        updated_at: time(rule.updated_at),
    }
}

fn described(b: &BuiltIn) -> v1::BuiltinWafRule {
    v1::BuiltinWafRule {
        id: b.rule.id.0,
        name: b.rule.msg.clone().into_owned(),
        category: b.category.into(),
        paranoia_level: b.level.into(),
        severity: b.rule.severity.name().into(),
        confidence: b.rule.confidence.name().into(),
        phase: b.rule.phase.name().into(),
        tags: b.rule.tags.iter().map(ToString::to_string).collect(),
        action: if b.is_blocking() { "block" } else { "log" }.into(),
        source: if b.from.is_some() { "gwaf" } else { "gateon" }.into(),
        source_rule_id: b.from.map_or(0, |id| id.0),
    }
}

/// What is to be stored of a rule, once it is one the engine can run.
fn checked(asked: Option<&v1::WafRule>) -> Result<WafRule> {
    let asked = asked.ok_or_else(|| invalid("a rule is required"))?;
    let (id, name) = (asked.id.trim(), asked.name.trim());
    if id.len() > LONGEST_ID || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) {
        return Err(invalid(format!("a rule's ID has at most {LONGEST_ID} letters, digits, dots, dashes and underscores")));
    }
    if name.is_empty() || name.len() > LONGEST_NAME || name.contains(char::is_control) {
        return Err(invalid(format!("a rule needs a name of 1 to {LONGEST_NAME} characters")));
    }
    let category = asked.category.trim();
    if category.len() > LONGEST_ID || category.contains(char::is_control) {
        return Err(invalid(format!("a category has at most {LONGEST_ID} characters")));
    }
    let paranoia_level = if asked.paranoia_level == 0 { 1 } else { asked.paranoia_level };
    if !(1..=4).contains(&paranoia_level) {
        return Err(invalid("paranoia_level must be from 1 to 4"));
    }
    let number = rule_id(id).map_err(|e| invalid(e.to_string()))?;
    rule(number, paranoia_level, &asked.directive).map_err(|e| invalid(e.to_string()))?;
    let at = now() / SECOND;
    Ok(WafRule {
        id: id.to_owned(),
        name: name.to_owned(),
        definition: asked.directive.trim().to_owned(),
        enabled: asked.enabled,
        paranoia_level,
        category: if category.is_empty() { "custom" } else { category }.to_owned(),
        created_at: at,
        updated_at: at,
    })
}

fn gone() -> Error {
    Error::new(Code::NOT_FOUND, "that WAF rule no longer exists; reload the list")
}

/// The rules that run, and what they leave alone.
type Set = (Arc<[WafRule]>, Arc<[WafException]>);

impl Control {
    fn rules(&self) -> Result<Rules> {
        self.database().map(Rules::new)
    }

    /// The rules an operator wrote.
    ///
    /// # Errors
    /// When the database cannot be read.
    pub fn waf_rules(&self, wanted: &Wanted) -> Result<v1::ListWafRulesResponse> {
        let mut found = self.rules()?.all()?;
        found.retain(|r| wanted.is(&r.category, &[&r.id, &r.name, &r.definition, &r.category]));
        // By number where they have one: 900 before 1000.
        found.sort_by_key(|r| (r.id.parse::<u64>().unwrap_or(u64::MAX), r.id.clone()));
        let (page, total) = wanted.page(found);
        Ok(v1::ListWafRulesResponse { rules: page.into_iter().map(shown).collect(), total })
    }

    /// The rules the gateway has of itself.
    ///
    /// # Errors
    /// When it has not got them, which a test rules out.
    pub fn builtin_waf_rules(&self, wanted: &Wanted) -> Result<v1::ListBuiltinWafRulesResponse> {
        let all = built_ins().map_err(Error::internal_msg)?;
        let categories: BTreeSet<&str> = all.iter().map(|b| b.category).collect();
        let is_wanted = |b: &&BuiltIn| {
            let id = b.rule.id.0.to_string();
            let mut texts = vec![&*b.rule.msg, &id];
            texts.extend(b.rule.tags.iter().map(|t| &**t));
            wanted.is(b.category, &texts)
        };
        let (page, total) = wanted.page(all.iter().filter(is_wanted).collect());
        Ok(v1::ListBuiltinWafRulesResponse {
            rules: page.into_iter().map(described).collect(),
            total,
            categories: categories.into_iter().map(str::to_owned).collect(),
        })
    }

    /// Adds a rule.
    ///
    /// # Errors
    /// [`Code::INVALID`] when the engine could not run it, [`Code::CONFLICT`]
    /// when there is one with its ID.
    pub fn add_waf_rule(&self, asked: Option<&v1::WafRule>) -> Result<v1::WafRule> {
        let mut new = checked(asked)?;
        if new.id.is_empty() {
            new.id = secret::identifier()?;
        }
        match self.rules()?.add(&mut new, &|a, b| rule_id(a) == rule_id(b))? {
            Added::Yes => {
                self.objects.touch();
                Ok(shown(new))
            }
            Added::Taken => Err(Error::new(Code::CONFLICT, format!("there is a WAF rule {} already; take another ID", new.id))),
            Added::Full => Err(invalid(format!("there are {MOST_RULES} WAF rules, which is the most; remove one first"))),
        }
    }

    /// Changes a rule.
    ///
    /// # Errors
    /// [`Code::INVALID`] when the engine could not run it, [`Code::NOT_FOUND`]
    /// when it is not there.
    pub fn change_waf_rule(&self, asked: Option<&v1::WafRule>) -> Result<()> {
        let new = checked(asked)?;
        self.in_force(self.rules()?.change(&new)?)
    }

    /// Removes a rule.
    ///
    /// # Errors
    /// [`Code::NOT_FOUND`] when it is not there.
    pub fn remove_waf_rule(&self, id: &str) -> Result<()> {
        self.in_force(self.rules()?.delete(id)?)
    }

    fn in_force(&self, is_there: bool) -> Result<()> {
        if !is_there {
            return Err(gone());
        }
        self.objects.touch();
        Ok(())
    }

    /// Those that run. What was there `before` is kept when the database
    /// cannot be read: an attacker who can take it down must not get past
    /// them by that.
    pub(super) fn rules_now(&self, (rules, exceptions): (&Arc<[WafRule]>, &Arc<[WafException]>)) -> Set {
        fn now<T: PartialEq>(read: Result<Vec<T>>, before: &Arc<[T]>) -> Arc<[T]> {
            match read {
                Ok(all) if *all != **before => all.into(),
                _ => before.clone(),
            }
        }
        let excepted = self.database().and_then(|db| Exceptions::new(db).all());
        (now(self.rules().and_then(|rules| rules.all()), rules), now(excepted, exceptions))
    }

    /// What the WAF of the whole gateway runs, if it is on, and that of each
    /// route that has its own.
    pub fn running_wafs(&self) -> (Option<Switches>, Vec<RouteWaf>) {
        let config = self.config();
        let gateway = config.waf.as_ref().and_then(|waf| Switches::of_gateway(waf, &self.tier()));
        let routes = self.objects.all::<v1::Middleware>();
        let routes = routes.values().filter(|m| m.r#type.eq_ignore_ascii_case("waf")).map(|m| RouteWaf {
            id: m.id.clone(),
            name: m.name.clone(),
            switches: Switches::of_route(|name| m.config.get(name).map(String::as_str), gateway.as_ref()),
        });
        let routes = routes.collect();
        (gateway, routes)
    }
}
