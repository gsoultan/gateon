// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Doing what the gateway recommends about something it found.

use beerus::{Error, Result};
use gateon_proto::v1;
use kinetio_http::json::from_slice;

use super::accounts::now;
use super::control::Control;
use super::trail::Note;
use crate::data::{Exceptions, MOST_EXCEPTIONS, WafException};
use crate::domain::role::{Action, Resource, is_allowed};
use crate::domain::secret;
use crate::domain::threat::{Field, Place};

/// How long somebody is blocked over a finding. It is no ruling on them, so
/// it ends by itself.
const DAY: i64 = 86_400;
/// What a route is put ahead by.
const AHEAD: i32 = 100;

/// What is said of a finding that is not there.
const GONE: &str = "There is no record of this finding any more, so nothing was changed.";

/// Whether it is the origin of one site. It is what a stranger sent, and could
/// be a list, or every site. `null` is what any page is that wants to be.
fn is_site(origin: &str) -> bool {
    let host = origin.strip_prefix("https://").or_else(|| origin.strip_prefix("http://"));
    host.is_some_and(|host| !host.is_empty() && !host.contains(['*', ',', ' ', '\t']))
}

/// What the firewall does not look for from now on, for a person.
fn left_alone(place: &Place) -> String {
    let (mut rules, mut fields) = (Vec::new(), Vec::new());
    for Field { rule, name } in &place.fields {
        let field = if name.is_empty() { "the address as a whole".to_owned() } else { format!("the field {name:?}") };
        let rule = rule.to_string();
        if !rules.contains(&rule) {
            rules.push(rule);
        }
        if !fields.contains(&field) {
            fields.push(field);
        }
    }
    let (rules, fields) = (rules.join(", "), fields.join(" and "));
    format!(
        "For {} the firewall does not apply rule {rules} to {fields} any more. Everything else is looked at as before.",
        place.path
    )
}

/// Who asked for a fix.
#[derive(Clone, Debug)]
pub struct Fixer {
    /// Their role. A fix is no way around what it may change.
    pub role: String,
    /// Whether they are an administrator.
    pub is_admin: bool,
    /// What to write down of a change to the settings.
    pub note: Note,
}

/// What was done, or why nothing was: both for a person.
pub(super) type Fix = Result<Result<String, String>>;

/// A refusal is the answer; only what broke is an error.
fn answered<T>(done: Result<T>) -> Result<Result<T, Error>> {
    match done {
        Ok(done) => Ok(Ok(done)),
        Err(e) if e.code == beerus::Code::INTERNAL || e.code == beerus::Code::UNAVAILABLE => Err(e),
        Err(e) => Ok(Err(e)),
    }
}

impl Control {
    /// Does what is recommended about a finding.
    ///
    /// # Errors
    /// When something broke. That it cannot be done is an answer.
    pub fn fix(&self, asked: &v1::ApplyRecommendationRequest, by: &Fixer) -> Result<v1::ApplyRecommendationResponse> {
        let done = self.fixed(asked, by)?;
        Ok(v1::ApplyRecommendationResponse { success: done.is_ok(), message: done.unwrap_or_else(|why| why) })
    }

    fn fixed(&self, asked: &v1::ApplyRecommendationRequest, by: &Fixer) -> Fix {
        let source = asked.source.trim();
        match asked.anomaly_type.as_str() {
            "waf_block" | "waf_blocked" | "waf_violation" | "security_threat" | "sqli_detected" | "xss_detected"
                if asked.threat_id.is_empty() =>
            {
                self.fix_by_blocking(source)
            }
            "cors_violation" => self.let_site_in(&asked.threat_id, by),
            "waf_block"
            | "waf_blocked"
            | "waf_detected"
            | "waf_violation"
            | "waf_reputation_block"
            | "security_threat"
            | "sqli_detected"
            | "xss_detected"
            | "generic_attack" => self.leave_alone(&asked.threat_id, by),
            "high_traffic"
            | "brute_force_attempt"
            | "security_scan"
            | "scanner"
            | "slow_client_anomaly"
            | "security_block_recommendation" => self.fix_by_blocking(source),
            "management_access_violation" => self.hide_management(by),
            "shadowed_route" => self.put_ahead(source, by),
            "geofence_violation" => self.block_country(source, by),
            "security_vulnerability" => self.harden(by),
            "unlisted_route" => self.route_unlisted(asked, by),
            other => {
                Ok(Err(format!("There is nothing the gateway can do by itself about {other:?}. Follow the recommendation.")))
            }
        }
    }

    fn fix_by_blocking(&self, source: &str) -> Fix {
        if source.is_empty() {
            return Ok(Err("The finding does not say who it was.".into()));
        }
        self.turn_away(source, "manual", "Blocked over a finding", Some(DAY))
    }

    /// Why `by` may not change it, if they may not.
    pub(super) fn why_not_theirs(&self, by: &Fixer, resource: Resource, what: &str) -> Option<String> {
        let may = is_allowed(self.config().rbac.as_ref(), &by.role, Action::Write, resource);
        (!may).then(|| format!("This changes {what}, which your role does not allow. Nothing was changed."))
    }

    /// Has the firewall take what it found for no attack: in this field of
    /// this path, and nowhere else.
    fn leave_alone(&self, id: &str, by: &Fixer) -> Fix {
        if let Some(why) = self.why_not_theirs(by, Resource::WafRules, "what the firewall looks for") {
            return Ok(Err(why));
        }
        let Some(finding) = self.kept_finding(id)? else { return Ok(Err(GONE.into())) };
        let forgive = || finding.client.parse().is_ok_and(|ip| self.forgive(ip));
        if finding.kind == "waf_reputation_block" {
            forgive();
            return Ok(Ok(format!("No rule found anything in it; what {} did before is forgiven.", finding.client)));
        }
        let Some(place) = from_slice::<Place>(finding.place.as_bytes()).ok().filter(|place| !place.fields.is_empty()) else {
            return Ok(Err("It does not say which field of which path it was, so nothing was changed. That is so when no rule \
                           found it, when it stands for many clients, and when the path may hold a credential."
                .into()));
        };
        let note = format!("No attack, said {} about {}", by.note.who, finding.id);
        let made = place.fields.iter().map(|Field { rule, name }| {
            let (rule, path, field) = (i64::from(*rule), place.path.clone(), name.clone());
            Ok(WafException { id: secret::identifier()?, rule, path, field, note: note.clone(), created_at: now() })
        });
        if !self.database().map(Exceptions::new)?.add(made.collect::<Result<_>>()?)? {
            return Ok(Err(format!("There are {MOST_EXCEPTIONS} exceptions, which is the most. Nothing was changed.")));
        }
        self.objects.touch();
        forgive();
        Ok(Ok(left_alone(&place)))
    }

    /// Lets the pages of a site read the answers of a route.
    fn let_site_in(&self, id: &str, by: &Fixer) -> Fix {
        if let Some(why) = self.why_not_theirs(by, Resource::Middlewares, "the route's CORS middleware") {
            return Ok(Err(why));
        }
        let Some(finding) = self.kept_finding(id)?.filter(|finding| finding.kind == "cors_violation") else {
            return Ok(Err(GONE.into()));
        };
        let origin = finding.headers.lines().filter_map(|line| line.split_once(": "));
        let origin = origin.into_iter().find(|(name, _)| name.eq_ignore_ascii_case("origin")).map(|(_, origin)| origin.trim());
        let Some(origin) = origin.filter(|origin| is_site(origin)) else {
            return Ok(Err("It does not say which single site it was, so nothing was changed.".into()));
        };
        let (routes, all) = (self.objects.all::<v1::Route>(), self.objects.all::<v1::Middleware>());
        let named = routes.get(&finding.route).map(|route| route.middlewares.clone()).unwrap_or_default();
        let Some(cors) = named.iter().find(|id| all.get(*id).is_some_and(|m| m.r#type == "cors")) else {
            return Ok(Err(format!("The route {:?} has no CORS middleware any more. Nothing was changed.", finding.route)));
        };
        let mut is_there = false;
        let changed = self.edit_object::<v1::Middleware>(cors, by.is_admin, |middleware| {
            let list = middleware.config.entry("allowed_origins".into()).or_default();
            let mut known = list.split(',').map(str::trim);
            is_there = known.any(|known| known == "*" || known.eq_ignore_ascii_case(origin));
            if !is_there {
                *list = if list.trim().is_empty() { origin.to_owned() } else { format!("{},{origin}", list.trim()) };
            }
            Ok(())
        });
        let done = if is_there {
            format!("{origin} is allowed already: it was the method or a header that is not.")
        } else {
            format!("Pages of {origin} may use what the middleware {cors:?} guards now.")
        };
        Ok(answered(changed)?.map(|_| done).map_err(|e| format!("Nothing was changed: {}.", e.message)))
    }

    fn fix_settings(&self, by: &Fixer, done: String, change: impl FnOnce(&mut v1::GlobalConfig)) -> Fix {
        if let Some(why) = self.why_not_theirs(by, Resource::Global, "the settings") {
            return Ok(Err(why));
        }
        let saved = answered(self.edit_settings(by.is_admin, by.note.clone(), change))?;
        Ok(saved.map(|()| done).map_err(|e| format!("Nothing was changed: {}.", e.message)))
    }

    fn hide_management(&self, by: &Fixer) -> Fix {
        if !self.config().management.as_ref().is_some_and(|m| m.allow_public_management) {
            return Ok(Ok("Entrypoints do not answer for the management API; nothing had to be changed.".into()));
        }
        self.fix_settings(by, "The management API is no longer served on every entrypoint.".into(), |config| {
            config.management.get_or_insert_default().allow_public_management = false;
        })
    }

    fn block_country(&self, code: &str, by: &Fixer) -> Fix {
        let code = code.to_ascii_uppercase();
        let config = self.config();
        let geoip = config.geoip.clone().unwrap_or_default();
        let is_blocked = geoip.enabled && geoip.blocked_countries.iter().any(|c| c.trim().eq_ignore_ascii_case(&code));
        if is_blocked {
            return Ok(Ok(format!("{code} is blocked already.")));
        }
        let done = format!("Requests from {code} are turned away now.");
        self.fix_settings(by, done, |config| {
            let geoip = config.geoip.get_or_insert_default();
            // A list that is turned off blocks nobody.
            geoip.enabled = true;
            geoip.blocked_countries.push(code);
        })
    }

    fn harden(&self, by: &Fixer) -> Fix {
        let waf = self.config().waf.clone().unwrap_or_default();
        let rest = "Routes with a WAF of their own keep what theirs says.";
        let done = match (waf.enabled, waf.audit_only) {
            (true, false) => return Ok(Ok(format!("The gateway's WAF is on and refuses what it finds already. {rest}"))),
            (true, true) => "The gateway's WAF now refuses what it finds, where it only wrote it down.",
            (false, _) => "The gateway's WAF is on now, and refuses what it finds.",
        };
        self.fix_settings(by, format!("{done} {rest}"), |config| {
            let waf = config.waf.get_or_insert_default();
            (waf.enabled, waf.audit_only) = (true, false);
        })
    }

    fn put_ahead(&self, id: &str, by: &Fixer) -> Fix {
        if let Some(why) = self.why_not_theirs(by, Resource::Routes, "a route's priority") {
            return Ok(Err(why));
        }
        let moved = self.edit_object::<v1::Route>(id, by.is_admin, |route| {
            route.priority = route.priority.saturating_add(AHEAD);
            Ok(())
        });
        let moved = answered(moved)?.map(|r| format!("The route {:?} now has priority {}.", r.name, r.priority));
        Ok(moved.map_err(|e| format!("Nothing was changed: {}.", e.message)))
    }
}
