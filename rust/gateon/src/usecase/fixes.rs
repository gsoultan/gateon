// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Doing what the gateway recommends about something it found.

use beerus::{Error, Result};
use gateon_proto::v1;

use super::control::Control;
use super::trail::Note;
use crate::domain::role::{Action, Resource, is_allowed};

/// How long somebody is blocked over a finding. It is no ruling on them, so
/// it ends by itself.
const DAY: i64 = 86_400;
/// What a route is put ahead by.
const AHEAD: i32 = 100;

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
            "waf_block" | "waf_blocked" | "waf_violation" | "security_threat" | "sqli_detected" | "xss_detected"
            | "cors_violation" => Ok(Err("There is no record of this finding any more, so nothing was changed.".into())),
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
