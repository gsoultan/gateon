// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What to do about the settings, found without asking anybody.

use gateon_proto::v1::{AIInsight, GlobalConfig};

use super::posture::{Coverage, Mode};

const CRITICAL: &str = "critical";
const WARNING: &str = "warning";
const INFO: &str = "info";
const TURN_ON: &str = "waf:\n  enabled: true\n  paranoia_level: 1";

/// What is looked at.
#[derive(Debug)]
pub struct Seen<'a> {
    /// The settings.
    pub config: &'a GlobalConfig,
    /// What is in front of the routes.
    pub routes: Coverage,
    /// What the gateway's own firewall does.
    pub firewall: Mode,
    /// Whether every entrypoint answers the management API.
    pub is_public: bool,
    /// Whether the management listener answers every address.
    pub is_open: bool,
}

fn insight(severity: &str, title: impl Into<String>, description: impl Into<String>, recommendation: &str) -> AIInsight {
    AIInsight {
        title: title.into(),
        description: description.into(),
        severity: severity.into(),
        category: "security".into(),
        recommendation: recommendation.into(),
        suggested_config: String::new(),
    }
}

fn suggesting(mut insight: AIInsight, config: &str) -> AIInsight {
    insight.suggested_config = config.into();
    insight
}

fn firewall(seen: &Seen<'_>, found: &mut Vec<AIInsight>) {
    let mut of = seen.routes;
    if of.total == 0 {
        // Without routes it is the gateway's own that the next one gets.
        of.total = 1;
        match seen.firewall {
            Mode::Enforce => of.enforcing = 1,
            Mode::Detect => of.detecting = 1,
            Mode::Bare => of.bare = 1,
            Mode::Off => of.off = 1,
        }
    }
    let Coverage { total, enforcing, detecting, off, bare, .. } = of;
    if off == total {
        let description = "No WAF is active, so SQL injection, cross-site scripting, path traversal and code execution reach \
                           the backends unfiltered.";
        let action = "Turn the gateway-wide WAF on. It covers every route without one of its own.";
        found.push(suggesting(insight(CRITICAL, "Web Application Firewall is disabled", description, action), TURN_ON));
        return;
    }
    if detecting > 0 {
        let severity = if enforcing == 0 { CRITICAL } else { WARNING };
        let title = format!("Web Application Firewall is detecting only (audit) on {detecting} of {total} routes");
        let description = format!(
            "On {detecting} of {total} routes the WAF runs audit-only: it records the attacks it matches and forwards them to \
             the backend. Nothing is blocked there."
        );
        let action = "Look at what it would have blocked, then turn audit-only off, for the gateway or in the route's WAF \
                      middleware, which replaces the gateway's on that route.";
        found.push(suggesting(insight(severity, title, description, action), "waf:\n  audit_only: false"));
    }
    if off > 0 {
        let title = format!("Web Application Firewall covers {} of {total} routes", total - off);
        let description = format!("{off} of {total} routes run no WAF, so requests to them reach their backends unfiltered.");
        let action = "Attach a WAF middleware to the remaining routes, or turn the gateway-wide WAF on.";
        found.push(suggesting(insight(WARNING, title, description, action), TURN_ON));
    }
    if bare > 0 {
        let title = format!("A WAF with every attack category off runs on {bare} of {total} routes");
        let description = format!("On {bare} of {total} routes the WAF is told to look for none of the attacks it knows.");
        let action = "Switch the categories the application needs back on, or remove the route's WAF middleware so that the \
                      gateway-wide WAF inspects the route.";
        found.push(insight(WARNING, title, description, action));
    }
    if seen.config.waf.as_ref().is_some_and(|waf| waf.enabled && waf.paranoia_level < 2) {
        let description = "Paranoia level 1 has few false positives and misses more elaborate payloads.";
        let action = "Once the false positives are dealt with, raise the level to 2.";
        found.push(suggesting(insight(INFO, "WAF paranoia level is low", description, action), "waf:\n  paranoia_level: 2"));
    }
}

/// What too few routes have.
fn covered(what: &str, has: u32, total: u32, without: &str, action: &str) -> Option<AIInsight> {
    let title = if has == 0 { format!("{what} covers no route") } else { format!("{what} covers {has} of {total} routes") };
    (has < total).then(|| insight(INFO, title, format!("{} of {total} routes {without}", total - has), action))
}

fn management(seen: &Seen<'_>, found: &mut Vec<AIInsight>) {
    if seen.is_public {
        let description = "Public management is on, so the admin API and the dashboard answer on every entrypoint. \
                           management.allowed_ips applies only to the management listener, and the Host header is the client's \
                           to choose, so neither limits who reaches them there.";
        let action = "Turn public management off and use the management listener, restricted to your admin network.";
        found.push(insight(CRITICAL, "Management API is served on every entrypoint", description, action));
    }
    if seen.is_open {
        let description = "The management listener is on every interface and allows every address, so only the sign-in is \
                           between the dashboard and every network this host is on. In a container, whose network is the \
                           boundary, this is expected.";
        let action = "Restrict management.allowed_ips (or GATEON_MANAGEMENT_ALLOWED_IPS) to your admin network, or bind the \
                      listener to a private address.";
        found.push(insight(WARNING, "Management listener accepts connections from any address", description, action));
    }
}

fn watching(config: &GlobalConfig, found: &mut Vec<AIInsight>) {
    let audit = config.audit.as_ref();
    if !audit.is_some_and(|audit| audit.enabled) {
        let description = "What administrators do is not recorded, which an investigation would need.";
        found.push(insight(WARNING, "Audit logging is disabled", description, "Turn audit logging on, with signed entries."));
    } else if !audit.is_some_and(|audit| audit.sign_entries) {
        let description = "Entries are recorded unsigned, so a change to them cannot be detected.";
        found.push(insight(INFO, "Audit entries are not signed", description, "Turn on signed audit entries."));
    }
    let reputation = config.security_advanced.as_ref().and_then(|a| a.ip_reputation.as_ref());
    if !reputation.is_some_and(|r| r.enabled) {
        let description = "Addresses that threat feeds know as malicious are not turned away.";
        let action = "Turn IP reputation on, with a feed you trust and a sensible threshold.";
        found.push(insight(INFO, "IP reputation filtering is off", description, action));
    }
    if !config.anomaly_detection.as_ref().is_some_and(|a| a.enabled) {
        let description = "Brute force, probing and bursts of blocked requests are not pointed out.";
        found.push(insight(INFO, "Anomaly detection is disabled", description, "Turn anomaly detection on."));
    }
}

/// What to do, the most urgent first, and a summary of it.
pub fn of(seen: &Seen<'_>) -> (Vec<AIInsight>, String) {
    let mut found = Vec::new();
    firewall(seen, &mut found);
    let Coverage { total, bots, limited, .. } = seen.routes;
    found.extend(covered(
        "Bot management",
        bots,
        total,
        "have no bot management middleware, so scrapers and programs that try stolen passwords reach them unchallenged. The \
         gateway's bot settings are only the defaults of that middleware.",
        "Attach a bot management middleware to sign-in pages, forms and APIs.",
    ));
    let limits = covered(
        "Rate limiting",
        limited,
        total,
        "have no ratelimit or inflightreq middleware, so one client can use as much of their backends as it can ask for.",
        "Attach a ratelimit middleware (requests per client) or an inflightreq middleware (requests at once) to public routes.",
    );
    found.extend(limits.map(|i| AIInsight { category: "availability".into(), ..i }));
    management(seen, &mut found);
    watching(seen.config, &mut found);
    let rank = |severity: &str| [CRITICAL, WARNING, INFO].iter().position(|s| *s == severity);
    found.sort_by_key(|i| rank(&i.severity));
    let count = |severity: &str| found.iter().filter(|i| i.severity == severity).count();
    let summary = if found.is_empty() {
        "Gateon Smart Engine (Local Mode) looked at your configuration and found no gaps to close.".to_owned()
    } else {
        format!(
            "Gateon Smart Engine (Local Mode) looked at your configuration and has {} recommendation(s): {} critical, {} \
             warning. Address critical items first.",
            found.len(),
            count(CRITICAL),
            count(WARNING)
        )
    };
    (found, summary)
}

#[cfg(test)]
mod tests {
    use gateon_proto::v1::{AuditConfig, WafConfig};

    use super::*;

    fn titles(routes: Coverage, firewall: Mode, config: &GlobalConfig) -> Vec<(String, String)> {
        let seen = Seen { config, routes, firewall, is_public: false, is_open: false };
        of(&seen).0.into_iter().map(|i| (i.severity, i.title)).collect()
    }

    fn says(found: &[(String, String)], severity: &str, words: &str) -> bool {
        found.iter().any(|(s, title)| s == severity && title.contains(words))
    }

    #[test]
    fn what_the_routes_have_is_what_is_told() {
        let config = GlobalConfig::default();
        let all = Coverage { total: 2, enforcing: 2, bots: 2, limited: 2, ..Coverage::default() };
        assert!(!titles(all, Mode::Off, &config).iter().any(|(_, title)| title.contains("Firewall") || title.contains("covers")));
        let some = Coverage { enforcing: 1, off: 1, bots: 1, limited: 0, ..all };
        let found = titles(some, Mode::Off, &config);
        assert!(says(&found, WARNING, "Firewall covers 1 of 2") && says(&found, INFO, "Bot management covers 1 of 2"));
        assert!(says(&found, INFO, "Rate limiting covers no route") && !says(&found, CRITICAL, "disabled"));
        let detecting = Coverage { enforcing: 0, detecting: 1, bare: 1, ..all };
        let found = titles(detecting, Mode::Off, &config);
        assert!(says(&found, CRITICAL, "detecting only") && says(&found, WARNING, "category off runs on 1 of 2"));
        let found = titles(Coverage { enforcing: 1, detecting: 1, ..all }, Mode::Off, &config);
        assert!(says(&found, WARNING, "detecting only (audit) on 1 of 2"));
        // Without routes it is the gateway's own firewall that counts.
        let none = Coverage::default();
        for (mode, severity, words) in [
            (Mode::Off, CRITICAL, "disabled"),
            (Mode::Detect, CRITICAL, "detecting only (audit) on 1 of 1"),
            (Mode::Bare, WARNING, "category off"),
        ] {
            assert!(says(&titles(none, mode, &config), severity, words), "{mode:?}");
        }
        assert!(
            !titles(none, Mode::Enforce, &config).iter().any(|(_, title)| title.contains("Firewall") || title.contains("covers"))
        );
    }

    #[test]
    fn the_most_urgent_comes_first() {
        let mut config = GlobalConfig::default();
        let seen = Seen { config: &config, routes: Coverage::default(), firewall: Mode::Off, is_public: true, is_open: true };
        let (found, summary) = of(&seen);
        let order: Vec<_> = found.iter().map(|i| i.severity.as_str()).collect();
        assert_eq!(order, [CRITICAL, CRITICAL, WARNING, WARNING, INFO, INFO]);
        assert!(summary.contains("6 recommendation(s): 2 critical, 2 warning"), "{summary}");
        config.audit = Some(AuditConfig { enabled: true, sign_entries: true, ..AuditConfig::default() });
        config.waf = Some(WafConfig { enabled: true, paranoia_level: 2, ..WafConfig::default() });
        config.security_advanced.get_or_insert_default().ip_reputation.get_or_insert_default().enabled = true;
        config.anomaly_detection.get_or_insert_default().enabled = true;
        let seen =
            Seen { config: &config, routes: Coverage::default(), firewall: Mode::Enforce, is_public: false, is_open: false };
        let (found, summary) = of(&seen);
        assert!(found.is_empty() && summary.contains("no gaps"), "{found:?}");
    }
}
